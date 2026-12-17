package browserengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	managerTestTimeout = 5 * time.Second

	managerTestWorkerEnv        = "DEVNOX_BROWSERENGINE_TEST_WORKER"
	managerTestWorkerModeEnv    = "DEVNOX_BROWSERENGINE_TEST_WORKER_MODE"
	managerTestWorkerControlEnv = "DEVNOX_BROWSERENGINE_TEST_WORKER_CONTROL_DIR"

	managerTestWorkerBlock        = "block"
	managerTestWorkerStopDrop     = "stop-drop"
	managerTestWorkerStopRespond  = "stop-respond"
	managerTestWorkerCloseDrop    = "close-drop"
	managerTestWorkerCloseRespond = "close-respond"
	managerTestWorkerExitDrop     = "exit-drop"
	managerTestWorkerExitRespond  = "exit-respond"
)

type managerTestRepository struct {
	mu       sync.Mutex
	sessions map[string]Session
	events   []Event
	onUpdate func(Session)
}

func newManagerTestRepository(onUpdate func(Session)) *managerTestRepository {
	return &managerTestRepository{
		sessions: make(map[string]Session),
		onUpdate: onUpdate,
	}
}

func (r *managerTestRepository) CreateBrowserSession(_ context.Context, session Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[session.ID] = cloneManagerTestSession(session)
	return nil
}

func (r *managerTestRepository) UpdateBrowserSession(_ context.Context, session Session) error {
	r.mu.Lock()
	r.sessions[session.ID] = cloneManagerTestSession(session)
	onUpdate := r.onUpdate
	r.mu.Unlock()
	if onUpdate != nil {
		onUpdate(session)
	}
	return nil
}

func (r *managerTestRepository) GetBrowserSession(_ context.Context, id string) (Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[id]
	if !ok {
		return Session{}, fmt.Errorf("browser session %q not found", id)
	}
	return cloneManagerTestSession(session), nil
}

func (r *managerTestRepository) ListBrowserSessions(_ context.Context, filter SessionFilter) ([]Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sessions := make([]Session, 0, len(r.sessions))
	for _, session := range r.sessions {
		if filter.UserID != "" && session.UserID != filter.UserID {
			continue
		}
		if filter.TaskID != "" && session.TaskID != filter.TaskID {
			continue
		}
		sessions = append(sessions, cloneManagerTestSession(session))
		if filter.Limit > 0 && len(sessions) >= filter.Limit {
			break
		}
	}
	return sessions, nil
}

func (r *managerTestRepository) AddBrowserEvent(_ context.Context, event Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
	return nil
}

func (r *managerTestRepository) ListBrowserEvents(_ context.Context, sessionID string, after int64, limit int) ([]Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	events := make([]Event, 0)
	for _, event := range r.events {
		if event.SessionID == sessionID && event.ID > after {
			events = append(events, event)
			if limit > 0 && len(events) >= limit {
				break
			}
		}
	}
	return events, nil
}

func (r *managerTestRepository) MarkInterruptedBrowserSessions(context.Context) (int64, error) {
	return 0, nil
}

func cloneManagerTestSession(session Session) Session {
	session.Config.Checks = append([]string(nil), session.Config.Checks...)
	return session
}

type managerTestTermination int

const (
	managerTestStopTermination managerTestTermination = iota
	managerTestCloseTermination
	managerTestExitTermination
)

type managerTestCommandOutcome struct {
	result CommandResult
	err    error
}

type managerTestPendingCommand struct {
	id           string
	outcomes     chan managerTestCommandOutcome
	resultEvents chan Event
}

type managerTestHarness struct {
	manager    *Manager
	sessionID  string
	runtime    *runtimeSession
	controlDir string
}

func newManagerTestHarness(t *testing.T, mode string) *managerTestHarness {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test executable: %v", err)
	}
	controlDir := t.TempDir()
	t.Setenv(managerTestWorkerEnv, "1")
	t.Setenv(managerTestWorkerModeEnv, mode)
	t.Setenv(managerTestWorkerControlEnv, controlDir)

	ctx, cancel := context.WithCancel(context.Background())
	repo := newManagerTestRepository(nil)
	manager, err := NewManager(ctx, RuntimeConfig{
		Enabled:        true,
		NodePath:       executable,
		DataDir:        t.TempDir(),
		MaxSessions:    1,
		ExecUID:        0,
		ExecGID:        0,
		DropPrivileges: false,
		DisplayBase:    99,
		IdleTimeoutMS:  60000,
	}, repo)
	if err != nil {
		cancel()
		t.Fatalf("create browser manager: %v", err)
	}

	harness := &managerTestHarness{
		manager:    manager,
		controlDir: controlDir,
	}
	t.Cleanup(func() {
		// Cancel and kill directly as a fallback if an assertion interrupted a
		// scenario before its worker received the normal stop signal.
		cancel()
		_ = os.WriteFile(harness.signalPath("exit"), []byte("cleanup"), 0o600)
		manager.mu.RLock()
		runtimes := make([]*runtimeSession, 0, len(manager.sessions))
		for _, runtime := range manager.sessions {
			runtimes = append(runtimes, runtime)
		}
		manager.mu.RUnlock()
		for _, runtime := range runtimes {
			runtime.mu.RLock()
			cmd := runtime.cmd
			runtime.mu.RUnlock()
			killBrowserProcess(cmd)
		}
		closed := make(chan struct{})
		go func() {
			manager.Close()
			close(closed)
		}()
		waitForManagerTestSignal(t, closed, managerTestTimeout+time.Second, "manager cleanup")
	})

	session, err := manager.Start(context.Background(), "manager-test-user", StartRequest{
		TargetURL: "https://example.test/",
		Authorize: true,
		Mode:      ModeHeadless,
	})
	if err != nil {
		t.Fatalf("start fake browser worker: %v", err)
	}
	harness.sessionID = session.ID
	waitForManagerTestCondition(t, "fake browser worker to become ready", func() bool {
		manager.mu.RLock()
		runtime := manager.sessions[session.ID]
		manager.mu.RUnlock()
		if runtime == nil {
			return false
		}
		runtime.mu.RLock()
		running := runtime.session.Status == StatusRunning
		runtime.mu.RUnlock()
		return running
	})
	manager.mu.RLock()
	harness.runtime = manager.sessions[session.ID]
	manager.mu.RUnlock()
	if harness.runtime == nil {
		t.Fatal("fake browser worker disappeared before becoming ready")
	}
	return harness
}

func (h *managerTestHarness) signalPath(name string) string {
	return filepath.Join(h.controlDir, name)
}

func (h *managerTestHarness) writeSignal(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(h.signalPath(name), []byte(name), 0o600); err != nil {
		t.Fatalf("signal fake browser worker %s: %v", name, err)
	}
}

func (h *managerTestHarness) startPendingAction(t *testing.T) managerTestPendingCommand {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), managerTestTimeout)
	t.Cleanup(cancel)
	pending := managerTestPendingCommand{
		outcomes: make(chan managerTestCommandOutcome, 1),
	}
	go func() {
		result, err := h.manager.Action(ctx, h.sessionID, Action{
			Kind: "navigate",
			URL:  "https://example.test/next",
		})
		pending.outcomes <- managerTestCommandOutcome{result: result, err: err}
	}()

	var commandID string
	waitForManagerTestCondition(t, "fake browser worker to receive the delayed action", func() bool {
		data, err := os.ReadFile(h.signalPath("action-received"))
		if err != nil || len(data) == 0 {
			return false
		}
		commandID = string(data)
		h.runtime.mu.RLock()
		resultEvents, ok := h.runtime.commands[commandID]
		pendingCount := len(h.runtime.commands)
		h.runtime.mu.RUnlock()
		if !ok || pendingCount != 1 {
			return false
		}
		pending.resultEvents = resultEvents
		return true
	})
	pending.id = commandID
	return pending
}

func (h *managerTestHarness) terminate(t *testing.T, termination managerTestTermination, mode string) <-chan struct{} {
	t.Helper()
	switch termination {
	case managerTestStopTermination:
		if err := h.manager.Stop(h.sessionID, "operator"); err != nil {
			t.Fatalf("stop browser worker with a pending command: %v", err)
		}
	case managerTestCloseTermination:
		closed := make(chan struct{})
		go func() {
			h.manager.Close()
			close(closed)
		}()
		return closed
	case managerTestExitTermination:
		if mode == managerTestWorkerExitRespond {
			h.writeSignal(t, "release")
		} else {
			h.writeSignal(t, "exit")
		}
	default:
		t.Fatalf("unknown termination %d", termination)
	}
	return nil
}

func (h *managerTestHarness) awaitCommandOutcome(t *testing.T, pending managerTestPendingCommand, want string) {
	t.Helper()
	outcome := receiveManagerTestValue(t, pending.outcomes, managerTestTimeout, "exactly one terminal command outcome")
	if outcome.err != nil {
		t.Fatalf("pending action returned an error instead of one terminal result: %v", outcome.err)
	}
	if outcome.result.ID != pending.id || outcome.result.Type != "action" {
		t.Fatalf("terminal result identity = (%q, %q), want (%q, action)", outcome.result.ID, outcome.result.Type, pending.id)
	}
	eventType := outcome.result.Event.Type
	switch want {
	case "command_ok":
		if eventType != "command_ok" || !outcome.result.OK {
			t.Fatalf("terminal result = (%s, ok=%t), want command_ok", eventType, outcome.result.OK)
		}
	case "command_error":
		if eventType != "command_error" || outcome.result.OK || outcome.result.Message == "" {
			t.Fatalf("terminal result = (%s, ok=%t, message=%q), want command_error", eventType, outcome.result.OK, outcome.result.Message)
		}
	case "either":
		if eventType != "command_ok" && eventType != "command_error" {
			t.Fatalf("terminal event type = %q, want command_ok or command_error", eventType)
		}
		if outcome.result.OK != (eventType == "command_ok") {
			t.Fatalf("terminal result ok=%t does not match event type %q", outcome.result.OK, eventType)
		}
		if eventType == "command_error" && outcome.result.Message == "" {
			t.Fatal("terminal command_error has no message")
		}
	default:
		t.Fatalf("unknown expected terminal result %q", want)
	}
	select {
	case extra := <-pending.outcomes:
		t.Fatalf("pending action returned a second terminal outcome: %+v", extra)
	default:
	}
}

func (h *managerTestHarness) assertStopped(t *testing.T, pending managerTestPendingCommand) {
	t.Helper()
	waitForManagerTestCondition(t, "runtime done to close", func() bool {
		select {
		case <-h.runtime.done:
			return true
		default:
			return false
		}
	})
	usedDoneOnce := true
	h.runtime.doneOnce.Do(func() { usedDoneOnce = false })
	if !usedDoneOnce {
		t.Fatal("runtime done closed without consuming doneOnce")
	}
	waitForManagerTestCondition(t, "runtime removal", func() bool {
		h.manager.mu.RLock()
		_, exists := h.manager.sessions[h.sessionID]
		h.manager.mu.RUnlock()
		return !exists
	})
	h.runtime.mu.RLock()
	pendingCount := len(h.runtime.commands)
	h.runtime.mu.RUnlock()
	if pendingCount != 0 {
		t.Fatalf("runtime still has %d pending commands", pendingCount)
	}
	select {
	case event, ok := <-pending.resultEvents:
		if !ok {
			t.Fatal("command result channel was closed")
		}
		t.Fatalf("command result channel received a second terminal event: %+v", event)
	default:
	}
	select {
	case outcome := <-pending.outcomes:
		t.Fatalf("pending action returned another outcome after shutdown: %+v", outcome)
	default:
	}
}

func TestManagerDelayedCommandLifecycleRaces(t *testing.T) {
	tests := []struct {
		name        string
		mode        string
		termination managerTestTermination
		want        string
	}{
		{name: "stop/drops_delayed_response", mode: managerTestWorkerStopDrop, termination: managerTestStopTermination, want: "command_error"},
		{name: "stop/completes_delayed_response", mode: managerTestWorkerStopRespond, termination: managerTestStopTermination, want: "command_ok"},
		{name: "close/drops_delayed_response", mode: managerTestWorkerCloseDrop, termination: managerTestCloseTermination, want: "command_error"},
		{name: "close/completes_delayed_response", mode: managerTestWorkerCloseRespond, termination: managerTestCloseTermination, want: "command_ok"},
		{name: "child_exit/drops_delayed_response", mode: managerTestWorkerExitDrop, termination: managerTestExitTermination, want: "command_error"},
		// The response and process exit intentionally race. Either terminal
		// winner is valid, but the command must terminate exactly once.
		{name: "child_exit/races_delayed_response", mode: managerTestWorkerExitRespond, termination: managerTestExitTermination, want: "either"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := newManagerTestHarness(t, test.mode)
			pending := harness.startPendingAction(t)
			closed := harness.terminate(t, test.termination, test.mode)
			harness.awaitCommandOutcome(t, pending, test.want)

			if test.mode == managerTestWorkerStopRespond || test.mode == managerTestWorkerCloseRespond {
				// The worker emitted the response but remains alive until this
				// signal, making response-before-exit deterministic while Stop
				// or Close is already in flight.
				harness.writeSignal(t, "finish")
			}
			if closed != nil {
				waitForManagerTestSignal(t, closed, managerTestTimeout, "Close with a pending command")
				secondClose := make(chan struct{})
				go func() {
					harness.manager.Close()
					close(secondClose)
				}()
				waitForManagerTestSignal(t, secondClose, managerTestTimeout, "idempotent second Close")
			}
			harness.assertStopped(t, pending)
		})
	}
}

func TestManagerStartupFailureAndProcessExitCloseDoneOnce(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test executable: %v", err)
	}
	cmd := exec.Command(executable)
	cmd.Env = managerTestWorkerEnvironment(managerTestWorkerBlock, t.TempDir())
	configureBrowserCommand(cmd, RuntimeConfig{DropPrivileges: false})
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake browser worker: %v", err)
	}

	startupCause := errors.New("scripted startup write failure")
	failureUpdateEntered := make(chan struct{})
	releaseFailureUpdate := make(chan struct{})
	var enteredOnce sync.Once
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFailureUpdate) }) }
	repo := newManagerTestRepository(func(session Session) {
		if session.Error != startupCause.Error() {
			return
		}
		enteredOnce.Do(func() { close(failureUpdateEntered) })
		<-releaseFailureUpdate
	})
	t.Cleanup(func() {
		release()
		killBrowserProcess(cmd)
	})

	const sessionID = "startup-exit-race"
	resultEvents := make(chan Event, 1)
	runtime := &runtimeSession{
		id:          sessionID,
		session:     Session{ID: sessionID, Status: StatusRunning, Phase: "running"},
		cmd:         cmd,
		done:        make(chan struct{}),
		subscribers: make(map[chan Event]struct{}),
		commands:    map[string]chan Event{"pending-action": resultEvents},
	}
	manager := &Manager{
		ctx:      context.Background(),
		repo:     repo,
		sessions: map[string]*runtimeSession{sessionID: runtime},
	}

	waitProcessDone := make(chan struct{})
	go func() {
		manager.waitProcess(runtime)
		close(waitProcessDone)
	}()
	failStartDone := make(chan struct{})
	go func() {
		manager.failStart(sessionID, startupCause)
		close(failStartDone)
	}()

	// failStart pauses in persistence after killing the child. This forces
	// waitProcess to finish and close done first; failStart then exercises the
	// second doneOnce path rather than relying on scheduler timing.
	waitForManagerTestSignal(t, failureUpdateEntered, managerTestTimeout, "failStart persistence gate")
	waitForManagerTestSignal(t, runtime.done, managerTestTimeout, "waitProcess to close done")
	release()
	waitForManagerTestSignal(t, waitProcessDone, managerTestTimeout, "waitProcess return")
	waitForManagerTestSignal(t, failStartDone, managerTestTimeout, "failStart return")

	usedDoneOnce := true
	runtime.doneOnce.Do(func() { usedDoneOnce = false })
	if !usedDoneOnce {
		t.Fatal("startup/process-exit race closed done without consuming doneOnce")
	}
	manager.mu.RLock()
	_, exists := manager.sessions[sessionID]
	manager.mu.RUnlock()
	if exists {
		t.Fatal("runtime remains registered after startup failure and process exit")
	}
	runtime.mu.RLock()
	pendingCount := len(runtime.commands)
	runtime.mu.RUnlock()
	if pendingCount != 0 {
		t.Fatalf("runtime still has %d pending commands after process exit", pendingCount)
	}
	select {
	case event := <-resultEvents:
		if event.Type != "command_error" || event.SessionID != sessionID {
			t.Fatalf("pending command terminal event = %+v, want command_error for %s", event, sessionID)
		}
	default:
		t.Fatal("process exit did not fail the pending command")
	}
	select {
	case event, ok := <-resultEvents:
		if !ok {
			t.Fatal("command result channel was closed")
		}
		t.Fatalf("pending command received a second terminal event: %+v", event)
	default:
	}
}

func TestBrowserEnvironmentUsesAllowlist(t *testing.T) {
	artifactDir := t.TempDir()
	scratchDir := t.TempDir()
	browsersDir := t.TempDir()
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", browsersDir)
	t.Setenv(managerTestWorkerEnv, "1")
	t.Setenv("ARTEX_BROWSER_TEST_HELPER", "1")
	for _, key := range []string{
		"ARTEX_PG_DSN", "ARTEX_SECRET_KEY", "NVIDIA_API_KEY", "NVD_API_KEY",
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "UNRELATED_SECRET",
	} {
		t.Setenv(key, "not-for-browser-worker")
	}

	env := make(map[string]string)
	for _, entry := range browserEnvironment(RuntimeConfig{PlaywrightModule: "/opt/playwright"}, Config{ExecutablePath: "/opt/chrome"}, artifactDir, scratchDir, 123) {
		key, value, _ := strings.Cut(entry, "=")
		env[key] = value
	}
	for key, want := range map[string]string{
		"PATH":                      "/usr/bin:/bin",
		"LANG":                      "C.UTF-8",
		"PLAYWRIGHT_BROWSERS_PATH":  browsersDir,
		"HOME":                      artifactDir,
		"TMPDIR":                    scratchDir,
		"XDG_CACHE_HOME":            filepath.Join(scratchDir, ".cache"),
		"ARTEX_PLAYWRIGHT_MODULE":   "/opt/playwright",
		"ARTEX_BROWSER_EXECUTABLE":  "/opt/chrome",
		"ARTEX_BROWSER_DISPLAY":     "123",
		managerTestWorkerEnv:        "1",
		"ARTEX_BROWSER_TEST_HELPER": "1",
	} {
		if got := env[key]; got != want {
			t.Fatalf("browser environment %s = %q, want %q", key, got, want)
		}
	}
	for _, key := range []string{
		"ARTEX_PG_DSN", "ARTEX_SECRET_KEY", "NVIDIA_API_KEY", "NVD_API_KEY",
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "UNRELATED_SECRET",
	} {
		if _, ok := env[key]; ok {
			t.Fatalf("browser environment inherited %s", key)
		}
	}
}

func TestMain(m *testing.M) {
	if os.Getenv(managerTestWorkerEnv) == "1" {
		exitCode, err := runManagerTestWorker()
		if err != nil {
			fmt.Fprintln(os.Stderr, "browserengine test worker:", err)
			os.Exit(2)
		}
		os.Exit(exitCode)
	}
	os.Exit(m.Run())
}

func runManagerTestWorker() (int, error) {
	mode := os.Getenv(managerTestWorkerModeEnv)
	if mode == managerTestWorkerBlock {
		time.Sleep(time.Hour)
		return 0, nil
	}
	controlDir := strings.TrimSpace(os.Getenv(managerTestWorkerControlEnv))
	if controlDir == "" {
		return 2, errors.New("worker control directory is required")
	}
	switch mode {
	case managerTestWorkerStopDrop, managerTestWorkerStopRespond,
		managerTestWorkerCloseDrop, managerTestWorkerCloseRespond,
		managerTestWorkerExitDrop, managerTestWorkerExitRespond:
	default:
		return 2, fmt.Errorf("unsupported worker mode %q", mode)
	}
	commands := make(chan Command)
	readErrors := make(chan error, 1)
	go func() {
		decoder := json.NewDecoder(os.Stdin)
		for {
			var command Command
			if err := decoder.Decode(&command); err != nil {
				if errors.Is(err, io.EOF) {
					close(commands)
				} else {
					readErrors <- err
				}
				return
			}
			commands <- command
		}
	}()

	encoder := json.NewEncoder(os.Stdout)
	var seq uint64
	emit := func(event workerEvent) error {
		seq++
		event.Seq = seq
		if event.TS.IsZero() {
			event.TS = time.Now().UTC()
		}
		return encoder.Encode(event)
	}
	commandOK := func(id, kind string) error {
		return emit(workerEvent{Type: "command_ok", CommandID: id, Command: kind, OK: true})
	}
	waitForFile := func(name string) error {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(controlDir, name)); err == nil {
				return nil
			}
			time.Sleep(time.Millisecond)
		}
		return fmt.Errorf("timed out waiting for worker signal %s", name)
	}

	pendingActionID := ""
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-readErrors:
			return 2, err
		case command, ok := <-commands:
			if !ok {
				return 0, nil
			}
			switch command.Type {
			case "start":
				if err := emit(workerEvent{Type: "ready", CommandID: command.ID, Command: command.Type, State: "running", Mode: command.Config.Mode}); err != nil {
					return 2, err
				}
				if err := commandOK(command.ID, command.Type); err != nil {
					return 2, err
				}
			case "action":
				if pendingActionID != "" {
					return 2, errors.New("received a second action before the first completed")
				}
				pendingActionID = command.ID
				if err := os.WriteFile(filepath.Join(controlDir, "action-received"), []byte(command.ID), 0o600); err != nil {
					return 2, err
				}
			case "stop":
				if (mode == managerTestWorkerStopRespond || mode == managerTestWorkerCloseRespond) && pendingActionID != "" {
					if err := commandOK(pendingActionID, "action"); err != nil {
						return 2, err
					}
					pendingActionID = ""
					if err := waitForFile("finish"); err != nil {
						return 2, err
					}
				}
				if err := emit(workerEvent{Type: "finished", State: "finished", Message: command.Reason}); err != nil {
					return 2, err
				}
				return 0, nil
			default:
				return 2, fmt.Errorf("unexpected worker command %q", command.Type)
			}
		case <-ticker.C:
			if mode == managerTestWorkerExitDrop || mode == managerTestWorkerExitRespond {
				if _, err := os.Stat(filepath.Join(controlDir, "exit")); err == nil {
					return 7, nil
				}
			}
			if mode == managerTestWorkerExitRespond && pendingActionID != "" {
				if _, err := os.Stat(filepath.Join(controlDir, "release")); err == nil {
					if err := commandOK(pendingActionID, "action"); err != nil {
						return 2, err
					}
					// Exit immediately so readOutput and waitProcess race to
					// provide the one terminal command event.
					return 7, nil
				}
			}
		}
	}
}

func managerTestWorkerEnvironment(mode, controlDir string) []string {
	environment := make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case managerTestWorkerEnv, managerTestWorkerModeEnv, managerTestWorkerControlEnv:
			continue
		default:
			environment = append(environment, entry)
		}
	}
	return append(environment,
		managerTestWorkerEnv+"=1",
		managerTestWorkerModeEnv+"="+mode,
		managerTestWorkerControlEnv+"="+controlDir,
	)
}

func waitForManagerTestCondition(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.NewTimer(managerTestTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", description)
		case <-ticker.C:
		}
	}
}

func receiveManagerTestValue[T any](t *testing.T, values <-chan T, timeout time.Duration, description string) T {
	t.Helper()
	select {
	case value, ok := <-values:
		if !ok {
			t.Fatalf("%s channel closed unexpectedly", description)
		}
		return value
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s", description)
		var zero T
		return zero
	}
}

func waitForManagerTestSignal(t *testing.T, signal <-chan struct{}, timeout time.Duration, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s", description)
	}
}
