package browserengine

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

//go:embed engine.mjs
var engineSource string

var errBrowserDisabled = errors.New("autonomous browser engine is disabled")
var errBrowserCapacity = errors.New("browser session capacity reached")

type workerEvent struct {
	Type                string    `json:"type"`
	Seq                 uint64    `json:"seq"`
	TS                  time.Time `json:"ts"`
	Level               string    `json:"level"`
	Phase               string    `json:"phase"`
	State               string    `json:"state"`
	Mode                Mode      `json:"mode"`
	URL                 string    `json:"url"`
	Title               string    `json:"title"`
	Frame               string    `json:"data"`
	Pages               int       `json:"pages"`
	Actions             int       `json:"actions"`
	Candidates          int       `json:"candidates"`
	VerifiedObservation int       `json:"verifiedObservations"`
	Message             string    `json:"message"`
	Command             string    `json:"command"`
	CommandID           string    `json:"commandId"`
	OK                  bool      `json:"ok"`
	Reason              string    `json:"reason"`
}

type runtimeSession struct {
	id          string
	session     Session
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	done        chan struct{}
	doneOnce    sync.Once
	writeMu     sync.Mutex
	mu          sync.RWMutex
	frame       []byte
	frameSeq    uint64
	subscribers map[chan Event]struct{}
	commands    map[string]chan Event
	stopReason  string
	finished    bool
}

type Manager struct {
	cfg          RuntimeConfig
	repo         Repository
	ctx          context.Context
	enginePath   string
	artifactRoot string
	mu           sync.RWMutex
	sessions     map[string]*runtimeSession
	nextDisplay  int
	closed       bool
}

func NewManager(ctx context.Context, cfg RuntimeConfig, repo Repository) (*Manager, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	dataDir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve browser data directory: %w", err)
	}
	dataDir, err = filepath.EvalSymlinks(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve browser data directory: %w", err)
	}
	root := filepath.Join(dataDir, "browser")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("create browser data directory: %w", err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, fmt.Errorf("browser worker path must be a real directory")
	}
	if err := os.Chmod(root, 0o755); err != nil {
		return nil, fmt.Errorf("secure browser worker directory: %w", err)
	}
	enginePath := filepath.Join(root, "engine.mjs")
	if err := writeEngineSource(enginePath, []byte(engineSource)); err != nil {
		return nil, err
	}
	artifactRoot := filepath.Join(root, "sessions")
	if err := os.MkdirAll(artifactRoot, 0o711); err != nil {
		return nil, fmt.Errorf("create browser artifact directory: %w", err)
	}
	artifactInfo, err := os.Lstat(artifactRoot)
	if err != nil || artifactInfo.Mode()&os.ModeSymlink != 0 || !artifactInfo.IsDir() {
		return nil, fmt.Errorf("browser artifact path must be a real directory")
	}
	if err := os.Chmod(artifactRoot, 0o711); err != nil {
		return nil, fmt.Errorf("secure browser artifact directory: %w", err)
	}
	manager := &Manager{
		cfg:          cfg,
		repo:         repo,
		ctx:          ctx,
		enginePath:   enginePath,
		artifactRoot: artifactRoot,
		sessions:     make(map[string]*runtimeSession),
		nextDisplay:  cfg.DisplayBase,
	}
	if interrupted, err := repo.MarkInterruptedBrowserSessions(ctx); err != nil {
		return nil, fmt.Errorf("recover browser sessions: %w", err)
	} else if interrupted > 0 {
		slog.Warn("interrupted browser sessions marked for restart", "count", interrupted)
	}
	return manager, nil
}

func writeEngineSource(path string, source []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".engine-*")
	if err != nil {
		return fmt.Errorf("create browser worker: %w", err)
	}
	temp := file.Name()
	defer os.Remove(temp)
	if _, err := file.Write(source); err != nil {
		file.Close()
		return fmt.Errorf("write browser worker: %w", err)
	}
	if err := file.Chmod(0o555); err != nil {
		file.Close()
		return fmt.Errorf("chmod browser worker: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close browser worker: %w", err)
	}
	if err := os.Rename(temp, path); err != nil {
		return fmt.Errorf("install browser worker: %w", err)
	}
	return nil
}

func secureDirectory(path string, cfg RuntimeConfig) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect browser directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("browser directory must be a real directory: %s", path)
	}
	if os.Geteuid() == 0 && cfg.DropPrivileges {
		if err := os.Chown(path, cfg.ExecUID, cfg.ExecGID); err != nil {
			return fmt.Errorf("chown browser directory: %w", err)
		}
	}
	return nil
}

func (m *Manager) Start(ctx context.Context, userID string, request StartRequest) (Session, error) {
	if !m.cfg.Enabled {
		return Session{}, errBrowserDisabled
	}
	cfg, err := normalizeConfig(request, m.cfg)
	if err != nil {
		return Session{}, err
	}
	now := time.Now().UTC()
	session := Session{
		ID:        uuid.NewString(),
		TaskID:    strings.TrimSpace(request.TaskID),
		UserID:    userID,
		TargetURL: cfg.TargetURL,
		Mode:      cfg.Mode,
		Status:    StatusStarting,
		Phase:     "queued",
		Config:    cfg,
		CreatedAt: now,
		UpdatedAt: now,
	}
	runtime := &runtimeSession{id: session.ID, session: session, done: make(chan struct{}), subscribers: make(map[chan Event]struct{}), commands: make(map[string]chan Event)}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Session{}, errors.New("browser engine is shutting down")
	}
	if len(m.sessions) >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return Session{}, errBrowserCapacity
	}
	m.sessions[session.ID] = runtime
	m.mu.Unlock()
	if err := m.repo.CreateBrowserSession(m.ctx, session); err != nil {
		m.removeRuntime(session.ID)
		return Session{}, err
	}
	artifactDir := filepath.Join(m.artifactRoot, session.ID)
	if err := os.MkdirAll(filepath.Join(artifactDir, "tmp"), 0o700); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	if err := secureDirectory(artifactDir, m.cfg); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	if err := secureDirectory(filepath.Join(artifactDir, "tmp"), m.cfg); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	scratchDir := filepath.Join(os.TempDir(), "artex-browser-"+session.ID)
	if err := os.MkdirAll(scratchDir, 0o700); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	if err := secureDirectory(scratchDir, m.cfg); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	cfg.ArtifactDir = artifactDir
	cmd := exec.CommandContext(m.ctx, m.cfg.NodePath, m.enginePath)
	configureBrowserCommand(cmd, m.cfg)
	cmd.Env = browserEnvironment(m.cfg, cfg, artifactDir, scratchDir, m.allocateDisplay())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	runtime.mu.Lock()
	runtime.cmd = cmd
	runtime.stdin = stdin
	runtime.session.Config = cfg
	runtime.session.Status = StatusStarting
	runtime.session.Phase = "launching"
	runtime.session.UpdatedAt = time.Now().UTC()
	runtime.mu.Unlock()
	if err := cmd.Start(); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	go m.readStderr(runtime, stderr)
	go m.readOutput(runtime, stdout)
	go m.waitProcess(runtime)
	if err := m.send(session.ID, Command{Type: "start", Config: cfg}); err != nil {
		m.failStart(session.ID, err)
		return Session{}, err
	}
	return m.GetSession(session.ID)
}

func normalizeConfig(request StartRequest, runtime RuntimeConfig) (Config, error) {
	if !request.Authorize {
		return Config{}, errors.New("explicit authorization is required for browser testing")
	}
	target, err := url.Parse(strings.TrimSpace(request.TargetURL))
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return Config{}, errors.New("targetUrl must be an absolute http or https URL")
	}
	if target.User != nil {
		return Config{}, errors.New("targetUrl credentials are not allowed")
	}
	mode := request.Mode
	if mode == "" {
		mode = ModeHeadless
	}
	if mode != ModeHeadless && mode != ModeVisible {
		return Config{}, errors.New("mode must be headless or visible")
	}
	checks := request.Checks
	if len(checks) == 0 {
		checks = []string{"headers", "cookies", "forms", "reflection"}
	}
	allowed := map[string]bool{"headers": true, "cookies": true, "forms": true, "reflection": true}
	seen := make(map[string]bool)
	cleanChecks := make([]string, 0, len(checks))
	for _, check := range checks {
		if !allowed[check] {
			return Config{}, fmt.Errorf("unsupported browser check: %s", check)
		}
		if !seen[check] {
			cleanChecks = append(cleanChecks, check)
			seen[check] = true
		}
	}
	return Config{
		TargetURL:         target.String(),
		Mode:              mode,
		MaxPages:          boundedInt(request.MaxPages, 20, 1, 100),
		MaxActions:        boundedInt(request.MaxActions, 100, 1, 1000),
		MaxMinutes:        boundedInt(request.MaxMinutes, 10, 1, 120),
		ActionDelayMS:     boundedInt(request.ActionDelayMS, 100, 0, 5000),
		IdleTimeoutMS:     runtime.IdleTimeoutMS,
		ViewportWidth:     boundedInt(request.ViewportWidth, 1280, 320, 1920),
		ViewportHeight:    boundedInt(request.ViewportHeight, 800, 240, 1080),
		Checks:            cleanChecks,
		UserAgent:         strings.TrimSpace(request.UserAgent),
		IgnoreHTTPSErrors: request.IgnoreHTTPSErrors,
		ExecutablePath:    runtime.ExecutablePath,
	}, nil
}

func boundedInt(value, fallback, min, max int) int {
	if value == 0 {
		return fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

func browserEnvironment(runtime RuntimeConfig, cfg Config, artifactDir, scratchDir string, display int) []string {
	env := make([]string, 0, len(os.Environ())+8)
	for _, entry := range os.Environ() {
		key := strings.SplitN(entry, "=", 2)[0]
		switch key {
		case "PATH", "LANG", "LC_ALL", "TZ", "PLAYWRIGHT_BROWSERS_PATH":
			env = append(env, entry)
		default:
			if strings.HasPrefix(key, "DEVNOX_BROWSERENGINE_TEST_") || strings.HasPrefix(key, "ARTEX_BROWSER_TEST_") {
				env = append(env, entry)
			}
		}
	}
	return append(env,
		"HOME="+artifactDir,
		"TMPDIR="+scratchDir,
		"XDG_CACHE_HOME="+filepath.Join(scratchDir, ".cache"),
		"ARTEX_PLAYWRIGHT_MODULE="+runtime.PlaywrightModule,
		"ARTEX_BROWSER_EXECUTABLE="+cfg.ExecutablePath,
		fmt.Sprintf("ARTEX_BROWSER_DISPLAY=%d", display),
	)
}

func (m *Manager) allocateDisplay() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	display := m.nextDisplay
	m.nextDisplay++
	if m.nextDisplay > 999 {
		m.nextDisplay = m.cfg.DisplayBase
	}
	return display
}

func (m *Manager) readStderr(runtime *runtimeSession, reader io.Reader) {
	data, _ := io.ReadAll(io.LimitReader(reader, 64<<10))
	if len(bytes.TrimSpace(data)) > 0 {
		slog.Warn("browser worker stderr", "session", runtime.id, "output", strings.TrimSpace(string(data)))
	}
}

func (m *Manager) readOutput(runtime *runtimeSession, reader io.Reader) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		var event workerEvent
		if err := json.Unmarshal(line, &event); err != nil {
			slog.Warn("invalid browser worker event", "session", runtime.id, "error", err)
			continue
		}
		if event.Type == "frame" {
			frame, err := base64.StdEncoding.DecodeString(event.Frame)
			if err != nil {
				continue
			}
			runtime.mu.Lock()
			runtime.frame = frame
			runtime.frameSeq = event.Seq
			runtime.mu.Unlock()
			m.broadcast(runtime, Event{
				SessionID: runtime.id,
				Seq:       event.Seq,
				Type:      "frame",
				Level:     "info",
				Phase:     event.Phase,
				CreatedAt: event.TS,
				Data:      json.RawMessage(line),
			})
			continue
		}
		createdAt := event.TS
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		stored := Event{
			SessionID: runtime.id,
			Seq:       event.Seq,
			Type:      event.Type,
			Level:     event.Level,
			Phase:     event.Phase,
			CreatedAt: createdAt,
			Data:      json.RawMessage(line),
		}
		m.completeCommand(runtime, event.CommandID, stored)
		if err := m.repo.AddBrowserEvent(m.ctx, stored); err != nil {
			slog.Warn("persist browser event", "session", runtime.id, "error", err)
		}
		m.applyEvent(runtime, event)
		if event.Type == "finished" {
			runtime.mu.Lock()
			runtime.finished = true
			runtime.mu.Unlock()
		}
		if event.Type == "command_error" && event.Command == "start" {
			runtime.mu.Lock()
			runtime.stopReason = "start_failed"
			runtime.mu.Unlock()
			go m.stopAfterDelay(runtime, 500*time.Millisecond)
		}
		m.broadcast(runtime, stored)
	}
	if err := scanner.Err(); err != nil {
		slog.Warn("read browser worker output", "session", runtime.id, "error", err)
	}
}

func (m *Manager) applyEvent(runtime *runtimeSession, event workerEvent) {
	runtime.mu.Lock()
	session := runtime.session
	changed := false
	switch event.Type {
	case "status":
		if event.State == "running" && session.Status == StatusStarting {
			session.Status = StatusRunning
			changed = true
		}
		if event.Phase != "" && session.Phase != event.Phase {
			session.Phase = event.Phase
			changed = true
		}
	case "page":
		if event.URL != "" {
			session.CurrentURL = event.URL
			changed = true
		}
		if event.Title != "" {
			session.CurrentTitle = event.Title
			changed = true
		}
	case "browser_launched", "ready":
		if session.Status == StatusStarting {
			session.Status = StatusRunning
			changed = true
		}
		if session.StartedAt == nil {
			now := time.Now().UTC()
			session.StartedAt = &now
			changed = true
		}
		if event.Mode != "" {
			session.Mode = event.Mode
			changed = true
		}
	case "mode_switch_started":
		session.Phase = "switching_mode"
		changed = true
	case "mode_changed":
		session.Mode = event.Mode
		session.Phase = "running"
		changed = true
	case "artifact":
		session.Summary.Artifacts++
		changed = true
	case "campaign_completed":
		session.Status = StatusCompleted
		session.Phase = "completed"
		session.Summary.Pages = event.Pages
		session.Summary.Actions = event.Actions
		session.Summary.Candidates = event.Candidates
		session.Summary.VerifiedObservations = event.VerifiedObservation
		now := time.Now().UTC()
		session.FinishedAt = &now
		changed = true
	case "campaign_failed":
		session.Status = StatusFailed
		session.Phase = "failed"
		session.Error = event.Message
		now := time.Now().UTC()
		session.FinishedAt = &now
		changed = true
	case "command_error":
		if event.Command == "start" {
			session.Status = StatusFailed
			session.Phase = "failed"
			session.Error = event.Message
			changed = true
		}
	case "finished":
		now := time.Now().UTC()
		session.FinishedAt = &now
		if session.Status != StatusCompleted && session.Status != StatusFailed {
			if runtime.stopReason == "operator" || runtime.stopReason == "idle_timeout" {
				session.Status = StatusCancelled
			} else {
				session.Status = StatusFailed
			}
			changed = true
		}
	}
	if changed {
		session.UpdatedAt = time.Now().UTC()
		runtime.session = session
	}
	runtime.mu.Unlock()
	if changed {
		if err := m.repo.UpdateBrowserSession(m.ctx, session); err != nil {
			slog.Warn("update browser session", "session", session.ID, "error", err)
		}
	}
}

func (m *Manager) waitProcess(runtime *runtimeSession) {
	err := runtime.cmd.Wait()
	runtime.mu.Lock()
	finished := runtime.finished
	session := runtime.session
	runtime.cmd = nil
	runtime.mu.Unlock()
	if !finished && session.Status != StatusCompleted && session.Status != StatusFailed && session.Status != StatusCancelled {
		status := StatusInterrupted
		if err != nil {
			status = StatusFailed
			session.Error = err.Error()
		}
		now := time.Now().UTC()
		session.Status = status
		session.Phase = "interrupted"
		session.FinishedAt = &now
		session.UpdatedAt = now
		if err := m.repo.UpdateBrowserSession(m.ctx, session); err != nil {
			slog.Warn("finalize browser session", "session", session.ID, "error", err)
		}
	}
	runtime.mu.Lock()
	for id, channel := range runtime.commands {
		message := "browser worker stopped before the command completed"
		if err != nil {
			message = err.Error()
		}
		data, _ := json.Marshal(workerEvent{Type: "command_error", CommandID: id, Message: message})
		channel <- Event{SessionID: runtime.id, Type: "command_error", Level: "error", CreatedAt: time.Now().UTC(), Data: data}
		delete(runtime.commands, id)
	}
	for subscriber := range runtime.subscribers {
		close(subscriber)
		delete(runtime.subscribers, subscriber)
	}
	runtime.subscribers = make(map[chan Event]struct{})
	runtime.doneOnce.Do(func() { close(runtime.done) })
	runtime.mu.Unlock()
	m.removeRuntime(runtime.id)
}

func (m *Manager) broadcast(runtime *runtimeSession, event Event) {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	for subscriber := range runtime.subscribers {
		select {
		case subscriber <- event:
		default:
			select {
			case <-subscriber:
			default:
			}
			select {
			case subscriber <- event:
			default:
			}
		}
	}
}

func (m *Manager) GetSession(id string) (Session, error) {
	return m.repo.GetBrowserSession(m.ctx, id)
}

func (m *Manager) ListSessions(filter SessionFilter) ([]Session, error) {
	return m.repo.ListBrowserSessions(m.ctx, filter)
}

func (m *Manager) Events(id string, after int64, limit int) ([]Event, error) {
	return m.repo.ListBrowserEvents(m.ctx, id, after, limit)
}

func (m *Manager) SetMode(ctx context.Context, id string, mode Mode) (CommandResult, error) {
	if mode != ModeHeadless && mode != ModeVisible {
		return CommandResult{}, errors.New("mode must be headless or visible")
	}
	return m.execute(ctx, id, Command{Type: "mode", Mode: mode})
}

func (m *Manager) Action(ctx context.Context, id string, action Action) (CommandResult, error) {
	switch action.Kind {
	case "navigate", "click", "fill", "reload", "screenshot":
	default:
		return CommandResult{}, fmt.Errorf("unsupported browser action: %s", action.Kind)
	}
	return m.execute(ctx, id, Command{Type: "action", Action: action})
}

func (m *Manager) execute(ctx context.Context, id string, command Command) (CommandResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return CommandResult{}, errors.New("browser session is not running")
	}
	command.ID = uuid.NewString()
	result := make(chan Event, 1)
	runtime.mu.Lock()
	if runtime.cmd == nil || runtime.stdin == nil {
		runtime.mu.Unlock()
		return CommandResult{}, errors.New("browser session is not running")
	}
	runtime.commands[command.ID] = result
	runtime.mu.Unlock()
	defer func() {
		runtime.mu.Lock()
		delete(runtime.commands, command.ID)
		runtime.mu.Unlock()
	}()
	if err := m.send(id, command); err != nil {
		return CommandResult{}, err
	}
	select {
	case event := <-result:
		return commandResult(command.ID, command.Type, event), nil
	case <-runtime.done:
		select {
		case event := <-result:
			return commandResult(command.ID, command.Type, event), nil
		default:
			return CommandResult{}, errors.New("browser session stopped before the command completed")
		}
	case <-ctx.Done():
		return CommandResult{}, ctx.Err()
	}
}

func commandResult(id, kind string, event Event) CommandResult {
	var payload workerEvent
	_ = json.Unmarshal(event.Data, &payload)
	message := payload.Message
	if message == "" {
		message = payload.Reason
	}
	return CommandResult{ID: id, Type: kind, OK: event.Type == "command_ok", Message: message, Event: event}
}

func (m *Manager) completeCommand(runtime *runtimeSession, id string, event Event) {
	if id == "" {
		return
	}
	runtime.mu.Lock()
	channel := runtime.commands[id]
	delete(runtime.commands, id)
	runtime.mu.Unlock()
	if channel != nil {
		channel <- event
	}
}

func (m *Manager) Stop(id, reason string) error {
	if reason == "" {
		reason = "operator"
	}
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return errors.New("browser session is not running")
	}
	runtime.mu.Lock()
	runtime.stopReason = reason
	runtime.mu.Unlock()
	if err := m.send(id, Command{Type: "stop", Reason: reason}); err != nil {
		m.stopAfterDelay(runtime, 0)
		return err
	}
	go m.stopAfterDelay(runtime, 3*time.Second)
	return nil
}

func (m *Manager) stopAfterDelay(runtime *runtimeSession, delay time.Duration) {
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-runtime.done:
			return
		}
	}
	runtime.mu.Lock()
	cmd := runtime.cmd
	finished := runtime.finished
	runtime.mu.Unlock()
	if cmd != nil && !finished {
		killBrowserProcess(cmd)
	}
}

func (m *Manager) send(id string, command Command) error {
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return errors.New("browser session is not running")
	}
	runtime.mu.RLock()
	stdin := runtime.stdin
	cmd := runtime.cmd
	runtime.mu.RUnlock()
	if stdin == nil || cmd == nil {
		return errors.New("browser session is not running")
	}
	payload, err := json.Marshal(command)
	if err != nil {
		return err
	}
	runtime.writeMu.Lock()
	defer runtime.writeMu.Unlock()
	_, err = fmt.Fprintf(stdin, "%s\n", payload)
	return err
}

func (m *Manager) LatestFrame(id string) ([]byte, uint64, error) {
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return nil, 0, errors.New("browser session is not running")
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return append([]byte(nil), runtime.frame...), runtime.frameSeq, nil
}

func (m *Manager) OpenArtifact(id, name string) (io.ReadCloser, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, errors.New("invalid browser session id")
	}
	if name == "" || name == "." || filepath.Base(name) != name {
		return nil, errors.New("invalid artifact name")
	}
	dir := filepath.Join(m.artifactRoot, id)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("artifact is not a regular file")
	}
	return file, nil
}

func (m *Manager) Subscribe(id string) (chan Event, error) {
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return nil, errors.New("browser session is not running")
	}
	channel := make(chan Event, 128)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.cmd == nil {
		return nil, errors.New("browser session is not running")
	}
	runtime.subscribers[channel] = struct{}{}
	return channel, nil
}

func (m *Manager) Unsubscribe(id string, channel chan Event) {
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return
	}
	runtime.mu.Lock()
	delete(runtime.subscribers, channel)
	runtime.mu.Unlock()
}

func (m *Manager) failStart(id string, cause error) {
	m.mu.RLock()
	runtime := m.sessions[id]
	m.mu.RUnlock()
	if runtime == nil {
		return
	}
	runtime.mu.Lock()
	session := runtime.session
	session.Status = StatusFailed
	session.Phase = "failed"
	session.Error = cause.Error()
	session.UpdatedAt = time.Now().UTC()
	runtime.session = session
	if runtime.cmd != nil {
		killBrowserProcess(runtime.cmd)
	}
	runtime.mu.Unlock()
	if err := m.repo.UpdateBrowserSession(m.ctx, session); err != nil {
		slog.Warn("record browser start failure", "session", id, "error", err)
	}
	m.removeRuntime(id)
	runtime.doneOnce.Do(func() { close(runtime.done) })
}

func (m *Manager) removeRuntime(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.mu.Unlock()
	m.mu.RLock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		_ = m.Stop(id, "shutdown")
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, id := range ids {
		m.mu.RLock()
		runtime := m.sessions[id]
		m.mu.RUnlock()
		if runtime == nil {
			continue
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			runtime.mu.RLock()
			cmd := runtime.cmd
			runtime.mu.RUnlock()
			if cmd != nil {
				killBrowserProcess(cmd)
			}
			<-runtime.done
			continue
		}
		timer := time.NewTimer(remaining)
		select {
		case <-runtime.done:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
			runtime.mu.RLock()
			cmd := runtime.cmd
			runtime.mu.RUnlock()
			if cmd != nil {
				killBrowserProcess(cmd)
			}
			<-runtime.done
		}
	}
}
