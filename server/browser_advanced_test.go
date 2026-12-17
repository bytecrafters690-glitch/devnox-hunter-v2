package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/browserengine"
	"github.com/Autumn-27/artex/db"
)

func setBrowserModuleForTest(t *testing.T, g *gateServer, enabled bool) {
	t.Helper()
	previous, exists, err := g.m.pg.GetToolModule(context.Background(), "browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.SetToolModule(context.Background(), "browser", enabled, map[string]string{}, "browser-test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if exists {
			_, _ = g.m.pg.SetToolModule(context.Background(), "browser", previous.Enabled, previous.Config, previous.UpdatedBy)
			return
		}
		_, _ = g.m.pg.Exec(`DELETE FROM tool_modules WHERE tool_id='browser'`)
	})
}

func browserRunsByRequester(t *testing.T, g *gateServer, requester string) int {
	t.Helper()
	var count int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM tool_runs WHERE tool_id='browser' AND requested_by=$1`, requester).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func recordCompletedBrowserRun(t *testing.T, g *gateServer, taskID int64, requester string) {
	t.Helper()
	run, created, err := g.m.pg.CreateToolRun(context.Background(), db.ToolRunCreate{
		ToolID: "browser", Operation: "run", TaskID: taskID, Source: "system",
		Target: "https://example.test/", Parser: "browser", DedupKey: requester,
		RequestedBy: requester,
	})
	if err != nil || !created {
		t.Fatalf("create browser history: run=%+v created=%v err=%v", run, created, err)
	}
	if started, err := g.m.pg.StartToolRun(context.Background(), run.ID); err != nil || !started {
		t.Fatalf("start browser history: started=%v err=%v", started, err)
	}
	if err := g.m.pg.FinishToolRun(context.Background(), run.ID, db.ToolRunResult{
		Status: db.ToolRunCompleted, Parser: "browser", Target: "https://example.test/",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAdvancedPlanBrowserAutonomyAndHistory(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	id := taskIDInt(task)
	profile := json.RawMessage(`{"kinds":["web_app"],"endpoints":["https://example.test/"]}`)
	original := g.s.runtime.cfg
	t.Cleanup(func() { g.s.runtime.cfg = original })

	g.s.runtime.cfg.AutonomousExecution = false
	out, err := g.s.AdvancedPlan(context.Background(), id, profile)
	if err != nil {
		t.Fatal(err)
	}
	plan := out.(advtool.ChainPlan)
	var operatorOnly bool
	for _, selection := range plan.Skipped {
		if selection.ToolID == "browser" && selection.Operation == "run" {
			operatorOnly = selection.Status == advtool.StatusOperatorOnly && strings.Contains(selection.SkipReason, "operator")
		}
	}
	if !operatorOnly {
		t.Fatalf("browser was not operator-only with autonomy disabled: %+v", plan.Skipped)
	}
	for _, selection := range plan.Selected {
		if selection.ToolID == "browser" {
			t.Fatalf("browser reached the actionable selection with autonomy disabled: %+v", selection)
		}
	}

	g.s.runtime.cfg.AutonomousExecution = true
	out, err = g.s.AdvancedPlan(context.Background(), id, profile)
	if err != nil {
		t.Fatal(err)
	}
	plan = out.(advtool.ChainPlan)
	var selected bool
	for _, selection := range plan.Selected {
		if selection.ToolID == "browser" && selection.Operation == "run" {
			selected = selection.Status == advtool.StatusSelected && !selection.RequiresAuthorization
		}
	}
	if !selected {
		t.Fatalf("browser was not actionable under autonomy: %+v", plan.Selected)
	}

	recordCompletedBrowserRun(t, g, id, "browser-plan-history")
	out, err = g.s.AdvancedPlan(context.Background(), id, profile)
	if err != nil {
		t.Fatal(err)
	}
	plan = out.(advtool.ChainPlan)
	var skipped bool
	for _, selection := range plan.Skipped {
		if selection.ToolID == "browser" && selection.Operation == "run" {
			skipped = selection.Status == advtool.StatusSkipped && strings.Contains(selection.SkipReason, "completed")
		}
	}
	if !skipped {
		t.Fatalf("completed browser campaign was selected again: %+v", plan.Skipped)
	}
}

func TestAdvancedBrowserAdmissionRefusalsDoNotPersist(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	on := true
	blockedTask := g.newTask(t, db.TaskCreateOptions{
		TargetGate: &on,
		InterceptRules: []db.TaskInterceptRuleInput{{
			Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example",
		}},
	})
	setBrowserModuleForTest(t, g, true)
	original := g.s.runtime.cfg
	t.Cleanup(func() { g.s.runtime.cfg = original })

	validInput := json.RawMessage(`{"target_url":"https://example.test/"}`)
	for _, tc := range []struct {
		name      string
		task      *Task
		input     json.RawMessage
		authorize bool
		want      string
		prepare   func(*testing.T)
	}{
		{name: "missing authorization", task: task, input: validInput, want: "authorization"},
		{name: "authorized without task", input: validInput, authorize: true, want: "task"},
		{name: "invalid URL", task: task, input: json.RawMessage(`{"target_url":"not-a-url"}`), authorize: true, want: "absolute"},
		{name: "target gate blocked", task: blockedTask, input: json.RawMessage(`{"target_url":"https://blocked.example/"}`), authorize: true, want: "block"},
		{
			name: "tool execution disabled", task: task, input: validInput, authorize: true, want: "execution is disabled",
			prepare: func(t *testing.T) {
				g.s.runtime.cfg.ToolExecution = false
				t.Cleanup(func() { g.s.runtime.cfg.ToolExecution = original.ToolExecution })
			},
		},
		{
			name: "browser module disabled", task: task, input: validInput, authorize: true, want: "tool is disabled",
			prepare: func(t *testing.T) { setBrowserModuleForTest(t, g, false) },
		},
		{
			name: "visible without Xvfb", task: task, input: json.RawMessage(`{"target_url":"https://example.test/","mode":"visible"}`), authorize: true, want: "Xvfb",
			prepare: func(t *testing.T) { t.Setenv("PATH", t.TempDir()) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.prepare != nil {
				tc.prepare(t)
			}
			requester := "browser-refusal-" + tc.name
			t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM tool_runs WHERE requested_by=$1`, requester) })
			run, created, _, err := g.s.admitAdvancedRun(context.Background(), tc.task, "browser", advancedRunInput{
				Operation: "run", Input: tc.input, Authorize: tc.authorize,
			}, "agent", requester)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal: run=%+v created=%v err=%v, want %q", run, created, err, tc.want)
			}
			if created || run != nil {
				t.Fatalf("refused admission returned a run: %+v created=%v", run, created)
			}
			if count := browserRunsByRequester(t, g, requester); count != 0 {
				t.Fatalf("refused admission persisted %d run(s)", count)
			}
		})
	}
}

func TestAdvancedBrowserAgentDispatchRequiresAutonomy(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	original := g.s.runtime.cfg
	g.s.runtime.cfg.AutonomousExecution = false
	t.Cleanup(func() { g.s.runtime.cfg = original })

	_, err := g.s.RunAdvancedTool(context.Background(), taskIDInt(task), "browser", "run",
		json.RawMessage(`{"target_url":"https://example.test/"}`))
	if err == nil || !strings.Contains(err.Error(), "autonomous execution is disabled") {
		t.Fatalf("agent dispatch with autonomy disabled: %v", err)
	}
	runs, listErr := g.m.pg.ListToolRuns(context.Background(), taskIDInt(task), "browser", 10)
	if listErr != nil {
		t.Fatal(listErr)
	}
	if len(runs) != 0 {
		t.Fatalf("refused agent dispatch persisted %d run(s)", len(runs))
	}
}

func TestAdvancedBrowserAdmissionAndCompletionRedactTargets(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	setBrowserModuleForTest(t, g, true)
	requester := "browser-redacted-run"

	run, created, _, err := g.s.admitAdvancedRun(context.Background(), task, "browser", advancedRunInput{
		Operation: "run",
		Input:     json.RawMessage(`{"target_url":"https://example.test/start?token=private-value"}`),
		Authorize: true,
	}, "agent", requester)
	if err != nil || !created || run == nil {
		t.Fatalf("admit browser: run=%+v created=%v err=%v", run, created, err)
	}
	if run.Parser != "browser" || !strings.Contains(run.Target, "REDACTED") || strings.Contains(run.Target, "private-value") {
		t.Fatalf("admission did not redact/preserve browser metadata: %+v", run)
	}
	if started, err := g.m.pg.StartToolRun(context.Background(), run.ID); err != nil || !started {
		t.Fatalf("start browser run: started=%v err=%v", started, err)
	}
	g.s.finishAdvancedRun(run.ID, 0, advtool.Result{
		ToolID: "browser", Operation: "run", Status: advtool.StatusFailed, Parser: "browser",
		Target: "https://user:password@example.test/start?token=private-value",
		Error:  "request failed at https://user:password@example.test/start?token=private-value with Bearer private-token",
	})
	stored, err := g.m.pg.GetToolRun(context.Background(), run.ID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.Contains(text, "REDACTED") {
		t.Fatalf("stored browser run lost redaction markers: %s", text)
	}
	for _, forbidden := range []string{"private-value", "private-token", "password@", "user:password"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("stored browser run leaked %q: %s", forbidden, text)
		}
	}
}

func TestAdvancedBrowserResultRedactsURLAndError(t *testing.T) {
	repo := newFakeBrowserRepository()
	cfg := browserengine.RuntimeConfig{
		Enabled: true, NodePath: "node", DataDir: t.TempDir(), MaxSessions: 1,
		DisplayBase: 99, IdleTimeoutMS: 600000,
	}
	manager, err := browserengine.NewManager(context.Background(), cfg, repo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Close)
	session := browserengine.Session{
		ID: "redacted-result", TaskID: "42", UserID: "7",
		TargetURL: "https://user:password@example.test/start?token=private-value",
		Mode:      browserengine.ModeHeadless, Status: browserengine.StatusFailed,
		Error: "failed at https://user:password@example.test/start?token=private-value with Bearer private-token",
	}
	result, err := advancedBrowserResult(&Task{ID: "42"}, manager, session, nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.Contains(text, "REDACTED") || result["status"] != advtool.StatusFailed {
		t.Fatalf("result did not preserve redacted failure metadata: %s", text)
	}
	for _, forbidden := range []string{"private-value", "private-token", "password@", "user:password"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("advanced browser result leaked %q: %s", forbidden, text)
		}
	}
	if result["verified_findings"] != 0 {
		t.Fatalf("browser observations were promoted to verified findings: %v", result["verified_findings"])
	}
}

type completionWaitingBrowserRepository struct {
	*fakeBrowserRepository
	completed    chan struct{}
	completeOnce sync.Once
	firstGet     atomic.Bool
}

func (r *completionWaitingBrowserRepository) UpdateBrowserSession(ctx context.Context, session browserengine.Session) error {
	err := r.fakeBrowserRepository.UpdateBrowserSession(ctx, session)
	if err == nil && session.Status == browserengine.StatusCompleted {
		r.completeOnce.Do(func() { close(r.completed) })
	}
	return err
}

func (r *completionWaitingBrowserRepository) GetBrowserSession(ctx context.Context, id string) (browserengine.Session, error) {
	if r.firstGet.CompareAndSwap(true, false) {
		select {
		case <-r.completed:
		case <-ctx.Done():
			return browserengine.Session{}, ctx.Err()
		case <-time.After(5 * time.Second):
			return browserengine.Session{}, errors.New("fixture campaign did not complete")
		}
	}
	return r.fakeBrowserRepository.GetBrowserSession(ctx, id)
}

func TestAdvancedBrowserFastCompletionBeforeSubscription(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	repo := &completionWaitingBrowserRepository{
		fakeBrowserRepository: newFakeBrowserRepository(),
		completed:             make(chan struct{}),
		firstGet:              atomic.Bool{},
	}
	repo.firstGet.Store(true)
	cfg := browserengine.RuntimeConfig{
		Enabled: true, NodePath: os.Args[0], DataDir: t.TempDir(), MaxSessions: 1,
		DisplayBase: 99, IdleTimeoutMS: 600000,
	}
	manager, err := browserengine.NewManager(context.Background(), cfg, repo)
	if err != nil {
		t.Fatal(err)
	}
	g.s.browserMu.Lock()
	g.s.browser = manager
	g.s.browserCfg = cfg
	g.s.browserMu.Unlock()
	t.Cleanup(g.s.closeBrowser)
	t.Setenv("ARTEX_BROWSER_TEST_HELPER", "1")
	t.Setenv("ARTEX_BROWSER_TEST_HELPER_FAST_COMPLETE", "1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := g.s.advancedBrowserDelegate(ctx, task, json.RawMessage(`{"target_url":"https://example.test/start?token=private-value"}`))
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != advtool.StatusCompleted {
		t.Fatalf("fast campaign did not return its terminal result: %v", result)
	}
	if sessionID, _ := result["session_id"].(string); sessionID == "" {
		t.Fatalf("fast campaign returned no session reference: %v", result)
	}
	if target := fmt.Sprint(result["target_url"]); strings.Contains(target, "private-value") || !strings.Contains(target, "REDACTED") {
		t.Fatalf("fast campaign result target was not redacted: %s", target)
	}
	if liveView := fmt.Sprint(result["live_view"]); !strings.Contains(liveView, "tab=browser") || !strings.Contains(liveView, "session=") {
		t.Fatalf("fast campaign returned an invalid live view: %s", liveView)
	}
	if result["verified_findings"] != 0 {
		t.Fatalf("fast campaign promoted observations to findings: %v", result)
	}
}
