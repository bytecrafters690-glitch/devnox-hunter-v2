package server

// Milestone C integration scenarios that the other execution tests do not cover:
// authentication, gate/scope refusals before dispatch, disabled and privileged
// tools, a real operation timeout, concurrent starts, admission deduplication,
// campaign limit boundaries, the duration limit, restart recovery with an
// interrupted run, and event-history invariants.
//
// Everything here runs against the real PostgreSQL schema, the real admission
// path and the real runner. The only injected pieces are the campaign limit
// counters (set through the ordinary usage API, as the loop itself does) and the
// tool binaries: the timeout scenario compiles a tiny stub program and puts it
// on PATH under the tool's name, so no external pentest tool and no live target
// is involved.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
)

// toolStubMu guards the per-process tool stub directory. The runner executes
// argv[0] through PATH, while the health probe resolves the tool's environment
// variable, so the stub has to exist on disk under the tool's name. A tiny
// dedicated program is compiled once per test process and copied under each
// tool name; copying this test binary instead trips antivirus heuristics that
// treat a self-replicating executable as unwanted software.
var (
	toolStubMu  sync.Mutex
	toolStubDir string
	toolStubExe string
)

const toolStubProgram = `package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	for _, a := range os.Args[1:] {
		if a == "--version" || a == "-version" {
			fmt.Println("devnox test tool stub 1.0")
			return
		}
	}
	time.Sleep(30 * time.Second)
}
`

// installExecToolStub puts a stub executable on PATH and in the tool's binary
// environment variable under the tool's name. Started with the version
// arguments it answers the health probe; started with any other arguments it
// sleeps, so the campaign's operation timeout is what ends the run. No external
// tool is installed or executed.
func installExecToolStub(t *testing.T, binary, envVar string) string {
	t.Helper()
	toolStubMu.Lock()
	defer toolStubMu.Unlock()
	if toolStubExe == "" {
		// TMPDIR points into a directory TestMain removes when the run ends.
		dir, err := os.MkdirTemp("", "artex-exec-stub-")
		if err != nil {
			t.Fatalf("tool stub directory: %v", err)
		}
		src := filepath.Join(dir, "stub.go")
		if err := os.WriteFile(src, []byte(toolStubProgram), 0o644); err != nil {
			t.Fatalf("write the tool stub source: %v", err)
		}
		exe := "stub"
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		out := filepath.Join(dir, exe)
		build := exec.Command("go", "build", "-o", out, src)
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build the tool stub: %v\n%s", err, b)
		}
		toolStubDir, toolStubExe = dir, out
	}
	stub := filepath.Join(toolStubDir, binary)
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(stub), ".exe") {
		// The stub is a PE binary, so it needs the platform executable extension
		// both for LookPath (which appends PATHEXT) and because antivirus software
		// treats an executable masquerading as a script as suspicious.
		stub += ".exe"
	}
	if _, err := os.Stat(stub); err != nil {
		data, err := os.ReadFile(toolStubExe)
		if err != nil {
			t.Fatalf("read the tool stub: %v", err)
		}
		if err := os.WriteFile(stub, data, 0o755); err != nil {
			t.Fatalf("write the tool stub: %v", err)
		}
		// Prime the operating system's first-execution scan now. Otherwise an
		// antivirus real-time scan of the freshly written copy can consume the
		// health probe's short timeout and the campaign pauses on a false
		// "version probe failed".
		_ = exec.Command(stub, "--version").Run()
	}
	t.Setenv(envVar, stub)
	t.Setenv("PATH", toolStubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return stub
}

// newCampaignRow persists a campaign already in `running` (so started_at is
// set) without launching a loop. Tests use it to exercise one boundary at a
// time.
func (h *executionHarness) newCampaignRow(t *testing.T, task *Task, limits strategy.ExecutionLimits) *db.ExecutionCampaign {
	t.Helper()
	ctx := context.Background()
	created, err := h.pg.CreateExecutionCampaign(ctx, db.ExecutionCampaignCreate{
		TaskID: taskIDInt(task), Mode: db.ExecutionModeAutonomous,
		Limits: execDBLimits(limits), AuthorizedBy: "operator", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := h.pg.TransitionExecutionCampaign(ctx, created.ID, []string{db.CampaignCreated},
		db.CampaignRunning, "", "", "")
	if err != nil || !ok {
		t.Fatalf("mark the campaign running: ok=%v err=%v", ok, err)
	}
	c, err := h.pg.GetExecutionCampaign(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// verdictFor resolves the real eligibility environment for one candidate and
// returns the strategy verdict.
func (h *executionHarness) verdictFor(t *testing.T, task *Task, c *db.ExecutionCampaign, sel advtool.Selection, input json.RawMessage) strategy.Verdict {
	t.Helper()
	in := strategy.Input{TaskID: taskIDInt(task), Target: "https://app.example/"}
	env := h.s.execEligibility(context.Background(), task, c, sel, in, input, "")
	return strategy.CheckEligibility(sel, env)
}

func testsslScanSelection() advtool.Selection {
	return advtool.Selection{
		ToolID: "testssl", Operation: "scan", ToolName: "testssl.sh",
		Score: 74, Status: advtool.StatusSelected, Reasons: []string{"fixture: TLS surface"},
	}
}

func execFindingsForTask(t *testing.T, h *executionHarness, task *Task) int {
	t.Helper()
	rows, _, err := h.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(taskIDInt(task), 10)}, 1, 20)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	return len(rows)
}

// Every execution route requires authentication independently of its handler.
func TestExecutionAPIRequiresAuthentication(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	base := "/api/tasks/" + task.ID + "/execution"

	for _, tc := range []struct{ method, path, body string }{
		{"GET", base, ""},
		{"GET", base + "/events", ""},
		{"GET", base + "/limits", ""},
		{"PUT", base + "/limits", `{"limits":{}}`},
		{"POST", base + "/start", `{"mode":"supervised","authorize":true}`},
		{"POST", base + "/pause", `{}`},
		{"POST", base + "/resume", `{}`},
		{"POST", base + "/cancel", `{}`},
		{"POST", base + "/approve", `{"approve":true}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		h.s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a token: %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

// A target blocked by an asset rule never reaches admission: the campaign parks
// with the gate's reason and nothing is dispatched or recorded as a run.
func TestExecutionPausesOnOutOfScopeTarget(t *testing.T) {
	h := newExecutionHarness(t)
	on := true
	task := h.newTask(db.TaskCreateOptions{TargetGate: &on})
	h.newTargetAsset(task)
	rule, err := h.pg.CreateAssetInterceptRule("exact_domain", "app.example", "test: this host is out of scope", true)
	if err != nil {
		t.Fatalf("create the block rule: %v", err)
	}
	t.Cleanup(func() { _ = h.pg.DeleteAssetInterceptRule(rule.ID) })

	h.fixtureStrategy(task, testsslScanSelection())
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignPaused || db.CampaignTerminal(c.State)
	})
	if final.State != db.CampaignPaused {
		t.Fatalf("campaign ended %s instead of pausing: %s", final.State, final.StopReason)
	}
	lower := strings.ToLower(final.StopReason)
	if !strings.Contains(lower, "target_rule_blocked") || !strings.Contains(lower, "blocked by an asset rule") {
		t.Fatalf("pause reason does not name the scope block: %q", final.StopReason)
	}
	if runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "testssl", 10); err != nil || len(runs) != 0 {
		t.Fatalf("an out-of-scope operation produced runs: %v (%v)", runs, err)
	}
	if len(eventsOfKind(h.events(c.ID), strategy.EventOperationDispatched)) != 0 {
		t.Fatal("an out-of-scope operation was dispatched")
	}
}

// With the gate on and no approved pin, the campaign waits for the target
// approval, then parks without dispatching.
func TestExecutionPausesUntilTargetGateApproves(t *testing.T) {
	h := newExecutionHarness(t)
	on := true
	task := h.newTask(db.TaskCreateOptions{TargetGate: &on})
	h.newTargetAsset(task)

	h.fixtureStrategy(task, testsslScanSelection())
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 90*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignPaused || db.CampaignTerminal(c.State)
	})
	if final.State != db.CampaignPaused {
		t.Fatalf("campaign ended %s instead of pausing: %s", final.State, final.StopReason)
	}
	if !strings.Contains(final.StopReason, "TARGET_") {
		t.Fatalf("pause reason does not come from the target gate: %q", final.StopReason)
	}
	if runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "testssl", 10); err != nil || len(runs) != 0 {
		t.Fatalf("an unapproved target produced runs: %v (%v)", runs, err)
	}
	if len(eventsOfKind(h.events(c.ID), strategy.EventOperationDispatched)) != 0 {
		t.Fatal("an unapproved target was dispatched")
	}
}

// A disabled tool parks the campaign even when its binary would be available.
func TestExecutionPausesWhenSelectedToolIsDisabled(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	ctx := context.Background()

	st := h.s.advState(ctx, "jwt_tool")
	if _, err := h.pg.SetToolModule(ctx, "jwt_tool", false, st.Config, "test"); err != nil {
		t.Fatalf("disable jwt_tool: %v", err)
	}
	t.Cleanup(func() {
		if _, err := h.pg.SetToolModule(context.Background(), "jwt_tool", st.Enabled, st.Config, "test"); err != nil {
			t.Logf("restore jwt_tool: %v", err)
		}
	})

	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignPaused || db.CampaignTerminal(c.State)
	})
	if final.State != db.CampaignPaused {
		t.Fatalf("campaign ended %s instead of pausing: %s", final.State, final.StopReason)
	}
	if !strings.Contains(strings.ToLower(final.StopReason), "disabled") {
		t.Fatalf("pause reason does not explain the disabled tool: %q", final.StopReason)
	}
	if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10); err != nil || len(runs) != 0 {
		t.Fatalf("a disabled tool produced runs: %v (%v)", runs, err)
	}
}

// Masscan is refused with a recorded reason when the host does not grant
// CAP_NET_RAW. Nothing runs, no finding appears and the campaign never claims a
// result.
func TestExecutionRefusesMasscanWithoutPrivilege(t *testing.T) {
	if advtool.HasCapNetRaw() {
		t.Skip("this host grants CAP_NET_RAW, so the refusal path cannot be exercised")
	}
	h := newExecutionHarness(t)
	installExecToolStub(t, "masscan", "ARTEX_MASSCAN_BIN")
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	sel := advtool.Selection{
		ToolID: "masscan", Operation: "scan", ToolName: "masscan",
		Score: 60, Status: advtool.StatusSelected, RequiresPrivilege: true,
		Reasons: []string{"fixture: network surface"},
	}
	h.fixtureStrategy(task, sel)

	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	if runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "masscan", 10); err != nil || len(runs) != 0 {
		t.Fatalf("masscan produced runs without the capability: %v (%v)", runs, err)
	}
	rejected := []*db.ExecutionEvent{}
	found := false
	// The event is appended just before the campaign moves on; under a loaded
	// suite the terminal state can be observed first, so poll briefly.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		rejected = eventsOfKind(h.events(c.ID), strategy.EventAdmissionRejected)
		for _, e := range rejected {
			if e.ToolID == "masscan" && strings.Contains(e.Reason, "CAP_NET_RAW") {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found {
		timeline := make([]string, 0, len(rejected))
		for _, e := range h.events(c.ID) {
			timeline = append(timeline, e.Kind+":"+e.ToolID+":"+e.Reason)
		}
		t.Fatalf("privilege refusal not recorded: state=%s stop=%q events=%v", final.State, final.StopReason, timeline)
	}
	if len(eventsOfKind(h.events(c.ID), strategy.EventOperationDispatched)) != 0 {
		t.Fatal("masscan was dispatched without the capability")
	}
	if n := execFindingsForTask(t, h, task); n != 0 {
		t.Fatalf("a refused scan produced %d findings", n)
	}
	if !db.CampaignTerminal(final.State) {
		t.Fatalf("campaign did not finish after the refusal: %s (%s)", final.State, final.StopReason)
	}
}

// The campaign operation timeout ends a hung run through the real runner. The
// run is recorded as failed, counted as a failure, and never as evidence.
func TestExecutionOperationTimeoutRecordsFailure(t *testing.T) {
	h := newExecutionHarness(t)
	installExecToolStub(t, "testssl.sh", "ARTEX_TESTSSL_BIN")
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, testsslScanSelection())

	limits := strategy.DefaultExecutionLimits()
	limits.OperationTimeoutSeconds = 1
	limits.MaxRetries = 0
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: limits, Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 90*time.Second, func(c *db.ExecutionCampaign) bool {
		settled := db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
		return c.Usage.Failed >= 1 && settled
	})
	if final.Usage.Completed != 0 || final.Usage.Failed < 1 {
		t.Fatalf("usage after a timeout: %+v", final.Usage)
	}

	runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "testssl", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("want exactly one testssl run, got %d", len(runs))
	}
	run := runs[0]
	if run.Status != db.ToolRunFailed || run.Source != "campaign" {
		t.Fatalf("timed-out run: status=%s source=%s error=%q", run.Status, run.Source, run.Error)
	}
	if !strings.Contains(run.Error, "operation timeout") {
		t.Fatalf("run error does not name the campaign timeout: %q", run.Error)
	}

	ev := h.events(c.ID)
	failedEvent := false
	// usage.failed is persisted before the failure event, so poll for it.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		ev = h.events(c.ID)
		for _, e := range eventsOfKind(ev, strategy.EventOperationFailed) {
			if e.ToolID == "testssl" && strings.Contains(e.Reason, "timeout") {
				failedEvent = true
			}
		}
		if failedEvent {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !failedEvent {
		t.Fatal("the timeout was not recorded as an operation failure")
	}
	for _, e := range ev {
		if e.ToolID == "testssl" && (e.Kind == strategy.EventOperationCompleted || e.Kind == strategy.EventEvidenceUpdated) {
			t.Fatalf("a timed-out run was recorded as %s", e.Kind)
		}
	}
	if n := execFindingsForTask(t, h, task); n != 0 {
		t.Fatalf("a timed-out run produced %d findings", n)
	}
}

// Two simultaneous starts result in exactly one campaign; the database's partial
// unique index, not an application check, decides the winner.
func TestExecutionConcurrentStartsCreateOneCampaign(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, jwtDecodeSelection())
	ctx := context.Background()

	type result struct {
		campaign *db.ExecutionCampaign
		err      error
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			started, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
				Mode: db.ExecutionModeAutonomous, Authorize: true,
				Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
			})
			results[i] = result{campaign: started, err: err}
		}(i)
	}
	wg.Wait()

	var live *db.ExecutionCampaign
	losers := 0
	for _, r := range results {
		if r.err == nil {
			if live != nil {
				t.Fatal("two campaigns started concurrently")
			}
			live = r.campaign
			continue
		}
		losers++
		if !strings.Contains(r.err.Error(), "already active") {
			t.Fatalf("unexpected start error: %v", r.err)
		}
	}
	if live == nil || losers != 1 {
		t.Fatalf("live=%v losers=%d, want exactly one campaign", live != nil, losers)
	}
	h.waitCampaign(live.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	rows, err := h.pg.ListExecutionCampaigns(ctx, taskIDInt(task), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("persisted campaigns: %d, want 1", len(rows))
	}
}

// The campaign's admission is the dashboard admission: an equivalent queued run
// is returned instead of creating a second row.
func TestExecutionAdmissionDeduplicatesEquivalentRuns(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	ctx := context.Background()
	in := advancedRunInput{Operation: "decode", Input: json.RawMessage(`{"token":"` + sampleJWT() + `"}`)}

	first, created, _, err := h.s.admitAdvancedRun(ctx, task, "jwt_tool", in, "campaign", "campaign")
	if err != nil || !created {
		t.Fatalf("first admission: created=%v err=%v", created, err)
	}
	second, created, _, err := h.s.admitAdvancedRun(ctx, task, "jwt_tool", in, "campaign", "campaign")
	if err != nil {
		t.Fatalf("second admission: %v", err)
	}
	if created {
		t.Fatal("an equivalent run was admitted twice")
	}
	if second.ID != first.ID || second.Status != db.ToolRunQueued {
		t.Fatalf("duplicate admission returned run %d/%s, want %d/queued", second.ID, second.Status, first.ID)
	}
	if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10); err != nil || len(runs) != 1 {
		t.Fatalf("tool_runs after duplicate admission: %v (%v)", runs, err)
	}
}

// Each campaign limit stops dispatch at the eligibility boundary, with the
// persisted limit name, before anything is admitted.
func TestExecutionLimitBoundariesStopDispatch(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	ctx := context.Background()
	sel := jwtDecodeSelection()
	tokenInput, _ := json.Marshal(map[string]string{"token": sampleJWT()})

	limits := func(mut func(*strategy.ExecutionLimits)) strategy.ExecutionLimits {
		l := strategy.DefaultExecutionLimits()
		mut(&l)
		return l
	}
	cases := []struct {
		name   string
		limits strategy.ExecutionLimits
		usage  db.ExecutionUsage
		want   string
	}{
		{"max_operations", limits(func(l *strategy.ExecutionLimits) { l.MaxOperations = 2 }), db.ExecutionUsage{Operations: 2}, strategy.StopLimitOperations},
		{"max_operations_per_version", limits(func(l *strategy.ExecutionLimits) {
			l.MaxOperations = 5
			l.MaxOperationsPerVersion = 1
		}), db.ExecutionUsage{Operations: 1, PerVersion: map[string]int{"0": 1}}, strategy.StopLimitPerVersion},
		{"max_budget", limits(func(l *strategy.ExecutionLimits) { l.MaxOperations = 5; l.MaxBudget = 2 }), db.ExecutionUsage{Operations: 2}, strategy.StopLimitBudget},
		{"max_depth", limits(func(l *strategy.ExecutionLimits) { l.MaxOperations = 5; l.MaxDepth = 1 }), db.ExecutionUsage{Operations: 1}, strategy.StopLimitDepth},
		{"max_consecutive_failures", limits(func(l *strategy.ExecutionLimits) {
			l.MaxOperations = 5
			l.MaxConsecutiveFailures = 1
		}), db.ExecutionUsage{ConsecutiveFailures: 1}, strategy.StopLimitConsecutiveFailures},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := h.newTask(db.TaskCreateOptions{})
			c := h.newCampaignRow(t, task, tc.limits)
			if err := h.pg.SetCampaignUsage(ctx, c.ID, tc.usage); err != nil {
				t.Fatalf("set usage: %v", err)
			}
			c, err := h.pg.GetExecutionCampaign(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			verdict := h.verdictFor(t, task, c, sel, tokenInput)
			if verdict.Disposition != strategy.DispositionStop || verdict.Limit != tc.want {
				t.Fatalf("verdict = %+v, want stop on %s", verdict, tc.want)
			}
			if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "", 10); err != nil || len(runs) != 0 {
				t.Fatalf("a limit-exhausted campaign dispatched runs: %v (%v)", runs, err)
			}
		})
	}

	// Retry and repeat limits are driven by real tool_run rows recorded after the
	// campaign started.
	recordRun := func(t *testing.T, task *Task, status, dedup string) {
		t.Helper()
		run, _, err := h.pg.CreateToolRun(ctx, db.ToolRunCreate{
			ToolID: "jwt_tool", Operation: "decode", TaskID: taskIDInt(task), Source: "campaign",
			Target: "jwt", Parser: "jwt", DedupKey: dedup, RequestedBy: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.pg.FinishToolRun(ctx, run.ID, db.ToolRunResult{Status: status, Parser: "jwt", Target: "jwt", Error: "injected"}); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("max_retries", func(t *testing.T) {
		task := h.newTask(db.TaskCreateOptions{})
		c := h.newCampaignRow(t, task, limits(func(l *strategy.ExecutionLimits) {
			l.MaxOperations = 5
			l.MaxRetries = 0
		}))
		recordRun(t, task, db.ToolRunFailed, "limit-retry")
		verdict := h.verdictFor(t, task, c, sel, tokenInput)
		if verdict.Disposition != strategy.DispositionStop || verdict.Limit != strategy.StopLimitRetries {
			t.Fatalf("verdict = %+v, want stop on %s", verdict, strategy.StopLimitRetries)
		}
	})
	t.Run("max_repeated_operations", func(t *testing.T) {
		task := h.newTask(db.TaskCreateOptions{})
		c := h.newCampaignRow(t, task, limits(func(l *strategy.ExecutionLimits) {
			l.MaxOperations = 5
			l.MaxRepeatedOperations = 0
		}))
		recordRun(t, task, db.ToolRunCompleted, "limit-repeat")
		verdict := h.verdictFor(t, task, c, sel, tokenInput)
		if verdict.Disposition != strategy.DispositionStop || verdict.Limit != strategy.StopLimitRepeated {
			t.Fatalf("verdict = %+v, want stop on %s", verdict, strategy.StopLimitRepeated)
		}
	})
}

// The wall-clock limit is enforced by the live loop: a campaign whose started_at
// is older than its duration budget terminates as budget_exhausted without
// dispatching anything.
func TestExecutionDurationLimitStopsCampaign(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.fixtureStrategy(task, jwtDecodeSelection())
	limits := strategy.DefaultExecutionLimits()
	limits.MaxDurationMinutes = 1
	c := h.newCampaignRow(t, task, limits)

	ctx := context.Background()
	if _, err := h.pg.Exec(`UPDATE execution_campaigns SET started_at = now() - interval '2 minutes' WHERE id=$1`, c.ID); err != nil {
		t.Fatalf("backdate started_at: %v", err)
	}
	h.s.launchExecutionLoop(c.ID)
	final := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State)
	})
	if final.State != db.CampaignBudgetExhausted || final.StopLimit != strategy.StopLimitDuration {
		t.Fatalf("duration stop: state=%s limit=%q reason=%q", final.State, final.StopLimit, final.StopReason)
	}
	// The terminal state and its terminal event commit in one transaction, so no
	// polling is needed: observing the state proves the event exists.
	if len(eventsOfKind(h.events(c.ID), strategy.EventBudgetExhausted)) == 0 {
		t.Fatal("budget_exhausted event missing from a budget_exhausted campaign")
	}
	if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "", 10); err != nil || len(runs) != 0 {
		t.Fatalf("a duration-expired campaign dispatched runs: %v (%v)", runs, err)
	}
}

// Restart recovery reconciles the interrupted run and parks the campaign; it
// never redispatches an operation that may already have executed.
func TestExecutionRecoveryNeverRedispatchesInterruptedRun(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.fixtureStrategy(task, jwtDecodeSelection())
	ctx := context.Background()
	c := h.newCampaignRow(t, task, strategy.DefaultExecutionLimits())

	run, _, err := h.pg.CreateToolRun(ctx, db.ToolRunCreate{
		ToolID: "jwt_tool", Operation: "decode", TaskID: taskIDInt(task), Source: "campaign",
		Target: "jwt", Parser: "jwt", DedupKey: "recovery-interrupted", RequestedBy: "campaign",
	})
	if err != nil {
		t.Fatal(err)
	}
	if started, err := h.pg.StartToolRun(ctx, run.ID); err != nil || !started {
		t.Fatalf("start the interrupted run: started=%v err=%v", started, err)
	}
	if err := h.pg.SetCampaignCurrentRun(ctx, c.ID, &run.ID); err != nil {
		t.Fatal(err)
	}

	if n, err := h.pg.FailInterruptedToolRuns(ctx); err != nil || n < 1 {
		t.Fatalf("fail interrupted runs: n=%d err=%v", n, err)
	}
	h.s.recoverExecutionCampaigns(ctx)

	recovered, err := h.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != db.CampaignPaused {
		t.Fatalf("recovered campaign is %s, want paused", recovered.State)
	}
	if !strings.Contains(strings.ToLower(recovered.StopReason), "restart") {
		t.Fatalf("recovery reason: %q", recovered.StopReason)
	}

	got, err := h.pg.GetToolRun(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != db.ToolRunFailed || !strings.Contains(got.Error, "interrupted") {
		t.Fatalf("interrupted run: status=%s error=%q", got.Status, got.Error)
	}

	recoveredEvents := eventsOfKind(h.events(c.ID), strategy.EventCampaignRecovered)
	if len(recoveredEvents) != 1 {
		t.Fatalf("recovery events: %d, want 1", len(recoveredEvents))
	}
	detail := string(recoveredEvents[0].Detail)
	if !strings.Contains(detail, "reconciled_run_id") || !strings.Contains(detail, "reconciled_status") {
		t.Fatalf("recovery event does not reconcile the run record: %s", detail)
	}
	if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "", 10); err != nil || len(runs) != 1 {
		t.Fatalf("recovery redispatched an operation: %v (%v)", runs, err)
	}
	rt := h.s.exec()
	rt.mu.Lock()
	live := len(rt.loops)
	rt.mu.Unlock()
	if live != 0 {
		t.Fatalf("recovery launched %d execution loops", live)
	}
}

// A real autonomous cycle keeps the append-only history consistent and creates
// no finding from a decoded token.
func TestExecutionEventHistoryIsConsistent(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	token := sampleJWT()
	input, _ := json.Marshal(map[string]string{"token": token})
	h.fixtureStrategy(task, jwtDecodeSelection())

	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true,
		Limits: strategy.DefaultExecutionLimits(), Inputs: map[string]json.RawMessage{"jwt_tool/decode": input},
		Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	h.waitCampaign(c.ID, 90*time.Second, func(c *db.ExecutionCampaign) bool {
		settled := db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
		return c.Usage.Completed >= 1 && settled
	})

	events := h.events(c.ID)
	if len(events) < 6 {
		t.Fatalf("the cycle produced only %d events", len(events))
	}
	// ListExecutionEvents returns the newest event first.
	var lastID int64
	kinds := map[string]bool{}
	for _, e := range events {
		if e.CampaignID != c.ID || e.TaskID != taskIDInt(task) || e.Kind == "" {
			t.Fatalf("incomplete event: %+v", e)
		}
		if lastID > 0 && e.ID >= lastID {
			t.Fatalf("event ids are not descending: %d after %d", e.ID, lastID)
		}
		if e.CreatedAt.IsZero() {
			t.Fatalf("event %d has no created_at", e.ID)
		}
		lastID = e.ID
		if len(e.Detail) > 0 && !json.Valid(e.Detail) {
			t.Fatalf("event %d carries invalid detail JSON: %s", e.ID, e.Detail)
		}
		if strings.Contains(e.Reason, token) || strings.Contains(string(e.Detail), token) {
			t.Fatalf("event %s leaked the supplied token", e.Kind)
		}
		kinds[e.Kind] = true
	}
	for _, want := range []string{
		strategy.EventCampaignStarted, strategy.EventModeSelected, strategy.EventDecisionGenerated,
		strategy.EventOperationSelected, strategy.EventAdmissionAccepted, strategy.EventOperationDispatched,
		strategy.EventOperationCompleted, strategy.EventEvidenceUpdated,
	} {
		if !kinds[want] {
			t.Fatalf("event %s missing from the history: %v", want, kinds)
		}
	}
	dispatched := eventsOfKind(events, strategy.EventOperationDispatched)
	if len(dispatched) != 1 || !strings.Contains(string(dispatched[0].Detail), "run_id") {
		t.Fatalf("dispatched event does not reference its run: %+v", dispatched)
	}
	if n := execFindingsForTask(t, h, task); n != 0 {
		t.Fatalf("a completed observation created %d findings", n)
	}
}
