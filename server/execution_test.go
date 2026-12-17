package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
)

// executionHarness owns one Server with a LIVE context (unlike newGateServer,
// whose context is already cancelled) so campaign loops actually run. Teardown
// cancels the context, drains every live loop, then deletes the tasks the test
// created and closes the database, in that order.
type executionHarness struct {
	t      *testing.T
	s      *Server
	m      *Manager
	pg     *db.DB
	token  string
	cancel context.CancelFunc
	tasks  []int64
}

func newExecutionHarness(t *testing.T) *executionHarness {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		skipDatabaseError(t, err)
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		cancel()
		_ = m.Close()
		t.Fatal(err)
	}
	h := &executionHarness{t: t, s: s, m: m, pg: m.pg, token: tok, cancel: cancel}
	t.Cleanup(h.close)
	return h
}

func (h *executionHarness) close() {
	h.cancel()
	rt := h.s.exec()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		live := len(rt.loops)
		rt.mu.Unlock()
		if live == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Let every engine task finish writing under the run directory before the
	// temporary directories are removed. The manager restores the tasks already
	// persisted in the shared test database, so their planner goroutines write
	// transcripts here too and must be drained along with the test's own tasks.
	for _, id := range h.tasks {
		h.s.engine.BeginDelete(strconv.FormatInt(id, 10))
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := h.s.engine.Wait(waitCtx); err != nil {
		h.t.Logf("engine drain: %v", err)
	}
	waitCancel()
	for _, id := range h.tasks {
		h.s.engine.StopTask(strconv.FormatInt(id, 10))
	}
	h.s.archiveWG.Wait()
	if h.s.side != nil && h.s.side.done != nil {
		<-h.s.side.done
	}
	for _, id := range h.tasks {
		_ = h.pg.DeleteTask(id)
		_, _ = h.pg.Exec(`DELETE FROM target_pins WHERE task_id=$1`, id)
		_, _ = h.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(id, 10))
	}
	_ = h.m.Close()
}

func (h *executionHarness) newTask(opts db.TaskCreateOptions) *Task {
	h.t.Helper()
	created, err := h.m.CreateTaskWithOptions("autonomous execution", "campaign runtime test", opts)
	if err != nil {
		h.t.Fatal(err)
	}
	id, err := strconv.ParseInt(created.ID, 10, 64)
	if err != nil {
		h.t.Fatal(err)
	}
	h.tasks = append(h.tasks, id)
	task, ok := h.m.Task(created.ID)
	if !ok {
		h.t.Fatal("task not found after creation")
	}
	return task
}

// newTargetAsset records one HTTPS asset so the task has an assigned target.
// The execution eligibility requires an assigned target before any campaign
// operation is considered.
func (h *executionHarness) newTargetAsset(task *Task) int64 {
	h.t.Helper()
	id, err := h.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://app.example/", Technologies: []string{"jwt"}, TaskID: taskIDInt(task),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _, _ = h.pg.Assets().DeleteByIDs([]int64{id}) })
	return id
}

func (h *executionHarness) do(method, path, body string) (int, map[string]any) {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+h.token)
	rec := httptest.NewRecorder()
	h.s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// fixtureStrategy persists one active strategy version whose plan names exactly
// one operation. The plan itself is generated and tested elsewhere; here it is
// a fixture so the execution lifecycle is isolated from plan scoring. The
// operation is then dispatched for real through admitAdvancedRun.
func (h *executionHarness) fixtureStrategy(task *Task, sels ...advtool.Selection) *db.StrategyVersion {
	h.t.Helper()
	now := time.Now().UTC()
	st := strategy.Strategy{
		Version:   1,
		TaskID:    taskIDInt(task),
		Status:    strategy.StatusActive,
		Summary:   "fixture strategy",
		Plan:      advtool.ChainPlan{Selected: append([]advtool.Selection(nil), sels...)},
		CreatedAt: now,
		Constraints: strategy.Constraints{
			Budget: 5, MaxDepth: 8, MaxRetries: 1,
		},
		IntelDigest: "fixture",
	}
	raw, err := json.Marshal(st)
	if err != nil {
		h.t.Fatal(err)
	}
	row, err := h.pg.SaveStrategyVersion(context.Background(), db.StrategyVersion{
		TaskID: taskIDInt(task), Version: 1, Status: strategy.StatusActive, Strategy: raw,
		IntelDigest: "fixture", Summary: "fixture strategy", Reason: "test fixture", CreatedBy: "test",
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return row
}

func (h *executionHarness) waitCampaign(id int64, timeout time.Duration, cond func(*db.ExecutionCampaign) bool) *db.ExecutionCampaign {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		c, err := h.pg.GetExecutionCampaign(context.Background(), id)
		if err == nil && cond(c) {
			return c
		}
		if time.Now().After(deadline) {
			if err != nil {
				h.t.Fatalf("campaign %d: %v", id, err)
			}
			h.t.Fatalf("campaign %d still %s after %s (stop_reason=%q last_error=%q)", id, c.State, timeout, c.StopReason, c.LastError)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (h *executionHarness) events(campaignID int64) []*db.ExecutionEvent {
	h.t.Helper()
	rows, err := h.pg.ListExecutionEvents(context.Background(), campaignID, 0, 500)
	if err != nil {
		h.t.Fatal(err)
	}
	return rows
}

func eventsOfKind(rows []*db.ExecutionEvent, kind string) []*db.ExecutionEvent {
	var out []*db.ExecutionEvent
	for _, e := range rows {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// stubJWTLauncher writes a launcher that reports a version so the health probe
// succeeds. jwt decode itself is in-process ARTEX code; the stub exists only
// because the registry records a launcher binary for the tool.
func stubJWTLauncher(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "jwt_tool")
	if runtime.GOOS == "windows" {
		path += ".bat"
		if err := os.WriteFile(path, []byte("@echo off\r\necho jwt_tool version 2.3.0\r\nexit /b 0\r\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho 'jwt_tool version 2.3.0'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ARTEX_JWT_TOOL_BIN", path)
	return path
}

func jwtDecodeSelection() advtool.Selection {
	return advtool.Selection{
		ToolID: "jwt_tool", Operation: "decode", ToolName: "jwt_tool",
		Score: 70, Status: advtool.StatusSelected, Reasons: []string{"fixture: token surface"},
	}
}

// A campaign starts only on an explicit operator action, only when a strategy
// already exists, and only one campaign may be live per task. Pause, resume and
// cancel follow the persisted state machine.
func TestExecutionCampaignStartControlLifecycle(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	ctx := context.Background()

	if _, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	}); err == nil || !strings.Contains(err.Error(), "no strategy exists") {
		t.Fatalf("start without a strategy: %v", err)
	}

	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode: db.ExecutionModeSupervised, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if c.State != db.CampaignRunning || c.Mode != db.ExecutionModeSupervised {
		t.Fatalf("started campaign: state=%s mode=%s", c.State, c.Mode)
	}
	if c.AuthorizedBy != "operator" || c.AuthorizedAt == nil {
		t.Fatalf("authorization not recorded: %+v", c)
	}
	ev := h.events(c.ID)
	if len(eventsOfKind(ev, strategy.EventCampaignStarted)) != 1 || len(eventsOfKind(ev, strategy.EventModeSelected)) != 1 {
		t.Fatalf("start events missing: %+v", ev)
	}

	// The live campaign makes a second start for the same task impossible.
	if _, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode: db.ExecutionModeSupervised, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	}); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("second campaign: %v", err)
	}

	// Supervised, no supplied token: the loop parks on a pending approval.
	live := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	if err := h.s.pauseExecutionCampaign(ctx, live, "operator pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	paused := h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignPaused })
	if paused.StopReason == "" {
		t.Fatal("pause reason not persisted")
	}
	if err := h.s.pauseExecutionCampaign(ctx, paused, "again"); err == nil {
		t.Fatal("pausing a paused campaign succeeded")
	}
	if err := h.s.resumeExecutionCampaign(ctx, paused, "operator"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	cur := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	if err := h.s.cancelExecutionCampaign(ctx, cur, "operator cancel", "operator"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	final := h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignCancelled })
	if final.EndedAt == nil {
		t.Fatal("cancelled campaign has no ended_at")
	}
	if err := h.s.cancelExecutionCampaign(ctx, final, "again", "operator"); err == nil {
		t.Fatal("cancelling a terminal campaign succeeded")
	}

	kinds := map[string]int{}
	for _, e := range h.events(c.ID) {
		kinds[e.Kind]++
	}
	for _, want := range []string{strategy.EventCampaignPaused, strategy.EventCampaignResumed, strategy.EventCampaignCancelled} {
		if kinds[want] == 0 {
			t.Fatalf("event %s missing from the timeline: %v", want, kinds)
		}
	}
}

// Autonomous dispatch: the loop reads the persisted strategy, derives the input,
// passes the operation through admitAdvancedRun (the same admission the dashboard
// uses) and records the finished run. The run is a real in-process tool run.
func TestExecutionAutonomousDispatchesThroughAdmission(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	token := sampleJWT()
	input, _ := json.Marshal(map[string]string{"token": token})

	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode:      db.ExecutionModeAutonomous,
		Authorize: true,
		Limits:    strategy.DefaultExecutionLimits(),
		Reason:    "test autonomous dispatch",
		Inputs:    map[string]json.RawMessage{"jwt_tool/decode": input},
		Actor:     "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	// Wait for the dispatch to finish. The loop then reassesses; with a fixture
	// plan it has no further eligible operation, so it settles by itself (paused
	// or terminal) — either way the run below has already been recorded.
	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.Usage.Completed >= 1 || db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	if final.Usage.Operations < 1 || final.Usage.Completed < 1 {
		t.Fatalf("dispatch not counted: state=%s usage=%+v stop=%q", final.State, final.Usage, final.StopReason)
	}

	runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "jwt_tool", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("want exactly one jwt_tool run, got %d", len(runs))
	}
	run := runs[0]
	if run.Status != db.ToolRunCompleted || run.Source != "campaign" {
		t.Fatalf("run not a completed campaign run: status=%s source=%s error=%s", run.Status, run.Source, run.Error)
	}

	// usage.completed and operation_completed commit together, so the counters
	// observed above prove the outcome event exists. The evidence_updated event is
	// written right after and is polled for only until it lands.
	ev := h.events(c.ID)
	want := []string{
		strategy.EventDecisionGenerated, strategy.EventAdmissionAccepted,
		strategy.EventOperationDispatched, strategy.EventOperationCompleted, strategy.EventEvidenceUpdated,
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if len(eventsOfKind(ev, strategy.EventEvidenceUpdated)) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
		ev = h.events(c.ID)
	}
	for _, kind := range want {
		if len(eventsOfKind(ev, kind)) == 0 {
			t.Fatalf("event %s missing from the timeline", kind)
		}
	}
	// The evidence event must say the output is an observation, not a finding.
	notes := eventsOfKind(ev, strategy.EventEvidenceUpdated)
	if !strings.Contains(strings.ToLower(notes[0].Reason), "not a confirmed finding") {
		t.Fatalf("evidence note does not state the observation status: %q", notes[0].Reason)
	}
	// No event may carry the token that was supplied as operator input.
	for _, e := range ev {
		if strings.Contains(e.Reason, token) || strings.Contains(string(e.Detail), token) {
			t.Fatalf("event %s leaked the supplied token", e.Kind)
		}
	}
}

// Supervised mode: the engine proposes, the operator approves with the required
// input, and only then is the operation dispatched. Pausing while an approval is
// pending dispatches nothing.
func TestExecutionSupervisedApprovalGatesDispatch(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	ctx := context.Background()
	token := sampleJWT()

	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode:      db.ExecutionModeSupervised,
		Authorize: true,
		Limits:    strategy.DefaultExecutionLimits(),
		Reason:    "test supervised approval",
		Actor:     "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	pending := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	var pd struct {
		ToolID    string `json:"tool_id"`
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal(pending.PendingDecision, &pd); err != nil || pd.ToolID != "jwt_tool" || pd.Operation != "decode" {
		t.Fatalf("pending decision: %s (%v)", pending.PendingDecision, err)
	}
	// The loop transitions to waiting_approval before it records the event, so
	// poll briefly instead of racing the insert.
	var approvalEvent bool
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if len(eventsOfKind(h.events(c.ID), strategy.EventApprovalRequested)) > 0 {
			approvalEvent = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !approvalEvent {
		t.Fatal("approval request not recorded")
	}
	if runs, _ := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10); len(runs) != 0 {
		t.Fatalf("an approval-pending campaign dispatched %d runs", len(runs))
	}

	// Other campaigns cannot hijack the pending approval, and pausing is safe.
	if err := h.s.approveExecution(ctx, pending, "testssl", "scan", true, nil, "", "operator"); err == nil {
		t.Fatal("approval for a different operation was accepted")
	}
	if err := h.s.pauseExecutionCampaign(ctx, pending, "operator pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignPaused })
	if err := h.s.resumeExecutionCampaign(ctx, pending, "operator"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	again := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})

	// Approving without the required input must not dispatch: the engine records
	// the refusal and the campaign runs out of candidates.
	if err := h.s.approveExecution(ctx, again, "jwt_tool", "decode", true, nil, "", "operator"); err != nil {
		t.Fatalf("approve without input: %v", err)
	}
	h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval || db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	if runs, _ := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10); len(runs) != 0 {
		t.Fatalf("approval without input dispatched %d runs", len(runs))
	}
	rejected := eventsOfKind(h.events(c.ID), strategy.EventAdmissionRejected)
	if len(rejected) == 0 || !strings.Contains(strings.ToLower(rejected[0].Reason), "input") {
		t.Fatalf("missing-input approval not recorded as a rejection: %+v", rejected)
	}

	// A new campaign starts once the first one is terminal, and the operator
	// approval carrying the token dispatches exactly one real run.
	h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool { return db.CampaignTerminal(c.State) })
	c2, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode:      db.ExecutionModeSupervised,
		Authorize: true,
		Limits:    strategy.DefaultExecutionLimits(),
		Reason:    "test supervised dispatch",
		Actor:     "operator",
	})
	if err != nil {
		t.Fatalf("second start: %v", err)
	}
	next := h.waitCampaign(c2.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	input, _ := json.Marshal(map[string]string{"token": token})
	if err := h.s.approveExecution(ctx, next, "jwt_tool", "decode", true, input, "operator supplied a token", "operator"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	settled := h.waitCampaign(c2.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.Usage.Completed >= 1 || db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	if settled.Usage.Completed < 1 {
		t.Fatalf("approved operation not dispatched: state=%s usage=%+v", settled.State, settled.Usage)
	}
	runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].Status != db.ToolRunCompleted || runs[0].Source != "campaign" {
		t.Fatalf("supervised dispatch: %d runs, first=%+v", len(runs), runs)
	}
	kinds := map[string]int{}
	for _, e := range h.events(c2.ID) {
		kinds[e.Kind]++
		if strings.Contains(e.Reason, token) || strings.Contains(string(e.Detail), token) {
			t.Fatalf("event %s leaked the supplied token", e.Kind)
		}
	}
	if kinds[strategy.EventApprovalGranted] != 1 || kinds[strategy.EventApprovalRejected] != 0 {
		t.Fatalf("approval events: %v", kinds)
	}
	if kinds[strategy.EventOperationDispatched] != 1 {
		t.Fatalf("dispatched %d times, want 1: %v", kinds[strategy.EventOperationDispatched], kinds)
	}
}

// A selected tool that is not installed parks the campaign: no run is created,
// no result is invented, and the operator sees the reason.
func TestExecutionPausesOnUnavailableTool(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	sel := advtool.Selection{
		ToolID: "testssl", Operation: "scan", ToolName: "testssl.sh",
		Score: 74, Status: advtool.StatusSelected, Reasons: []string{"fixture"},
	}
	h.fixtureStrategy(task, sel)
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignPaused || db.CampaignTerminal(c.State)
	})
	if final.State != db.CampaignPaused {
		t.Fatalf("campaign ended %s instead of pausing: %s", final.State, final.StopReason)
	}
	if !strings.Contains(strings.ToLower(final.StopReason), "unavailable") &&
		!strings.Contains(strings.ToLower(final.StopReason), "not found") {
		t.Fatalf("pause reason does not explain the missing tool: %q", final.StopReason)
	}
	if runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "testssl", 10); err != nil || len(runs) != 0 {
		t.Fatalf("an unavailable tool produced runs: %v (%v)", runs, err)
	}
}

// An operator-only operation is never dispatched by the engine in either mode;
// the campaign stops and names it for the operator.
func TestExecutionNeverDispatchesOperatorOnlyOperation(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	sel := advtool.Selection{
		ToolID: "hydra", Operation: "attack", ToolName: "hydra",
		Score: 50, Status: advtool.StatusSelected, RequiresAuthorization: true,
		Reasons: []string{"fixture"},
	}
	h.fixtureStrategy(task, sel)
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool { return db.CampaignTerminal(c.State) })
	if !strings.Contains(strings.ToLower(final.StopReason), "operator") {
		t.Fatalf("campaign stop reason does not name the operator requirement: %q", final.StopReason)
	}
	if runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "hydra", 10); err != nil || len(runs) != 0 {
		t.Fatalf("hydra was dispatched: %v (%v)", runs, err)
	}
	if len(eventsOfKind(h.events(c.ID), strategy.EventApprovalRequested)) == 0 {
		t.Fatal("operator-only decision not recorded")
	}
}

// A campaign interrupted by a restart is parked for the operator: it becomes
// paused, its event timeline says so, and nothing is redispatched.
func TestExecutionRecoveryParksInterruptedCampaign(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	ctx := context.Background()
	h.fixtureStrategy(task, jwtDecodeSelection())

	created, err := h.pg.CreateExecutionCampaign(ctx, db.ExecutionCampaignCreate{
		TaskID: taskIDInt(task), Mode: db.ExecutionModeAutonomous,
		Limits: execDBLimits(strategy.DefaultExecutionLimits()), AuthorizedBy: "operator", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.pg.TransitionExecutionCampaign(ctx, created.ID, []string{db.CampaignCreated},
		db.CampaignRunning, "", "", ""); err != nil || !ok {
		t.Fatalf("mark running: ok=%v err=%v", ok, err)
	}

	h.s.recoverExecutionCampaigns(ctx)
	recovered, err := h.pg.GetExecutionCampaign(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != db.CampaignPaused {
		t.Fatalf("recovered campaign is %s, want paused", recovered.State)
	}
	if !strings.Contains(strings.ToLower(recovered.StopReason), "restart") {
		t.Fatalf("recovery reason: %q", recovered.StopReason)
	}
	if len(eventsOfKind(h.events(created.ID), strategy.EventCampaignRecovered)) != 1 {
		t.Fatal("recovery event not recorded")
	}
	if runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "", 10); err != nil || len(runs) != 0 {
		t.Fatalf("recovery dispatched runs: %v (%v)", runs, err)
	}
	rt := h.s.exec()
	rt.mu.Lock()
	live := len(rt.loops)
	rt.mu.Unlock()
	if live != 0 {
		t.Fatalf("recovery launched %d loops", live)
	}
}

func TestExecutionCampaignViewReportsLimitsAndUsage(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode: db.ExecutionModeAutonomous, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	// Without an operator-supplied token the only candidate is refused, so the
	// campaign settles on its own and the view is read from a terminal row.
	cur := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool { return db.CampaignTerminal(c.State) })
	view := h.s.executionCampaignView(cur)
	if view["id"].(int64) != cur.ID || view["mode"] != cur.Mode {
		t.Fatalf("view identity: %v", view)
	}
	if view["remaining_operations"] == nil || view["limits"] == nil || view["counts"] == nil {
		t.Fatalf("view lacks limits/usage: %v", view)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "token") {
		t.Fatalf("campaign view exposes input material: %s", raw)
	}
}

// The execution routes resolve the task before touching data; without a
// database they answer 503 instead of panicking.
func TestExecutionRequiresDatabaseHelper(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	if s.requireExecutionPG(rec) {
		t.Fatal("helper reported a database without a manager")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

// The HTTP API is the operator entry point. Start demands authorize=true and a
// complete limit set; every control route is scoped to the campaign's own task.
func TestExecutionAPIStartControlAndScoping(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, jwtDecodeSelection())
	base := "/api/tasks/" + task.ID + "/execution"

	if code, _ := h.do("POST", base+"/start", `{"mode":"autonomous"}`); code != 400 {
		t.Fatalf("start without authorize: status %d, want 400", code)
	}
	if code, _ := h.do("POST", base+"/start", `{"mode":"autonomous","authorize":true,"limits":{"max_operations":0}}`); code != 422 {
		t.Fatalf("start with an invalid limit: status %d, want 422", code)
	}
	code, body := h.do("POST", base+"/start", `{"mode":"supervised","authorize":true,"reason":"api test"}`)
	if code != 201 {
		t.Fatalf("start: status %d body %v", code, body)
	}
	view, _ := body["campaign"].(map[string]any)
	campaignID, _ := view["id"].(float64)
	if campaignID == 0 || view["mode"] != db.ExecutionModeSupervised {
		t.Fatalf("started campaign view: %v", view)
	}
	if actor, _ := view["authorized_by"].(string); actor == "" {
		t.Fatalf("start authorization was not recorded: %v", view)
	}
	if code, _ := h.do("POST", base+"/start", `{"mode":"supervised","authorize":true}`); code != 409 {
		t.Fatalf("second start: status %d, want 409", code)
	}

	code, body = h.do("GET", base, "")
	if code != 200 || body["active"] != true {
		t.Fatalf("status: %d %v", code, body)
	}

	limits := strategy.DefaultExecutionLimits()
	limits.MaxOperations = 7
	raw, _ := json.Marshal(map[string]any{"limits": limits})
	if code, body := h.do("PUT", base+"/limits", string(raw)); code != 200 {
		t.Fatalf("put limits: %d %v", code, body)
	}
	limits.MaxOperations = 0
	bad, _ := json.Marshal(map[string]any{"limits": limits})
	if code, _ := h.do("PUT", base+"/limits", string(bad)); code != 422 {
		t.Fatalf("put invalid limits: status %d, want 422", code)
	}
	code, body = h.do("GET", base+"/limits", "")
	got, _ := body["limits"].(map[string]any)
	if code != 200 || got["max_operations"] != float64(7) {
		t.Fatalf("limits not persisted: %d %v", code, body)
	}

	if code, body := h.do("POST", base+"/pause", `{"reason":"api pause"}`); code != 200 {
		t.Fatalf("pause: %d %v", code, body)
	}
	h.waitCampaign(int64(campaignID), 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignPaused })
	if code, _ := h.do("POST", base+"/pause", `{"reason":"again"}`); code != 409 {
		t.Fatalf("double pause: status %d, want 409", code)
	}
	if code, _ := h.do("POST", base+"/approve", `{"approve":true}`); code != 409 {
		t.Fatalf("approve while paused: status %d, want 409", code)
	}
	if code, body := h.do("POST", base+"/resume", ""); code != 200 {
		t.Fatalf("resume: %d %v", code, body)
	}
	// Settle into the pending approval, then pause again before cancelling so the
	// test never races the loop's own transition.
	h.waitCampaign(int64(campaignID), 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	if code, body := h.do("POST", base+"/cancel", `{"reason":"api cancel"}`); code != 200 {
		t.Fatalf("cancel: %d %v", code, body)
	}
	final := h.waitCampaign(int64(campaignID), 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignCancelled })
	if final.StopReason != "api cancel" {
		t.Fatalf("cancel reason: %q", final.StopReason)
	}
	if code, _ := h.do("POST", base+"/cancel", ""); code != 404 {
		t.Fatalf("cancel without a live campaign: status %d, want 404", code)
	}
	cancelled := fmt.Sprintf(`{"campaign":%d}`, int64(campaignID))
	if code, _ := h.do("POST", base+"/cancel", cancelled); code != 409 {
		t.Fatalf("double cancel: status %d, want 409", code)
	}

	code, body = h.do("GET", base+"/events?campaign="+strconv.FormatInt(int64(campaignID), 10), "")
	events, _ := body["events"].([]any)
	if code != 200 || len(events) == 0 {
		t.Fatalf("events: %d %v", code, body)
	}
	kinds := map[string]bool{}
	for _, e := range events {
		if row, ok := e.(map[string]any); ok {
			kinds[row["kind"].(string)] = true
		}
	}
	for _, want := range []string{strategy.EventCampaignStarted, strategy.EventCampaignCancelled} {
		if !kinds[want] {
			t.Fatalf("event %s missing: %v", want, kinds)
		}
	}
	code, body = h.do("GET", base+"/history", "")
	if rows, _ := body["campaigns"].([]any); code != 200 || len(rows) == 0 {
		t.Fatalf("history: %d %v", code, body)
	}

	// Campaign ids are global; a different task must not be able to address one.
	other := h.newTask(db.TaskCreateOptions{})
	pauseOther := fmt.Sprintf(`{"campaign":%d}`, int64(campaignID))
	if code, _ := h.do("POST", "/api/tasks/"+other.ID+"/execution/pause", pauseOther); code != 404 {
		t.Fatalf("cross-task campaign access: status %d, want 404", code)
	}
}

// The agent surface can observe and control campaigns and start one in either
// mode; supervised waits for approvals while autonomous dispatches on its own.
func TestExecutionAgentSupervisedSurface(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, jwtDecodeSelection())
	tid := taskIDInt(task)
	ctx := context.Background()

	v, err := h.s.AdvancedExecutionStatus(ctx, tid)
	if err != nil {
		t.Fatalf("agent status: %v", err)
	}
	if payload, _ := v.(map[string]any); payload["active"] != false {
		t.Fatalf("status before start: %v", payload)
	}
	if _, err := h.s.AdvancedExecutionStart(ctx, tid, strategy.ModeSupervised, nil); err != nil {
		t.Fatalf("agent supervised start: %v", err)
	}
	c, err := h.pg.GetActiveExecutionCampaign(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != db.ExecutionModeSupervised || c.AuthorizedBy != "agent" {
		t.Fatalf("agent campaign: mode=%s actor=%s", c.Mode, c.AuthorizedBy)
	}
	if _, err := h.s.AdvancedExecutionControl(ctx, tid, "pause", "agent test"); err != nil {
		t.Fatalf("agent pause: %v", err)
	}
	h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignPaused })
	if _, err := h.s.AdvancedExecutionControl(ctx, tid, "resume", ""); err != nil {
		t.Fatalf("agent resume: %v", err)
	}
	if _, err := h.s.AdvancedExecutionControl(ctx, tid, "cancel", "agent cancel"); err != nil {
		t.Fatalf("agent cancel: %v", err)
	}
	final := h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignCancelled })
	if final.StopReason != "agent cancel" {
		t.Fatalf("agent cancel reason: %q", final.StopReason)
	}
	if _, err := h.s.AdvancedExecutionControl(ctx, tid, "launch", ""); err == nil {
		t.Fatal("unknown control action accepted")
	}
}

// With no mode supplied the agent starts an autonomous campaign: the loop picks
// the planned operation and never waits for an approval step.
func TestExecutionAgentAutonomousStartByDefault(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	h.fixtureStrategy(task, testsslScanSelection())
	tid := taskIDInt(task)
	ctx := context.Background()

	v, err := h.s.AdvancedExecutionStart(ctx, tid, "", nil)
	if err != nil {
		t.Fatalf("agent autonomous start: %v", err)
	}
	if note, _ := v.(map[string]any)["note"].(string); !strings.Contains(note, "without an approval step") {
		t.Fatalf("autonomous note: %v", v)
	}
	c, err := h.pg.GetActiveExecutionCampaign(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != db.ExecutionModeAutonomous || c.AuthorizedBy != "agent" {
		t.Fatalf("agent campaign: mode=%s actor=%s", c.Mode, c.AuthorizedBy)
	}
	final := h.waitCampaign(c.ID, 20*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State) || c.State == db.CampaignPaused
	})
	if len(final.PendingDecision) != 0 {
		t.Fatalf("autonomous campaign waited for approval: %s", final.PendingDecision)
	}
	selected := false
	for _, ev := range h.events(c.ID) {
		switch ev.Kind {
		case strategy.EventApprovalRequested:
			t.Fatalf("autonomous campaign asked for approval: %+v", ev)
		case strategy.EventOperationSelected, strategy.EventOperationDispatched:
			selected = true
		}
	}
	if !selected {
		t.Fatalf("the loop never selected the planned operation (state=%s reason=%q)", final.State, final.StopReason)
	}
}
