package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func executionTestTask(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	created, err := d.CreateTaskWithOptions("execution campaign", "autonomous execution persistence", TaskCreateOptions{})
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	// Deleting the task cascades campaigns, events, checkpoints and runs, so a
	// failed assertion never leaves live rows behind.
	id := created.ID
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(id))
		d.Close()
	})
	return d, id
}

func testLimits() ExecutionLimits {
	return ExecutionLimits{
		MaxOperations: 10, MaxOperationsPerVersion: 5, MaxParallel: 1,
		MaxDepth: 8, MaxDurationMinutes: 60, MaxRetries: 1,
		MaxConsecutiveFailures: 2, MaxRepeatedOperations: 0, MaxBudget: 10,
	}
}

func newCampaign(t *testing.T, d *DB, taskID int64, mode string) *ExecutionCampaign {
	t.Helper()
	c, err := d.CreateExecutionCampaign(context.Background(), ExecutionCampaignCreate{
		TaskID: taskID, Mode: mode, Limits: testLimits(),
		AuthorizedBy: "operator", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create campaign: %v", err)
	}
	return c
}

func TestExecutionCampaignLifecycleAndUniqueActive(t *testing.T) {
	d, taskID := executionTestTask(t)
	ctx := context.Background()

	c := newCampaign(t, d, taskID, ExecutionModeAutonomous)
	if c.State != CampaignCreated || c.Mode != ExecutionModeAutonomous {
		t.Fatalf("new campaign state=%q mode=%q", c.State, c.Mode)
	}
	if c.Limits.MaxOperations != 10 || c.Limits.MaxDepth != 8 {
		t.Fatalf("limits not round-tripped: %+v", c.Limits)
	}
	if c.AuthorizedBy != "operator" || c.AuthorizedAt == nil {
		t.Fatalf("authorization not recorded: %+v", c)
	}

	if _, err := d.CreateExecutionCampaign(ctx, ExecutionCampaignCreate{
		TaskID: taskID, Mode: ExecutionModeSupervised, Limits: testLimits(),
	}); !errors.Is(err, ErrExecutionCampaignActive) {
		t.Fatalf("second live campaign err=%v, want ErrExecutionCampaignActive", err)
	}

	active, err := d.GetActiveExecutionCampaign(ctx, taskID)
	if err != nil || active.ID != c.ID {
		t.Fatalf("active campaign=%+v err=%v", active, err)
	}

	if !mustTransition(t, d, c.ID, []string{CampaignCreated}, CampaignRunning) {
		t.Fatal("created->running was rejected")
	}
	got, err := d.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != CampaignRunning || got.StartedAt == nil || got.EndedAt != nil {
		t.Fatalf("running campaign=%+v", got)
	}

	if mustTransition(t, d, c.ID, []string{CampaignRunning}, CampaignCompleted) != true {
		t.Fatal("running->completed was rejected")
	}
	done, err := d.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.State != CampaignCompleted || done.EndedAt == nil {
		t.Fatalf("terminal campaign=%+v", done)
	}

	// The active index frees up once the campaign is terminal.
	second := newCampaign(t, d, taskID, ExecutionModeSupervised)
	if second.ID <= c.ID {
		t.Fatalf("second campaign id=%d", second.ID)
	}

	if _, err := d.GetExecutionCampaign(ctx, -1); !errors.Is(err, ErrExecutionCampaignNotFound) {
		t.Fatalf("missing campaign err=%v", err)
	}
}

func mustTransition(t *testing.T, d *DB, id int64, from []string, to string) bool {
	t.Helper()
	ok, err := d.TransitionExecutionCampaign(context.Background(), id, from, to, "", "", "")
	if err != nil {
		t.Fatalf("transition %v->%s: %v", from, to, err)
	}
	return ok
}

func TestExecutionCampaignCASAndStopFields(t *testing.T) {
	d, taskID := executionTestTask(t)
	ctx := context.Background()
	c := newCampaign(t, d, taskID, ExecutionModeAutonomous)

	// A transition whose from-set does not contain the actual state is a no-op.
	if ok, err := d.TransitionExecutionCampaign(ctx, c.ID, []string{CampaignPaused}, CampaignRunning, "", "", ""); err != nil || ok {
		t.Fatalf("mismatched CAS ok=%v err=%v", ok, err)
	}
	// An empty from-set means "any live state".
	if !mustTransition(t, d, c.ID, nil, CampaignRunning) {
		t.Fatal("unconditional transition rejected")
	}
	// Terminal stop metadata is stored only when provided.
	if ok, err := d.TransitionExecutionCampaign(ctx, c.ID, []string{CampaignRunning}, CampaignBudgetExhausted,
		"operation budget exhausted", "max_operations", "budget reached"); err != nil || !ok {
		t.Fatalf("budget transition ok=%v err=%v", ok, err)
	}
	got, err := d.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != CampaignBudgetExhausted || got.StopReason != "operation budget exhausted" ||
		got.StopLimit != "max_operations" || got.LastError != "budget reached" || got.EndedAt == nil {
		t.Fatalf("stop fields=%+v", got)
	}

	if _, err := d.TransitionExecutionCampaign(ctx, c.ID, nil, "bogus", "", "", ""); err == nil {
		t.Fatal("invalid target state was accepted")
	}
	if _, err := d.TransitionExecutionCampaign(ctx, c.ID, []string{"bogus"}, CampaignPaused, "", "", ""); err == nil {
		t.Fatal("invalid from state was accepted")
	}
}

func TestExecutionCampaignStateHelpers(t *testing.T) {
	for _, s := range []string{CampaignCreated, CampaignReady, CampaignRunning, CampaignWaitingApproval,
		CampaignPaused, CampaignStopping, CampaignCompleted, CampaignCancelled, CampaignFailed, CampaignBudgetExhausted} {
		if !ValidCampaignState(s) {
			t.Errorf("%q must be valid", s)
		}
	}
	if ValidCampaignState("executing") {
		t.Error("unknown state accepted")
	}
	if !CampaignTerminal(CampaignFailed) || CampaignTerminal(CampaignPaused) {
		t.Error("terminal classification is wrong")
	}
	if !ValidExecutionMode(ExecutionModeAutonomous) || !ValidExecutionMode(ExecutionModeSupervised) ||
		ValidExecutionMode("yolo") {
		t.Error("mode validation is wrong")
	}
	if _, err := (&DB{}).CreateExecutionCampaign(context.Background(), ExecutionCampaignCreate{Mode: "yolo"}); err == nil {
		t.Error("a campaign without a task or with a bad mode was accepted")
	}
}

func TestExecutionDecisionRunAndUsageRoundTrip(t *testing.T) {
	d, taskID := executionTestTask(t)
	ctx := context.Background()
	c := newCampaign(t, d, taskID, ExecutionModeSupervised)

	last := map[string]any{"action": "execute", "tool_id": "seclists"}
	pending := map[string]any{"action": "execute", "tool_id": "seclists", "operation": "list"}
	if err := d.SetCampaignDecision(ctx, c.ID, 3, last, pending); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.StrategyVersion != 3 || len(got.PendingDecision) == 0 {
		t.Fatalf("decision not stored: version=%d pending=%s", got.StrategyVersion, got.PendingDecision)
	}
	var decoded map[string]any
	if err := json.Unmarshal(got.PendingDecision, &decoded); err != nil || decoded["operation"] != "list" {
		t.Fatalf("pending decision=%s err=%v", got.PendingDecision, err)
	}
	if err := d.SetCampaignDecision(ctx, c.ID, 3, last, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetExecutionCampaign(ctx, c.ID)
	if len(got.PendingDecision) != 0 {
		t.Fatalf("pending decision was not cleared: %s", got.PendingDecision)
	}

	usage := ExecutionUsage{Operations: 2, Completed: 1, Failed: 1, PerVersion: map[string]int{"3": 2},
		Attempts: map[string]int{"seclists/list": 2}, ConsecutiveFailures: 1}
	if err := d.SetCampaignUsage(ctx, c.ID, usage); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetExecutionCampaign(ctx, c.ID)
	if got.Usage.Operations != 2 || got.Usage.PerVersion["3"] != 2 || got.Usage.Attempts["seclists/list"] != 2 {
		t.Fatalf("usage=%+v", got.Usage)
	}

	// Campaign-source runs satisfy the widened provenance check and the run FK
	// clears (rather than deleting the campaign) when the run is removed.
	run, createdNow, err := d.CreateToolRun(ctx, ToolRunCreate{
		ToolID: "seclists", Operation: "list", TaskID: taskID, Source: "campaign", RequestedBy: "campaign",
	})
	if err != nil || !createdNow {
		t.Fatalf("campaign run createNow=%v err=%v", createdNow, err)
	}
	if err := d.SetCampaignCurrentRun(ctx, c.ID, &run.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetExecutionCampaign(ctx, c.ID)
	if got.CurrentRunID == nil || *got.CurrentRunID != run.ID {
		t.Fatalf("current run=%v", got.CurrentRunID)
	}
	if _, err := d.Exec(`DELETE FROM tool_runs WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetExecutionCampaign(ctx, c.ID)
	if got.CurrentRunID != nil {
		t.Fatalf("current run was not nulled on delete: %v", *got.CurrentRunID)
	}
}

func TestExecutionEventsAndCheckpointsAppendOnly(t *testing.T) {
	d, taskID := executionTestTask(t)
	ctx := context.Background()
	c := newCampaign(t, d, taskID, ExecutionModeAutonomous)

	firstID, err := d.RecordExecutionEvent(ctx, ExecutionEvent{
		CampaignID: c.ID, TaskID: taskID, Kind: "campaign_started", Outcome: "ok",
		StrategyVersion: 1, Reason: "operator approved",
		Detail: json.RawMessage(`{"mode":"autonomous"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := d.RecordExecutionEvent(ctx, ExecutionEvent{
		CampaignID: c.ID, TaskID: taskID, Kind: "admission_rejected", ToolID: "hydra",
		Operation: "attack", Outcome: "rejected", Reason: "requires authorization", StrategyVersion: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if secondID <= firstID {
		t.Fatalf("event ids are not increasing: %d then %d", firstID, secondID)
	}

	events, err := d.ListExecutionEvents(ctx, c.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].ID != secondID || events[0].ToolID != "hydra" {
		t.Fatalf("events newest-first=%+v", events)
	}
	if len(events[1].Detail) == 0 {
		t.Fatalf("detail lost: %+v", events[1])
	}
	byTask, err := d.ListExecutionEvents(ctx, 0, taskID, 10)
	if err != nil || len(byTask) != 2 {
		t.Fatalf("task filter len=%d err=%v", len(byTask), err)
	}

	cp := ExecutionCheckpoint{CampaignID: c.ID, TaskID: taskID, State: CampaignRunning,
		StrategyVersion: 2, Usage: ExecutionUsage{Operations: 1, Completed: 1},
		LastDecision: json.RawMessage(`{"action":"continue"}`), LastEventID: secondID, Note: "cycle 1"}
	if err := d.SaveExecutionCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	cp.LastEventID = secondID + 100
	cp.Note = "cycle 2"
	if err := d.SaveExecutionCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	latest, err := d.LatestExecutionCheckpoint(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.Note != "cycle 2" || latest.LastEventID != secondID+100 || latest.Usage.Completed != 1 {
		t.Fatalf("latest checkpoint=%+v", latest)
	}
	missing, err := d.LatestExecutionCheckpoint(ctx, c.ID+999999)
	if err != nil || missing != nil {
		t.Fatalf("missing checkpoint=%+v err=%v", missing, err)
	}

	// Events and checkpoints cascade away with the campaign.
	if _, err := d.Exec(`DELETE FROM execution_campaigns WHERE id=$1`, c.ID); err != nil {
		t.Fatal(err)
	}
	after, err := d.ListExecutionEvents(ctx, c.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("events survived campaign delete: %d", len(after))
	}
	if latest, err := d.LatestExecutionCheckpoint(ctx, c.ID); err != nil || latest != nil {
		t.Fatalf("checkpoint survived campaign delete: %+v err=%v", latest, err)
	}
}

func TestExecutionRecoveryNeverRedispatch(t *testing.T) {
	d, taskID := executionTestTask(t)
	ctx := context.Background()

	running := newCampaign(t, d, taskID, ExecutionModeAutonomous)
	if !mustTransition(t, d, running.ID, []string{CampaignCreated}, CampaignRunning) {
		t.Fatal("could not start campaign")
	}
	if ok, err := d.TransitionExecutionCampaign(ctx, running.ID, []string{CampaignRunning}, CampaignStopping, "", "", ""); err != nil || !ok {
		t.Fatalf("running->stopping ok=%v err=%v", ok, err)
	}

	// A second task carries the created-but-never-started campaign.
	other, err := d.CreateTaskWithOptions("recovery created", "created campaign", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(other.ID)) })
	created := newCampaign(t, d, other.ID, ExecutionModeSupervised)

	pausedTask, err := d.CreateTaskWithOptions("recovery paused", "already paused", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(pausedTask.ID)) })
	paused := newCampaign(t, d, pausedTask.ID, ExecutionModeSupervised)
	if ok, err := d.TransitionExecutionCampaign(ctx, paused.ID, []string{CampaignCreated}, CampaignPaused, "", "", ""); err != nil || !ok {
		t.Fatalf("created->paused ok=%v err=%v", ok, err)
	}

	recovered, err := d.RecoverExecutionCampaigns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]RecoveredCampaign{}
	for _, r := range recovered {
		seen[r.Campaign.ID] = r
	}
	if r, ok := seen[running.ID]; !ok || r.PreviousState != CampaignStopping || r.Campaign.State != CampaignPaused {
		t.Fatalf("running recovery=%+v present=%v", r, ok)
	}
	if r, ok := seen[created.ID]; !ok || r.PreviousState != CampaignCreated || r.Campaign.State != CampaignFailed {
		t.Fatalf("created recovery=%+v present=%v", r, ok)
	}
	if _, ok := seen[paused.ID]; ok {
		t.Fatal("an already-paused campaign was reported as recovered")
	}

	got, err := d.GetExecutionCampaign(ctx, running.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != CampaignPaused || got.StopReason == "" || got.EndedAt != nil {
		t.Fatalf("recovered running campaign=%+v", got)
	}
	failed, err := d.GetExecutionCampaign(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.State != CampaignFailed || failed.EndedAt == nil || failed.StopReason == "" {
		t.Fatalf("recovered created campaign=%+v", failed)
	}
	if pausedAfter, _ := d.GetExecutionCampaign(ctx, paused.ID); pausedAfter.State != CampaignPaused {
		t.Fatalf("paused campaign changed: %+v", pausedAfter)
	}

	// Recovery is idempotent: a second sweep finds nothing because the states are
	// now paused/failed, and it never creates tool runs.
	again, err := d.RecoverExecutionCampaigns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second recovery reported %d campaigns", len(again))
	}
	var runs int
	if err := d.QueryRow(`SELECT count(*) FROM tool_runs WHERE task_id IN ($1,$2,$3)`,
		taskID, other.ID, pausedTask.ID).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if runs != 0 {
		t.Fatalf("recovery created %d tool runs; it must never dispatch", runs)
	}
}
