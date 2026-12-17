package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
)

// Milestone C deep-audit regression tests: shared run lifecycle, genuine
// in-process campaign operations, state/event atomicity, recovery of every live
// state, agent control boundaries and stale-approval handling.

func seclistsListSelection() advtool.Selection {
	return advtool.Selection{
		ToolID: "seclists", Operation: "list", ToolName: "SecLists",
		Score: 40, Status: advtool.StatusSelected, Reasons: []string{"fixture: wordlist inventory"},
	}
}

// seclistsFixture builds a real SecLists-shaped directory and points the tool
// module at it. The listing operation is genuinely in-process: it walks this
// directory, so the test needs no external binary or network.
func seclistsFixture(t *testing.T, h *executionHarness) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"Discovery", "Passwords", "Usernames"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		filepath.Join("Discovery", "common.txt"): "admin\nlogin\n",
		filepath.Join("Passwords", "top.txt"):    "123456\npassword\n",
		filepath.Join("Usernames", "names.txt"):  "alice\nbob\n",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if _, err := h.pg.SetToolModule(ctx, "seclists", true, map[string]string{"root_dir": root}, "test"); err != nil {
		t.Skipf("tool module configuration is unavailable: %v", err)
	}
	t.Cleanup(func() {
		_, _ = h.pg.SetToolModule(context.Background(), "seclists", true, map[string]string{}, "test")
	})
	return root
}

func waitRunStatus(t *testing.T, h *executionHarness, taskID int64, toolID string, want int, timeout time.Duration) []*db.ToolRun {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		runs, err := h.pg.ListToolRuns(context.Background(), taskID, toolID, 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(runs) >= want {
			settled := true
			for _, r := range runs {
				if r.Status == db.ToolRunQueued || r.Status == db.ToolRunRunning {
					settled = false
				}
			}
			if settled {
				return runs
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s runs did not settle (want %d)", toolID, want)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// seclists/list must be dispatchable by an autonomous campaign through the real
// admission and runner path, producing a tool-run record, events and a
// checkpoint. The same operation is then run from the dashboard, proving the
// shared lifecycle helper serves both callers.
func TestExecutionSeclistsListCampaignAndOrdinaryPaths(t *testing.T) {
	h := newExecutionHarness(t)
	seclistsFixture(t, h)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)

	// Autonomous campaign with no operator input: the deterministic input for a
	// local listing needs none.
	h.fixtureStrategy(task, seclistsListSelection())
	c, err := h.s.startExecutionCampaign(context.Background(), task, execStartRequest{
		Mode:      db.ExecutionModeAutonomous,
		Authorize: true,
		Limits:    strategy.DefaultExecutionLimits(),
		Reason:    "seclists list integration",
		Actor:     "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State) || c.State == db.CampaignPaused ||
			c.State == db.CampaignWaitingApproval
	})
	if final.Usage.Completed < 1 {
		t.Fatalf("seclists listing was not dispatched: state=%s usage=%+v stop=%q", final.State, final.Usage, final.StopReason)
	}

	runs, err := h.pg.ListToolRuns(context.Background(), taskIDInt(task), "seclists", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("want exactly one seclists run, got %d", len(runs))
	}
	run := runs[0]
	if run.Status != db.ToolRunCompleted || run.Source != "campaign" {
		t.Fatalf("campaign run: status=%s source=%s error=%q", run.Status, run.Source, run.Error)
	}
	if !strings.Contains(string(run.Summary), "Discovery") {
		t.Fatalf("listing summary does not describe the fixture directories: %s", run.Summary)
	}

	ev := h.events(c.ID)
	for _, kind := range []string{strategy.EventOperationCompleted, strategy.EventEvidenceUpdated} {
		if len(eventsOfKind(ev, kind)) == 0 {
			t.Fatalf("event %s missing from the campaign timeline", kind)
		}
	}
	var checkpoint *db.ExecutionCheckpoint
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		checkpoint, err = h.pg.LatestExecutionCheckpoint(context.Background(), c.ID)
		if err == nil && checkpoint != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if checkpoint == nil {
		t.Fatal("campaign checkpoint was not written after a completed operation")
	}

	// Ordinary dashboard path, same operation and task. The previous run already
	// completed, so deduplication does not apply; the run must be recorded with
	// the dashboard source through the same admission path.
	code, body := h.do("POST", "/api/tasks/"+task.ID+"/advanced-tools/seclists/run", `{"operation":"list"}`)
	if code != 202 {
		t.Fatalf("ordinary seclists run: status %d body %v", code, body)
	}
	all := waitRunStatus(t, h, taskIDInt(task), "seclists", 2, 30*time.Second)
	var campaignRun, dashboardRun *db.ToolRun
	for _, r := range all {
		switch r.Source {
		case "campaign":
			campaignRun = r
		case "dashboard":
			dashboardRun = r
		}
	}
	if campaignRun == nil || dashboardRun == nil {
		t.Fatalf("want one campaign and one dashboard run, got %d rows", len(all))
	}
	for _, r := range []*db.ToolRun{campaignRun, dashboardRun} {
		if r.Status != db.ToolRunCompleted || len(r.Summary) == 0 {
			t.Fatalf("%s seclists run: status=%s summary=%s error=%q", r.Source, r.Status, r.Summary, r.Error)
		}
	}
}

// usage.completed and its operation_completed event commit in one transaction, so
// the counters and the audit timeline can never disagree once the campaign has
// settled.
func TestExecutionUsageMatchesCompletionEvents(t *testing.T) {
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
		Inputs:    map[string]json.RawMessage{"jwt_tool/decode": input},
		Actor:     "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	final := h.waitCampaign(c.ID, 60*time.Second, func(c *db.ExecutionCampaign) bool {
		return db.CampaignTerminal(c.State) || c.State == db.CampaignPaused ||
			c.State == db.CampaignWaitingApproval
	})

	ev := h.events(c.ID)
	completed := len(eventsOfKind(ev, strategy.EventOperationCompleted))
	failed := len(eventsOfKind(ev, strategy.EventOperationFailed))
	if final.Usage.Completed != completed || final.Usage.Failed != failed {
		t.Fatalf("usage and events disagree: usage completed=%d failed=%d, events completed=%d failed=%d (state=%s)",
			final.Usage.Completed, final.Usage.Failed, completed, failed, final.State)
	}
	if final.Usage.Completed < 1 {
		t.Fatalf("no operation completed: state=%s usage=%+v stop=%q", final.State, final.Usage, final.StopReason)
	}

	// A terminal state always carries its terminal event because both commit in
	// one transaction.
	if db.CampaignTerminal(final.State) {
		want := map[string]string{
			db.CampaignCompleted:       strategy.EventCampaignCompleted,
			db.CampaignCancelled:       strategy.EventCampaignCancelled,
			db.CampaignFailed:          strategy.EventCampaignFailed,
			db.CampaignBudgetExhausted: strategy.EventBudgetExhausted,
		}[final.State]
		if want != "" && len(eventsOfKind(ev, want)) == 0 {
			t.Fatalf("terminal state %s has no %s event", final.State, want)
		}
	}
}

// The agent may resume a paused autonomous campaign while autonomy is enabled;
// the operator's permanent stop is cancel, which the agent cannot undo.
func TestExecutionAgentResumesPausedAutonomousCampaign(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	ctx := context.Background()

	c, err := h.pg.CreateExecutionCampaign(ctx, db.ExecutionCampaignCreate{
		TaskID: taskIDInt(task), Mode: db.ExecutionModeAutonomous,
		Limits: execDBLimits(strategy.DefaultExecutionLimits()), AuthorizedBy: "operator", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignCreated},
		db.CampaignPaused, "operator paused", "", ""); err != nil || !ok {
		t.Fatalf("pause fixture: ok=%v err=%v", ok, err)
	}

	if _, err := h.s.AdvancedExecutionControl(ctx, taskIDInt(task), "resume", ""); err != nil {
		t.Fatalf("agent resume of an autonomous campaign: %v", err)
	}
	still, err := h.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if still.State == db.CampaignPaused {
		t.Fatalf("campaign stayed paused after an agent resume")
	}
}

// A stored approval whose compare-and-set loses a race must be discarded, not
// left for the next loop cycle to consume.
func TestExecutionApprovalDiscardedWhenTransitionLosesRace(t *testing.T) {
	h := newExecutionHarness(t)
	stubJWTLauncher(t)
	task := h.newTask(db.TaskCreateOptions{})
	h.newTargetAsset(task)
	ctx := context.Background()

	h.fixtureStrategy(task, jwtDecodeSelection())
	c, err := h.s.startExecutionCampaign(ctx, task, execStartRequest{
		Mode: db.ExecutionModeSupervised, Authorize: true, Limits: strategy.DefaultExecutionLimits(), Actor: "operator",
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	pending := h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	stale := *pending

	if err := h.s.pauseExecutionCampaign(ctx, pending, "operator pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	h.waitCampaign(c.ID, 10*time.Second, func(c *db.ExecutionCampaign) bool { return c.State == db.CampaignPaused })

	input, _ := json.Marshal(map[string]string{"token": sampleJWT()})
	if err := h.s.approveExecution(ctx, &stale, "jwt_tool", "decode", true, input, "", "operator"); err == nil {
		t.Fatal("approval whose transition lost the race was accepted")
	}
	rt := h.s.exec()
	rt.mu.Lock()
	_, stored := rt.approve[c.ID]
	rt.mu.Unlock()
	if stored {
		t.Fatal("a stale in-memory approval survived the failed transition")
	}

	paused, err := h.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.resumeExecutionCampaign(ctx, paused, "operator"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// The loop must ask for approval again rather than dispatching the stale one.
	h.waitCampaign(c.ID, 30*time.Second, func(c *db.ExecutionCampaign) bool {
		return c.State == db.CampaignWaitingApproval
	})
	runs, err := h.pg.ListToolRuns(ctx, taskIDInt(task), "jwt_tool", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 0 {
		t.Fatalf("a discarded approval still dispatched %d run(s)", len(runs))
	}
}

// Recovery must park a campaign left in ready as well; otherwise a restart in the
// short start/resume window strands it with no loop and no way to resume.
func TestExecutionRecoveryParksReadyCampaign(t *testing.T) {
	h := newExecutionHarness(t)
	task := h.newTask(db.TaskCreateOptions{})
	ctx := context.Background()

	c, err := h.pg.CreateExecutionCampaign(ctx, db.ExecutionCampaignCreate{
		TaskID: taskIDInt(task), Mode: db.ExecutionModeAutonomous,
		Limits: execDBLimits(strategy.DefaultExecutionLimits()), AuthorizedBy: "operator", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignCreated},
		db.CampaignReady, "", "", ""); err != nil || !ok {
		t.Fatalf("ready fixture: ok=%v err=%v", ok, err)
	}

	h.s.recoverExecutionCampaigns(ctx)
	recovered, err := h.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.State != db.CampaignPaused {
		t.Fatalf("ready campaign recovered to %s, want paused", recovered.State)
	}
	events := h.events(c.ID)
	rows := eventsOfKind(events, strategy.EventCampaignRecovered)
	if len(rows) != 1 {
		t.Fatalf("want one recovery event, got %d", len(rows))
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil || detail["previous_state"] != db.CampaignReady {
		t.Fatalf("recovery event does not name the previous state: %s", rows[0].Detail)
	}
	rt := h.s.exec()
	rt.mu.Lock()
	_, live := rt.loops[c.ID]
	rt.mu.Unlock()
	if live {
		t.Fatal("recovery launched a campaign loop")
	}
}
