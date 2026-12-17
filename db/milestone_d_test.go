package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Milestone D persistence tests. Each one needs PostgreSQL and skips when the
// test database is unavailable, like the other db-package tests. Fixtures use a
// unique suffix per run so a shared test database stays clean.

func milestoneTask(t *testing.T, d *DB, label string) *Task {
	t.Helper()
	task, err := d.CreateTask(fmt.Sprintf("milestone-d-%s-%d", label, time.Now().UnixNano()), "milestone d fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return task
}

func TestIntelSnapshotsAreIdempotentAndOrdered(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "intel")
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intel_snapshots WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	ctx := context.Background()
	first, created, err := d.SaveIntelSnapshot(ctx, task.ID, "digest-1", map[string]any{"target": "a.example"}, map[string]int{"confirmed": 1})
	if err != nil {
		t.Fatal(err)
	}
	if !created || first.Digest != "digest-1" {
		t.Fatalf("first snapshot created=%v digest=%s", created, first.Digest)
	}
	again, created, err := d.SaveIntelSnapshot(ctx, task.ID, "digest-1", map[string]any{"target": "a.example"}, map[string]int{"confirmed": 1})
	if err != nil {
		t.Fatal(err)
	}
	if created || again.ID != first.ID {
		t.Fatalf("re-saving the same digest must be idempotent: created=%v id=%d want %d", created, again.ID, first.ID)
	}
	if _, created, err := d.SaveIntelSnapshot(ctx, task.ID, "digest-2", map[string]any{"target": "b.example"}, map[string]int{"weak_inference": 1}); err != nil || !created {
		t.Fatalf("second digest created=%v err=%v", created, err)
	}
	latest, err := d.LatestIntelSnapshot(ctx, task.ID)
	if err != nil || latest == nil || latest.Digest != "digest-2" {
		t.Fatalf("latest = %+v err=%v", latest, err)
	}
	prev, err := d.PreviousIntelSnapshot(ctx, task.ID)
	if err != nil || prev == nil || prev.Digest != "digest-1" {
		t.Fatalf("previous = %+v err=%v", prev, err)
	}
	if got, err := d.ListIntelSnapshots(ctx, task.ID, 10); err != nil || len(got) != 2 {
		t.Fatalf("list = %d err=%v", len(got), err)
	}
}

func TestAttackPathUpsertKeepsIdentityAndFirstSeen(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "paths")
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM attack_path_events WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM attack_paths WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	ctx := context.Background()

	path := AttackPath{TaskID: task.ID, Signature: "entry->target", State: "hypothesized",
		Confidence: 0.4, Risk: 12.5, Entry: "entry", Target: "target", Hops: 2,
		Findings: []int64{1, 2}, MissingEvidence: json.RawMessage(`["reproduction"]`)}
	if _, _, _, err := d.UpsertAttackPath(ctx, AttackPath{TaskID: task.ID, Signature: "x", State: "compromised"}); err == nil {
		t.Fatal("an unknown state must be refused")
	}
	stored, prev, created, err := d.UpsertAttackPath(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if !created || prev != "" {
		t.Fatalf("first upsert created=%v prev=%q", created, prev)
	}
	if len(stored.Findings) != 2 || stored.Findings[1] != 2 {
		t.Fatalf("findings = %v", stored.Findings)
	}
	if err := d.RecordAttackPathEvent(ctx, AttackPathEvent{TaskID: task.ID, PathID: &stored.ID,
		Signature: stored.Signature, Kind: "observed", State: "hypothesized", Reason: "derived"}); err != nil {
		t.Fatal(err)
	}

	path.State = "validated"
	path.Risk = 31
	updated, prev, created, err := d.UpsertAttackPath(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if created || prev != "hypothesized" {
		t.Fatalf("second upsert created=%v prev=%q", created, prev)
	}
	if updated.State != "validated" || updated.Risk != 31 {
		t.Fatalf("updated row = %+v", updated)
	}
	if !updated.FirstSeen.Equal(stored.FirstSeen) {
		t.Fatalf("first_seen moved: %v -> %v", stored.FirstSeen, updated.FirstSeen)
	}
	if updated.LastSeen.Before(stored.LastSeen) {
		t.Fatalf("last_seen went backwards: %v -> %v", stored.LastSeen, updated.LastSeen)
	}
	if err := d.RecordAttackPathEvent(ctx, AttackPathEvent{TaskID: task.ID, PathID: &updated.ID,
		Signature: updated.Signature, Kind: "state_change", PreviousState: "hypothesized",
		State: "validated", Reason: "every weakness edge verified"}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListAttackPathEvents(ctx, task.ID, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("events = %d err=%v", len(events), err)
	}
	if _, err := d.ListAttackPaths(ctx, task.ID, 10); err != nil {
		t.Fatal(err)
	}
	ids, err := d.PathIDsBySignature(ctx, task.ID)
	if err != nil || ids["entry->target"] != updated.ID {
		t.Fatalf("signature ids = %v err=%v", ids, err)
	}
}

func TestRejectAbsentAttackPathsRetainsHistoryAndReactivates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "reconcile")
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM attack_path_events WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM attack_paths WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	ctx := context.Background()

	if _, _, _, err := d.UpsertAttackPath(ctx, AttackPath{TaskID: task.ID, Signature: "keep",
		State: "validated", Risk: 20, Entry: "a", Target: "b", Hops: 1}); err != nil {
		t.Fatal(err)
	}
	gone, _, _, err := d.UpsertAttackPath(ctx, AttackPath{TaskID: task.ID, Signature: "gone",
		State: "validated", Risk: 31, Entry: "c", Target: "d", Hops: 1})
	if err != nil {
		t.Fatal(err)
	}

	rejected, err := d.RejectAbsentAttackPaths(ctx, task.ID, []string{"keep"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected) != 1 || rejected[0].Signature != "gone" || rejected[0].PreviousState != "validated" {
		t.Fatalf("rejected = %+v, want the absent validated route", rejected)
	}
	rows, err := d.ListAttackPaths(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	bySig := map[string]*AttackPath{}
	for _, p := range rows {
		bySig[p.Signature] = p
	}
	if bySig["keep"].State != "validated" {
		t.Fatalf("kept route changed: %+v", bySig["keep"])
	}
	if bySig["gone"].State != "rejected" {
		t.Fatalf("absent route state = %q, want rejected", bySig["gone"].State)
	}
	// History is preserved: the evidence and first/last observation survive.
	if bySig["gone"].ID != gone.ID || bySig["gone"].Risk != 31 ||
		!bySig["gone"].FirstSeen.Equal(gone.FirstSeen) || !bySig["gone"].LastSeen.Equal(gone.LastSeen) {
		t.Fatalf("rejection rewrote history: %+v", bySig["gone"])
	}
	// A repeated pass over the same derivation does not churn.
	again, err := d.RejectAbsentAttackPaths(ctx, task.ID, []string{"keep"})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second pass rejected already-rejected rows: %+v", again)
	}
	// Re-deriving the route reactivates the stored row and reports the transition.
	reactivated, prev, created, err := d.UpsertAttackPath(ctx, AttackPath{TaskID: task.ID,
		Signature: "gone", State: "hypothesized", Risk: 4, Entry: "c", Target: "d", Hops: 1})
	if err != nil {
		t.Fatal(err)
	}
	if created || prev != "rejected" || reactivated.State != "hypothesized" || reactivated.ID != gone.ID {
		t.Fatalf("reactivation = created:%v prev:%q row:%+v", created, prev, reactivated)
	}
}

func TestRemediationLifecycleIsAppendOnlyAndVerificationResolves(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "remediation")
	findingID, err := d.AddFinding(task.ID, 0, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM remediation_events WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM remediation_verifications WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM remediation_records WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM finding_verifications WHERE finding_id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	ctx := context.Background()

	rec, err := d.EnsureRemediationRecord(ctx, task.ID, findingID, map[string]any{"title": "encode output"}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != "open" || rec.FindingID != findingID {
		t.Fatalf("new record = %+v", rec)
	}
	again, err := d.EnsureRemediationRecord(ctx, task.ID, findingID, map[string]any{"title": "different"}, "other")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != rec.ID || again.State != "open" || again.UpdatedBy != "worker" {
		t.Fatalf("ensure changed an existing record: %+v", again)
	}
	if _, err := d.EnsureRemediationRecord(ctx, task.ID, 999999999, nil, "worker"); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("ensure for a foreign finding = %v, want ErrFindingNotFound", err)
	}

	if _, err := d.TransitionRemediation(ctx, task.ID, findingID, "approved", "recommended", "", "", "op"); !errors.Is(err, ErrRemediationStateChanged) {
		t.Fatalf("stale transition = %v, want ErrRemediationStateChanged", err)
	}
	for _, step := range []struct{ from, to string }{
		{"open", "recommended"}, {"recommended", "approved"}, {"approved", "in_progress"},
		{"in_progress", "applied"}, {"applied", "verification_pending"},
	} {
		if _, err := d.TransitionRemediation(ctx, task.ID, findingID, step.from, step.to, "operator", "step", "op"); err != nil {
			t.Fatalf("%s -> %s: %v", step.from, step.to, err)
		}
	}
	if _, _, err := d.ApplyRemediationVerification(ctx, task.ID, findingID, "resolved",
		RemediationVerification{Outcome: "guessed", Comparison: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("an unknown comparison outcome must be refused")
	}
	updated, sv, err := d.ApplyRemediationVerification(ctx, task.ID, findingID, "resolved",
		RemediationVerification{Outcome: "fully_fixed", Reason: "the independent check no longer reproduces it",
			Comparison: json.RawMessage(`{"before":{"outcome":"confirmed"},"after":{"outcome":"not_reproduced"}}`), CreatedBy: "verifier"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.State != "resolved" || updated.ResolvedAt == nil {
		t.Fatalf("resolved record = %+v", updated)
	}
	if sv.Outcome != "fully_fixed" || sv.RecordID != rec.ID {
		t.Fatalf("stored verification = %+v", sv)
	}
	if _, _, err := d.ApplyRemediationVerification(ctx, task.ID, findingID, "resolved",
		RemediationVerification{Outcome: "fully_fixed"}); err == nil {
		t.Fatal("a comparison must not apply twice")
	}
	events, err := d.ListRemediationEvents(ctx, rec.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 6 {
		t.Fatalf("events = %d, want 6 (five transitions and the verification)", len(events))
	}
	var kinds int
	for _, e := range events {
		if e.Action == "verification" {
			kinds++
			if e.FromState != "verification_pending" || e.ToState != "resolved" {
				t.Fatalf("verification event = %+v", e)
			}
		}
	}
	if kinds != 1 {
		t.Fatalf("verification events = %d, want 1", kinds)
	}
	if vlist, err := d.ListRemediationVerifications(ctx, rec.ID, 10); err != nil || len(vlist) != 1 {
		t.Fatalf("record verifications = %d err=%v", len(vlist), err)
	}
	if vlist, err := d.ListRemediationVerificationsByTask(ctx, task.ID, 10); err != nil || len(vlist) != 1 {
		t.Fatalf("task verifications = %d err=%v", len(vlist), err)
	}
}

func TestDetectionConnectorAndRunPersistence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "detection")
	name := fmt.Sprintf("test-siem-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM detection_runs WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM detection_connectors WHERE name=$1`, name)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	ctx := context.Background()

	c, err := d.UpsertDetectionConnector(ctx, name, "siem", true, []string{"web_alerts"}, map[string]any{"endpoint": "https://siem.invalid/query"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled || len(c.Capabilities) != 1 || c.Capabilities[0] != "web_alerts" {
		t.Fatalf("connector = %+v", c)
	}
	got, err := d.GetDetectionConnector(ctx, name)
	if err != nil || got == nil || got.ID != c.ID {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	c, err = d.UpsertDetectionConnector(ctx, name, "siem", false, []string{"web_alerts", "network_events"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled || len(c.Capabilities) != 2 {
		t.Fatalf("updated connector = %+v", c)
	}
	if list, err := d.ListDetectionConnectors(ctx); err != nil || len(list) == 0 {
		t.Fatalf("list = %d err=%v", len(list), err)
	}

	latency := int64(4200)
	run, err := d.RecordDetectionRun(ctx, DetectionRun{TaskID: task.ID, ScenarioID: "benign-scan-probe",
		Technique: "T1595.002", ConnectorID: &c.ID, ConnectorName: name, Status: "detected",
		Expected: json.RawMessage(`["web_alert"]`), Observed: json.RawMessage(`["waf/web_alert alert"]`),
		Missing: json.RawMessage(`[]`), Evidence: json.RawMessage(`[]`), LatencyMS: &latency,
		Confidence: 0.9, Reason: "the control alerted", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "detected" || run.ConnectorID == nil || *run.ConnectorID != c.ID {
		t.Fatalf("run = %+v", run)
	}
	runs, err := d.ListDetectionRuns(ctx, task.ID, 10)
	if err != nil || len(runs) != 1 || runs[0].LatencyMS == nil || *runs[0].LatencyMS != 4200 {
		t.Fatalf("runs = %+v err=%v", runs, err)
	}
	if _, err := d.RecordDetectionRun(ctx, DetectionRun{TaskID: task.ID}); err == nil {
		t.Fatal("a run without a scenario must be refused")
	}
}

func TestLatestVerificationRunsKeepMilestoneDMetadata(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task := milestoneTask(t, d, "verification")
	findingID, err := d.AddFinding(task.ID, 0, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_verifications WHERE finding_id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	ctx := context.Background()

	first, err := d.RecordFindingVerification(ctx, FindingVerificationInput{FindingID: findingID, TaskID: task.ID,
		State: VerificationRunConfirmed, VulnClass: "xss", Probe: "reflection", POE: 3,
		Adapter: "http_reflection", Method: "non_invasive", Outcome: "confirmed", Risk: "low", Confidence: 0.8})
	if err != nil {
		t.Fatal(err)
	}
	if first.Outcome != "confirmed" || first.Adapter != "http_reflection" || first.Confidence != 0.8 {
		t.Fatalf("stored metadata = %+v", first)
	}
	second, err := d.RecordFindingVerification(ctx, FindingVerificationInput{FindingID: findingID, TaskID: task.ID,
		State: VerificationRunRejected, VulnClass: "xss", Probe: "reflection", Adapter: "http_reflection",
		Method: "non_invasive", Outcome: "not_reproduced", Risk: "low", Confidence: 0.6})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordFindingVerification(ctx, FindingVerificationInput{FindingID: findingID, TaskID: task.ID,
		State: VerificationRunConfirmed, Outcome: "invented"}); err == nil {
		t.Fatal("an unknown outcome must be refused")
	}
	latest, err := d.LatestVerificationRunsByTask(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 1 || latest[0].ID != second.ID || latest[0].Outcome != "not_reproduced" {
		t.Fatalf("latest per finding = %+v, want run %d", latest, second.ID)
	}
	// The refusal outcomes record that a check did not run; they must be storable
	// and must not touch the finding's verification status.
	var statusBefore string
	if err := d.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, findingID).Scan(&statusBefore); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{"requires_approval", "unsupported", "blocked"} {
		run, err := d.RecordFindingVerification(ctx, FindingVerificationInput{FindingID: findingID, TaskID: task.ID,
			State: VerificationRunNotTested, VulnClass: "xss", Probe: "reflection", Adapter: "http_error_differential",
			Method: "non_invasive", Outcome: o, Risk: "medium", Confidence: 0, Reasoning: "refused in test"})
		if err != nil {
			t.Fatalf("outcome %s must be storable: %v", o, err)
		}
		if run.Outcome != o || run.Requests != 0 {
			t.Fatalf("stored refusal = %+v", run)
		}
	}
	var statusAfter string
	if err := d.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, findingID).Scan(&statusAfter); err != nil {
		t.Fatal(err)
	}
	if statusAfter != statusBefore {
		t.Fatalf("a refused run changed the finding status from %q to %q", statusBefore, statusAfter)
	}
}
