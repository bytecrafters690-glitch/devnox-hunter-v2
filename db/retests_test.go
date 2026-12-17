package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Milestone D.1 retest persistence tests. They need PostgreSQL and skip when
// it is unavailable. The fixtures use one task/finding per test and remove
// their rows afterwards.

type retestFixture struct {
	task      *Task
	findingID int64
	recordID  int64
}

func newRetestFixture(t *testing.T, d *DB, label string) retestFixture {
	t.Helper()
	task := milestoneTask(t, d, "retest-"+label)
	findingID, err := d.AddFinding(task.ID, 0, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := d.EnsureRemediationRecord(t.Context(), task.ID, findingID, map[string]any{"title": "encode output"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ from, to string }{
		{"open", "recommended"}, {"recommended", "approved"}, {"approved", "in_progress"},
		{"in_progress", "applied"}, {"applied", "verification_pending"},
	} {
		if _, err := d.TransitionRemediation(t.Context(), task.ID, findingID, step.from, step.to, "operator", "step", "operator"); err != nil {
			t.Fatalf("%s -> %s: %v", step.from, step.to, err)
		}
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM remediation_retests WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM remediation_events WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM remediation_verifications WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM remediation_records WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM finding_verifications WHERE finding_id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	return retestFixture{task: task, findingID: findingID, recordID: rec.ID}
}

func sampleRetestPlan() map[string]any {
	return map[string]any{
		"adapter":    "http_reflection",
		"probe":      "reflection",
		"vuln_class": "xss",
		"baseline": map[string]any{
			"method":  "GET",
			"url":     "https://app.example.com/search?q=hello",
			"headers": map[string]string{"Authorization": "Bearer super-secret-retest-token"},
		},
	}
}

func TestRetestCreateDedupeAndSealedPlan(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := newRetestFixture(t, d, "dedupe")
	ctx := context.Background()
	now := time.Now().UTC()

	job, created, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "first-pass", ScheduleKind: "immediate", State: "scheduled",
		Plan: sampleRetestPlan(), MaxAttempts: 3, NextRunAt: now,
	})
	if err != nil || !created {
		t.Fatalf("create = %+v created=%v err=%v", job, created, err)
	}
	if job.ScheduleKind != "immediate" || job.State != "scheduled" || job.MaxAttempts != 3 {
		t.Fatalf("unexpected job = %+v", job)
	}

	// The plan is sealed at rest: the credential header must not appear in the
	// raw column.
	var raw string
	if err := d.QueryRow(`SELECT plan::text FROM remediation_retests WHERE id=$1`, job.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, sealedJSONKey) || strings.Contains(raw, "super-secret-retest-token") {
		t.Fatalf("plan is not sealed at rest: %s", raw)
	}
	loaded, err := d.GetRetest(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	var plan map[string]any
	if err := json.Unmarshal(loaded.Plan, &plan); err != nil {
		t.Fatal(err)
	}
	base := plan["baseline"].(map[string]any)
	headers := base["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer super-secret-retest-token" {
		t.Fatalf("decrypted plan lost the header: %+v", plan)
	}

	// The same dedupe key returns the active job instead of a duplicate.
	again, created, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "first-pass", ScheduleKind: "immediate", State: "scheduled",
		Plan: sampleRetestPlan(), NextRunAt: now,
	})
	if err != nil || created || again.ID != job.ID {
		t.Fatalf("dedupe = %+v created=%v err=%v", again, created, err)
	}
	// A different key creates a second job.
	second, created, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "second-pass", ScheduleKind: "delayed", State: "scheduled",
		Plan: sampleRetestPlan(), NextRunAt: now.Add(time.Hour),
	})
	if err != nil || !created || second.ID == job.ID {
		t.Fatalf("second create = %+v created=%v err=%v", second, created, err)
	}
	listed, err := d.ListRetests(ctx, fx.task.ID, 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("list = %d err=%v", len(listed), err)
	}
	byFinding, err := d.ListRetestsForFinding(ctx, fx.findingID, 10)
	if err != nil || len(byFinding) != 2 {
		t.Fatalf("finding list = %d err=%v", len(byFinding), err)
	}
	// Creating for a finding of another task writes nothing.
	if _, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID + 999999, FindingID: fx.findingID, ScheduleKind: "immediate",
		State: "scheduled", Plan: sampleRetestPlan(),
	}); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("foreign task create = %v, want ErrFindingNotFound", err)
	}
}

func TestRetestClaimLeaseReclaimAndComplete(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := newRetestFixture(t, d, "claim")
	ctx := context.Background()
	now := time.Now().UTC()

	job, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "claim", ScheduleKind: "immediate", State: "scheduled",
		Plan: sampleRetestPlan(), MaxAttempts: 2, NextRunAt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimRetests(ctx, "owner-a", 5, time.Minute, now)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim = %d err=%v", len(claimed), err)
	}
	if claimed[0].ID != job.ID || claimed[0].State != "running" || claimed[0].Attempt != 1 || claimed[0].LeaseOwner != "owner-a" {
		t.Fatalf("claimed = %+v", claimed[0])
	}
	// A second worker cannot claim the leased row.
	if second, err := d.ClaimRetests(ctx, "owner-b", 5, time.Minute, now); err != nil || len(second) != 0 {
		t.Fatalf("double claim = %d err=%v", len(second), err)
	}
	// A stale owner cannot complete.
	if done, err := d.CompleteRetest(ctx, job.ID, "owner-b", RetestComplete{State: "completed", Outcome: "fixed"}); err != nil || done {
		t.Fatalf("foreign completion = %v err=%v", done, err)
	}
	done, err := d.CompleteRetest(ctx, job.ID, "owner-a", RetestComplete{
		State: "completed", Outcome: "fixed", Reason: "the check no longer reproduces it", VerificationID: 0,
	})
	if err != nil || !done {
		t.Fatalf("completion = %v err=%v", done, err)
	}
	after, err := d.GetRetest(ctx, job.ID)
	if err != nil || after.State != "completed" || after.LastOutcome != "fixed" || after.LeaseOwner != "" {
		t.Fatalf("after completion = %+v err=%v", after, err)
	}

	// A crashed worker leaves a running row whose lease lapses; reclaim returns
	// it to the queue with the attempt preserved.
	job2, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "reclaim", ScheduleKind: "immediate", State: "scheduled",
		Plan: sampleRetestPlan(), MaxAttempts: 3, NextRunAt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.ClaimRetests(ctx, "owner-c", 5, time.Minute, now); err != nil || len(got) != 1 || got[0].ID != job2.ID {
		t.Fatalf("claim2 = %d err=%v", len(got), err)
	}
	if _, err := d.Exec(`UPDATE remediation_retests SET lease_until=now()-interval '1 minute' WHERE id=$1`, job2.ID); err != nil {
		t.Fatal(err)
	}
	if _, reclaimed, err := d.ReclaimRetests(ctx, now.Add(time.Minute)); err != nil || reclaimed != 1 {
		t.Fatalf("reclaim = %d err=%v", reclaimed, err)
	}
	again, err := d.GetRetest(ctx, job2.ID)
	if err != nil || again.State != "scheduled" || again.Attempt != 1 || again.LeaseOwner != "" {
		t.Fatalf("reclaimed = %+v err=%v", again, err)
	}
	if got, err := d.ClaimRetests(ctx, "owner-d", 5, time.Minute, now.Add(2*time.Minute)); err != nil || len(got) != 1 || got[0].Attempt != 2 {
		t.Fatalf("claim after reclaim = %d err=%v", len(got), err)
	}

	// An exhausted budget fails instead of retrying forever.
	job3, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "exhaust", ScheduleKind: "immediate", State: "scheduled",
		Plan: sampleRetestPlan(), MaxAttempts: 1, NextRunAt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.ClaimRetests(ctx, "owner-e", 5, time.Minute, now.Add(3*time.Minute)); err != nil || len(got) != 1 || got[0].ID != job3.ID {
		t.Fatalf("claim3 = %d err=%v", len(got), err)
	}
	if _, err := d.Exec(`UPDATE remediation_retests SET lease_until=now()-interval '1 minute' WHERE id=$1`, job3.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.ReclaimRetests(ctx, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	failed, err := d.GetRetest(ctx, job3.ID)
	if err != nil || failed.State != "failed" || failed.LastOutcome != "failed" {
		t.Fatalf("exhausted = %+v err=%v", failed, err)
	}

	// Expired jobs are retired and never claimed.
	exp := now.Add(-time.Minute)
	if _, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "expired", ScheduleKind: "scheduled", State: "scheduled",
		Plan: sampleRetestPlan(), NextRunAt: now.Add(-time.Hour), ExpiresAt: &exp,
	}); err != nil {
		t.Fatal(err)
	}
	if expired, _, err := d.ReclaimRetests(ctx, now); err != nil || expired != 1 {
		t.Fatalf("expire = %d err=%v", expired, err)
	}
}

func TestRetestManualSteeringAndEvents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := newRetestFixture(t, d, "manual")
	ctx := context.Background()
	now := time.Now().UTC()

	job, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "manual", ScheduleKind: "manual", State: "scheduled",
		Plan: sampleRetestPlan(), NextRunAt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	// A manual job never runs by itself.
	if got, err := d.ClaimRetests(ctx, "worker", 5, time.Minute, now); err != nil || len(got) != 0 {
		t.Fatalf("manual job was claimed: %d err=%v", len(got), err)
	}
	ready, err := d.RunRetestNow(ctx, job.ID, now)
	if err != nil || ready.State != "ready" {
		t.Fatalf("run now = %+v err=%v", ready, err)
	}
	claimed, err := d.ClaimRetests(ctx, "worker", 5, time.Minute, now)
	if err != nil || len(claimed) != 1 || claimed[0].ID != job.ID {
		t.Fatalf("manual claim after run = %d err=%v", len(claimed), err)
	}
	// A live lease cannot be rescheduled.
	if _, err := d.RescheduleRetest(ctx, job.ID, now.Add(time.Hour), "operator"); !errors.Is(err, ErrRetestNotClaimable) {
		t.Fatalf("reschedule of a running job = %v, want ErrRetestNotClaimable", err)
	}
	cancelled, err := d.CancelRetest(ctx, job.ID, "captured by an operator", "operator")
	if err != nil || cancelled.State != "cancelled" || cancelled.LastOutcome != "cancelled" {
		t.Fatalf("cancel = %+v err=%v", cancelled, err)
	}
	// The in-flight worker's completion no longer applies.
	if done, err := d.CompleteRetest(ctx, job.ID, "worker", RetestComplete{State: "completed", Outcome: "fixed"}); err != nil || done {
		t.Fatalf("completion after cancel = %v err=%v", done, err)
	}
	revived, err := d.RescheduleRetest(ctx, job.ID, now.Add(2*time.Hour), "operator")
	if err != nil || revived.State != "scheduled" || revived.Attempt != 0 {
		t.Fatalf("reschedule = %+v err=%v", revived, err)
	}

	// Recurring cycles reset the attempt budget.
	recurring, _, err := d.CreateRetest(ctx, RetestCreate{
		TaskID: fx.task.ID, FindingID: fx.findingID, RecordID: fx.recordID,
		DedupeKey: "recurring", ScheduleKind: "recurring", State: "scheduled",
		Plan: sampleRetestPlan(), MaxAttempts: 3, IntervalSeconds: 3600, NextRunAt: now.Add(-time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.ClaimRetests(ctx, "worker", 5, time.Minute, now); err != nil || len(got) != 1 || got[0].ID != recurring.ID {
		t.Fatalf("recurring claim = %d err=%v", len(got), err)
	}
	next := now.Add(time.Hour).Truncate(time.Microsecond)
	if done, err := d.CompleteRetest(ctx, recurring.ID, "worker", RetestComplete{
		State: "scheduled", Outcome: "still_vulnerable", NextRunAt: &next, ResetAttempt: true,
	}); err != nil || !done {
		t.Fatalf("recurring completion = %v err=%v", done, err)
	}
	cycled, err := d.GetRetest(ctx, recurring.ID)
	if err != nil || cycled.State != "scheduled" || cycled.Attempt != 0 || !cycled.NextRunAt.Equal(next) {
		t.Fatalf("recurring cycle = %+v err=%v", cycled, err)
	}

	if err := d.AppendRemediationEvent(ctx, fx.task.ID, fx.recordID, fx.findingID, "retest",
		map[string]any{"job_id": job.ID, "outcome": "fixed"}, "the check no longer reproduces it", "retest-worker"); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListRemediationEvents(ctx, fx.recordID, 10)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range events {
		if e.Action == "retest" {
			found = true
			if !strings.Contains(string(e.Detail), "remediation-retest") && !strings.Contains(string(e.Detail), "job_id") {
				t.Fatalf("event detail lost the job reference: %s", e.Detail)
			}
		}
	}
	if !found {
		t.Fatal("retest event not recorded")
	}
}
