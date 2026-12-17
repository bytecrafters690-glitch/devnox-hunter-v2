package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

// The retest worker over the real engine, the real store and a live fixture
// target. The fixture's task is created with the target gate off so the
// dashboard worker reaches the lab server directly; production runs build the
// gated context from the live task on every execution (see retest_worker.go).

const retestTestToken = "Bearer super-secret-retest-token"

type retestFixture struct {
	g          *gateServer
	task       *Task
	taskID     int64
	findingID  int64
	recordID   int64
	srv        *httptest.Server
	vulnerable atomic.Bool
	hits       atomic.Int64
	authMissed atomic.Int64
}

// retestHandler reflects the q parameter raw or HTML-escaped. It records every
// request and whether the stored credential header survived the sealed plan.
func retestHandler(f *retestFixture) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.Header.Get("Authorization") != retestTestToken {
			f.authMissed.Add(1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query().Get("q")
		if f.vulnerable.Load() {
			_, _ = fmt.Fprintf(w, "<html><body>results for %s</body></html>", q)
			return
		}
		_, _ = fmt.Fprintf(w, "<html><body>results for %s</body></html>", html.EscapeString(q))
	}
}

// newRetestFixture creates a task, one finding, a remediation record waiting
// for verification and (when withBefore) the confirmed run recorded before the
// fix was applied. It returns a ready plan and the live target server.
func newRetestFixture(t *testing.T, withBefore bool) *retestFixture {
	t.Helper()
	f := &retestFixture{g: newGateServer(t)}
	f.vulnerable.Store(true)
	f.task = f.g.newTask(t, db.TaskCreateOptions{})
	f.taskID = taskIDInt(f.task)
	pg := f.g.m.pg
	ctx := context.Background()

	findingID, err := pg.AddFinding(f.taskID, 0, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f.findingID = findingID
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM remediation_retests WHERE finding_id=$1`, findingID)
		_, _ = pg.Exec(`DELETE FROM remediation_events WHERE finding_id=$1`, findingID)
		_, _ = pg.Exec(`DELETE FROM remediation_verifications WHERE finding_id=$1`, findingID)
		_, _ = pg.Exec(`DELETE FROM remediation_records WHERE finding_id=$1`, findingID)
		_, _ = pg.Exec(`DELETE FROM finding_verifications WHERE finding_id=$1`, findingID)
		_, _ = pg.Exec(`DELETE FROM findings WHERE id=$1`, findingID)
	})
	rec, err := pg.EnsureRemediationRecord(ctx, f.taskID, findingID, map[string]any{"title": "escape the reflected parameter"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	f.recordID = rec.ID
	for _, step := range []string{"recommended", "approved", "in_progress"} {
		rec, err = pg.TransitionRemediation(ctx, f.taskID, findingID, rec.State, step, "operator", "approved fix", "operator")
		if err != nil {
			t.Fatalf("transition to %s: %v", step, err)
		}
	}
	if withBefore {
		// The run the fix is compared against existed before the change; the
		// store stamps created_at, and the applied transition below stamps
		// applied_at after it.
		if _, err := pg.RecordFindingVerification(ctx, db.FindingVerificationInput{
			FindingID: findingID, TaskID: f.taskID, State: db.VerificationRunConfirmed,
			VulnClass: "xss", Probe: "reflection", POE: 2, Outcome: string(verificationOutcomeConfirmed),
			Comparison: json.RawMessage(`{"rule":"reflection"}`),
			Evidence:   json.RawMessage(`{"side":"before","note":"the marker reflected raw"}`),
			Reasoning:  "before the fix the marker was reflected unescaped", Requests: 2,
			Adapter: "http_reflection", Method: "non_invasive", Risk: "low", Confidence: 0.9,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []string{"applied", "verification_pending"} {
		rec, err = pg.TransitionRemediation(ctx, f.taskID, findingID, rec.State, step, "operator", "fix deployed", "operator")
		if err != nil {
			t.Fatalf("transition to %s: %v", step, err)
		}
	}

	f.srv = httptest.NewServer(retestHandler(f))
	t.Cleanup(f.srv.Close)
	return f
}

const verificationOutcomeConfirmed = "confirmed"

// plan builds the stored plan the API would accept for this fixture.
func (f *retestFixture) plan(adapter string) remediation.RetestPlan {
	p := remediation.RetestPlan{
		Adapter: adapter, Probe: "reflection", VulnClass: "xss",
		Baseline: &remediation.RetestRequest{
			Method: "GET", URL: f.srv.URL + "/search?q=hello",
			Headers: map[string]string{"Authorization": retestTestToken},
		},
		Parameter: "q", ParameterIn: "query", Marker: "<retest-marker>",
		MaxRequests: 4, TimeoutMS: 5000,
	}
	if adapter == "http_error_differential" {
		// The intrusive adapter needs approve_intrusive; this plan omits it on
		// purpose so the worker must refuse before sending.
		p.Adapter, p.Probe = adapter, "error_differential"
	}
	return p
}

// createJob queues a due job and claims it for one worker, returning both.
func (f *retestFixture) createJob(t *testing.T, plan remediation.RetestPlan) (*retestWorker, *db.RemediationRetest) {
	t.Helper()
	ctx := context.Background()
	job, created, err := f.g.m.pg.CreateRetest(ctx, db.RetestCreate{
		TaskID: f.taskID, FindingID: f.findingID, RecordID: f.recordID,
		DedupeKey: "worker-test", ScheduleKind: string(remediation.RetestImmediate),
		State: string(remediation.RetestStateScheduled), Plan: plan,
		MaxAttempts: 3, NextRunAt: time.Now().UTC().Add(-time.Minute), CreatedBy: "tester",
	})
	if err != nil || !created {
		t.Fatalf("create retest: created=%v err=%v", created, err)
	}
	w := &retestWorker{s: f.g.s, pg: f.g.m.pg, owner: "test-worker"}
	claimed, err := f.g.m.pg.ClaimRetests(ctx, w.owner, 200, retestLease, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range claimed {
		if c.ID == job.ID {
			return w, c
		}
	}
	t.Fatalf("job %d was not claimed", job.ID)
	return nil, nil
}

func (f *retestFixture) job(t *testing.T) *db.RemediationRetest {
	t.Helper()
	jobs, err := f.g.m.pg.ListRetestsForFinding(context.Background(), f.findingID, 10)
	if err != nil || len(jobs) == 0 {
		t.Fatalf("list retests: %v (%d)", err, len(jobs))
	}
	return jobs[0]
}

func (f *retestFixture) record(t *testing.T) *db.RemediationRecord {
	t.Helper()
	rec, err := f.g.m.pg.GetRemediationRecord(context.Background(), f.findingID)
	if err != nil || rec == nil {
		t.Fatalf("remediation record: %v", err)
	}
	return rec
}

func TestRetestWorkerFixedResolvesWithBeforeAndAfter(t *testing.T) {
	f := newRetestFixture(t, true)
	f.vulnerable.Store(false) // the fix is deployed before the retest runs
	w, job := f.createJob(t, f.plan("http_reflection"))
	w.execute(context.Background(), job)

	got := f.job(t)
	if got.State != string(remediation.RetestStateCompleted) || got.LastOutcome != string(remediation.RetestFixed) {
		t.Fatalf("job = state %s outcome %s (%s), want completed/fixed", got.State, got.LastOutcome, got.LastReason)
	}
	if got.LastVerificationID == nil {
		t.Fatal("a completed retest must point at the run it stored")
	}
	rec := f.record(t)
	if rec.State != string(remediation.LifeResolved) || rec.ResolvedAt == nil {
		t.Fatalf("record = %s resolved_at=%v, want resolved", rec.State, rec.ResolvedAt)
	}
	runs, err := f.g.m.pg.ListFindingVerifications(context.Background(), f.findingID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("verification runs = %d, want the before and the after run", len(runs))
	}
	after := runs[0]
	if after.Outcome != "not_reproduced" || after.Adapter != "http_reflection" {
		t.Fatalf("after run = outcome %q adapter %q", after.Outcome, after.Adapter)
	}
	if f.hits.Load() != 2 {
		t.Fatalf("target hits = %d, want one baseline and one test request", f.hits.Load())
	}
	if f.authMissed.Load() != 0 {
		t.Fatalf("the stored credential header was not sent %d time(s)", f.authMissed.Load())
	}
	var events int
	if err := f.g.m.pg.QueryRow(`SELECT count(*) FROM remediation_events WHERE record_id=$1 AND action='retest'`, f.recordID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("retest audit events = %d, want 1", events)
	}
}

func TestRetestWorkerStillVulnerableReopens(t *testing.T) {
	f := newRetestFixture(t, true)
	w, job := f.createJob(t, f.plan("http_reflection"))
	w.execute(context.Background(), job)

	got := f.job(t)
	if got.State != string(remediation.RetestStateCompleted) || got.LastOutcome != string(remediation.RetestStillVulnerable) {
		t.Fatalf("job = state %s outcome %s, want completed/still_vulnerable", got.State, got.LastOutcome)
	}
	rec := f.record(t)
	if rec.State != string(remediation.LifeReopened) {
		t.Fatalf("record = %s, want reopened", rec.State)
	}
}

func TestRetestWorkerWithoutBeforeIsInconclusive(t *testing.T) {
	f := newRetestFixture(t, false)
	f.vulnerable.Store(false)
	w, job := f.createJob(t, f.plan("http_reflection"))
	w.execute(context.Background(), job)

	got := f.job(t)
	if got.LastOutcome != string(remediation.RetestInconclusive) {
		t.Fatalf("outcome = %s (%s), want inconclusive without a before observation", got.LastOutcome, got.LastReason)
	}
	if rec := f.record(t); rec.State != string(remediation.LifeVerificationPending) {
		t.Fatalf("record = %s, want verification_pending (an inconclusive retest must not resolve)", rec.State)
	}
}

func TestRetestWorkerRefusesUnapprovedIntrusivePlan(t *testing.T) {
	f := newRetestFixture(t, true)
	w, job := f.createJob(t, f.plan("http_error_differential"))
	w.execute(context.Background(), job)

	got := f.job(t)
	if got.State != string(remediation.RetestStateBlocked) || got.LastOutcome != string(remediation.RetestBlocked) {
		t.Fatalf("job = %s/%s, want blocked", got.State, got.LastOutcome)
	}
	if f.hits.Load() != 0 {
		t.Fatalf("blocked plan sent %d request(s)", f.hits.Load())
	}
	if rec := f.record(t); rec.State != string(remediation.LifeVerificationPending) {
		t.Fatalf("record = %s, want verification_pending", rec.State)
	}
}

func TestRetestWorkerFailedAttemptRetriesWithBackoff(t *testing.T) {
	f := newRetestFixture(t, true)
	w, job := f.createJob(t, f.plan("http_reflection"))
	f.srv.Close() // the target is gone: the probe cannot complete
	before := time.Now().UTC()
	w.execute(context.Background(), job)

	got := f.job(t)
	if got.State != string(remediation.RetestStateScheduled) {
		t.Fatalf("job = %s (%s), want rescheduled after a failed attempt", got.State, got.LastReason)
	}
	if got.LastOutcome != string(remediation.RetestFailed) || got.LastError == "" {
		t.Fatalf("job outcome = %q error = %q, want a recorded failure", got.LastOutcome, got.LastError)
	}
	if got.NextRunAt.Before(before.Add(remediation.BackoffDuration(1) - time.Second)) {
		t.Fatalf("next_run_at = %s, want the first backoff after %s", got.NextRunAt, before)
	}
	if rec := f.record(t); rec.State != string(remediation.LifeVerificationPending) {
		t.Fatalf("record = %s, a failed probe must never resolve the finding", rec.State)
	}
}

func TestRetestAPIJobLifecycleAndSecretRedaction(t *testing.T) {
	f := newRetestFixture(t, true)
	g := f.g
	path := fmt.Sprintf("/api/tasks/%d/findings/%d/retests", f.taskID, f.findingID)
	body := map[string]any{
		"schedule_kind": "immediate", "dedupe_key": "api-lifecycle",
		"plan": map[string]any{
			"adapter": "http_reflection", "probe": "reflection", "vuln_class": "xss",
			"baseline": map[string]any{"method": "GET", "url": f.srv.URL + "/search?q=hello",
				"headers": map[string]string{"Authorization": retestTestToken}},
			"parameter": "q", "parameter_in": "query", "marker": "<api-marker>",
		},
	}
	raw, _ := json.Marshal(body)

	code, created := g.do(t, "POST", path, string(raw))
	if code != http.StatusCreated || created["created"] != true {
		t.Fatalf("create: %d %v", code, created)
	}
	view, _ := created["retest"].(map[string]any)
	if view == nil || view["plan_redacted"] != true {
		t.Fatalf("retest view = %v, want plan_redacted", view)
	}
	if rendered := fmt.Sprint(created); strings.Contains(rendered, "super-secret") {
		t.Fatalf("create response leaked the plan credential: %s", rendered)
	}
	if plan, _ := view["plan"].(map[string]any); plan == nil || plan["adapter"] != "http_reflection" || plan["baseline_url"] != f.srv.URL+"/search?q=hello" {
		t.Fatalf("plan summary = %v", plan)
	}
	id := int64(view["id"].(float64))

	code, again := g.do(t, "POST", path, string(raw))
	if code != http.StatusOK || again["created"] != false {
		t.Fatalf("dedupe create: %d %v, want 200 created=false", code, again)
	}
	if got := int64(again["retest"].(map[string]any)["id"].(float64)); got != id {
		t.Fatalf("dedupe returned job %d, want the existing %d", got, id)
	}

	code, listed := g.do(t, "GET", fmt.Sprintf("/api/tasks/%d/retests", f.taskID), "")
	if code != 200 || listed["count"].(float64) != 1 {
		t.Fatalf("list: %d %v", code, listed)
	}
	if rendered := fmt.Sprint(listed); strings.Contains(rendered, "super-secret") {
		t.Fatalf("list response leaked the plan credential: %s", rendered)
	}

	code, one := g.do(t, "GET", fmt.Sprintf("/api/tasks/%d/retests/%d", f.taskID, id), "")
	if code != 200 || int64(one["retest"].(map[string]any)["id"].(float64)) != id {
		t.Fatalf("get: %d %v", code, one)
	}

	if code, out := g.do(t, "POST", fmt.Sprintf("/api/tasks/%d/retests/%d/run", f.taskID, id), ""); code != 200 ||
		out["retest"].(map[string]any)["state"] != string(remediation.RetestStateReady) {
		t.Fatalf("run now: %d %v", code, out)
	}
	if code, out := g.do(t, "POST", fmt.Sprintf("/api/tasks/%d/retests/%d/reschedule", f.taskID, id),
		`{"delay_seconds":600}`); code != 200 || out["retest"].(map[string]any)["state"] != string(remediation.RetestStateScheduled) {
		t.Fatalf("reschedule: %d %v", code, out)
	}
	if code, out := g.do(t, "POST", fmt.Sprintf("/api/tasks/%d/retests/%d/cancel", f.taskID, id),
		`{"reason":"operator stop"}`); code != 200 {
		t.Fatalf("cancel: %d %v", code, out)
	} else if out["retest"].(map[string]any)["last_reason"] != "operator stop" {
		t.Fatalf("cancel reason = %v", out["retest"])
	}

	other := g.newTask(t, db.TaskCreateOptions{})
	if code, _ := g.do(t, "GET", fmt.Sprintf("/api/tasks/%s/retests/%d", other.ID, id), ""); code != 404 {
		t.Fatalf("cross-task read = %d, want 404", code)
	}
}

func TestRetestAPIValidation(t *testing.T) {
	f := newRetestFixture(t, true)
	path := fmt.Sprintf("/api/tasks/%d/findings/%d/retests", f.taskID, f.findingID)
	planJSON := fmt.Sprintf(`{"adapter":"http_reflection","probe":"reflection","vuln_class":"xss",
		"baseline":{"method":"GET","url":%q},"parameter":"q","parameter_in":"query","marker":"<m>"}`, f.srv.URL+"/search?q=hello")

	cases := map[string]struct {
		body string
		want int
	}{
		"unknown schedule kind": {`{"schedule_kind":"whenever","plan":` + planJSON + `}`, 422},
		"recurring below the floor": {
			`{"schedule_kind":"recurring","interval_seconds":30,"plan":` + planJSON + `}`, 422},
		"plan without a baseline": {`{"schedule_kind":"immediate","plan":{"adapter":"http_reflection"}}`, 422},
		"expiry in the past": {
			`{"schedule_kind":"delayed","expires_at":"2000-01-01T00:00:00Z","plan":` + planJSON + `}`, 422},
	}
	for name, tc := range cases {
		if code, out := f.g.do(t, "POST", path, tc.body); code != tc.want {
			t.Errorf("%s: %d %v, want %d", name, code, out, tc.want)
		}
	}
	if jobs := func() []*db.RemediationRetest {
		j, err := f.g.m.pg.ListRetestsForFinding(context.Background(), f.findingID, 10)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}(); len(jobs) != 0 {
		t.Fatalf("a rejected request created %d job(s)", len(jobs))
	}
}
