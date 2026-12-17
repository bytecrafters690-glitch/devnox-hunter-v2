package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/verification"
)

// Milestone D.1: the durable retest worker.
//
// It claims leased jobs from remediation_retests and re-runs the stored check
// through the platform's existing verification engine and egress path. It is
// not a second execution pipeline: the sender is the agent tool's sender, so
// the Target Gate, redirect gate, pinned dialer and egress governor decide
// every request exactly as they do for an agent. The worker never resolves a
// finding directly: ApplyRemediationVerification remains the only writer of
// resolved/partially_resolved, driven by a stored before/after comparison.
const (
	retestTick       = 5 * time.Second
	retestLease      = 10 * time.Minute
	retestRunTimeout = 3 * time.Minute
	retestWorkerName = "retest-worker"
)

type retestWorker struct {
	s     *Server
	pg    *db.DB
	owner string
}

func newRetestWorker(s *Server) *retestWorker {
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	owner := fmt.Sprintf("%s-%s", retestWorkerName, hex.EncodeToString(suffix[:]))
	return &retestWorker{s: s, pg: s.m.PG(), owner: owner}
}

// Run starts the worker. It runs one sweep immediately so jobs queued before a
// restart are picked up without waiting a full tick.
func (w *retestWorker) Run(ctx context.Context) {
	if w.pg == nil {
		return
	}
	t := time.NewTicker(retestTick)
	defer t.Stop()
	w.step(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.step(ctx)
		}
	}
}

// step reclaims stale leases, retires expired jobs and executes at most one
// claimable job. Serial execution bounds outbound traffic; the lease and
// SKIP LOCKED claim still let a second instance work in parallel.
func (w *retestWorker) step(ctx context.Context) {
	now := time.Now().UTC()
	if expired, reclaimed, err := w.pg.ReclaimRetests(ctx, now); err != nil {
		log.Printf("[retest] reclaim: %v", err)
	} else if expired > 0 || reclaimed > 0 {
		log.Printf("[retest] reclaimed %d interrupted and expired %d stale job(s)", reclaimed, expired)
	}
	jobs, err := w.pg.ClaimRetests(ctx, w.owner, 1, retestLease, now)
	if err != nil {
		log.Printf("[retest] claim: %v", err)
		return
	}
	for _, job := range jobs {
		w.execute(ctx, job)
	}
}

func (w *retestWorker) execute(ctx context.Context, job *db.RemediationRetest) {
	runCtx, cancel := context.WithTimeout(ctx, retestRunTimeout)
	defer cancel()
	res, outcome, reason := w.runOne(runCtx, job)
	// Completion runs on its own context: a cancelled run still records why.
	done, err := w.pg.CompleteRetest(context.Background(), job.ID, w.owner, res)
	if err != nil {
		log.Printf("[retest] job %d completion: %v", job.ID, err)
		return
	}
	if !done {
		log.Printf("[retest] job %d was cancelled or reclaimed before it completed; result %s discarded", job.ID, res.Outcome)
		return
	}
	log.Printf("[retest] job %d (finding %d) -> %s (%s)", job.ID, job.FindingID, res.Outcome, reason)
	_ = outcome
}

// runOne performs the check and returns the completion record. It sends a
// request only after revalidating the task, the finding, the lifecycle state
// and the stored plan at execution time — creation-time approval is not reused.
func (w *retestWorker) runOne(ctx context.Context, job *db.RemediationRetest) (db.RetestComplete, remediation.RetestOutcome, string) {
	now := time.Now().UTC()
	pg := w.pg

	retryOrFail := func(out remediation.RetestOutcome, reason string) (db.RetestComplete, remediation.RetestOutcome, string) {
		res := db.RetestComplete{Outcome: string(out), Reason: reason, LastError: reason}
		if remediation.ShouldRetry(out, job.Attempt, job.MaxAttempts) {
			next := now.Add(remediation.BackoffDuration(job.Attempt))
			res.State = string(remediation.RetestStateScheduled)
			res.NextRunAt = &next
			res.Reason = fmt.Sprintf("%s; retrying at %s (attempt %d of %d)", reason, next.Format(time.RFC3339), job.Attempt+1, job.MaxAttempts)
			return res, out, res.Reason
		}
		res.State = string(remediation.RetestStateFailed)
		if out == remediation.RetestBlocked {
			res.State = string(remediation.RetestStateBlocked)
		}
		return res, out, reason
	}
	terminal := func(out remediation.RetestOutcome, reason string) (db.RetestComplete, remediation.RetestOutcome, string) {
		state := string(remediation.RetestStateCompleted)
		switch out {
		case remediation.RetestBlocked:
			state = string(remediation.RetestStateBlocked)
		case remediation.RetestFailed:
			state = string(remediation.RetestStateFailed)
		}
		return db.RetestComplete{State: state, Outcome: string(out), Reason: reason}, out, reason
	}

	// Revalidate the task. The in-memory task carries the live target-gate flag
	// and interceptor the request path needs.
	t, ok := w.s.m.Task(strconv.FormatInt(job.TaskID, 10))
	if !ok {
		return terminal(remediation.RetestFailed, "the task no longer exists; the retest cannot be authorized")
	}
	if taskIDInt(t) != job.TaskID {
		return terminal(remediation.RetestFailed, "the stored task id does not match the live task")
	}
	finding, err := t.Store.Finding(job.FindingID)
	if err != nil {
		return retryOrFail(remediation.RetestFailed, "cannot read the finding: "+err.Error())
	}
	if finding == nil {
		return terminal(remediation.RetestFailed, "the finding no longer exists")
	}
	if finding.TaskID == nil || *finding.TaskID != job.TaskID {
		return terminal(remediation.RetestFailed, "the finding no longer belongs to the job's task")
	}

	rec, err := pg.GetRemediationRecord(ctx, job.FindingID)
	if err != nil {
		return retryOrFail(remediation.RetestFailed, "cannot read the remediation record: "+err.Error())
	}
	if rec == nil || rec.TaskID != job.TaskID {
		return terminal(remediation.RetestFailed, "no remediation record exists for this finding")
	}
	ready, needsPending, why := remediation.RecordStateForRetest(remediation.LifecycleState(rec.State))
	if !ready {
		return terminal(remediation.RetestInconclusive, why)
	}
	if needsPending {
		next, err := remediation.Transition(remediation.LifecycleState(rec.State), remediation.ActScheduleVerify)
		if err != nil {
			return terminal(remediation.RetestInconclusive, err.Error())
		}
		rec, err = pg.TransitionRemediation(ctx, job.TaskID, job.FindingID, rec.State, string(next), "", "automatic retest", retestWorkerName)
		if err != nil {
			// Someone moved the record between the read and the transition. Do not
			// spend traffic on a state the operator just changed.
			return terminal(remediation.RetestInconclusive, "the remediation record changed concurrently: "+err.Error())
		}
	}

	var plan remediation.RetestPlan
	if err := json.Unmarshal(job.Plan, &plan); err != nil {
		return terminal(remediation.RetestFailed, "the stored plan is not valid JSON: "+err.Error())
	}
	plan = remediation.NormalizePlan(plan)
	if err := plan.Validate(); err != nil {
		return terminal(remediation.RetestBlocked, "the stored plan cannot run: "+err.Error())
	}
	// Intrusive verification is refused, never silently downgraded: a weaker
	// probe would produce a different observation than the plan promises.
	if plan.ApproveIntrusive && !w.s.verificationAllowed("intrusive") {
		return terminal(remediation.RetestBlocked,
			"this retest needs intrusive verification, which is disabled by configuration (DEVNOX_INTRUSIVE_VERIFICATION=false)")
	}
	adapter, adapterReason := retestAdapter(plan)
	if adapterReason != "" {
		return terminal(remediation.RetestBlocked, adapterReason)
	}

	before := w.beforeRun(ctx, job, rec)
	spec := retestSpec(plan)

	// The gated context is built per execution, like an operation dispatch: the
	// target gate re-evaluates the URL and approval state on every request.
	gctx := intercept.WithTaskContext(ctx, t.ID, "dashboard", nil)
	gctx = intercept.WithTargetScope(gctx, t.targetScope(intercept.DefaultTargetWaitBound))
	run, err := verification.Run(gctx, agent.VerificationSender(w.s.m.ProxyAddrForOwner(t.OwnerUserID), w.s.m.ProxyCACert()), spec)
	if err != nil {
		return retryOrFail(remediation.RetestFailed, "the verification engine could not run: "+err.Error())
	}
	outcome := verification.OutcomeOf(run, nil)
	comparisonJSON, _ := json.Marshal(run.Comparison)
	evidenceJSON, _ := json.Marshal(run.Evidence)

	stored, err := pg.RecordFindingVerification(ctx, db.FindingVerificationInput{
		FindingID:   job.FindingID,
		TaskID:      job.TaskID,
		State:       string(run.State),
		VulnClass:   firstNonEmptyString(plan.VulnClass, finding.VulnClass),
		Probe:       string(run.Probe),
		POE:         run.POE,
		Comparison:  comparisonJSON,
		Reasoning:   run.Reasoning,
		Limitations: run.Limitations,
		Evidence:    evidenceJSON,
		Error:       run.Error,
		Requests:    run.Requests,
		Adapter:     adapter.ID,
		Method:      string(adapter.Method),
		Outcome:     string(outcome),
		Risk:        string(adapter.Risk),
		Confidence:  verification.OutcomeConfidence(adapter, outcome),
	})
	if err != nil {
		// The probe may have sent traffic. Retrying is the only way to obtain a
		// stored observation; it is bounded by the attempt budget.
		return retryOrFail(remediation.RetestFailed, "the verification ran ("+string(run.State)+") but could not be stored: "+err.Error())
	}

	// A refusal or a failed probe did not observe the target. It can never
	// prove or disprove the fix, so it never reaches the comparison.
	if out, ok := remediation.OutcomeFromAfterRun(string(outcome)); ok {
		reason := strings.TrimSpace(run.Reasoning)
		if reason == "" {
			reason = "the verification produced no usable observation (" + string(outcome) + ")"
		}
		res, ro, r := retryOrFail(out, reason)
		res.VerificationID = stored.ID
		return res, ro, r
	}
	if before == nil {
		res, ro, r := terminal(remediation.RetestInconclusive,
			"no verification run recorded before the remediation is available; a fix needs a before and an after observation")
		res.VerificationID = stored.ID
		return res, ro, r
	}

	comparison := remediation.Compare(
		verificationSnapshot(before, finding.Severity),
		verificationSnapshot(stored, finding.Severity))
	next, err := remediation.VerificationState(remediation.LifecycleState(rec.State), comparison)
	if err != nil {
		res, ro, r := terminal(remediation.RetestInconclusive, err.Error())
		res.VerificationID = stored.ID
		return res, ro, r
	}
	raw, _ := json.Marshal(comparison)
	beforeID, afterID := before.ID, stored.ID
	if _, _, err := pg.ApplyRemediationVerification(ctx, job.TaskID, job.FindingID, string(next),
		db.RemediationVerification{
			BeforeVerificationID: &beforeID, AfterVerificationID: &afterID,
			Outcome: string(comparison.Outcome), Comparison: raw,
			Reason: comparison.Reason, CreatedBy: retestWorkerName,
		}); err != nil {
		res, ro, r := terminal(remediation.RetestInconclusive, "the comparison could not be applied: "+err.Error())
		res.VerificationID = stored.ID
		return res, ro, r
	}

	retestOutcome := remediation.OutcomeFromComparison(comparison)
	reason := comparison.Reason
	// Recalculate stored path state and risk from the fresh before/after
	// evidence. A failed refresh never invalidates the applied comparison; it is
	// logged and the next refresh reconciles it.
	if _, rerr := w.s.refreshAttackPathsForTask(context.Background(), job.TaskID); rerr != nil {
		log.Printf("[retest] job %d path refresh: %v", job.ID, rerr)
	}
	if job.RecordID != nil {
		_ = pg.AppendRemediationEvent(ctx, job.TaskID, *job.RecordID, job.FindingID, "retest", map[string]any{
			"job_id": job.ID, "outcome": string(retestOutcome), "comparison_outcome": string(comparison.Outcome),
			"before_verification_id": beforeID, "after_verification_id": afterID,
		}, reason, retestWorkerName)
	}

	res := db.RetestComplete{
		State:          string(remediation.RetestStateCompleted),
		Outcome:        string(retestOutcome),
		Reason:         reason,
		VerificationID: stored.ID,
	}
	kind := remediation.RetestScheduleKind(job.ScheduleKind)
	interval := time.Duration(job.IntervalSeconds) * time.Second
	if remediation.ShouldReschedule(kind, interval) {
		nextRun := now.Add(interval)
		res.State = string(remediation.RetestStateScheduled)
		res.NextRunAt = &nextRun
		res.ResetAttempt = true
		res.Reason = fmt.Sprintf("%s; the recurring retest runs again at %s", reason, nextRun.Format(time.RFC3339))
	}
	return res, retestOutcome, res.Reason
}

// beforeRun picks the newest recorded run created at or before the remediation
// began: the fix's "before" observation. The job's own prior run is excluded by
// the cutoff, so a recurring retest stays comparable.
func (w *retestWorker) beforeRun(ctx context.Context, job *db.RemediationRetest, rec *db.RemediationRecord) *db.FindingVerificationRun {
	cutoff := job.CreatedAt
	if rec.AppliedAt != nil {
		cutoff = *rec.AppliedAt
	}
	runs, err := w.pg.ListFindingVerifications(ctx, job.FindingID, 100)
	if err != nil {
		return nil
	}
	for _, r := range runs {
		if r.CreatedAt.After(cutoff) {
			continue
		}
		return r
	}
	return nil
}

// retestAdapter resolves the plan's adapter, falling back to the class policy
// exactly as the agent tool does. An unsupported or passive adapter is refused
// with a reason: a retest that cannot produce an observation is not scheduled.
func retestAdapter(plan remediation.RetestPlan) (verification.Adapter, string) {
	if plan.Adapter != "" {
		a, ok := verification.AdapterByID(plan.Adapter)
		if !ok {
			return verification.Adapter{}, "the plan names an unknown adapter " + plan.Adapter
		}
		if !a.Supported {
			return a, "adapter " + a.ID + " is declared unsupported: " + a.UnsupportedReason
		}
		if a.Probe == "" {
			return a, "adapter " + a.ID + " is passive and cannot verify a fix"
		}
		return a, ""
	}
	a, ok := verification.AdapterForClass(plan.VulnClass, plan.ApproveIntrusive)
	if !ok {
		return verification.Adapter{}, "no adapter covers class " + plan.VulnClass
	}
	return a, ""
}

// retestSpec renders the stored plan into an engine spec. Callback stays nil:
// a deployment without a collection endpoint cannot run OOB and the engine
// reports that as unsupported rather than guessing.
func retestSpec(plan remediation.RetestPlan) verification.Spec {
	return verification.Spec{
		Class:            plan.VulnClass,
		Probe:            verification.Kind(plan.Probe),
		Baseline:         retestVerificationRequest(plan.Baseline),
		Test:             retestVerificationRequest(plan.Test),
		Parameter:        plan.Parameter,
		ParameterIn:      plan.ParameterIn,
		Header:           plan.Header,
		Payload:          plan.Payload,
		Marker:           plan.Marker,
		ErrorSignatures:  plan.ErrorSignatures,
		RedirectHost:     plan.RedirectHost,
		ProofContains:    plan.ProofContains,
		MinDelay:         time.Duration(plan.MinDelayMS) * time.Millisecond,
		ApproveIntrusive: plan.ApproveIntrusive,
		ApproveOOB:       plan.ApproveOOB,
		Timeout:          time.Duration(plan.TimeoutMS) * time.Millisecond,
		MaxRequests:      plan.MaxRequests,
	}
}

func retestVerificationRequest(r *remediation.RetestRequest) *verification.Request {
	if r == nil {
		return nil
	}
	headers := make(map[string][]string, len(r.Headers))
	for k, v := range r.Headers {
		headers[k] = []string{v}
	}
	return &verification.Request{Method: r.Method, URL: r.URL, Header: headers, Body: []byte(r.Body)}
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
