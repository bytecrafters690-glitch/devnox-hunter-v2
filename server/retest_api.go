package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

// Milestone D.1: remediation retest job APIs.
//
// Jobs are created, listed and steered here; execution is the worker's job. A
// response never returns the stored plan: baseline/test headers can carry
// credentials, so the API exposes a summary and the identifiers an operator
// needs to inspect the job in its finding context.

// retestView is the safe rendering of one job.
func retestView(job *db.RemediationRetest) map[string]any {
	var plan remediation.RetestPlan
	_ = json.Unmarshal(job.Plan, &plan)
	baselineURL := ""
	if plan.Baseline != nil {
		baselineURL = plan.Baseline.URL
	}
	return map[string]any{
		"id": job.ID, "task_id": job.TaskID, "finding_id": job.FindingID,
		"record_id": job.RecordID, "dedupe_key": job.DedupeKey,
		"schedule_kind": job.ScheduleKind, "state": job.State,
		"attempt": job.Attempt, "max_attempts": job.MaxAttempts,
		"interval_seconds": job.IntervalSeconds,
		"next_run_at":      job.NextRunAt, "last_attempt_at": job.LastAttemptAt,
		"expires_at": job.ExpiresAt, "last_outcome": job.LastOutcome,
		"last_reason": job.LastReason, "last_verification_id": job.LastVerificationID,
		"last_error": job.LastError, "created_by": job.CreatedBy,
		"created_at": job.CreatedAt, "updated_at": job.UpdatedAt,
		"plan": map[string]any{
			"adapter": plan.Adapter, "probe": plan.Probe, "vuln_class": plan.VulnClass,
			"baseline_url": baselineURL, "has_test": plan.Test != nil,
			"parameter": plan.Parameter, "parameter_in": plan.ParameterIn,
			"approve_intrusive": plan.ApproveIntrusive, "approve_oob": plan.ApproveOOB,
		},
		"plan_redacted": true,
	}
}

// retestTaskContext resolves the task and one of its jobs, enforcing ownership.
func (s *Server) retestTaskContext(w http.ResponseWriter, r *http.Request) (*db.RemediationRetest, int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return nil, 0, false
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return nil, 0, false
	}
	id, ok := parsePathID(w, r, "retest_id")
	if !ok {
		return nil, 0, false
	}
	job, err := pg.GetRetest(r.Context(), id)
	if errors.Is(err, db.ErrRetestNotFound) {
		writeErr(w, 404, "retest not found")
		return nil, 0, false
	}
	if err != nil {
		writeErr(w, 500, "read retest: "+err.Error())
		return nil, 0, false
	}
	if job.TaskID != taskIDInt(t) {
		writeErr(w, 404, "retest not found")
		return nil, 0, false
	}
	return job, taskIDInt(t), true
}

// createFindingRetest schedules one durable retest of a finding whose
// remediation is awaiting independent verification.
func (s *Server) createFindingRetest(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	findingID, ok := parsePathID(w, r, "finding_id")
	if !ok {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	var req struct {
		ScheduleKind    string                 `json:"schedule_kind"`
		DelaySeconds    int                    `json:"delay_seconds"`
		RunAt           string                 `json:"run_at"`
		IntervalSeconds int                    `json:"interval_seconds"`
		MaxAttempts     int                    `json:"max_attempts"`
		ExpiresAt       string                 `json:"expires_at"`
		DedupeKey       string                 `json:"dedupe_key"`
		Plan            remediation.RetestPlan `json:"plan"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	ctx := r.Context()
	taskID := taskIDInt(t)
	finding, err := t.Store.Finding(findingID)
	if err != nil {
		writeErr(w, 500, "read finding: "+err.Error())
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if finding.TaskID == nil || *finding.TaskID != taskID {
		writeErr(w, 409, "finding does not belong to this task")
		return
	}
	rec, err := pg.GetRemediationRecord(ctx, findingID)
	if err != nil {
		writeErr(w, 500, "read remediation record: "+err.Error())
		return
	}
	if rec == nil || rec.TaskID != taskID {
		writeErr(w, 422, "no remediation record exists for this finding; mark the fix applied first")
		return
	}
	ready, _, why := remediation.RecordStateForRetest(remediation.LifecycleState(rec.State))
	if !ready {
		writeErr(w, 422, why)
		return
	}
	kind := remediation.RetestScheduleKind(strings.TrimSpace(req.ScheduleKind))
	if !remediation.ValidScheduleKind(string(kind)) {
		writeErr(w, 422, fmt.Sprintf("unknown schedule_kind %q", req.ScheduleKind))
		return
	}
	plan := remediation.NormalizePlan(req.Plan)
	if plan.VulnClass == "" {
		plan.VulnClass = finding.VulnClass
	}
	if err := plan.Validate(); err != nil {
		writeErr(w, 422, "invalid plan: "+err.Error())
		return
	}
	now := time.Now().UTC()
	next := remediation.NextRun(kind, time.Time{}, time.Duration(req.DelaySeconds)*time.Second)
	if strings.TrimSpace(req.RunAt) != "" {
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(req.RunAt))
		if err != nil {
			writeErr(w, 422, "run_at must be RFC3339: "+err.Error())
			return
		}
		next = at.UTC()
	}
	if kind == remediation.RetestRecurring && req.IntervalSeconds < 60 {
		writeErr(w, 422, "a recurring retest needs interval_seconds >= 60 (a tighter cadence would hammer the target)")
		return
	}
	if req.IntervalSeconds < 0 {
		writeErr(w, 422, "interval_seconds must not be negative")
		return
	}
	var expires *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil {
			writeErr(w, 422, "expires_at must be RFC3339: "+err.Error())
			return
		}
		if !at.After(now) {
			writeErr(w, 422, "expires_at must be in the future")
			return
		}
		expires = &at
	}
	state := string(remediation.RetestStateScheduled)
	job, created, err := pg.CreateRetest(ctx, db.RetestCreate{
		TaskID: taskID, FindingID: findingID, RecordID: rec.ID,
		DedupeKey: strings.TrimSpace(req.DedupeKey), ScheduleKind: string(kind), State: state,
		Plan: plan, MaxAttempts: req.MaxAttempts, IntervalSeconds: req.IntervalSeconds,
		NextRunAt: next, ExpiresAt: expires, CreatedBy: s.approver(r),
	})
	if err != nil {
		writeErr(w, 500, "create retest: "+err.Error())
		return
	}
	status := http.StatusCreated
	note := "the retest is queued; the worker revalidates the task, finding, lifecycle state and target gate on every execution"
	if !created {
		status = http.StatusOK
		note = "an active retest with the same dedupe key already exists; the existing job is returned"
	}
	writeJSON(w, status, map[string]any{"retest": retestView(job), "created": created, "note": note})
}

// listTaskRetests returns a task's jobs newest first with state counts.
func (s *Server) listTaskRetests(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	jobs, err := pg.ListRetests(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "read retests: "+err.Error())
		return
	}
	views := make([]map[string]any, 0, len(jobs))
	counts := map[string]int{}
	for _, j := range jobs {
		counts[j.State]++
		views = append(views, retestView(j))
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "retests": views, "counts": counts, "count": len(views)})
}

// getTaskRetest returns one job.
func (s *Server) getTaskRetest(w http.ResponseWriter, r *http.Request) {
	job, taskID, ok := s.retestTaskContext(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "retest": retestView(job)})
}

// cancelTaskRetest cancels a job. A running job stops being overwritten by the
// in-flight worker because its lease is cleared.
func (s *Server) cancelTaskRetest(w http.ResponseWriter, r *http.Request) {
	job, taskID, ok := s.retestTaskContext(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	updated, err := s.m.PG().CancelRetest(r.Context(), job.ID, strings.TrimSpace(req.Reason), s.approver(r))
	if errors.Is(err, db.ErrRetestNotClaimable) {
		writeErr(w, 409, "the retest already ended; reload to see its final state")
		return
	}
	if err != nil {
		writeErr(w, 500, "cancel retest: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "retest": retestView(updated), "note": "a cancelled retest never resolves the finding"})
}

// rescheduleTaskRetest puts a job back on the queue with a fresh attempt budget.
func (s *Server) rescheduleTaskRetest(w http.ResponseWriter, r *http.Request) {
	job, taskID, ok := s.retestTaskContext(w, r)
	if !ok {
		return
	}
	var req struct {
		RunAt        string `json:"run_at"`
		DelaySeconds int    `json:"delay_seconds"`
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	next := time.Now().UTC()
	if strings.TrimSpace(req.RunAt) != "" {
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(req.RunAt))
		if err != nil {
			writeErr(w, 422, "run_at must be RFC3339: "+err.Error())
			return
		}
		next = at.UTC()
	} else if req.DelaySeconds > 0 {
		next = next.Add(time.Duration(req.DelaySeconds) * time.Second)
	}
	updated, err := s.m.PG().RescheduleRetest(r.Context(), job.ID, next, s.approver(r))
	if errors.Is(err, db.ErrRetestNotClaimable) {
		writeErr(w, 409, "the retest is running; cancel it or wait for the attempt to finish")
		return
	}
	if err != nil {
		writeErr(w, 500, "reschedule retest: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "retest": retestView(updated), "next_run_at": updated.NextRunAt})
}

// runTaskRetest queues a job for immediate execution.
func (s *Server) runTaskRetest(w http.ResponseWriter, r *http.Request) {
	job, taskID, ok := s.retestTaskContext(w, r)
	if !ok {
		return
	}
	updated, err := s.m.PG().RunRetestNow(r.Context(), job.ID, time.Now().UTC())
	if errors.Is(err, db.ErrRetestNotClaimable) {
		writeErr(w, 409, "the retest is already running")
		return
	}
	if err != nil {
		writeErr(w, 500, "queue retest: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "retest": retestView(updated),
		"note": "queued; the worker picks it up on its next tick and revalidates every control"})
}
