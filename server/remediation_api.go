package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

// Milestone D: remediation intelligence and lifecycle.
//
// The remediation package decides recommendations, legal transitions and the
// before/after comparison outcome. This adapter loads findings, verification
// runs and stored lifecycles, persists transitions and comparisons, and renders
// them. Marking a fix applied never resolves a finding: only a recorded
// comparison between two independent verification runs can.

// remediationPaths reduces stored attack paths (or a fresh derivation) to the
// path context a recommendation cites.
func (s *Server) remediationPaths(ctx context.Context, facts *attackgraph.Input, taskID int64) []remediation.PathContext {
	pg := s.m.PG()
	if pg != nil {
		if rows, err := pg.ListAttackPaths(ctx, taskID, 200); err == nil && len(rows) > 0 {
			out := make([]remediation.PathContext, 0, len(rows))
			for _, p := range rows {
				out = append(out, remediation.PathContext{
					Signature: p.Signature, State: p.State, Risk: p.Risk, Findings: p.Findings,
				})
			}
			return out
		}
	}
	derived := deriveAttackPaths(facts)
	out := make([]remediation.PathContext, 0, len(derived.Assessments))
	for _, a := range derived.Assessments {
		out = append(out, remediation.PathContext{
			Signature: a.Signature, State: string(a.State), Risk: a.Risk, Findings: a.Findings,
		})
	}
	return out
}

func findingAssets(f attackgraph.Finding, assets []attackgraph.Asset) []attackgraph.Asset {
	want := map[int64]bool{}
	for _, id := range f.AssetIDs {
		want[id] = true
	}
	var out []attackgraph.Asset
	for _, a := range assets {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	return out
}

// getTaskRemediation lists every finding with its derived recommendation and
// stored lifecycle. It is read-only; an absent record renders as "open" and is
// not written.
func (s *Server) getTaskRemediation(w http.ResponseWriter, r *http.Request) {
	facts, taskID, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	pg := s.m.PG()
	ctx := r.Context()
	records := map[int64]*db.RemediationRecord{}
	if pg != nil {
		rows, err := pg.ListRemediationRecords(ctx, taskID, 1000)
		if err != nil {
			writeErr(w, 500, "read remediation records: "+err.Error())
			return
		}
		for _, rec := range rows {
			records[rec.FindingID] = rec
		}
	}
	paths := s.remediationPaths(ctx, facts, taskID)
	items := make([]map[string]any, 0, len(facts.Findings))
	counts := map[string]int{}
	for _, f := range facts.Findings {
		rec := remediation.Recommend(f, findingAssets(f, facts.Assets), paths)
		state := string(remediation.LifeOpen)
		var stored any
		if row := records[f.ID]; row != nil {
			state = row.State
			stored = row
		}
		counts[state]++
		items = append(items, map[string]any{
			"finding_id": f.ID, "name": f.Name, "vuln_class": f.VulnClass,
			"severity": f.Severity, "state": state, "record": stored,
			"recommendation": rec,
		})
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskID, "items": items, "counts": counts, "count": len(items),
		"note": "an 'applied' mark is an operator statement, never evidence; only an independent retest comparison resolves a finding",
	})
}

// getFindingRemediation returns one finding's record with its verification
// comparisons and lifecycle history.
func (s *Server) getFindingRemediation(w http.ResponseWriter, r *http.Request) {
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
	ctx := r.Context()
	rec, err := pg.GetRemediationRecord(ctx, findingID)
	if err != nil {
		writeErr(w, 500, "read remediation record: "+err.Error())
		return
	}
	if rec != nil && rec.TaskID != taskIDInt(t) {
		rec = nil
	}
	if rec == nil {
		writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "finding_id": findingID,
			"record": nil, "verifications": []any{}, "events": []any{}})
		return
	}
	verifications, err := pg.ListRemediationVerifications(ctx, rec.ID, 50)
	if err != nil {
		writeErr(w, 500, "read remediation verifications: "+err.Error())
		return
	}
	events, err := pg.ListRemediationEvents(ctx, rec.ID, 100)
	if err != nil {
		writeErr(w, 500, "read remediation events: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "finding_id": findingID,
		"record": rec, "verifications": verifications, "events": events})
}

// remediationRecommendation rebuilds the recommendation for one finding.
func (s *Server) remediationRecommendation(ctx context.Context, taskID, findingID int64) (remediation.Recommendation, error) {
	facts, err := s.m.PG().AttackGraphInput(taskID)
	if err != nil {
		return remediation.Recommendation{}, err
	}
	for _, f := range facts.Findings {
		if f.ID != findingID {
			continue
		}
		return remediation.Recommend(f, findingAssets(f, facts.Assets),
			s.remediationPaths(ctx, facts, taskID)), nil
	}
	return remediation.Recommendation{}, db.ErrFindingNotFound
}

// transitionTaskRemediation applies one validated lifecycle action.
func (s *Server) transitionTaskRemediation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	findingID, ok := parsePathID(w, r, "finding_id")
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
		Owner  string `json:"owner"`
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	ctx := r.Context()
	finding, err := t.Store.Finding(findingID)
	if err != nil {
		writeErr(w, 500, "read finding: "+err.Error())
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if finding.TaskID == nil || *finding.TaskID != taskIDInt(t) {
		writeErr(w, 409, "finding does not belong to this task")
		return
	}
	rec, err := s.remediationRecommendation(ctx, taskIDInt(t), findingID)
	if err != nil && !errors.Is(err, db.ErrFindingNotFound) {
		writeErr(w, 500, err.Error())
		return
	}
	stored, err := pg.EnsureRemediationRecord(ctx, taskIDInt(t), findingID, rec, s.approver(r))
	if err != nil {
		writeErr(w, 500, "ensure remediation record: "+err.Error())
		return
	}
	next, err := remediation.Transition(remediation.LifecycleState(stored.State),
		remediation.LifecycleAction(strings.TrimSpace(req.Action)))
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	if next == remediation.LifecycleState(stored.State) {
		writeJSON(w, 200, map[string]any{"record": stored, "changed": false,
			"note": "the action is a no-op for this state"})
		return
	}
	updated, err := pg.TransitionRemediation(ctx, taskIDInt(t), findingID,
		stored.State, string(next), strings.TrimSpace(req.Owner), req.Reason, s.approver(r))
	if errors.Is(err, db.ErrRemediationStateChanged) {
		writeErr(w, 409, "the record changed while this action was being applied; reload and retry")
		return
	}
	if err != nil {
		writeErr(w, 500, "apply remediation transition: "+err.Error())
		return
	}
	note := "state advanced"
	if next == remediation.LifeApplied {
		note = "the fix is marked applied; this is an operator statement and does not resolve the finding"
	}
	writeJSON(w, 200, map[string]any{"record": updated, "changed": true, "state": updated.State,
		"requires_verification": next == remediation.LifeApplied || next == remediation.LifeVerificationPending,
		"note":                  note})
}

// verificationSnapshot maps one stored run to the comparison snapshot.
func verificationSnapshot(run *db.FindingVerificationRun, severity string) remediation.Snapshot {
	outcome := run.Outcome
	if outcome == "" {
		outcome = outcomeFromState(run.State, run.Requests)
	}
	hasEvidence := len(strings.TrimSpace(string(run.Evidence))) > 2 &&
		outcome != string(verificationBlocked) && outcome != string(verificationFailed)
	return remediation.Snapshot{
		Outcome: outcome, POE: run.POE, Severity: severity, HasEvidence: hasEvidence,
	}
}

const (
	verificationBlocked = "blocked"
	verificationFailed  = "failed"
)

// outcomeFromState maps a pre-Milestone-D run's engine state to the explicit
// outcome vocabulary.
func outcomeFromState(state string, requests int) string {
	switch state {
	case db.VerificationRunConfirmed:
		return "confirmed"
	case db.VerificationRunLikely, db.VerificationRunSuspected:
		return "likely"
	case db.VerificationRunRejected:
		return "not_reproduced"
	case db.VerificationRunInconclusive:
		return "inconclusive"
	case db.VerificationRunNotTested:
		if requests == 0 {
			return string(verificationBlocked)
		}
		return "not_applicable"
	case db.VerificationRunVerificationFailed:
		return string(verificationFailed)
	}
	return "inconclusive"
}

// verifyTaskRemediation compares the newest two independent verification runs of
// a verification_pending finding and applies the justified state. It sends
// nothing: the operator runs the verification through the normal engine first.
func (s *Server) verifyTaskRemediation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	findingID, ok := parsePathID(w, r, "finding_id")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	ctx := r.Context()
	rec, err := pg.GetRemediationRecord(ctx, findingID)
	if err != nil {
		writeErr(w, 500, "read remediation record: "+err.Error())
		return
	}
	if rec == nil || rec.TaskID != taskIDInt(t) {
		writeErr(w, 404, "no remediation record exists for this finding")
		return
	}
	if remediation.LifecycleState(rec.State) != remediation.LifeVerificationPending {
		writeErr(w, 422, fmt.Sprintf("verification applies only to a verification_pending record (current: %s)", rec.State))
		return
	}
	finding, err := t.Store.Finding(findingID)
	if err != nil {
		writeErr(w, 500, "read finding: "+err.Error())
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	runs, err := pg.ListFindingVerifications(ctx, findingID, 2)
	if err != nil {
		writeErr(w, 500, "read verification runs: "+err.Error())
		return
	}
	if len(runs) < 2 {
		writeErr(w, 422, "two independent verification runs are required: one recorded before the fix and one after it")
		return
	}
	before, after := runs[1], runs[0]
	comparison := remediation.Compare(
		verificationSnapshot(before, finding.Severity),
		verificationSnapshot(after, finding.Severity))
	next, err := remediation.VerificationState(remediation.LifecycleState(rec.State), comparison)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	raw, _ := json.Marshal(comparison)
	beforeID, afterID := before.ID, after.ID
	updated, sv, err := pg.ApplyRemediationVerification(ctx, taskIDInt(t), findingID, string(next),
		db.RemediationVerification{
			BeforeVerificationID: &beforeID, AfterVerificationID: &afterID,
			Outcome: string(comparison.Outcome), Comparison: raw,
			Reason: firstLine(req.Reason, 300), CreatedBy: s.approver(r),
		})
	if err != nil {
		if errors.Is(err, db.ErrRemediationStateChanged) {
			writeErr(w, 409, "the record changed while verification was being applied; reload and retry")
			return
		}
		writeErr(w, 500, "apply remediation verification: "+err.Error())
		return
	}
	if next == remediation.LifeResolved || next == remediation.LifePartiallyResolved {
		log.Printf("[remediation] task %d finding %d -> %s after independent verification", taskIDInt(t), findingID, next)
	}
	// The applied comparison changed recorded evidence: re-derive path state and
	// risk so the stored graph and the strategy context see the recalculated risk.
	if _, rerr := s.refreshAttackPathsForTask(ctx, taskIDInt(t)); rerr != nil {
		log.Printf("[remediation] task %d path refresh: %v", taskIDInt(t), rerr)
	}
	writeJSON(w, 200, map[string]any{"record": updated, "verification": sv,
		"comparison": comparison, "state": updated.State,
		"note": comparison.Reason})
}

// getTaskRemediationTimeline lists the task's before/after comparisons.
func (s *Server) getTaskRemediationTimeline(w http.ResponseWriter, r *http.Request) {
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
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	verifications, err := pg.ListRemediationVerificationsByTask(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "read remediation verifications: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "verifications": verifications,
		"generated_at": time.Now().UTC()})
}
