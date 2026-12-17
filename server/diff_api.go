package server

// Differential identity-matrix runs (Step 7): the agent-facing identity_diff
// tool persists each matrix to diff_runs; this endpoint exposes them per task.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

const operationDiffTimeout = 3 * time.Minute

// POST /api/tasks/{id}/diff/run — dispatch an identity_diff matrix as an
// operation job (same gated ToolSet path the dashboard verify op uses).
func (s *Server) runTaskDiff(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var in json.RawMessage
	if !decodeOperationBody(w, r, &in) {
		return
	}
	// Cheap pre-check: the URL must parse and be in scope before queueing.
	var probe struct {
		URL        string `json:"url"`
		Identities []struct {
			Name string `json:"name"`
		} `json:"identities"`
	}
	_ = json.Unmarshal(in, &probe)
	if probe.URL == "" {
		writeErr(w, 400, "url is required")
		return
	}
	if len(probe.Identities) < 2 {
		writeErr(w, 400, "identities needs at least 2 entries")
		return
	}
	if msg, _ := gatePrecheck(r.Context(), t, "identity_diff", probe.URL); msg != "" {
		writeErr(w, 403, msg)
		return
	}
	job, created, err := s.admitOperation(r, db.OperationJobCreate{
		TaskID: taskIDInt(t), Kind: db.OperationIdentityDiff,
		Target:      probe.URL,
		DedupKey:    fmt.Sprintf("diff|%s", probe.URL),
		RequestedBy: s.approver(r),
	}, func(ctx context.Context) operationOutcome {
		return s.runDiffOperation(t, in, ctx)
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	code := http.StatusAccepted
	if !created {
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{
		"job_id": job.ID, "task_id": job.TaskID, "status": job.Status,
		"kind": job.Kind, "deduplicated": !created,
	})
}

func (s *Server) runDiffOperation(t *Task, toolInput json.RawMessage, ctx context.Context) operationOutcome {
	ctx, cancel := context.WithTimeout(ctx, operationDiffTimeout)
	defer cancel()
	ctx = operationGateContext(ctx, t)
	res, err := s.operationToolSet(t).IdentityDiffTool().Call(ctx, toolInput, nil)
	if err != nil {
		return operationOutcome{Status: db.OperationFailed, Error: err.Error()}
	}
	text := res.Flatten()
	if res.IsError {
		return operationOutcome{Status: db.OperationFailed, Error: text}
	}
	var out map[string]any
	if json.Unmarshal([]byte(text), &out) != nil {
		return operationOutcome{Status: db.OperationFailed, Error: "the diff matrix returned an unexpected result"}
	}
	summary := map[string]any{}
	for _, k := range []string{"diff_run_id", "verdict", "confidence"} {
		if v, ok := out[k]; ok {
			summary[k] = v
		}
	}
	if pairs, ok := out["pairs"].([]any); ok {
		summary["pairs"] = pairs
	}
	ref := ""
	if v, ok := out["diff_run_id"]; ok {
		ref = fmt.Sprint(v)
	}
	return operationOutcome{Status: db.OperationCompleted, ResultRef: ref, Result: summary}
}

// GET /api/tasks/{id}/diff-runs
func (s *Server) taskDiffRuns(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if t.Store == nil {
		writeErr(w, 503, "exploration store not available")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := t.Store.ListDiffRuns(r.Context(), limit)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if runs == nil {
		runs = []*db.DiffRun{}
	}
	writeJSON(w, 200, map[string]any{"diff_runs": runs, "count": len(runs)})
}
