package server

// Execution campaign HTTP API (Milestone C). Every handler resolves the task by
// path id, refuses campaigns that belong to another task, records the acting
// subject as the campaign actor, and delegates to the runtime in execution.go.
// Starting is the only write that changes execution mode; it requires an
// explicit authorize=true and an existing active strategy.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
)

// decodeExecutionBody decodes an optional JSON body with a byte cap. An empty
// body is valid (it means "use defaults").
func decodeExecutionBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "invalid body: "+err.Error())
		return false
	}
	return true
}

func (s *Server) executionTask(w http.ResponseWriter, r *http.Request) (*Task, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return nil, false
	}
	return t, true
}

// executionCampaign resolves the campaign named in the request body, or the
// task's live campaign when no id was given. A campaign of another task is
// reported as not found: campaign ids are global but scoped by task here.
func (s *Server) executionCampaign(w http.ResponseWriter, r *http.Request, t *Task, campaignID int64) (*db.ExecutionCampaign, bool) {
	ctx := r.Context()
	taskID := taskIDInt(t)
	var c *db.ExecutionCampaign
	var err error
	if campaignID > 0 {
		c, err = s.m.pg.GetExecutionCampaign(ctx, campaignID)
	} else {
		c, err = s.m.pg.GetActiveExecutionCampaign(ctx, taskID)
	}
	if errors.Is(err, db.ErrExecutionCampaignNotFound) {
		writeErr(w, 404, "no campaign found for this task")
		return nil, false
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, false
	}
	if c.TaskID != taskID {
		writeErr(w, 404, "no campaign found for this task")
		return nil, false
	}
	return c, true
}

// executionStatusPayload is shared by the dashboard handler and the agent tool.
func (s *Server) executionStatusPayload(ctx context.Context, t *Task) (map[string]any, error) {
	taskID := taskIDInt(t)
	payload := map[string]any{
		"task_id":  taskID,
		"modes":    []string{strategy.ModeSupervised, strategy.ModeAutonomous},
		"defaults": strategy.DefaultExecutionLimits(),
		"campaign": nil,
		"active":   false,
	}
	c, err := s.m.pg.GetActiveExecutionCampaign(ctx, taskID)
	switch {
	case err == nil:
		payload["campaign"] = s.executionCampaignView(c)
		payload["active"] = true
	case errors.Is(err, db.ErrExecutionCampaignNotFound):
		rows, lerr := s.m.pg.ListExecutionCampaigns(ctx, taskID, 1)
		if lerr != nil {
			return nil, lerr
		}
		if len(rows) > 0 {
			payload["last_campaign"] = s.executionCampaignView(rows[0])
		}
	default:
		return nil, err
	}
	latest, st, err := s.latestStrategy(ctx, taskID)
	switch {
	case err == nil:
		payload["strategy_version"] = latest.Version
		payload["strategy_status"] = latest.Status
		payload["plan_unavailable"] = st.Plan.Skipped
	case errors.Is(err, db.ErrStrategyNotFound):
		payload["strategy_version"] = 0
		payload["plan_unavailable"] = nil
	default:
		return nil, err
	}
	return payload, nil
}

// POST /api/tasks/{id}/execution/start
func (s *Server) startTaskExecution(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	var body struct {
		Mode      string                     `json:"mode"`
		Authorize bool                       `json:"authorize"`
		Reason    string                     `json:"reason"`
		Limits    *strategy.ExecutionLimits  `json:"limits"`
		Inputs    map[string]json.RawMessage `json:"inputs"`
	}
	if !decodeExecutionBody(w, r, &body) {
		return
	}
	body.Mode = strings.TrimSpace(body.Mode)
	if !strategy.ValidExecMode(body.Mode) {
		writeErr(w, 400, "mode must be \"supervised\" or \"autonomous\"")
		return
	}
	if !body.Authorize {
		writeErr(w, 400, "starting an execution campaign requires explicit authorization (authorize=true)")
		return
	}
	limits := strategy.DefaultExecutionLimits()
	if body.Limits != nil {
		limits = *body.Limits
	}
	if err := strategy.ValidateExecutionLimits(limits); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	c, err := s.startExecutionCampaign(r.Context(), t, execStartRequest{
		Mode: body.Mode, Authorize: true, Limits: limits, Reason: body.Reason,
		Inputs: body.Inputs, Actor: s.approver(r),
	})
	if errors.Is(err, db.ErrExecutionCampaignActive) {
		writeErr(w, 409, "another execution campaign is already active for this task")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{
		"task_id": taskIDInt(t), "campaign": s.executionCampaignView(c),
		"note": "The campaign dispatches only through the normal admission pipeline. Pause or cancel it at any time; the target gate, scope, tool enablement and authorization are re-checked on every operation.",
	})
}

// GET /api/tasks/{id}/execution
func (s *Server) getTaskExecution(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	payload, err := s.executionStatusPayload(r.Context(), t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, payload)
}

// GET /api/tasks/{id}/execution/history
func (s *Server) getTaskExecutionHistory(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListExecutionCampaigns(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, c := range rows {
		out = append(out, s.executionCampaignView(c))
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "campaigns": out, "count": len(out)})
}

// GET /api/tasks/{id}/execution/events?campaign=&limit=
func (s *Server) getTaskExecutionEvents(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	campaignID, _ := strconv.ParseInt(r.URL.Query().Get("campaign"), 10, 64)
	if campaignID > 0 {
		if _, ok := s.executionCampaign(w, r, t, campaignID); !ok {
			return
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListExecutionEvents(ctx, campaignID, taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, e := range rows {
		out = append(out, executionEventView(e))
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "campaign_id": campaignID, "events": out, "count": len(out),
	})
}

// POST /api/tasks/{id}/execution/pause
func (s *Server) pauseTaskExecution(w http.ResponseWriter, r *http.Request) {
	s.executionControl(w, r, "pause")
}

// POST /api/tasks/{id}/execution/resume
func (s *Server) resumeTaskExecution(w http.ResponseWriter, r *http.Request) {
	s.executionControl(w, r, "resume")
}

// POST /api/tasks/{id}/execution/cancel
func (s *Server) cancelTaskExecution(w http.ResponseWriter, r *http.Request) {
	s.executionControl(w, r, "cancel")
}

func (s *Server) executionControl(w http.ResponseWriter, r *http.Request, action string) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	var body struct {
		Campaign int64  `json:"campaign"`
		Reason   string `json:"reason"`
	}
	if !decodeExecutionBody(w, r, &body) {
		return
	}
	c, ok := s.executionCampaign(w, r, t, body.Campaign)
	if !ok {
		return
	}
	ctx := r.Context()
	actor := s.approver(r)
	var err error
	switch action {
	case "pause":
		err = s.pauseExecutionCampaign(ctx, c, body.Reason)
	case "resume":
		err = s.resumeExecutionCampaign(ctx, c, actor)
	case "cancel":
		err = s.cancelExecutionCampaign(ctx, c, body.Reason, actor)
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	updated, err := s.m.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "action": action, "campaign": s.executionCampaignView(updated),
	})
}

// POST /api/tasks/{id}/execution/approve
func (s *Server) approveTaskExecution(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	var body struct {
		Campaign  int64           `json:"campaign"`
		Tool      string          `json:"tool"`
		Operation string          `json:"operation"`
		Approve   *bool           `json:"approve"`
		Input     json.RawMessage `json:"input"`
		Reason    string          `json:"reason"`
	}
	if !decodeExecutionBody(w, r, &body) {
		return
	}
	if body.Approve == nil {
		writeErr(w, 400, "approve is required (true or false)")
		return
	}
	c, ok := s.executionCampaign(w, r, t, body.Campaign)
	if !ok {
		return
	}
	ctx := r.Context()
	err := s.approveExecution(ctx, c, strings.TrimSpace(body.Tool), strings.TrimSpace(body.Operation),
		*body.Approve, body.Input, body.Reason, s.approver(r))
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	updated, err := s.m.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "approved": *body.Approve, "campaign": s.executionCampaignView(updated),
		"note": "The decision was recorded and the campaign resumed. Dispatch still passes through admission; supplied input is held in memory only and never persisted.",
	})
}

// GET /api/tasks/{id}/execution/limits
func (s *Server) getTaskExecutionLimits(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	payload := map[string]any{
		"task_id":     taskIDInt(t),
		"defaults":    strategy.DefaultExecutionLimits(),
		"limits":      strategy.DefaultExecutionLimits(),
		"campaign_id": nil,
	}
	c, err := s.m.pg.GetActiveExecutionCampaign(ctx, taskIDInt(t))
	switch {
	case err == nil:
		payload["limits"] = execStrategyLimits(c.Limits)
		payload["campaign_id"] = c.ID
	case !errors.Is(err, db.ErrExecutionCampaignNotFound):
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, payload)
}

// PUT /api/tasks/{id}/execution/limits
func (s *Server) updateTaskExecutionLimits(w http.ResponseWriter, r *http.Request) {
	if !s.requireExecutionPG(w) {
		return
	}
	t, ok := s.executionTask(w, r)
	if !ok {
		return
	}
	var body struct {
		Campaign int64                     `json:"campaign"`
		Limits   *strategy.ExecutionLimits `json:"limits"`
	}
	if !decodeExecutionBody(w, r, &body) {
		return
	}
	if body.Limits == nil {
		writeErr(w, 400, "limits is required")
		return
	}
	if err := strategy.ValidateExecutionLimits(*body.Limits); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	c, ok := s.executionCampaign(w, r, t, body.Campaign)
	if !ok {
		return
	}
	if db.CampaignTerminal(c.State) {
		writeErr(w, 409, "the campaign is already "+c.State+"; limits cannot be changed")
		return
	}
	if err := s.m.pg.SetCampaignLimits(r.Context(), c.ID, execDBLimits(*body.Limits)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "campaign_id": c.ID, "limits": *body.Limits,
		"note": "Limits were persisted on the campaign and apply from its next cycle.",
	})
}

// --- agent-facing capability (advanced_tool action=execution*) ---

// AdvancedExecutionStatus returns the live campaign, its limits/usage and the
// strategy's unavailable operations. It never controls anything.
func (s *Server) AdvancedExecutionStatus(ctx context.Context, taskID int64) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	return s.executionStatusPayload(ctx, t)
}

// AdvancedExecutionStart lets an agent start a campaign for its task. While
// autonomous execution is enabled the default is an autonomous campaign: the
// loop dispatches every planned operation without an approval step, so the
// agent can take a target from strategy to execution on its own. Supervised mode
// remains available and waits for an operator approval per operation.
func (s *Server) AdvancedExecutionStart(ctx context.Context, taskID int64, mode string, limits json.RawMessage) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = strategy.ModeAutonomous
	}
	if !strategy.ValidExecMode(m) {
		return nil, fmt.Errorf("mode must be %q or %q", strategy.ModeSupervised, strategy.ModeAutonomous)
	}
	l := strategy.DefaultExecutionLimits()
	if len(limits) > 0 {
		if err := json.Unmarshal(limits, &l); err != nil {
			return nil, errors.New("invalid limits: " + err.Error())
		}
	}
	c, err := s.startExecutionCampaign(ctx, t, execStartRequest{
		Mode: m, Authorize: true, Limits: l, Actor: "agent",
		Reason: m + " campaign started by the agent",
	})
	if err != nil {
		return nil, err
	}
	note := "Autonomous campaign: every planned operation is dispatched without an approval step through the normal admission path."
	if m == strategy.ModeSupervised {
		note = "Supervised campaign: each operation waits for an operator approval from the dashboard."
	}
	return map[string]any{"campaign": s.executionCampaignView(c), "note": note}, nil
}

// AdvancedExecutionControl pauses, resumes or cancels the task's live campaign.
func (s *Server) AdvancedExecutionControl(ctx context.Context, taskID int64, action, reason string) (any, error) {
	if _, ok := s.m.Task(strconv.FormatInt(taskID, 10)); !ok {
		return nil, errors.New("task not found")
	}
	c, err := s.m.pg.GetActiveExecutionCampaign(ctx, taskID)
	if errors.Is(err, db.ErrExecutionCampaignNotFound) {
		return nil, errors.New("this task has no active campaign")
	}
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pause":
		err = s.pauseExecutionCampaign(ctx, c, firstNonEmptyExec(reason, "paused by the agent"))
	case "resume":
		// The agent may resume any campaign it is driving; an operator stop is a
		// cancel, which stays permanent.
		err = s.resumeExecutionCampaign(ctx, c, "agent")
	case "cancel":
		err = s.cancelExecutionCampaign(ctx, c, reason, "agent")
	default:
		return nil, errors.New("action must be pause, resume or cancel")
	}
	if err != nil {
		return nil, err
	}
	updated, err := s.m.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"action": action, "campaign": s.executionCampaignView(updated)}, nil
}
