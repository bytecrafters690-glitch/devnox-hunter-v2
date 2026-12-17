package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Autonomous execution persistence (migration 0015). Campaigns are additive
// rows; the actual tool runs stay in tool_runs and are created only through the
// existing admission path. Events and checkpoints are append-only.

// Campaign lifecycle states.
const (
	CampaignCreated         = "created"
	CampaignReady           = "ready"
	CampaignRunning         = "running"
	CampaignWaitingApproval = "waiting_approval"
	CampaignPaused          = "paused"
	CampaignStopping        = "stopping"
	CampaignCompleted       = "completed"
	CampaignCancelled       = "cancelled"
	CampaignFailed          = "failed"
	CampaignBudgetExhausted = "budget_exhausted"
)

// Execution modes.
const (
	ExecutionModeSupervised = "supervised"
	ExecutionModeAutonomous = "autonomous"
)

var (
	ErrExecutionCampaignNotFound = errors.New("execution campaign does not exist")
	ErrExecutionCampaignActive   = errors.New("an execution campaign is already active for this task")
)

// ValidCampaignState reports whether s is a campaign lifecycle state.
func ValidCampaignState(s string) bool {
	switch s {
	case CampaignCreated, CampaignReady, CampaignRunning, CampaignWaitingApproval,
		CampaignPaused, CampaignStopping, CampaignCompleted, CampaignCancelled,
		CampaignFailed, CampaignBudgetExhausted:
		return true
	}
	return false
}

// CampaignTerminal reports whether a state admits no further work.
func CampaignTerminal(s string) bool {
	switch s {
	case CampaignCompleted, CampaignCancelled, CampaignFailed, CampaignBudgetExhausted:
		return true
	}
	return false
}

// ValidExecutionMode reports whether m is a supported execution mode.
func ValidExecutionMode(m string) bool {
	return m == ExecutionModeSupervised || m == ExecutionModeAutonomous
}

// ExecutionLimits bounds one campaign. The zero value is never used: the
// orchestrator fills defaults before persisting.
type ExecutionLimits struct {
	MaxOperations           int `json:"max_operations"`
	MaxOperationsPerVersion int `json:"max_operations_per_version"`
	MaxParallel             int `json:"max_parallel"`
	MaxDepth                int `json:"max_depth"`
	MaxDurationMinutes      int `json:"max_duration_minutes"`
	OperationTimeoutSeconds int `json:"operation_timeout_seconds"`
	MaxRetries              int `json:"max_retries"`
	MaxConsecutiveFailures  int `json:"max_consecutive_failures"`
	MaxRepeatedOperations   int `json:"max_repeated_operations"`
	MaxBudget               int `json:"max_budget"`
}

// ExecutionUsage is the campaign's accumulated counters. Attempts is keyed by
// "tool/operation"; PerVersion by strategy version string.
type ExecutionUsage struct {
	Operations          int            `json:"operations"`
	Completed           int            `json:"completed"`
	Failed              int            `json:"failed"`
	Rejected            int            `json:"rejected"`
	PerVersion          map[string]int `json:"per_version,omitempty"`
	Attempts            map[string]int `json:"attempts,omitempty"`
	ConsecutiveFailures int            `json:"consecutive_failures"`
	StartedAt           *time.Time     `json:"started_at,omitempty"`
}

func (u *ExecutionUsage) normalise() {
	if u.PerVersion == nil {
		u.PerVersion = map[string]int{}
	}
	if u.Attempts == nil {
		u.Attempts = map[string]int{}
	}
}

// ExecutionCampaign is one persisted campaign.
type ExecutionCampaign struct {
	ID              int64           `json:"id"`
	TaskID          int64           `json:"task_id"`
	State           string          `json:"state"`
	Mode            string          `json:"mode"`
	StrategyVersion int             `json:"strategy_version"`
	AuthorizedBy    string          `json:"authorized_by"`
	AuthorizedAt    *time.Time      `json:"authorized_at,omitempty"`
	Limits          ExecutionLimits `json:"limits"`
	Usage           ExecutionUsage  `json:"usage"`
	PendingDecision json.RawMessage `json:"pending_decision,omitempty"`
	CurrentRunID    *int64          `json:"current_run_id,omitempty"`
	LastDecision    json.RawMessage `json:"last_decision,omitempty"`
	StopReason      string          `json:"stop_reason,omitempty"`
	StopLimit       string          `json:"stop_limit,omitempty"`
	LastError       string          `json:"last_error,omitempty"`
	CreatedBy       string          `json:"created_by,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	EndedAt         *time.Time      `json:"ended_at,omitempty"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// ExecutionCampaignCreate is the input to CreateExecutionCampaign.
type ExecutionCampaignCreate struct {
	TaskID       int64
	Mode         string
	Limits       ExecutionLimits
	AuthorizedBy string
	CreatedBy    string
}

// ExecutionEvent is one append-only audit entry. Reason/detail must never carry
// credentials, tokens or request bodies.
type ExecutionEvent struct {
	ID              int64           `json:"id"`
	CampaignID      int64           `json:"campaign_id"`
	TaskID          int64           `json:"task_id"`
	Kind            string          `json:"kind"`
	StrategyVersion int             `json:"strategy_version"`
	ToolID          string          `json:"tool_id,omitempty"`
	Operation       string          `json:"operation,omitempty"`
	RunID           *int64          `json:"run_id,omitempty"`
	Outcome         string          `json:"outcome,omitempty"`
	Reason          string          `json:"reason,omitempty"`
	Detail          json.RawMessage `json:"detail,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

// ExecutionCheckpoint is one per-cycle snapshot.
type ExecutionCheckpoint struct {
	ID              int64           `json:"id"`
	CampaignID      int64           `json:"campaign_id"`
	TaskID          int64           `json:"task_id"`
	State           string          `json:"state"`
	StrategyVersion int             `json:"strategy_version"`
	Usage           ExecutionUsage  `json:"usage"`
	LastDecision    json.RawMessage `json:"last_decision,omitempty"`
	LastEventID     int64           `json:"last_event_id"`
	Note            string          `json:"note,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

const executionCampaignCols = `id, task_id, state, mode, strategy_version, authorized_by,
authorized_at, limits::text, usage::text, pending_decision::text, current_run_id,
last_decision::text, stop_reason, stop_limit, last_error, created_by, created_at, started_at,
ended_at, updated_at`

func scanExecutionCampaign(row interface{ Scan(...any) error }) (*ExecutionCampaign, error) {
	c := &ExecutionCampaign{}
	var limits, usage sql.NullString
	var pending, lastDecision sql.NullString
	var authorized, started, ended sql.NullTime
	var runID sql.NullInt64
	if err := row.Scan(&c.ID, &c.TaskID, &c.State, &c.Mode, &c.StrategyVersion, &c.AuthorizedBy,
		&authorized, &limits, &usage, &pending, &runID, &lastDecision, &c.StopReason,
		&c.StopLimit, &c.LastError, &c.CreatedBy, &c.CreatedAt, &started, &ended, &c.UpdatedAt); err != nil {
		return nil, err
	}
	if limits.Valid && limits.String != "" {
		if err := json.Unmarshal([]byte(limits.String), &c.Limits); err != nil {
			return nil, fmt.Errorf("campaign %d limits: %w", c.ID, err)
		}
	}
	if usage.Valid && usage.String != "" {
		if err := json.Unmarshal([]byte(usage.String), &c.Usage); err != nil {
			return nil, fmt.Errorf("campaign %d usage: %w", c.ID, err)
		}
	}
	c.Usage.normalise()
	if pending.Valid && pending.String != "" {
		c.PendingDecision = json.RawMessage(pending.String)
	}
	if lastDecision.Valid && lastDecision.String != "" {
		c.LastDecision = json.RawMessage(lastDecision.String)
	}
	if authorized.Valid {
		t := authorized.Time
		c.AuthorizedAt = &t
	}
	if started.Valid {
		t := started.Time
		c.StartedAt = &t
	}
	if ended.Valid {
		t := ended.Time
		c.EndedAt = &t
	}
	if runID.Valid {
		v := runID.Int64
		c.CurrentRunID = &v
	}
	return c, nil
}

// CreateExecutionCampaign inserts a campaign in the created state. The partial
// unique index rejects a second live campaign for the task atomically.
func (d *DB) CreateExecutionCampaign(ctx context.Context, in ExecutionCampaignCreate) (*ExecutionCampaign, error) {
	if in.TaskID <= 0 {
		return nil, errors.New("execution campaign needs a task")
	}
	if !ValidExecutionMode(in.Mode) {
		return nil, fmt.Errorf("invalid execution mode %q", in.Mode)
	}
	limits, err := json.Marshal(in.Limits)
	if err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `INSERT INTO execution_campaigns
 (task_id, state, mode, limits, authorized_by, authorized_at, created_by)
 VALUES ($1,$2,$3,$4::jsonb,$5,now(),$6)
 RETURNING `+executionCampaignCols,
		in.TaskID, CampaignCreated, in.Mode, string(limits), in.AuthorizedBy, in.CreatedBy)
	c, err := scanExecutionCampaign(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrExecutionCampaignActive
		}
		return nil, err
	}
	return c, nil
}

// GetExecutionCampaign reads one campaign by id.
func (d *DB) GetExecutionCampaign(ctx context.Context, id int64) (*ExecutionCampaign, error) {
	row := d.QueryRowContext(ctx, `SELECT `+executionCampaignCols+` FROM execution_campaigns WHERE id=$1`, id)
	c, err := scanExecutionCampaign(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExecutionCampaignNotFound
	}
	return c, err
}

// GetActiveExecutionCampaign returns the live campaign for a task, if any.
func (d *DB) GetActiveExecutionCampaign(ctx context.Context, taskID int64) (*ExecutionCampaign, error) {
	row := d.QueryRowContext(ctx, `SELECT `+executionCampaignCols+` FROM execution_campaigns
 WHERE task_id=$1 AND state NOT IN ('completed','cancelled','failed','budget_exhausted')
 ORDER BY id DESC LIMIT 1`, taskID)
	c, err := scanExecutionCampaign(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExecutionCampaignNotFound
	}
	return c, err
}

// ListExecutionCampaigns lists campaigns newest first.
func (d *DB) ListExecutionCampaigns(ctx context.Context, taskID int64, limit int) ([]*ExecutionCampaign, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+executionCampaignCols+` FROM execution_campaigns
 WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExecutionCampaign{}
	for rows.Next() {
		c, err := scanExecutionCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// campaignExecer is implemented by *DB and *sql.Tx so a lifecycle step can be
// composed inside one transaction without holding it during tool execution.
type campaignExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// transitionCampaignSQL builds the compare-and-set update shared by the public
// transition helpers.
func transitionCampaignSQL(id int64, from []string, to, stopReason, stopLimit, lastError string) (string, []any, error) {
	if !ValidCampaignState(to) {
		return "", nil, fmt.Errorf("invalid campaign state %q", to)
	}
	args := []any{id, to, CampaignTerminal(to)}
	where := "id=$1"
	if len(from) > 0 {
		ph := make([]string, 0, len(from))
		for _, s := range from {
			if !ValidCampaignState(s) {
				return "", nil, fmt.Errorf("invalid campaign state %q", s)
			}
			args = append(args, s)
			ph = append(ph, fmt.Sprintf("$%d", len(args)))
		}
		where += " AND state IN (" + strings.Join(ph, ",") + ")"
	}
	args = append(args, stopReason, stopLimit, lastError)
	n := len(args)
	return `UPDATE execution_campaigns SET
  state=$2,
  started_at=CASE WHEN $2='running' THEN COALESCE(started_at, now()) ELSE started_at END,
  ended_at=CASE WHEN $3 THEN now() ELSE ended_at END,
  stop_reason=CASE WHEN $` + fmt.Sprint(n-2) + `<>'' THEN $` + fmt.Sprint(n-2) + ` ELSE stop_reason END,
  stop_limit=CASE WHEN $` + fmt.Sprint(n-1) + `<>'' THEN $` + fmt.Sprint(n-1) + ` ELSE stop_limit END,
  last_error=CASE WHEN $` + fmt.Sprint(n) + `<>'' THEN $` + fmt.Sprint(n) + ` ELSE last_error END,
  updated_at=now()
WHERE ` + where, args, nil
}

func execCampaignTransition(ctx context.Context, ex campaignExecer, id int64, from []string, to, stopReason, stopLimit, lastError string) (bool, error) {
	query, args, err := transitionCampaignSQL(id, from, to, stopReason, stopLimit, lastError)
	if err != nil {
		return false, err
	}
	res, err := ex.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// TransitionExecutionCampaign applies a compare-and-set state change. from is the
// set of states the caller accepts; an empty from means "any state". It returns
// false when the campaign was concurrently moved (or does not exist).
func (d *DB) TransitionExecutionCampaign(ctx context.Context, id int64, from []string, to, stopReason, stopLimit, lastError string) (bool, error) {
	return execCampaignTransition(ctx, d, id, from, to, stopReason, stopLimit, lastError)
}

// TransitionExecutionCampaignWithEvent performs the compare-and-set transition and
// appends the matching event in one transaction. The event is written only when
// the transition won, so a terminal state is never visible without its terminal
// event (or vice versa).
func (d *DB) TransitionExecutionCampaignWithEvent(ctx context.Context, id int64, from []string, to, stopReason, stopLimit, lastError string, ev ExecutionEvent) (bool, int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	ok, err := execCampaignTransition(ctx, tx, id, from, to, stopReason, stopLimit, lastError)
	if err != nil || !ok {
		return ok, 0, err
	}
	eventID, err := insertExecutionEvent(ctx, tx, ev)
	if err != nil {
		return false, 0, err
	}
	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	return true, eventID, nil
}

// SetCampaignDecision records the latest decision and (for supervised mode) the
// pending approval checkpoint. A nil pending clears the field.
func (d *DB) SetCampaignDecision(ctx context.Context, id int64, strategyVersion int, last, pending any) error {
	lastRaw, err := marshalNullable(last)
	if err != nil {
		return err
	}
	pendingRaw, err := marshalNullable(pending)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE execution_campaigns SET
  strategy_version=$2, last_decision=$3::jsonb, pending_decision=$4::jsonb, updated_at=now()
WHERE id=$1`, id, strategyVersion, lastRaw, pendingRaw)
	return err
}

// SetCampaignCurrentRun records (or clears) the in-flight run id.
func (d *DB) SetCampaignCurrentRun(ctx context.Context, id int64, runID *int64) error {
	var arg any
	if runID != nil {
		arg = *runID
	}
	_, err := d.ExecContext(ctx, `UPDATE execution_campaigns SET current_run_id=$2, updated_at=now() WHERE id=$1`, id, arg)
	return err
}

// SetCampaignUsage stores the accumulated counters.
func (d *DB) SetCampaignUsage(ctx context.Context, id int64, usage ExecutionUsage) error {
	usage.normalise()
	raw, err := json.Marshal(usage)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE execution_campaigns SET usage=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(raw))
	return err
}

// SetCampaignUsageWithEvent stores the counters and appends the outcome event in
// one transaction. A completed operation therefore always has both its usage
// increment and its operation_completed event, even if the process dies right
// after this call.
func (d *DB) SetCampaignUsageWithEvent(ctx context.Context, id int64, usage ExecutionUsage, ev ExecutionEvent) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	usage.normalise()
	raw, err := json.Marshal(usage)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE execution_campaigns SET usage=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(raw)); err != nil {
		return 0, err
	}
	eventID, err := insertExecutionEvent(ctx, tx, ev)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return eventID, nil
}

// SetCampaignStrategyVersion records the version the loop is operating on.
func (d *DB) SetCampaignStrategyVersion(ctx context.Context, id int64, version int) error {
	_, err := d.ExecContext(ctx, `UPDATE execution_campaigns SET strategy_version=$2, updated_at=now() WHERE id=$1`, id, version)
	return err
}

// SetCampaignLimits replaces the limits; the running loop reads them on its next
// cycle.
func (d *DB) SetCampaignLimits(ctx context.Context, id int64, limits ExecutionLimits) error {
	raw, err := json.Marshal(limits)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE execution_campaigns SET limits=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(raw))
	return err
}

func marshalNullable(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(raw), nil
}

// insertExecutionEvent appends one event through either the pool or an open
// transaction.
func insertExecutionEvent(ctx context.Context, ex campaignExecer, ev ExecutionEvent) (int64, error) {
	detail, err := marshalNullable(ev.Detail)
	if err != nil {
		return 0, err
	}
	var run any
	if ev.RunID != nil {
		run = *ev.RunID
	}
	var id int64
	err = ex.QueryRowContext(ctx, `INSERT INTO execution_events
 (campaign_id, task_id, kind, strategy_version, tool_id, operation, run_id, outcome, reason, detail)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb) RETURNING id`,
		ev.CampaignID, ev.TaskID, ev.Kind, ev.StrategyVersion, ev.ToolID, ev.Operation,
		run, ev.Outcome, ev.Reason, detail).Scan(&id)
	return id, err
}

// RecordExecutionEvent appends one event and returns its id.
func (d *DB) RecordExecutionEvent(ctx context.Context, ev ExecutionEvent) (int64, error) {
	return insertExecutionEvent(ctx, d, ev)
}

// ListExecutionEvents lists events newest first, filtered by campaign (0 = all)
// and task.
func (d *DB) ListExecutionEvents(ctx context.Context, campaignID, taskID int64, limit int) ([]*ExecutionEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT id, campaign_id, task_id, kind, strategy_version,
 tool_id, operation, run_id, outcome, reason, detail::text, created_at
FROM execution_events WHERE ($1=0 OR campaign_id=$1) AND ($2=0 OR task_id=$2)
ORDER BY id DESC LIMIT $3`, campaignID, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExecutionEvent{}
	for rows.Next() {
		e := &ExecutionEvent{}
		var runID sql.NullInt64
		var detail sql.NullString
		if err := rows.Scan(&e.ID, &e.CampaignID, &e.TaskID, &e.Kind, &e.StrategyVersion,
			&e.ToolID, &e.Operation, &runID, &e.Outcome, &e.Reason, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		if runID.Valid {
			v := runID.Int64
			e.RunID = &v
		}
		if detail.Valid && detail.String != "" {
			e.Detail = json.RawMessage(detail.String)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveExecutionCheckpoint appends one checkpoint.
func (d *DB) SaveExecutionCheckpoint(ctx context.Context, cp ExecutionCheckpoint) error {
	cp.Usage.normalise()
	usage, err := json.Marshal(cp.Usage)
	if err != nil {
		return err
	}
	decision, err := marshalNullable(cp.LastDecision)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO execution_checkpoints
 (campaign_id, task_id, state, strategy_version, usage, last_decision, last_event_id, note)
 VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8)`,
		cp.CampaignID, cp.TaskID, cp.State, cp.StrategyVersion, string(usage), decision,
		cp.LastEventID, cp.Note)
	return err
}

// LatestExecutionCheckpoint returns the newest checkpoint for a campaign.
func (d *DB) LatestExecutionCheckpoint(ctx context.Context, campaignID int64) (*ExecutionCheckpoint, error) {
	row := d.QueryRowContext(ctx, `SELECT id, campaign_id, task_id, state, strategy_version,
 usage::text, last_decision::text, last_event_id, note, created_at
FROM execution_checkpoints WHERE campaign_id=$1 ORDER BY id DESC LIMIT 1`, campaignID)
	cp := &ExecutionCheckpoint{}
	var usage, decision sql.NullString
	if err := row.Scan(&cp.ID, &cp.CampaignID, &cp.TaskID, &cp.State, &cp.StrategyVersion,
		&usage, &decision, &cp.LastEventID, &cp.Note, &cp.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if usage.Valid && usage.String != "" {
		if err := json.Unmarshal([]byte(usage.String), &cp.Usage); err != nil {
			return nil, err
		}
	}
	cp.Usage.normalise()
	if decision.Valid && decision.String != "" {
		cp.LastDecision = json.RawMessage(decision.String)
	}
	return cp, nil
}

// RecoveredCampaign reports a campaign whose state was repaired at startup.
type RecoveredCampaign struct {
	Campaign      *ExecutionCampaign
	PreviousState string
}

// RecoverExecutionCampaigns repairs campaigns left live by a previous process.
// It never dispatches anything: interrupted work becomes paused so an operator
// must resume it, and a campaign that never started is failed. A campaign left
// in ready (the window between an approved start/resume and the loop's running
// transition) is parked too, so no campaign is stranded without a loop.
func (d *DB) RecoverExecutionCampaigns(ctx context.Context) ([]RecoveredCampaign, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	rows, err := tx.QueryContext(ctx, `SELECT `+executionCampaignCols+` FROM execution_campaigns
 WHERE state IN ('created','ready','running','stopping') FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	var pending []RecoveredCampaign
	for rows.Next() {
		c, err := scanExecutionCampaign(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		pending = append(pending, RecoveredCampaign{Campaign: c, PreviousState: c.State})
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []RecoveredCampaign
	for _, r := range pending {
		var to, reason string
		switch r.PreviousState {
		case CampaignCreated:
			to = CampaignFailed
			reason = "the campaign was created but never started before the server restarted"
		case CampaignRunning, CampaignStopping:
			to = CampaignPaused
			reason = "the server restarted while the campaign was running; the in-flight run was reconciled by the startup sweep and an operator must resume"
		case CampaignReady:
			to = CampaignPaused
			reason = "the server restarted before the campaign's execution loop started; an operator must resume"
		default:
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE execution_campaigns SET state=$2,
  stop_reason=$3, ended_at=CASE WHEN $4 THEN now() ELSE ended_at END, updated_at=now()
WHERE id=$1 AND state=$5`, r.Campaign.ID, to, reason, CampaignTerminal(to), r.PreviousState)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return nil, err
		} else if n == 0 {
			continue
		}
		r.Campaign.State = to
		r.Campaign.StopReason = reason
		out = append(out, r)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}
