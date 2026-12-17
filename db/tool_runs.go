package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Tool-run lifecycle. queued → running → one terminal state. rejected is a
// policy refusal decided before (or at the start of) execution.
const (
	ToolRunQueued    = "queued"
	ToolRunRunning   = "running"
	ToolRunCompleted = "completed"
	ToolRunFailed    = "failed"
	ToolRunCancelled = "cancelled"
	ToolRunRejected  = "rejected"
)

// ValidToolRunStatus reports whether status is a known lifecycle state.
func ValidToolRunStatus(status string) bool {
	switch status {
	case ToolRunQueued, ToolRunRunning, ToolRunCompleted, ToolRunFailed, ToolRunCancelled, ToolRunRejected:
		return true
	}
	return false
}

// ToolRun is one advanced-tool execution. Summary/Observations are the redacted,
// size-capped structured result; stdout/stderr are bounded text.
type ToolRun struct {
	ID           int64           `json:"id,string"`
	ToolID       string          `json:"tool_id"`
	Operation    string          `json:"operation"`
	TaskID       *int64          `json:"task_id,omitempty"`
	Source       string          `json:"source"`
	Status       string          `json:"status"`
	Target       string          `json:"target,omitempty"`
	Parser       string          `json:"parser,omitempty"`
	Command      json.RawMessage `json:"command,omitempty"`
	DedupKey     string          `json:"-"`
	Summary      json.RawMessage `json:"summary,omitempty"`
	Observations json.RawMessage `json:"observations,omitempty"`
	Stdout       string          `json:"stdout,omitempty"`
	Stderr       string          `json:"stderr,omitempty"`
	ExitCode     *int            `json:"exit_code,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
	Note         string          `json:"note,omitempty"`
	Error        string          `json:"error,omitempty"`
	RequestedBy  string          `json:"requested_by,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	StartedAt    *time.Time      `json:"started_at,omitempty"`
	CompletedAt  *time.Time      `json:"completed_at,omitempty"`
}

type ToolRunCreate struct {
	ToolID      string
	Operation   string
	TaskID      int64 // 0 = global (no task)
	Source      string
	Target      string
	Parser      string
	Command     []string
	DedupKey    string
	RequestedBy string
}

const toolRunCols = `id, tool_id, operation, task_id, source, status, target, parser, command::text,
dedup_key, summary::text, observations::text, stdout, stderr, exit_code, duration_ms, note, error,
requested_by, created_at, started_at, completed_at`

func scanToolRun(row interface{ Scan(...any) error }) (*ToolRun, error) {
	r := &ToolRun{}
	var taskID sql.NullInt64
	var command, summary, observations sql.NullString
	var exitCode sql.NullInt64
	var started, completed sql.NullTime
	if err := row.Scan(&r.ID, &r.ToolID, &r.Operation, &taskID, &r.Source, &r.Status, &r.Target, &r.Parser,
		&command, &r.DedupKey, &summary, &observations, &r.Stdout, &r.Stderr, &exitCode, &r.DurationMS,
		&r.Note, &r.Error, &r.RequestedBy, &r.CreatedAt, &started, &completed); err != nil {
		return nil, err
	}
	if taskID.Valid {
		v := taskID.Int64
		r.TaskID = &v
	}
	if command.Valid && command.String != "" {
		r.Command = json.RawMessage(command.String)
	}
	if summary.Valid && summary.String != "" {
		r.Summary = json.RawMessage(summary.String)
	}
	if observations.Valid && observations.String != "" {
		r.Observations = json.RawMessage(observations.String)
	}
	if exitCode.Valid {
		v := int(exitCode.Int64)
		r.ExitCode = &v
	}
	if started.Valid {
		t := started.Time
		r.StartedAt = &t
	}
	if completed.Valid {
		t := completed.Time
		r.CompletedAt = &t
	}
	return r, nil
}

// CreateToolRun admits one run. When an identical run is already queued/running
// (same task/tool/operation/dedup key), that row is returned with created=false.
func (d *DB) CreateToolRun(ctx context.Context, in ToolRunCreate) (*ToolRun, bool, error) {
	if in.ToolID == "" || in.Operation == "" {
		return nil, false, errors.New("tool run: tool_id and operation are required")
	}
	if in.Source == "" {
		in.Source = "dashboard"
	}
	var command any
	if len(in.Command) > 0 {
		b, err := json.Marshal(in.Command)
		if err != nil {
			return nil, false, err
		}
		command = string(b)
	}
	var taskID any
	if in.TaskID > 0 {
		taskID = in.TaskID
	}
	run, err := scanToolRun(d.QueryRowContext(ctx, `INSERT INTO tool_runs(tool_id, operation, task_id, source, target, parser, command, dedup_key, requested_by)
VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9) ON CONFLICT DO NOTHING RETURNING `+toolRunCols,
		in.ToolID, in.Operation, taskID, in.Source, in.Target, in.Parser, command, in.DedupKey, in.RequestedBy))
	if err == nil {
		return run, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	run, err = scanToolRun(d.QueryRowContext(ctx, `SELECT `+toolRunCols+` FROM tool_runs
WHERE COALESCE(task_id,0)=$1 AND tool_id=$2 AND operation=$3 AND dedup_key=$4
  AND status IN ('queued','running') ORDER BY id DESC LIMIT 1`,
		in.TaskID, in.ToolID, in.Operation, in.DedupKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, errors.New("tool run: the dispatch raced another request; retry")
	}
	return run, false, err
}

// StartToolRun moves a queued run to running. false = it was cancelled already.
func (d *DB) StartToolRun(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE tool_runs SET status='running', started_at=now()
WHERE id=$1 AND status='queued'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ToolRunResult is the runner's terminal write. Summary/Observations must already
// be redacted and size-capped by the caller.
type ToolRunResult struct {
	Status       string
	Parser       string
	Target       string
	Command      []string
	Summary      any
	Observations any
	Stdout       string
	Stderr       string
	ExitCode     int
	ExitCodeSet  bool
	DurationMS   int64
	Note         string
	Error        string
}

// FinishToolRun records a terminal state. Only a queued/running row is updated,
// so a late write after cancellation cannot resurrect the run.
func (d *DB) FinishToolRun(ctx context.Context, id int64, in ToolRunResult) error {
	if !ValidToolRunStatus(in.Status) {
		return errors.New("tool run: invalid status " + in.Status)
	}
	enc := func(v any) (any, error) {
		if v == nil {
			return nil, nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	}
	summary, err := enc(in.Summary)
	if err != nil {
		return err
	}
	observations, err := enc(in.Observations)
	if err != nil {
		return err
	}
	var command any
	if len(in.Command) > 0 {
		b, err := json.Marshal(in.Command)
		if err != nil {
			return err
		}
		command = string(b)
	}
	var exitCode any
	if in.ExitCodeSet {
		exitCode = in.ExitCode
	}
	_, err = d.ExecContext(ctx, `UPDATE tool_runs SET status=$2, parser=COALESCE(NULLIF($3,''),parser),
  target=COALESCE(NULLIF($4,''),target), command=COALESCE($5::jsonb,command),
  summary=$6::jsonb, observations=$7::jsonb, stdout=$8, stderr=$9, exit_code=$10,
  duration_ms=$11, note=$12, error=$13, completed_at=now()
WHERE id=$1 AND status IN ('queued','running')`,
		id, in.Status, in.Parser, in.Target, command, summary, observations,
		in.Stdout, in.Stderr, exitCode, in.DurationMS, in.Note, in.Error)
	return err
}

// CancelToolRun marks a queued run cancelled. A running run is returned
// unchanged; the caller cancels its context and the runner records the end.
func (d *DB) CancelToolRun(ctx context.Context, id int64) (*ToolRun, error) {
	run, err := d.GetToolRun(ctx, id)
	if err != nil {
		return nil, err
	}
	if run.Status == ToolRunQueued {
		if _, err := d.ExecContext(ctx, `UPDATE tool_runs SET status='cancelled', completed_at=now()
WHERE id=$1 AND status='queued'`, id); err != nil {
			return nil, err
		}
		return d.GetToolRun(ctx, id)
	}
	return run, nil
}

// GetToolRun reads one run by id.
func (d *DB) GetToolRun(ctx context.Context, id int64) (*ToolRun, error) {
	run, err := scanToolRun(d.QueryRowContext(ctx, `SELECT `+toolRunCols+` FROM tool_runs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrToolRunNotFound
	}
	return run, err
}

// GetTaskToolRun reads one run scoped to its task.
func (d *DB) GetTaskToolRun(ctx context.Context, taskID, id int64) (*ToolRun, error) {
	run, err := scanToolRun(d.QueryRowContext(ctx, `SELECT `+toolRunCols+` FROM tool_runs
WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrToolRunNotFound
	}
	return run, err
}

// ListToolRuns lists runs filtered by optional task/tool. Zero values skip the
// filter. Newest first, limit capped at 200.
func (d *DB) ListToolRuns(ctx context.Context, taskID int64, toolID string, limit int) ([]*ToolRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT ` + toolRunCols + ` FROM tool_runs WHERE ($1=0 OR task_id=$1) AND ($2='' OR tool_id=$2)
ORDER BY id DESC LIMIT $3`
	rows, err := d.QueryContext(ctx, q, taskID, toolID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ToolRun{}
	for rows.Next() {
		run, err := scanToolRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// FailInterruptedToolRuns closes runs left queued/running by a previous process.
func (d *DB) FailInterruptedToolRuns(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE tool_runs
SET status='failed', error='interrupted by a server restart', completed_at=now()
WHERE status IN ('queued','running')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

var ErrToolRunNotFound = errors.New("tool run does not exist")
