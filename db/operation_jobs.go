package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Operation kinds dispatched from the dashboard. Each one maps to an existing
// agent tool; the job row never carries tool input or output beyond the safe
// summary the dispatcher writes.
const (
	OperationVerifyFinding  = "verify_finding"
	OperationSecretScan     = "secret_scan"
	OperationDependencyScan = "dependency_scan"
	OperationHTTPSequence   = "http_sequence"
	OperationIdentityDiff   = "identity_diff"
	OperationVulnProbe      = "vuln_probe"
)

// Operation lifecycle. queued → running → one terminal state. rejected is a
// terminal state for a dispatch or target-policy refusal decided after the job
// row exists; it is distinct from failed (the operation ran and errored).
const (
	OperationQueued    = "queued"
	OperationRunning   = "running"
	OperationCompleted = "completed"
	OperationFailed    = "failed"
	OperationCancelled = "cancelled"
	OperationRejected  = "rejected"
)

// ValidOperationKind reports whether kind is a supported dashboard operation.
func ValidOperationKind(kind string) bool {
	switch kind {
	case OperationVerifyFinding, OperationSecretScan, OperationDependencyScan, OperationHTTPSequence, OperationIdentityDiff:
		return true
	}
	return false
}

// ValidOperationStatus reports whether status is a known lifecycle state.
func ValidOperationStatus(status string) bool {
	switch status {
	case OperationQueued, OperationRunning, OperationCompleted, OperationFailed, OperationCancelled, OperationRejected:
		return true
	}
	return false
}

// OperationJob is one dashboard-dispatched operation. Result is the redacted
// summary the runner chose to persist (counts, states, ids); it must never hold
// request headers, bodies, secrets or cookies.
type OperationJob struct {
	ID          int64           `json:"id,string"`
	TaskID      int64           `json:"task_id,string"`
	Kind        string          `json:"kind"`
	Target      string          `json:"target"`
	Status      string          `json:"status"`
	DedupKey    string          `json:"-"`
	Progress    string          `json:"progress,omitempty"`
	ResultRef   string          `json:"result_ref,omitempty"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       string          `json:"error,omitempty"`
	RequestedBy string          `json:"requested_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
}

type OperationJobCreate struct {
	TaskID      int64
	Kind        string
	Target      string
	DedupKey    string
	RequestedBy string
}

const operationJobCols = `id, task_id, kind, target, status, dedup_key, progress, result_ref, result::text, error, requested_by, created_at, started_at, completed_at`

func scanOperationJob(row interface{ Scan(...any) error }) (*OperationJob, error) {
	j := &OperationJob{}
	var result sql.NullString
	var started, completed sql.NullTime
	if err := row.Scan(&j.ID, &j.TaskID, &j.Kind, &j.Target, &j.Status, &j.DedupKey, &j.Progress,
		&j.ResultRef, &result, &j.Error, &j.RequestedBy, &j.CreatedAt, &started, &completed); err != nil {
		return nil, err
	}
	if result.Valid && result.String != "" {
		j.Result = json.RawMessage(result.String)
	}
	if started.Valid {
		t := started.Time
		j.StartedAt = &t
	}
	if completed.Valid {
		t := completed.Time
		j.CompletedAt = &t
	}
	return j, nil
}

// CreateOperationJob admits one job. When an identical job (same task, kind and
// dedup key) is already queued/running, that row is returned with created=false
// and nothing is dispatched twice. The insert uses ON CONFLICT DO NOTHING so the
// check is atomic under concurrent clicks.
func (d *DB) CreateOperationJob(ctx context.Context, in OperationJobCreate) (*OperationJob, bool, error) {
	if in.TaskID <= 0 {
		return nil, false, errors.New("operation: task_id is required")
	}
	if !ValidOperationKind(in.Kind) {
		return nil, false, fmt.Errorf("operation: unsupported kind %q", in.Kind)
	}
	job, err := scanOperationJob(d.QueryRowContext(ctx, `INSERT INTO operation_jobs(task_id,kind,target,dedup_key,requested_by)
VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING `+operationJobCols,
		in.TaskID, in.Kind, in.Target, in.DedupKey, in.RequestedBy))
	if err == nil {
		return job, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	job, err = scanOperationJob(d.QueryRowContext(ctx, `SELECT `+operationJobCols+` FROM operation_jobs
WHERE task_id=$1 AND kind=$2 AND dedup_key=$3 AND status IN ('queued','running') ORDER BY id DESC LIMIT 1`,
		in.TaskID, in.Kind, in.DedupKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, errors.New("operation: the dispatch raced another request; retry")
	}
	return job, false, err
}

// StartOperationJob moves a queued job to running. A job cancelled before the
// runner starts is left untouched (rows affected = 0).
func (d *DB) StartOperationJob(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE operation_jobs SET status='running', started_at=now()
WHERE id=$1 AND status='queued'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateOperationJobProgress stores a short, safe progress note.
func (d *DB) UpdateOperationJobProgress(ctx context.Context, id int64, note string) error {
	_, err := d.ExecContext(ctx, `UPDATE operation_jobs SET progress=$2 WHERE id=$1 AND status='running'`, id, note)
	return err
}

// OperationJobResult is the runner's terminal write. Result is optional and must
// already be redacted by the caller.
type OperationJobResult struct {
	Status    string
	ResultRef string
	Result    json.RawMessage
	Error     string
}

// FinishOperationJob records a terminal state. Only a queued/running row is
// updated, so a late write after cancellation cannot resurrect the job.
func (d *DB) FinishOperationJob(ctx context.Context, id int64, in OperationJobResult) error {
	if !ValidOperationStatus(in.Status) {
		return fmt.Errorf("operation: invalid status %q", in.Status)
	}
	var result any
	if len(in.Result) > 0 {
		if !json.Valid(in.Result) {
			return errors.New("operation: result is not valid JSON")
		}
		result = string(in.Result)
	}
	_, err := d.ExecContext(ctx, `UPDATE operation_jobs
SET status=$2, result_ref=$3, result=$4::jsonb, error=$5, progress='', completed_at=now()
WHERE id=$1 AND status IN ('queued','running')`, id, in.Status, in.ResultRef, result, in.Error)
	return err
}

// CancelOperationJob marks a still-queued job cancelled. A running job is not
// touched here; the caller cancels its context and the runner records the
// terminal state.
func (d *DB) CancelOperationJob(ctx context.Context, taskID, id int64) (*OperationJob, error) {
	job, err := d.GetOperationJob(ctx, taskID, id)
	if err != nil {
		return nil, err
	}
	if job.Status == OperationQueued {
		if _, err := d.ExecContext(ctx, `UPDATE operation_jobs SET status='cancelled', completed_at=now()
WHERE id=$1 AND status='queued'`, id); err != nil {
			return nil, err
		}
		return d.GetOperationJob(ctx, taskID, id)
	}
	return job, nil
}

// GetOperationJob reads one job, scoped to its task.
func (d *DB) GetOperationJob(ctx context.Context, taskID, id int64) (*OperationJob, error) {
	job, err := scanOperationJob(d.QueryRowContext(ctx, `SELECT `+operationJobCols+` FROM operation_jobs
WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOperationNotFound
	}
	return job, err
}

// ListOperationJobs returns the task's jobs, newest first.
func (d *DB) ListOperationJobs(ctx context.Context, taskID int64, limit int) ([]*OperationJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT `+operationJobCols+` FROM operation_jobs
WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*OperationJob{}
	for rows.Next() {
		job, err := scanOperationJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// FailInterruptedOperationJobs closes jobs left queued/running by a previous
// process. No runner survives a restart, so they can never finish; marking them
// failed (with an honest reason) beats showing a forever-running job.
func (d *DB) FailInterruptedOperationJobs(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE operation_jobs
SET status='failed', error='interrupted by a server restart', progress='', completed_at=now()
WHERE status IN ('queued','running')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

var ErrOperationNotFound = errors.New("operation job does not exist")
