package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Milestone D.1: durable remediation retest jobs (migration 0022).
//
// This layer stores and leases jobs; it does not decide their meaning. The
// remediation package owns schedule kinds, states, outcomes and retry rules,
// and the server runs a claimed job through the normal verification engine. A
// claim increments the attempt count and takes a time-bounded lease, so a
// crashed worker leaves an interrupted job that another process reclaims
// instead of losing it.

// ErrRetestNotFound means no job exists with the id.
var ErrRetestNotFound = errors.New("remediation retest does not exist")

// ErrRetestNotClaimable means the job's state or lease does not allow the update.
var ErrRetestNotClaimable = errors.New("remediation retest is not claimable in its current state")

// RemediationRetest is one stored job. Plan is the decrypted JSON plan.
type RemediationRetest struct {
	ID                 int64           `json:"id"`
	TaskID             int64           `json:"task_id"`
	FindingID          int64           `json:"finding_id"`
	RecordID           *int64          `json:"record_id,omitempty"`
	DedupeKey          string          `json:"dedupe_key,omitempty"`
	ScheduleKind       string          `json:"schedule_kind"`
	State              string          `json:"state"`
	Plan               json.RawMessage `json:"plan"`
	Attempt            int             `json:"attempt"`
	MaxAttempts        int             `json:"max_attempts"`
	IntervalSeconds    int             `json:"interval_seconds,omitempty"`
	NextRunAt          time.Time       `json:"next_run_at"`
	LastAttemptAt      *time.Time      `json:"last_attempt_at,omitempty"`
	ExpiresAt          *time.Time      `json:"expires_at,omitempty"`
	LeaseUntil         *time.Time      `json:"lease_until,omitempty"`
	LeaseOwner         string          `json:"lease_owner,omitempty"`
	LastOutcome        string          `json:"last_outcome,omitempty"`
	LastReason         string          `json:"last_reason,omitempty"`
	LastVerificationID *int64          `json:"last_verification_id,omitempty"`
	LastError          string          `json:"last_error,omitempty"`
	CreatedBy          string          `json:"created_by,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const remediationRetestCols = `id, task_id, finding_id, record_id, dedupe_key, schedule_kind, state,
 plan::text, attempt, max_attempts, interval_seconds, next_run_at, last_attempt_at,
 expires_at, lease_until, COALESCE(lease_owner,''), COALESCE(last_outcome,''),
 COALESCE(last_reason,''), last_verification_id, COALESCE(last_error,''),
 COALESCE(created_by,''), created_at, updated_at`

func scanRetestJob(row interface{ Scan(...any) error }) (*RemediationRetest, error) {
	j := &RemediationRetest{}
	var recordID, verificationID sql.NullInt64
	var plan string
	var lastAttempt, expires, lease sql.NullTime
	if err := row.Scan(&j.ID, &j.TaskID, &j.FindingID, &recordID, &j.DedupeKey,
		&j.ScheduleKind, &j.State, &plan, &j.Attempt, &j.MaxAttempts, &j.IntervalSeconds,
		&j.NextRunAt, &lastAttempt, &expires, &lease, &j.LeaseOwner, &j.LastOutcome,
		&j.LastReason, &verificationID, &j.LastError, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	plain, err := openSecret(colRetestPlan, plan)
	if err != nil {
		return nil, err
	}
	j.Plan = json.RawMessage(plain)
	if recordID.Valid {
		j.RecordID = &recordID.Int64
	}
	if verificationID.Valid {
		j.LastVerificationID = &verificationID.Int64
	}
	if lastAttempt.Valid {
		t := lastAttempt.Time
		j.LastAttemptAt = &t
	}
	if expires.Valid {
		t := expires.Time
		j.ExpiresAt = &t
	}
	if lease.Valid {
		t := lease.Time
		j.LeaseUntil = &t
	}
	return j, nil
}

// RetestCreate describes one job to create. NextRunAt zero means now.
type RetestCreate struct {
	TaskID          int64
	FindingID       int64
	RecordID        int64
	DedupeKey       string
	ScheduleKind    string
	State           string
	Plan            any
	MaxAttempts     int
	IntervalSeconds int
	NextRunAt       time.Time
	ExpiresAt       *time.Time
	CreatedBy       string
}

// CreateRetest inserts a job. When an active job with the same finding and
// dedupe key exists, it is returned with created=false and no row is written:
// two operators asking for the same retest share one job, and the partial
// unique index enforces the same rule under concurrency.
func (d *DB) CreateRetest(ctx context.Context, in RetestCreate) (*RemediationRetest, bool, error) {
	if in.TaskID <= 0 || in.FindingID <= 0 {
		return nil, false, errors.New("retest needs a task and a finding")
	}
	if in.ScheduleKind == "" || in.State == "" {
		return nil, false, errors.New("retest needs a schedule kind and a state")
	}
	if in.MaxAttempts <= 0 || in.MaxAttempts > 5 {
		in.MaxAttempts = 3
	}
	if in.IntervalSeconds < 0 {
		return nil, false, errors.New("interval must not be negative")
	}
	next := in.NextRunAt
	if next.IsZero() {
		next = time.Now().UTC()
	}
	raw, err := json.Marshal(in.Plan)
	if err != nil {
		return nil, false, err
	}
	if !json.Valid(raw) {
		return nil, false, errors.New("retest plan is not valid JSON")
	}
	sealed, err := sealLLMBody(colRetestPlan, string(raw))
	if err != nil {
		return nil, false, err
	}
	res, err := d.ExecContext(ctx, `INSERT INTO remediation_retests
 (task_id, finding_id, record_id, dedupe_key, schedule_kind, state, plan, attempt,
  max_attempts, interval_seconds, next_run_at, expires_at, created_by)
 SELECT $1, $2, NULLIF($3,0), $4, $5, $6, $7::jsonb, 0, $8, $9, $10, $11, $12
 WHERE EXISTS (SELECT 1 FROM findings WHERE id=$2 AND task_id=$1)
 ON CONFLICT DO NOTHING`,
		in.TaskID, in.FindingID, in.RecordID, in.DedupeKey, in.ScheduleKind, in.State,
		sealed, in.MaxAttempts, in.IntervalSeconds, next, in.ExpiresAt, in.CreatedBy)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		row := d.QueryRowContext(ctx, `SELECT `+remediationRetestCols+` FROM remediation_retests
 WHERE finding_id=$1 AND dedupe_key=$2 AND state IN ('scheduled','ready','running','awaiting_approval')
 ORDER BY id DESC LIMIT 1`, in.FindingID, in.DedupeKey)
		job, err := scanRetestJob(row)
		if err != nil {
			return nil, false, err
		}
		if job == nil {
			return nil, false, ErrRetestNotFound
		}
		return job, true, nil
	}
	row := d.QueryRowContext(ctx, `SELECT `+remediationRetestCols+` FROM remediation_retests
 WHERE finding_id=$1 AND dedupe_key=$2 AND state IN ('scheduled','ready','running','awaiting_approval')
 ORDER BY id DESC LIMIT 1`, in.FindingID, in.DedupeKey)
	job, err := scanRetestJob(row)
	if err != nil {
		return nil, false, err
	}
	if job == nil {
		var owned bool
		if err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`,
			in.FindingID, in.TaskID).Scan(&owned); err != nil {
			return nil, false, err
		}
		if !owned {
			return nil, false, ErrFindingNotFound
		}
		return nil, false, fmt.Errorf("retest insert conflicted but no active job was found")
	}
	return job, false, nil
}

// GetRetest returns one job, nil when absent.
func (d *DB) GetRetest(ctx context.Context, id int64) (*RemediationRetest, error) {
	job, err := scanRetestJob(d.QueryRowContext(ctx, `SELECT `+remediationRetestCols+` FROM remediation_retests WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, ErrRetestNotFound
	}
	return job, nil
}

// ListRetests returns a task's jobs newest first.
func (d *DB) ListRetests(ctx context.Context, taskID int64, limit int) ([]*RemediationRetest, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	return d.scanRetestRows(ctx, `SELECT `+remediationRetestCols+` FROM remediation_retests
 WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, taskID, limit)
}

// ListRetestsForFinding returns a finding's jobs newest first.
func (d *DB) ListRetestsForFinding(ctx context.Context, findingID int64, limit int) ([]*RemediationRetest, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	return d.scanRetestRows(ctx, `SELECT `+remediationRetestCols+` FROM remediation_retests
 WHERE finding_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, findingID, limit)
}

func (d *DB) scanRetestRows(ctx context.Context, q string, args ...any) ([]*RemediationRetest, error) {
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationRetest{}
	for rows.Next() {
		job, err := scanRetestJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// ReclaimRetests recovers jobs a previous process left behind: expired jobs are
// retired, and a running job whose lease lapsed is returned to the queue (or
// failed when its attempts are spent). It is safe to run on every worker start
// and every tick.
func (d *DB) ReclaimRetests(ctx context.Context, now time.Time) (expired, reclaimed int64, err error) {
	res, err := d.ExecContext(ctx, `UPDATE remediation_retests SET state='expired',
 last_outcome='expired', last_reason='the retest expired before it could run',
 lease_owner='', lease_until=NULL, updated_at=now()
 WHERE state IN ('scheduled','ready','awaiting_approval')
   AND expires_at IS NOT NULL AND expires_at <= $1`, now)
	if err != nil {
		return 0, 0, err
	}
	expired, _ = res.RowsAffected()

	res, err = d.ExecContext(ctx, `UPDATE remediation_retests SET
 state=CASE WHEN attempt >= max_attempts THEN 'failed' ELSE 'scheduled' END,
 next_run_at=CASE WHEN attempt >= max_attempts THEN next_run_at ELSE $1 END,
 last_outcome=CASE WHEN attempt >= max_attempts THEN 'failed' ELSE last_outcome END,
 last_error=CASE WHEN attempt >= max_attempts
   THEN 'the worker lease expired after the last attempt' ELSE 'the worker lease expired; the attempt was interrupted' END,
 lease_owner='', lease_until=NULL, updated_at=now()
 WHERE state='running' AND (lease_until IS NULL OR lease_until <= $1)`, now)
	if err != nil {
		return expired, 0, err
	}
	reclaimed, _ = res.RowsAffected()
	// An expired job is never resurrected by the lease sweep: it is terminal.
	if _, err := d.ExecContext(ctx, `UPDATE remediation_retests SET state='expired',
 last_outcome='expired', last_reason='the retest expired while it was queued',
 lease_owner='', lease_until=NULL, updated_at=now()
 WHERE state IN ('scheduled','ready') AND expires_at IS NOT NULL AND expires_at <= $1`, now); err != nil {
		return expired, reclaimed, err
	}
	return expired, reclaimed, nil
}

// ClaimRetests leases up to limit due jobs for owner. A manual job is claimed
// only after an operator set it ready; every other kind is claimed when due.
// The attempt counter is incremented by the claim, so a reclaimed job carries
// the interrupted attempt forward.
func (d *DB) ClaimRetests(ctx context.Context, owner string, limit int, lease time.Duration, now time.Time) ([]*RemediationRetest, error) {
	if limit <= 0 {
		return nil, nil
	}
	until := now.Add(lease)
	rows, err := d.QueryContext(ctx, `UPDATE remediation_retests SET
 state='running', attempt=attempt+1, lease_owner=$1, lease_until=$2,
 last_attempt_at=$3, updated_at=$3
 WHERE id IN (
   SELECT id FROM remediation_retests
   WHERE state IN ('scheduled','ready')
     AND next_run_at <= $3
     AND (expires_at IS NULL OR expires_at > $3)
     AND (schedule_kind <> 'manual' OR state='ready')
   ORDER BY next_run_at, id
   FOR UPDATE SKIP LOCKED
   LIMIT $4
 )
 RETURNING `+remediationRetestCols, owner, until, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationRetest{}
	for rows.Next() {
		job, err := scanRetestJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// RetestComplete is the outcome one execution writes back.
type RetestComplete struct {
	State          string
	Outcome        string
	Reason         string
	VerificationID int64
	NextRunAt      *time.Time
	LastError      string
	// ResetAttempt starts a fresh retry budget (a recurring cycle completed).
	ResetAttempt bool
}

// CompleteRetest writes an execution result. The update is conditional on the
// lease: a job cancelled or reclaimed meanwhile is not overwritten. It returns
// false when the lease no longer holds.
func (d *DB) CompleteRetest(ctx context.Context, id int64, owner string, in RetestComplete) (bool, error) {
	if in.State == "" {
		return false, errors.New("retest completion needs a state")
	}
	res, err := d.ExecContext(ctx, `UPDATE remediation_retests SET
 state=$3, last_outcome=$4, last_reason=$5, last_verification_id=NULLIF($6,0),
 next_run_at=COALESCE($7, next_run_at), last_error=$8,
 attempt=CASE WHEN $9 THEN 0 ELSE attempt END,
 lease_owner='', lease_until=NULL, updated_at=now()
 WHERE id=$1 AND state='running' AND lease_owner=$2`,
		id, owner, in.State, in.Outcome, in.Reason, in.VerificationID, in.NextRunAt, in.LastError, in.ResetAttempt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CancelRetest cancels an active job. A running job keeps its audit row: the
// state moves to cancelled and the lease is cleared, and the worker's completion
// then no-ops.
func (d *DB) CancelRetest(ctx context.Context, id int64, reason, by string) (*RemediationRetest, error) {
	res, err := d.ExecContext(ctx, `UPDATE remediation_retests SET state='cancelled',
 last_outcome='cancelled',
 last_reason=CASE WHEN $2<>'' THEN $2 ELSE 'cancelled by '||$3 END,
 lease_owner='', lease_until=NULL, updated_at=now()
 WHERE id=$1 AND state IN ('scheduled','ready','running','awaiting_approval')`, id, reason, by)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrRetestNotClaimable
	}
	return d.GetRetest(ctx, id)
}

// RescheduleRetest moves a job onto the queue again at next. It accepts any
// state except a live running one, so an operator can revive a completed,
// failed, blocked, cancelled or expired job and start a fresh attempt budget.
func (d *DB) RescheduleRetest(ctx context.Context, id int64, next time.Time, by string) (*RemediationRetest, error) {
	res, err := d.ExecContext(ctx, `UPDATE remediation_retests SET state='scheduled',
 next_run_at=$2, attempt=0, lease_owner='', lease_until=NULL,
 last_error='', updated_at=now()
 WHERE id=$1 AND (state <> 'running' OR lease_until IS NULL OR lease_until <= now())`, id, next)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrRetestNotClaimable
	}
	return d.GetRetest(ctx, id)
}

// RunRetestNow queues a manual execution (ready), whichever kind the job is.
func (d *DB) RunRetestNow(ctx context.Context, id int64, now time.Time) (*RemediationRetest, error) {
	res, err := d.ExecContext(ctx, `UPDATE remediation_retests SET state='ready',
 next_run_at=$2, attempt=0, lease_owner='', lease_until=NULL,
 last_error='', updated_at=now()
 WHERE id=$1 AND (state <> 'running' OR lease_until IS NULL OR lease_until <= now())`, id, now)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrRetestNotClaimable
	}
	return d.GetRetest(ctx, id)
}

// AppendRemediationEvent records one retest lifecycle fact in the record's
// append-only history. detail must never carry the plan (which may hold
// credentials).
func (d *DB) AppendRemediationEvent(ctx context.Context, taskID, recordID, findingID int64, action string, detail any, reason, by string) error {
	if recordID <= 0 {
		return nil
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO remediation_events
 (task_id, record_id, finding_id, action, from_state, to_state, reason, created_by, detail)
 SELECT $1, $2, $3, $4, state, state, $5, $6, $7::jsonb
 FROM remediation_records WHERE id=$2`, taskID, recordID, findingID, action, reason, by, string(raw))
	return err
}
