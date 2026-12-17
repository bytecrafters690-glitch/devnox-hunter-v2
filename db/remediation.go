package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Milestone D: remediation lifecycle persistence (migration 0018).
//
// remediation_records holds the current lifecycle state per finding;
// remediation_verifications is append-only evidence of each before/after
// comparison. This layer enforces the storage contract, not the policy: the
// remediation package decides which transitions and outcomes are legal, and the
// server asks it before calling here. A state update is conditional on the
// expected current value, so two operators cannot both advance a record from the
// same state.

// ErrRemediationNotFound means no record exists for the finding.
var ErrRemediationNotFound = errors.New("remediation record does not exist")

// ErrRemediationStateChanged means the record moved between read and write.
var ErrRemediationStateChanged = errors.New("remediation state changed concurrently")

// RemediationRecord is the stored lifecycle row.
type RemediationRecord struct {
	ID                 int64           `json:"id"`
	TaskID             int64           `json:"task_id"`
	FindingID          int64           `json:"finding_id"`
	State              string          `json:"state"`
	Owner              string          `json:"owner,omitempty"`
	Recommendation     json.RawMessage `json:"recommendation"`
	AppliedAt          *time.Time      `json:"applied_at,omitempty"`
	ResolvedAt         *time.Time      `json:"resolved_at,omitempty"`
	RiskAcceptedReason string          `json:"risk_accepted_reason,omitempty"`
	UpdatedBy          string          `json:"updated_by,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// RemediationVerification is one append-only before/after comparison.
type RemediationVerification struct {
	ID                   int64           `json:"id"`
	RecordID             int64           `json:"record_id"`
	TaskID               int64           `json:"task_id"`
	FindingID            int64           `json:"finding_id"`
	BeforeVerificationID *int64          `json:"before_verification_id,omitempty"`
	AfterVerificationID  *int64          `json:"after_verification_id,omitempty"`
	Outcome              string          `json:"outcome"`
	Comparison           json.RawMessage `json:"comparison"`
	Reason               string          `json:"reason,omitempty"`
	CreatedBy            string          `json:"created_by,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
}

const remediationRecordCols = `id, task_id, finding_id, state, COALESCE(owner,''),
 COALESCE(recommendation::text,'{}'), applied_at, resolved_at,
 COALESCE(risk_accepted_reason,''), COALESCE(updated_by,''), created_at, updated_at`

func scanRemediationRecord(row interface{ Scan(...any) error }) (*RemediationRecord, error) {
	r := &RemediationRecord{}
	var recommendation string
	var appliedAt, resolvedAt sql.NullTime
	if err := row.Scan(&r.ID, &r.TaskID, &r.FindingID, &r.State, &r.Owner,
		&recommendation, &appliedAt, &resolvedAt, &r.RiskAcceptedReason, &r.UpdatedBy,
		&r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Recommendation = json.RawMessage(recommendation)
	if appliedAt.Valid {
		t := appliedAt.Time
		r.AppliedAt = &t
	}
	if resolvedAt.Valid {
		t := resolvedAt.Time
		r.ResolvedAt = &t
	}
	return r, nil
}

// GetRemediationRecord returns the finding's record, nil when absent.
func (d *DB) GetRemediationRecord(ctx context.Context, findingID int64) (*RemediationRecord, error) {
	row := d.QueryRowContext(ctx, `SELECT `+remediationRecordCols+`
 FROM remediation_records WHERE finding_id=$1`, findingID)
	r, err := scanRemediationRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// ListRemediationRecords returns a task's records newest-updated first.
func (d *DB) ListRemediationRecords(ctx context.Context, taskID int64, limit int) ([]*RemediationRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := d.QueryContext(ctx, `SELECT `+remediationRecordCols+`
 FROM remediation_records WHERE task_id=$1 ORDER BY updated_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationRecord{}
	for rows.Next() {
		r, err := scanRemediationRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EnsureRemediationRecord creates an open record when none exists. It never
// changes an existing record, so a recommendation refresh cannot reset a
// lifecycle an operator already advanced.
func (d *DB) EnsureRemediationRecord(ctx context.Context, taskID, findingID int64, recommendation any, by string) (*RemediationRecord, error) {
	if taskID <= 0 || findingID <= 0 {
		return nil, errors.New("remediation record needs a task and a finding")
	}
	raw := []byte("{}")
	if recommendation != nil {
		b, err := json.Marshal(recommendation)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO remediation_records
 (task_id, finding_id, state, recommendation, updated_by)
 SELECT $1, $2, 'open', $3::jsonb, $4
 WHERE EXISTS (SELECT 1 FROM findings WHERE id=$2 AND task_id=$1)
 ON CONFLICT (finding_id) DO NOTHING`, taskID, findingID, string(raw), by); err != nil {
		return nil, err
	}
	rec, err := d.GetRemediationRecord(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, ErrFindingNotFound
	}
	return rec, nil
}

// TransitionRemediation moves a record from one state to another. The update is
// conditional on the stored state, so a stale caller gets
// ErrRemediationStateChanged instead of overwriting a newer decision. Applying a
// fix only stamps applied_at; it never resolves the record. The action is
// recorded in remediation_events in the same transaction.
func (d *DB) TransitionRemediation(ctx context.Context, taskID, findingID int64, from, to, owner, reason, by string) (*RemediationRecord, error) {
	if taskID <= 0 || findingID <= 0 {
		return nil, errors.New("remediation transition needs a task and a finding")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var recordID int64
	var current string
	err = tx.QueryRowContext(ctx, `SELECT id, state FROM remediation_records
 WHERE task_id=$1 AND finding_id=$2 FOR UPDATE`, taskID, findingID).Scan(&recordID, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRemediationNotFound
	}
	if err != nil {
		return nil, err
	}
	if current != from {
		return nil, ErrRemediationStateChanged
	}
	if _, err := tx.ExecContext(ctx, `UPDATE remediation_records SET state=$2,
 owner=CASE WHEN $3<>'' THEN $3 ELSE owner END,
 applied_at=CASE WHEN $2='applied' THEN now() ELSE applied_at END
 WHERE id=$1`, recordID, to, owner); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO remediation_events
 (task_id, record_id, finding_id, action, from_state, to_state, reason, created_by)
 VALUES ($1,$2,$3,'transition',$4,$5,$6,$7)`,
		taskID, recordID, findingID, from, to, reason, by); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.GetRemediationRecord(ctx, findingID)
}

// ApplyRemediationVerification appends the comparison and moves a
// verification_pending record to the justified state in one transaction. It is
// the only function that can set resolved or partially_resolved.
func (d *DB) ApplyRemediationVerification(ctx context.Context, taskID, findingID int64, to string, v RemediationVerification) (*RemediationRecord, *RemediationVerification, error) {
	if taskID <= 0 || findingID <= 0 {
		return nil, nil, errors.New("remediation verification needs a task and a finding")
	}
	comparison := jsonOrEmpty(v.Comparison, "{}")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	var recordID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM remediation_records
 WHERE task_id=$1 AND finding_id=$2 AND state='verification_pending' FOR UPDATE`,
		taskID, findingID).Scan(&recordID)
	if errors.Is(err, sql.ErrNoRows) {
		cur, cerr := d.GetRemediationRecord(ctx, findingID)
		if cerr != nil {
			return nil, nil, cerr
		}
		if cur == nil {
			return nil, nil, ErrRemediationNotFound
		}
		return nil, nil, fmt.Errorf("a comparison applies only to a verification_pending record (current: %s)", cur.State)
	}
	if err != nil {
		return nil, nil, err
	}
	if !validRemediationVerificationOutcome(v.Outcome) {
		return nil, nil, fmt.Errorf("invalid remediation outcome %q", v.Outcome)
	}
	row := tx.QueryRowContext(ctx, `INSERT INTO remediation_verifications
 (record_id, task_id, finding_id, before_verification_id, after_verification_id,
  outcome, comparison, reason, created_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)
 RETURNING id, record_id, task_id, finding_id, before_verification_id,
  after_verification_id, outcome, comparison::text, reason, created_by, created_at`,
		recordID, taskID, findingID, v.BeforeVerificationID, v.AfterVerificationID,
		v.Outcome, comparison, v.Reason, v.CreatedBy)
	sv := &RemediationVerification{}
	var comp string
	if err := row.Scan(&sv.ID, &sv.RecordID, &sv.TaskID, &sv.FindingID,
		&sv.BeforeVerificationID, &sv.AfterVerificationID, &sv.Outcome, &comp,
		&sv.Reason, &sv.CreatedBy, &sv.CreatedAt); err != nil {
		return nil, nil, err
	}
	sv.Comparison = json.RawMessage(comp)

	if _, err := tx.ExecContext(ctx, `UPDATE remediation_records SET state=$2,
 resolved_at=CASE WHEN $2 IN ('resolved','partially_resolved') THEN now() ELSE resolved_at END
 WHERE id=$1`, recordID, to); err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO remediation_events
 (task_id, record_id, finding_id, action, from_state, to_state, reason, created_by, detail)
 VALUES ($1,$2,$3,'verification','verification_pending',$4,$5,$6,$7::jsonb)`,
		taskID, recordID, findingID, to, v.Reason, v.CreatedBy, comparison); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	rec, err := d.GetRemediationRecord(ctx, findingID)
	return rec, sv, err
}

func validRemediationVerificationOutcome(o string) bool {
	switch o {
	case "fully_fixed", "partially_reduced", "not_fixed", "regression", "unverifiable":
		return true
	}
	return false
}

// RemediationEvent is one append-only lifecycle history entry.
type RemediationEvent struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	RecordID  int64           `json:"record_id"`
	FindingID int64           `json:"finding_id"`
	Action    string          `json:"action"`
	FromState string          `json:"from_state"`
	ToState   string          `json:"to_state"`
	Reason    string          `json:"reason,omitempty"`
	CreatedBy string          `json:"created_by,omitempty"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

// ListRemediationEvents returns a record's history newest first.
func (d *DB) ListRemediationEvents(ctx context.Context, recordID int64, limit int) ([]*RemediationEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, record_id, finding_id, action,
 COALESCE(from_state,''), COALESCE(to_state,''), COALESCE(reason,''), COALESCE(created_by,''),
 COALESCE(detail::text,'{}'), created_at
 FROM remediation_events WHERE record_id=$1 ORDER BY id DESC LIMIT $2`, recordID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationEvent{}
	for rows.Next() {
		e := &RemediationEvent{}
		var detail string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.RecordID, &e.FindingID, &e.Action,
			&e.FromState, &e.ToState, &e.Reason, &e.CreatedBy, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRemediationVerifications returns a record's comparisons newest first.
func (d *DB) ListRemediationVerifications(ctx context.Context, recordID int64, limit int) ([]*RemediationVerification, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT id, record_id, task_id, finding_id,
 before_verification_id, after_verification_id, outcome, comparison::text,
 COALESCE(reason,''), COALESCE(created_by,''), created_at
 FROM remediation_verifications WHERE record_id=$1 ORDER BY id DESC LIMIT $2`, recordID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationVerification{}
	for rows.Next() {
		v := &RemediationVerification{}
		var comp string
		if err := rows.Scan(&v.ID, &v.RecordID, &v.TaskID, &v.FindingID,
			&v.BeforeVerificationID, &v.AfterVerificationID, &v.Outcome, &comp,
			&v.Reason, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		v.Comparison = json.RawMessage(comp)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListRemediationVerificationsByTask returns all comparisons of a task newest
// first; the dashboard groups them by record.
func (d *DB) ListRemediationVerificationsByTask(ctx context.Context, taskID int64, limit int) ([]*RemediationVerification, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, `SELECT id, record_id, task_id, finding_id,
 before_verification_id, after_verification_id, outcome, comparison::text,
 COALESCE(reason,''), COALESCE(created_by,''), created_at
 FROM remediation_verifications WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationVerification{}
	for rows.Next() {
		v := &RemediationVerification{}
		var comp string
		if err := rows.Scan(&v.ID, &v.RecordID, &v.TaskID, &v.FindingID,
			&v.BeforeVerificationID, &v.AfterVerificationID, &v.Outcome, &comp,
			&v.Reason, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		v.Comparison = json.RawMessage(comp)
		out = append(out, v)
	}
	return out, rows.Err()
}
