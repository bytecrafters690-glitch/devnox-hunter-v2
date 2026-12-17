package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Active verification-run states (Phase 1 engine). They mirror the engine's
// vocabulary and are validated here, like the other findings columns (no CHECK
// constraint, so old databases need no backfill).
const (
	VerificationRunConfirmed          = "confirmed"
	VerificationRunLikely             = "likely"
	VerificationRunSuspected          = "suspected"
	VerificationRunRejected           = "rejected"
	VerificationRunInconclusive       = "inconclusive"
	VerificationRunNotTested          = "not_tested"
	VerificationRunVerificationFailed = "verification_failed"
)

// ValidVerificationRunState reports whether s is a known run state.
func ValidVerificationRunState(s string) bool {
	switch s {
	case VerificationRunConfirmed, VerificationRunLikely, VerificationRunSuspected,
		VerificationRunRejected, VerificationRunInconclusive, VerificationRunNotTested,
		VerificationRunVerificationFailed:
		return true
	}
	return false
}

// Bounds on one stored run. The engine caps bodies and the caller is trusted,
// but a buggy caller must not be able to grow the table without bound.
const (
	maxVerificationReasoning   = 64 << 10
	maxVerificationComparison  = 64 << 10
	maxVerificationLimitations = 32 << 10
	maxVerificationEvidence    = 2 << 20
)

// FindingVerificationInput is one verification run to persist. Evidence and
// Comparison are the engine's JSON records; Limitations is a list of strings.
// The Milestone D metadata (Adapter/Method/Outcome/Risk/Confidence) is optional:
// an older caller that omits it stores an empty adapter and an empty outcome,
// and the run's engine state remains the verdict.
type FindingVerificationInput struct {
	FindingID   int64
	TaskID      int64
	State       string
	VulnClass   string
	Probe       string
	POE         int
	Comparison  json.RawMessage
	Reasoning   string
	Limitations []string
	Evidence    json.RawMessage
	Error       string
	Requests    int

	Adapter    string
	Method     string
	Outcome    string
	Risk       string
	Confidence float64

	// SpecJSON optionally stores the verification spec (requests/payloads) so
	// the adversarial verifier can replay it with variations (Step 11).
	SpecJSON json.RawMessage
}

// FindingVerificationRun is one stored run.
type FindingVerificationRun struct {
	ID          int64           `json:"id"`
	FindingID   int64           `json:"finding_id"`
	TaskID      *int64          `json:"task_id"`
	State       string          `json:"state"`
	VulnClass   string          `json:"vuln_class"`
	Probe       string          `json:"probe"`
	POE         int             `json:"poe"`
	Comparison  json.RawMessage `json:"comparison"`
	Reasoning   string          `json:"reasoning"`
	Limitations json.RawMessage `json:"limitations"`
	Evidence    json.RawMessage `json:"evidence"`
	Error       string          `json:"error,omitempty"`
	Requests    int             `json:"requests"`
	Adapter     string          `json:"adapter,omitempty"`
	Method      string          `json:"method,omitempty"`
	Outcome     string          `json:"outcome,omitempty"`
	Risk        string          `json:"risk,omitempty"`
	Confidence  float64         `json:"confidence,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	SpecJSON    json.RawMessage `json:"spec_json,omitempty"` // adversarial verifier needs this
}

const verificationRunCols = `id, finding_id, task_id, state, vuln_class, probe, poe, comparison::text, reasoning, limitations::text, evidence::text, error, requests, adapter, method, outcome, risk, confidence, created_at, COALESCE(spec_json::text,'{}')`

func scanVerificationRun(row interface{ Scan(...any) error }) (*FindingVerificationRun, error) {
	r := &FindingVerificationRun{}
	var comparison, limitations, evidence, specJSON string
	err := row.Scan(&r.ID, &r.FindingID, &r.TaskID, &r.State, &r.VulnClass, &r.Probe, &r.POE,
		&comparison, &r.Reasoning, &limitations, &evidence, &r.Error, &r.Requests,
		&r.Adapter, &r.Method, &r.Outcome, &r.Risk, &r.Confidence, &r.CreatedAt, &specJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Comparison = json.RawMessage(comparison)
	r.Limitations = json.RawMessage(limitations)
	r.Evidence = json.RawMessage(evidence)
	r.SpecJSON = json.RawMessage(specJSON)
	return r, nil
}

// validVerificationOutcome reports whether o is the verification outcome
// vocabulary. An empty outcome is accepted for backward compatibility.
func validVerificationOutcome(o string) bool {
	switch o {
	case "", "confirmed", "likely", "not_reproduced", "inconclusive",
		"not_applicable", "blocked", "requires_approval", "unsupported", "failed":
		return true
	}
	return false
}

// RecordFindingVerification persists one run and applies its verdict to the
// finding with fixed rules. The finding row is locked, so two runs cannot race
// a status transition. The human disposition (findings.status) is never
// touched, and a machine "verified" state is never downgraded:
//
//   - confirmed with POE >= 3 → verified; confirmed below 3 → unverified with
//     the POE raised. Confirmed may supersede an earlier false_positive, since
//     a positive observation beats a negative one.
//   - likely / suspected → unverified with the POE raised, but only from
//     unverified / not_assessed / blocked.
//   - rejected → false_positive, only from unverified / not_assessed / blocked.
//   - inconclusive / not_tested / verification_failed → the run is recorded;
//     the finding is unchanged. A failed or refused probe is not a negative.
func (d *DB) RecordFindingVerification(ctx context.Context, in FindingVerificationInput) (*FindingVerificationRun, error) {
	if in.FindingID <= 0 {
		return nil, errors.New("verification: finding_id is required")
	}
	if !ValidVerificationRunState(in.State) {
		return nil, fmt.Errorf("verification: invalid state %q", in.State)
	}
	if in.POE < 0 || in.POE > 4 {
		return nil, fmt.Errorf("verification: invalid POE level %d (want 0-4)", in.POE)
	}
	if len(in.Reasoning) > maxVerificationReasoning {
		return nil, fmt.Errorf("verification: reasoning exceeds %d bytes", maxVerificationReasoning)
	}
	if len(in.Comparison) > maxVerificationComparison {
		return nil, fmt.Errorf("verification: comparison exceeds %d bytes", maxVerificationComparison)
	}
	if len(in.Evidence) > maxVerificationEvidence {
		return nil, fmt.Errorf("verification: evidence exceeds %d bytes", maxVerificationEvidence)
	}
	if in.Requests < 0 {
		return nil, errors.New("verification: requests must not be negative")
	}
	if !validVerificationOutcome(in.Outcome) {
		return nil, fmt.Errorf("verification: invalid outcome %q", in.Outcome)
	}
	if in.Confidence < 0 || in.Confidence > 1 {
		return nil, fmt.Errorf("verification: confidence %.2f is outside 0..1", in.Confidence)
	}
	comparison := in.Comparison
	if len(comparison) == 0 {
		comparison = json.RawMessage(`{}`)
	}
	if !json.Valid(comparison) {
		return nil, errors.New("verification: comparison is not valid JSON")
	}
	evidence := in.Evidence
	if len(evidence) == 0 {
		evidence = json.RawMessage(`[]`)
	}
	if !json.Valid(evidence) {
		return nil, errors.New("verification: evidence is not valid JSON")
	}
	limits, err := json.Marshal(in.Limitations)
	if err != nil {
		return nil, err
	}
	if len(limits) > maxVerificationLimitations {
		return nil, fmt.Errorf("verification: limitations exceed %d bytes", maxVerificationLimitations)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var taskID sql.NullInt64
	var current string
	err = tx.QueryRowContext(ctx, `SELECT task_id, verification_status FROM findings WHERE id=$1 FOR UPDATE`, in.FindingID).Scan(&taskID, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	if in.TaskID > 0 && (!taskID.Valid || taskID.Int64 != in.TaskID) {
		return nil, errors.New("verification: this finding does not belong to the task")
	}

	run, err := scanVerificationRun(tx.QueryRowContext(ctx, `INSERT INTO finding_verifications
		(finding_id, task_id, state, vuln_class, probe, poe, comparison, reasoning, limitations, evidence, error, requests,
		 adapter, method, outcome, risk, confidence)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9::jsonb,$10::jsonb,$11,$12,$13,$14,$15,$16,$17)
		RETURNING `+verificationRunCols,
		in.FindingID, nullTaskID(in.TaskID), in.State, in.VulnClass, in.Probe, in.POE,
		string(comparison), in.Reasoning, string(limits), string(evidence), in.Error, in.Requests,
		in.Adapter, in.Method, in.Outcome, in.Risk, in.Confidence))
	if err != nil {
		return nil, err
	}

	note := fmt.Sprintf("verification #%d: %s — %s", run.ID, in.State, truncateRunes(in.Reasoning, 200))
	if err := applyVerificationOutcome(ctx, tx, in.FindingID, current, in.State, in.POE, note); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return run, nil
}

func nullTaskID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// applyVerificationOutcome is the deterministic verdict→finding mapping. It is
// a no-op for a state that does not move the machine verification state.
func applyVerificationOutcome(ctx context.Context, tx *sql.Tx, findingID int64, current, state string, poe int, note string) error {
	updatable := current == VerificationUnverified || current == VerificationNotAssessed || current == VerificationBlocked
	confirmedUpdatable := updatable || current == VerificationFalsePositive
	var (
		q    string
		args []any
	)
	switch state {
	case VerificationRunConfirmed:
		if !confirmedUpdatable {
			return nil
		}
		status := VerificationUnverified
		if poe >= 3 {
			status = VerificationVerified
		}
		q = `UPDATE findings SET verification_status=$2, poe_level=GREATEST(poe_level,$3), verification_note=$4
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked','false_positive')`
		args = []any{findingID, status, poe, note}
	case VerificationRunLikely, VerificationRunSuspected:
		if !updatable {
			return nil
		}
		q = `UPDATE findings SET verification_status='unverified', poe_level=GREATEST(poe_level,$2), verification_note=$3
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`
		args = []any{findingID, poe, note}
	case VerificationRunRejected:
		if !updatable {
			return nil
		}
		q = `UPDATE findings SET verification_status='false_positive', poe_level=0, verification_note=$2
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`
		args = []any{findingID, note}
	default:
		// Inconclusive, not tested or failed: the run is recorded, the finding
		// keeps its state. A timed-out or refused probe is not a rejection.
		return nil
	}
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

// ListFindingVerifications returns a finding's runs, newest first.
func (d *DB) ListFindingVerifications(ctx context.Context, findingID int64, limit int) ([]*FindingVerificationRun, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT `+verificationRunCols+` FROM finding_verifications
		WHERE finding_id=$1 ORDER BY id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerificationRun{}
	for rows.Next() {
		r, err := scanVerificationRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestVerificationRunsByTask returns the newest verification run for every
// finding of one task. Used by the Milestone D context loaders; it reads only.
func (d *DB) LatestVerificationRunsByTask(ctx context.Context, taskID int64, limit int) ([]*FindingVerificationRun, error) {
	if taskID <= 0 {
		return nil, errors.New("verification: task_id is required")
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT ON (finding_id) `+verificationRunCols+`
		FROM finding_verifications WHERE task_id=$1
		ORDER BY finding_id, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerificationRun{}
	for rows.Next() {
		r, err := scanVerificationRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordVerification persists a run for a finding in this exploration's task.
func (s *ExplorationStore) RecordVerification(ctx context.Context, in FindingVerificationInput) (*FindingVerificationRun, error) {
	return s.db.RecordFindingVerification(ctx, in)
}

// ListVerifications returns this store's finding runs (newest first).
func (s *ExplorationStore) ListVerifications(ctx context.Context, findingID int64) ([]*FindingVerificationRun, error) {
	return s.db.ListFindingVerifications(ctx, findingID, 50)
}

// Finding returns one finding by id (nil when absent).
func (s *ExplorationStore) Finding(id int64) (*DBFinding, error) {
	return s.db.GetFinding(id)
}
