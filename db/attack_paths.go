package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Milestone D: evidence-backed attack paths (migration 0016).
//
// The pure attackgraph package derives the current state of every route; this
// layer stores that state keyed by a stable topology signature and appends a
// history event whenever the state changes. Insertion never upgrades a path:
// the state column is whatever Assess decided, and every state value is
// validated by the migration's CHECK constraint.

// AttackPath is the stored state of one route signature.
type AttackPath struct {
	ID              int64           `json:"id"`
	TaskID          int64           `json:"task_id"`
	Signature       string          `json:"signature"`
	State           string          `json:"state"`
	Confidence      float64         `json:"confidence"`
	Risk            float64         `json:"risk"`
	ScoreBreakdown  json.RawMessage `json:"score_breakdown"`
	Entry           string          `json:"entry"`
	Target          string          `json:"target"`
	Hops            int             `json:"hops"`
	Findings        []int64         `json:"findings"`
	Steps           json.RawMessage `json:"steps"`
	Evidence        json.RawMessage `json:"evidence"`
	Prerequisites   json.RawMessage `json:"prerequisites"`
	MissingEvidence json.RawMessage `json:"missing_evidence"`
	FirstSeen       time.Time       `json:"first_seen"`
	LastSeen        time.Time       `json:"last_seen"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// AttackPathEvent is one append-only history entry.
type AttackPathEvent struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	PathID        *int64          `json:"path_id,omitempty"`
	Signature     string          `json:"signature"`
	Kind          string          `json:"kind"`
	PreviousState string          `json:"previous_state,omitempty"`
	State         string          `json:"state"`
	Reason        string          `json:"reason"`
	Detail        json.RawMessage `json:"detail"`
	CreatedAt     time.Time       `json:"created_at"`
}

const attackPathCols = `id, task_id, signature, state, confidence, risk,
 COALESCE(score_breakdown::text,'{}'), COALESCE(entry,''), COALESCE(target,''),
 hops, COALESCE(array_to_json(findings)::text,'[]'),
 COALESCE(steps::text,'[]'), COALESCE(evidence::text,'[]'),
 COALESCE(prerequisites::text,'[]'), COALESCE(missing_evidence::text,'[]'),
 first_seen, last_seen, updated_at`

func scanAttackPath(row interface{ Scan(...any) error }) (*AttackPath, error) {
	p := &AttackPath{}
	var findings, breakdown, steps, evidence, prereq, missing string
	if err := row.Scan(&p.ID, &p.TaskID, &p.Signature, &p.State, &p.Confidence, &p.Risk,
		&breakdown, &p.Entry, &p.Target, &p.Hops, &findings,
		&steps, &evidence, &prereq, &missing,
		&p.FirstSeen, &p.LastSeen, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.ScoreBreakdown = json.RawMessage(breakdown)
	p.Steps = json.RawMessage(steps)
	p.Evidence = json.RawMessage(evidence)
	p.Prerequisites = json.RawMessage(prereq)
	p.MissingEvidence = json.RawMessage(missing)
	if err := json.Unmarshal([]byte(findings), &p.Findings); err != nil {
		p.Findings = nil
	}
	return p, nil
}

func jsonOrEmpty(raw json.RawMessage, empty string) string {
	if len(raw) == 0 {
		return empty
	}
	return string(raw)
}

// UpsertAttackPath stores the current state of one signature. It returns the
// stored row, the previous state ("" for a new route) and whether the row is new.
// The state change itself is decided by the caller; this layer never invents one.
func (d *DB) UpsertAttackPath(ctx context.Context, p AttackPath) (*AttackPath, string, bool, error) {
	if p.TaskID <= 0 {
		return nil, "", false, errors.New("attack path needs a task")
	}
	if p.Signature == "" {
		return nil, "", false, errors.New("attack path needs a signature")
	}
	if !validAttackPathState(p.State) {
		return nil, "", false, fmt.Errorf("invalid attack path state %q", p.State)
	}
	if p.Findings == nil {
		p.Findings = []int64{}
	}
	findings, err := json.Marshal(p.Findings)
	if err != nil {
		return nil, "", false, err
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", false, err
	}
	defer tx.Rollback()

	var prev string
	err = tx.QueryRowContext(ctx, `SELECT state FROM attack_paths
 WHERE task_id=$1 AND signature=$2 FOR UPDATE`, p.TaskID, p.Signature).Scan(&prev)
	created := false
	if errors.Is(err, sql.ErrNoRows) {
		created = true
	} else if err != nil {
		return nil, "", false, err
	}
	row := tx.QueryRowContext(ctx, `INSERT INTO attack_paths
 (task_id, signature, state, confidence, risk, score_breakdown, entry, target, hops,
  findings, steps, evidence, prerequisites, missing_evidence)
 VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,
  ARRAY(SELECT jsonb_array_elements_text($10::jsonb)::bigint),
  $11::jsonb,$12::jsonb,$13::jsonb,$14::jsonb)
 ON CONFLICT (task_id, signature) DO UPDATE SET
  state=EXCLUDED.state, confidence=EXCLUDED.confidence, risk=EXCLUDED.risk,
  score_breakdown=EXCLUDED.score_breakdown, entry=EXCLUDED.entry, target=EXCLUDED.target,
  hops=EXCLUDED.hops, findings=EXCLUDED.findings, steps=EXCLUDED.steps,
  evidence=EXCLUDED.evidence, prerequisites=EXCLUDED.prerequisites,
  missing_evidence=EXCLUDED.missing_evidence, last_seen=now(), updated_at=now()
 RETURNING `+attackPathCols,
		p.TaskID, p.Signature, p.State, p.Confidence, p.Risk,
		jsonOrEmpty(p.ScoreBreakdown, "{}"), p.Entry, p.Target, p.Hops, string(findings),
		jsonOrEmpty(p.Steps, "[]"), jsonOrEmpty(p.Evidence, "[]"),
		jsonOrEmpty(p.Prerequisites, "[]"), jsonOrEmpty(p.MissingEvidence, "[]"))
	stored, err := scanAttackPath(row)
	if err != nil {
		return nil, "", false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", false, err
	}
	return stored, prev, created, nil
}

// AttackPathRejection is one stored route that a fresh derivation no longer
// contains, with the state it held before reconciliation.
type AttackPathRejection struct {
	PathID        int64  `json:"path_id"`
	Signature     string `json:"signature"`
	PreviousState string `json:"previous_state"`
}

// RejectAbsentAttackPaths marks the stored routes of a task that are absent from
// the given derivation as rejected. The row and every piece of evidence on it
// are retained; only state and updated_at move, never last_seen (the route was
// not observed). Rows already rejected are skipped so a repeated refresh does
// not churn. The caller decides when absence is authoritative: a truncated
// derivation is not.
func (d *DB) RejectAbsentAttackPaths(ctx context.Context, taskID int64, keep []string) ([]AttackPathRejection, error) {
	if taskID <= 0 {
		return nil, errors.New("attack path reconciliation needs a task")
	}
	if keep == nil {
		keep = []string{}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, signature, state FROM attack_paths
 WHERE task_id=$1 AND state <> 'rejected' AND NOT (signature = ANY($2::text[]))
 ORDER BY id FOR UPDATE`, taskID, keep)
	if err != nil {
		return nil, err
	}
	out := []AttackPathRejection{}
	for rows.Next() {
		var r AttackPathRejection
		if err := rows.Scan(&r.PathID, &r.Signature, &r.PreviousState); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, r := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE attack_paths SET state='rejected', updated_at=now()
 WHERE id=$1 AND state=$2`, r.PathID, r.PreviousState); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func validAttackPathState(s string) bool {
	switch s {
	case "hypothesized", "partially_validated", "validated", "rejected", "blocked", "unknown":
		return true
	}
	return false
}

// RecordAttackPathEvent appends one history row.
func (d *DB) RecordAttackPathEvent(ctx context.Context, e AttackPathEvent) error {
	if e.TaskID <= 0 {
		return errors.New("attack path event needs a task")
	}
	if e.Kind == "" {
		return errors.New("attack path event needs a kind")
	}
	detail := jsonOrEmpty(e.Detail, "{}")
	_, err := d.ExecContext(ctx, `INSERT INTO attack_path_events
 (task_id, path_id, signature, kind, previous_state, state, reason, detail)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
		e.TaskID, e.PathID, e.Signature, e.Kind, e.PreviousState, e.State, e.Reason, detail)
	return err
}

// ListAttackPaths returns a task's paths highest risk first.
func (d *DB) ListAttackPaths(ctx context.Context, taskID int64, limit int) ([]*AttackPath, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, `SELECT `+attackPathCols+` FROM attack_paths
 WHERE task_id=$1 ORDER BY risk DESC, signature LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AttackPath{}
	for rows.Next() {
		p, err := scanAttackPath(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListAttackPathEvents returns the newest events first.
func (d *DB) ListAttackPathEvents(ctx context.Context, taskID int64, limit int) ([]*AttackPathEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, path_id, signature, kind,
 COALESCE(previous_state,''), COALESCE(state,''), COALESCE(reason,''), COALESCE(detail::text,'{}'), created_at
 FROM attack_path_events WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AttackPathEvent{}
	for rows.Next() {
		e := &AttackPathEvent{}
		var detail string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.PathID, &e.Signature, &e.Kind,
			&e.PreviousState, &e.State, &e.Reason, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PathIDsBySignature maps a task's stored signatures to row ids. Planning uses it
// to join pure-path facts with persisted identity.
func (d *DB) PathIDsBySignature(ctx context.Context, taskID int64) (map[string]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT signature, id FROM attack_paths WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var sig string
		var id int64
		if err := rows.Scan(&sig, &id); err != nil {
			return nil, err
		}
		out[sig] = id
	}
	return out, rows.Err()
}
