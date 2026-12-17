package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Strategy engine persistence (migration 0014). Versions are append-only: a new
// assessment writes a new row rather than editing the previous one, so every
// decision stays auditable. Nothing here touches findings, assets or tool_runs.

// ErrStrategyNotFound means the task has no strategy version yet.
var ErrStrategyNotFound = errors.New("strategy not found")

// StrategyVersion is one persisted strategy version.
type StrategyVersion struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	Version     int             `json:"version"`
	Status      string          `json:"status"`
	Strategy    json.RawMessage `json:"strategy"`
	IntelDigest string          `json:"intel_digest"`
	Summary     string          `json:"summary"`
	Reason      string          `json:"reason"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
}

// StrategyDecision is one entry in the decision log.
type StrategyDecision struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Version   int             `json:"version"`
	Kind      string          `json:"kind"`
	Detail    json.RawMessage `json:"detail,omitempty"`
	Reason    string          `json:"reason"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
}

// ValidStrategyStatus reports whether s is a strategy lifecycle state.
func ValidStrategyStatus(s string) bool {
	switch s {
	case "active", "paused", "cancelled", "completed":
		return true
	}
	return false
}

const strategyVersionCols = `id, task_id, version, status, strategy, intel_digest, summary, reason, created_by, created_at`

func scanStrategyVersion(row interface{ Scan(...any) error }) (*StrategyVersion, error) {
	var v StrategyVersion
	var raw []byte
	if err := row.Scan(&v.ID, &v.TaskID, &v.Version, &v.Status, &raw, &v.IntelDigest,
		&v.Summary, &v.Reason, &v.CreatedBy, &v.CreatedAt); err != nil {
		return nil, err
	}
	v.Strategy = json.RawMessage(raw)
	return &v, nil
}

// SaveStrategyVersion appends one version. A duplicate (task_id, version) is an
// error: versions must come from the deterministic generator, never be rewritten.
func (d *DB) SaveStrategyVersion(ctx context.Context, v StrategyVersion) (*StrategyVersion, error) {
	if v.TaskID <= 0 {
		return nil, fmt.Errorf("strategy version needs a task")
	}
	if v.Version <= 0 {
		return nil, fmt.Errorf("strategy version must be positive")
	}
	if !ValidStrategyStatus(v.Status) {
		return nil, fmt.Errorf("invalid strategy status %q", v.Status)
	}
	raw := []byte(v.Strategy)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	row := d.QueryRowContext(ctx, `INSERT INTO strategy_versions
 (task_id, version, status, strategy, intel_digest, summary, reason, created_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
 RETURNING `+strategyVersionCols,
		v.TaskID, v.Version, v.Status, string(raw), v.IntelDigest, v.Summary, v.Reason, v.CreatedBy)
	return scanStrategyVersion(row)
}

// LatestStrategyVersion returns the newest version for a task.
func (d *DB) LatestStrategyVersion(ctx context.Context, taskID int64) (*StrategyVersion, error) {
	row := d.QueryRowContext(ctx, `SELECT `+strategyVersionCols+` FROM strategy_versions
 WHERE task_id=$1 ORDER BY version DESC LIMIT 1`, taskID)
	v, err := scanStrategyVersion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrStrategyNotFound
	}
	return v, err
}

// ListStrategyVersions returns versions newest first.
func (d *DB) ListStrategyVersions(ctx context.Context, taskID int64, limit int) ([]*StrategyVersion, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+strategyVersionCols+` FROM strategy_versions
 WHERE task_id=$1 ORDER BY version DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*StrategyVersion{}
	for rows.Next() {
		v, err := scanStrategyVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SetStrategyVersionStatus updates the lifecycle state of one version.
func (d *DB) SetStrategyVersionStatus(ctx context.Context, taskID int64, version int, status string) (bool, error) {
	if !ValidStrategyStatus(status) {
		return false, fmt.Errorf("invalid strategy status %q", status)
	}
	res, err := d.ExecContext(ctx, `UPDATE strategy_versions SET status=$3
 WHERE task_id=$1 AND version=$2`, taskID, version, status)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecordStrategyDecision appends one audit entry.
func (d *DB) RecordStrategyDecision(ctx context.Context, taskID int64, version int, kind, reason, createdBy string, detail any) error {
	if taskID <= 0 {
		return fmt.Errorf("strategy decision needs a task")
	}
	var raw []byte
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			return err
		}
		raw = b
	}
	var detailArg any
	if raw != nil {
		detailArg = string(raw)
	}
	_, err := d.ExecContext(ctx, `INSERT INTO strategy_decisions
 (task_id, version, kind, detail, reason, created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		taskID, version, kind, detailArg, reason, createdBy)
	return err
}

// ListStrategyDecisions returns the decision log newest first.
func (d *DB) ListStrategyDecisions(ctx context.Context, taskID int64, limit int) ([]*StrategyDecision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, version, kind, detail, reason, created_by, created_at
 FROM strategy_decisions WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*StrategyDecision{}
	for rows.Next() {
		var s StrategyDecision
		var raw []byte
		if err := rows.Scan(&s.ID, &s.TaskID, &s.Version, &s.Kind, &raw, &s.Reason, &s.CreatedBy, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.Detail = json.RawMessage(raw)
		out = append(out, &s)
	}
	return out, rows.Err()
}
