package db

// Policies (Step 13): policy ingestion + guard.

import (
	"context"
	"encoding/json"
)

// Policy represents an ingested policy.
type Policy struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	SourceText  string          `json:"source_text"`
	Scope       json.RawMessage `json:"scope"`
	OutOfScope  json.RawMessage `json:"out_of_scope"`
	RateLimit   string          `json:"rate_limit,omitempty"`
	Prohibited  json.RawMessage `json:"prohibited"`
	RewardMap   json.RawMessage `json:"reward_map"`
	GuardRecs   json.RawMessage `json:"guard_recommendations"`
	CreatedAt   string          `json:"created_at"`
}

// InsertPolicy creates a policy record.
func (d *DB) InsertPolicy(ctx context.Context, taskID int64, sourceText string, scope, outOfScope json.RawMessage, rateLimit string, prohibited, rewardMap, guardRecs json.RawMessage) (int64, error) {
	const q = `INSERT INTO policies (task_id, source_text, scope, out_of_scope, rate_limit, prohibited, reward_map, guard_recs) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, taskID, sourceText, scope, outOfScope, rateLimit, prohibited, rewardMap, guardRecs).Scan(&id)
	return id, err
}

// ListPolicies returns policies for a task.
func (d *DB) ListPolicies(ctx context.Context, taskID int64) ([]*Policy, error) {
	const q = `SELECT id, task_id, source_text, scope, out_of_scope, rate_limit, prohibited, reward_map, guard_recs, created_at FROM policies WHERE task_id = $1 ORDER BY id DESC`
	rows, err := d.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Policy
	for rows.Next() {
		var p Policy
		if err := rows.Scan(&p.ID, &p.TaskID, &p.SourceText, &p.Scope, &p.OutOfScope, &p.RateLimit, &p.Prohibited, &p.RewardMap, &p.GuardRecs, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}
