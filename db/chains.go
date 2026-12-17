package db

// Chains (Step 12): completed vulnerability chains between findings.

import (
	"context"
)

// InsertChain creates a chain between two findings.
func (d *DB) InsertChain(ctx context.Context, taskID, findingA, findingB, ruleID int64, impact string) (int64, error) {
	const q = `INSERT INTO chains (task_id, finding_a, finding_b, rule_id, impact) VALUES ($1, $2, $3, $4, $5) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, taskID, findingA, findingB, ruleID, impact).Scan(&id)
	return id, err
}

// ListChains returns chains for a task.
func (d *DB) ListChains(ctx context.Context, taskID int64) ([]*Chain, error) {
	const q = `SELECT id, task_id, finding_a, finding_b, rule_id, impact, executed, result, created_at FROM chains WHERE task_id = $1 ORDER BY id DESC`
	rows, err := d.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Chain
	for rows.Next() {
		var c Chain
		if err := rows.Scan(&c.ID, &c.TaskID, &c.FindingA, &c.FindingB, &c.RuleID, &c.Impact, &c.Executed, &c.Result, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}
