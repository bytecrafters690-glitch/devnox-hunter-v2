package db

// Chain rules (Step 12): vulnerability chaining across findings.

import (
	"context"
	"encoding/json"
)

// ChainRule describes a chain: class_a → class_b with impact.
type ChainRule struct {
	ID        int64           `json:"id"`
	ClassA    string          `json:"class_a"`
	ClassB    string          `json:"class_b"`
	Impact    string          `json:"impact"`
	Requires json.RawMessage `json:"requires"`
	CreatedAt string          `json:"created_at"`
}

// Chain represents a completed chain linking two findings.
type Chain struct {
	ID         int64   `json:"id"`
	TaskID     int64   `json:"task_id"`
	FindingA   int64   `json:"finding_a"`
	FindingB   int64   `json:"finding_b"`
	RuleID     int64   `json:"rule_id"`
	Impact     string  `json:"impact"`
	Executed   bool    `json:"executed"`
	Result     string  `json:"result,omitempty"`
	CreatedAt  string  `json:"created_at"`
}

// InsertChainRule adds a chain rule.
func (d *DB) InsertChainRule(ctx context.Context, classA, classB, impact string, requires json.RawMessage) (int64, error) {
	const q = `INSERT INTO chain_rules (class_a, class_b, impact, requires) VALUES ($1, $2, $3, $4) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, classA, classB, impact, requires).Scan(&id)
	return id, err
}

// ListChainRules returns all chain rules.
func (d *DB) ListChainRules(ctx context.Context) ([]*ChainRule, error) {
	const q = `SELECT id, class_a, class_b, impact, requires, created_at FROM chain_rules ORDER BY id`
	rows, err := d.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ChainRule
	for rows.Next() {
		var r ChainRule
		if err := rows.Scan(&r.ID, &r.ClassA, &r.ClassB, &r.Impact, &r.Requires, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}
