package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ToolModule is the operator's state for one advanced tool. A missing row is
// treated as "enabled with registry defaults"; see ListToolModules.
type ToolModule struct {
	ToolID    string            `json:"tool_id"`
	Enabled   bool              `json:"enabled"`
	Config    map[string]string `json:"config"`
	UpdatedBy string            `json:"updated_by,omitempty"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ListToolModules returns every stored module row (tools without a row are
// absent and default to enabled).
func (d *DB) ListToolModules(ctx context.Context) ([]*ToolModule, error) {
	rows, err := d.QueryContext(ctx, `SELECT tool_id, enabled, config::text, updated_by, updated_at
FROM tool_modules ORDER BY tool_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ToolModule{}
	for rows.Next() {
		m, err := scanToolModule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetToolModule reads one module row; ok is false when no row exists.
func (d *DB) GetToolModule(ctx context.Context, toolID string) (*ToolModule, bool, error) {
	m, err := scanToolModule(d.QueryRowContext(ctx, `SELECT tool_id, enabled, config::text, updated_by, updated_at
FROM tool_modules WHERE tool_id=$1`, toolID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return m, true, nil
}

func scanToolModule(row interface{ Scan(...any) error }) (*ToolModule, error) {
	m := &ToolModule{Config: map[string]string{}}
	var cfg sql.NullString
	if err := row.Scan(&m.ToolID, &m.Enabled, &cfg, &m.UpdatedBy, &m.UpdatedAt); err != nil {
		return nil, err
	}
	if cfg.Valid && cfg.String != "" {
		if err := json.Unmarshal([]byte(cfg.String), &m.Config); err != nil {
			m.Config = map[string]string{}
		}
	}
	return m, nil
}

// SetToolModule upserts the enable flag and allow-listed config values.
func (d *DB) SetToolModule(ctx context.Context, toolID string, enabled bool, cfg map[string]string, updatedBy string) (*ToolModule, error) {
	if toolID == "" {
		return nil, errors.New("tool id is required")
	}
	if cfg == nil {
		cfg = map[string]string{}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	m, err := scanToolModule(d.QueryRowContext(ctx, `INSERT INTO tool_modules(tool_id, enabled, config, updated_by, updated_at)
VALUES($1,$2,$3::jsonb,$4,now())
ON CONFLICT (tool_id) DO UPDATE SET enabled=EXCLUDED.enabled, config=EXCLUDED.config,
    updated_by=EXCLUDED.updated_by, updated_at=now()
RETURNING tool_id, enabled, config::text, updated_by, updated_at`, toolID, enabled, string(raw), updatedBy))
	if err != nil {
		return nil, err
	}
	return m, nil
}
