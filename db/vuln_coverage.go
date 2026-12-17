package db

// VulnCoverage (Step 14): per-endpoint × vuln-class coverage state.

import (
	"context"
	"errors"
	"strconv"
)

// VulnCoverageRow is one (endpoint, class) coverage cell.
type VulnCoverageRow struct {
	ID         int64  `json:"id"`
	TaskID     int64  `json:"task_id"`
	AssetID    int64  `json:"asset_id"`
	Endpoint   string `json:"endpoint"`
	VulnClass  string `json:"vuln_class"`
	State      string `json:"state"`
	Attempts   int    `json:"attempts"`
	LastResult string `json:"last_result,omitempty"`
	Priority   int    `json:"priority"`
	UpdatedAt  string `json:"updated_at"`
}

const vulnCoverageCols = `id, task_id, asset_id, endpoint, vuln_class, state, attempts, COALESCE(last_result,''), priority, updated_at`

func scanVulnCoverage(row interface{ Scan(...any) error }) (*VulnCoverageRow, error) {
	var r VulnCoverageRow
	if err := row.Scan(&r.ID, &r.TaskID, &r.AssetID, &r.Endpoint, &r.VulnClass, &r.State, &r.Attempts, &r.LastResult, &r.Priority, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *ExplorationStore) covTaskID() (int64, error) {
	taskID, err := s.TaskID()
	if err != nil {
		return 0, err
	}
	if taskID == 0 {
		return 0, errors.New("coverage: exploration has no bound task")
	}
	return taskID, nil
}

// UpsertVulnCoverage inserts or updates a coverage cell.
func (s *ExplorationStore) UpsertVulnCoverage(ctx context.Context, assetID int64, endpoint, vulnClass, state string, priority int) error {
	taskID, err := s.covTaskID()
	if err != nil {
		return err
	}
	const q = `INSERT INTO vuln_coverage (task_id, asset_id, endpoint, vuln_class, state, priority)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (task_id, asset_id, vuln_class) DO UPDATE SET
			state = EXCLUDED.state, priority = EXCLUDED.priority, updated_at = NOW()`
	_, err = s.db.ExecContext(ctx, q, taskID, assetID, endpoint, vulnClass, state, priority)
	return err
}

// RecordVulnCoverageResult bumps attempts and sets state/last_result.
func (s *ExplorationStore) RecordVulnCoverageResult(ctx context.Context, assetID int64, endpoint, vulnClass, state, lastResult string) error {
	taskID, err := s.covTaskID()
	if err != nil {
		return err
	}
	const q = `UPDATE vuln_coverage SET attempts = attempts + 1, state = $4, last_result = $5, updated_at = NOW()
		WHERE task_id = $1 AND asset_id = $2 AND vuln_class = $3`
	_, err = s.db.ExecContext(ctx, q, taskID, assetID, endpoint, vulnClass, state, lastResult)
	return err
}

// ListVulnCoverage returns coverage rows for the task, highest priority first.
func (s *ExplorationStore) ListVulnCoverage(ctx context.Context, state string, limit int) ([]*VulnCoverageRow, error) {
	if limit <= 0 {
		limit = 500
	}
	taskID, err := s.covTaskID()
	if err != nil {
		return nil, err
	}
	q := `SELECT ` + vulnCoverageCols + ` FROM vuln_coverage WHERE task_id = $1`
	args := []any{taskID}
	if state != "" {
		q += ` AND state = $2`
		args = append(args, state)
	}
	q += ` ORDER BY priority DESC, updated_at ASC LIMIT $` + strconv.FormatInt(int64(len(args)+1), 10)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*VulnCoverageRow
	for rows.Next() {
		r, err := scanVulnCoverage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CoverageSummary aggregates state counts for the task.
func (s *ExplorationStore) CoverageSummary(ctx context.Context) (map[string]int, error) {
	taskID, err := s.covTaskID()
	if err != nil {
		return nil, err
	}
	const q = `SELECT state, COUNT(*) FROM vuln_coverage WHERE task_id = $1 GROUP BY state`
	rows, err := s.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// ListEndpointAssets returns endpoint assets for this task.
func (s *ExplorationStore) ListEndpointAssets(ctx context.Context, limit int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 500
	}
	taskID, err := s.TaskID()
	if err != nil {
		return nil, err
	}
	if taskID == 0 {
		return nil, nil
	}
	return s.db.Assets().QueryByTask(taskID, "endpoint", limit, 0)
}
