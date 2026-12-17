package db

// Observability (Step 18): task timeline, stuck-run sweeps, retention pruning.

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// TimelineEvent is one merged observability event for a task.
type TimelineEvent struct {
	TS       string         `json:"ts"`
	Source   string         `json:"source"` // activity | finding | verification | operation | intent
	Kind     string         `json:"kind"`
	Summary  string         `json:"summary"`
	Error    bool           `json:"error,omitempty"`
	Tokens   int            `json:"tokens,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// TaskTimeline merges a task's activity feed, findings, verification runs and
// operation jobs into one chronological stream (newest last, capped).
func (d *DB) TaskTimeline(ctx context.Context, taskID int64, limit int) ([]*TimelineEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var expID int64
	if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return nil, err
	}
	var out []*TimelineEvent

	// activity rows (per exploration)
	rows, err := d.QueryContext(ctx, `SELECT kind, COALESCE(tool,''), COALESCE(summary,''), is_error,
		COALESCE(input_tokens,0)+COALESCE(output_tokens,0), created_at::text
		FROM activity WHERE exploration_id=$1 ORDER BY created_at DESC LIMIT $2`, expID, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e TimelineEvent
		var tool, ts string
		if err := rows.Scan(&e.Kind, &tool, &e.Summary, &e.Error, &e.Tokens, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		e.Source, e.TS = "activity", ts
		if tool != "" {
			e.Metadata = map[string]any{"tool": tool}
		}
		out = append(out, &e)
	}
	rows.Close()

	// findings
	rows, err = d.QueryContext(ctx, `SELECT id, vulnclass, severity, status, created_at::text
		FROM findings WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var vc, sev, st, ts string
		if err := rows.Scan(&id, &vc, &sev, &st, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, &TimelineEvent{TS: ts, Source: "finding", Kind: "finding_" + st,
			Summary: fmt.Sprintf("#%d %s [%s]", id, vc, sev)})
	}
	rows.Close()

	// verification runs
	rows, err = d.QueryContext(ctx, `SELECT id, finding_id, state, created_at::text
		FROM finding_verifications WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, fid int64
		var st, ts string
		if err := rows.Scan(&id, &fid, &st, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, &TimelineEvent{TS: ts, Source: "verification", Kind: "verify_" + st,
			Summary: fmt.Sprintf("run #%d on finding #%d → %s", id, fid, st)})
	}
	rows.Close()

	// operation jobs
	rows, err = d.QueryContext(ctx, `SELECT id, kind, status, COALESCE(error,''), created_at::text
		FROM operation_jobs WHERE task_id=$1 ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var kind, st, e, ts string
		if err := rows.Scan(&id, &kind, &st, &e, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, &TimelineEvent{TS: ts, Source: "operation", Kind: kind + "_" + st,
			Summary: fmt.Sprintf("op #%d %s → %s", id, kind, st), Error: e != ""})
	}
	rows.Close()

	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SweepStuckToolRuns marks queued/running tool_runs older than maxAge as
// failed. Returns rows updated.
func (d *DB) SweepStuckToolRuns(ctx context.Context, maxAge time.Duration) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE tool_runs SET status='failed',
		stderr = stderr || E'\n[obs] marked failed: stuck beyond ' || $1::text,
		exit_code = COALESCE(exit_code, -1)
		WHERE status IN ('queued','running') AND created_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(maxAge.Seconds())))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SweepStuckBrowserSessions marks non-terminal browser_sessions idle longer
// than maxAge as failed. Returns rows updated.
func (d *DB) SweepStuckBrowserSessions(ctx context.Context, maxAge time.Duration) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE browser_sessions SET status='failed',
		error = COALESCE(NULLIF(error,''), '') || ' [obs] stuck session sweep'
		WHERE status IN ('starting','running') AND updated_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(maxAge.Seconds())))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SweepStuckOperationJobs marks queued/running operation_jobs older than
// maxAge as failed.
func (d *DB) SweepStuckOperationJobs(ctx context.Context, maxAge time.Duration) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE operation_jobs SET status='failed',
		error = COALESCE(NULLIF(error,''), '') || ' [obs] stuck job sweep'
		WHERE status IN ('queued','running') AND created_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(maxAge.Seconds())))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneActivity deletes activity rows older than the retention window.
// days <= 0 disables pruning (returns 0).
func (d *DB) PruneActivity(ctx context.Context, days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx,
		`DELETE FROM activity WHERE created_at < now() - $1::interval`,
		fmt.Sprintf("%d days", days))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
