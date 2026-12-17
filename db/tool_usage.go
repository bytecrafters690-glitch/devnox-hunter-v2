package db

// ToolUsage is one catalog tool invocation. It stores attribution dimensions only:
// tool arguments and results are deliberately excluded from the ledger.
type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
}

// InsertToolUsage appends one ledger row. Runtime callers treat metering as
// best-effort so a statistics failure never interrupts the tool itself.
func (d *DB) InsertToolUsage(u *ToolUsage) error {
	_, err := d.Exec(`
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''))`,
		u.ToolKey, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID)
	return err
}

// ToolUsageCounts returns invocation totals keyed by catalog tool key. Entries
// without calls are absent; API callers merge the result into the tools catalog.
func (d *DB) ToolUsageCounts() (map[string]int, error) {
	return d.ToolUsageCountsFor(nil)
}

// ToolUsageCountsFor is ToolUsageCounts restricted to the owner's tasks and chat
// sessions (nil = administrator view).
func (d *DB) ToolUsageCountsFor(owner *int64) (map[string]int, error) {
	rows, err := d.Query(`
SELECT su.tool_key, COUNT(*)
FROM tool_usage su
WHERE $1::bigint IS NULL
   OR EXISTS (SELECT 1 FROM tasks t WHERE t.id = su.task_id AND t.owner_user_id = $1)
   OR EXISTS (SELECT 1 FROM conversations c WHERE su.session_id = 'conv-' || c.id AND c.owner_user_id = $1)
GROUP BY su.tool_key`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if err := rows.Scan(&key, &calls); err != nil {
			return nil, err
		}
		out[key] = calls
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregatesFor(owner)
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	return out, nil
}

// ActivityToolErrorCounts returns per-tool error totals from the activity
// ledger (is_error rows keyed by tool name). tool_usage records invocations
// only, so error rates are derived here. Owner scoping mirrors
// ToolUsageCountsFor: nil sees everything, a member sees only their tasks.
func (d *DB) ActivityToolErrorCountsFor(owner *int64) (map[string]int, error) {
	rows, err := d.Query(`
SELECT a.tool, COUNT(*)
FROM activity a
LEFT JOIN tasks t ON t.exploration_id = a.exploration_id
WHERE a.is_error AND a.tool <> ''
  AND ($1::bigint IS NULL OR t.owner_user_id = $1)
GROUP BY a.tool`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var errs int
		if err := rows.Scan(&key, &errs); err != nil {
			return nil, err
		}
		out[key] = errs
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
