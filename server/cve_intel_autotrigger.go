package server

// Auto-trigger for the automated CVE checks. A finding commit fires a debounced
// background recompute per task; the result is stored as a snapshot so the
// Matches tab (and the API) stays fast. The hook is post-commit and its errors
// are only logged: reporting a finding must never fail because of matching.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"
)

const (
	intelSnapshotLimit   = 60
	intelSnapshotTTL     = 5 * time.Minute
	intelRefreshDebounce = 20 * time.Second
	intelRefreshTimeout  = 90 * time.Second
)

var (
	intelRefreshMu     sync.Mutex
	intelRefreshTimers = map[int64]*time.Timer{}
)

// scheduleTaskIntelRefresh coalesces a burst of findings into one recompute per
// task. Safe to call from the finding write path.
func (s *Server) scheduleTaskIntelRefresh(taskID int64) {
	if taskID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	intelRefreshMu.Lock()
	defer intelRefreshMu.Unlock()
	if t, ok := intelRefreshTimers[taskID]; ok {
		t.Reset(intelRefreshDebounce)
		return
	}
	intelRefreshTimers[taskID] = time.AfterFunc(intelRefreshDebounce, func() {
		intelRefreshMu.Lock()
		delete(intelRefreshTimers, taskID)
		intelRefreshMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), intelRefreshTimeout)
		defer cancel()
		if err := s.refreshTaskIntelSnapshot(ctx, taskID); err != nil {
			log.Printf("[intel] auto-refresh task %d: %v", taskID, err)
		}
	})
}

func (s *Server) refreshTaskIntelSnapshot(ctx context.Context, taskID int64) error {
	payload, err := s.computeTaskIntel(ctx, taskID, intelSnapshotLimit)
	if err != nil {
		return err
	}
	if err := s.storeIntelSnapshot(ctx, taskID, payload); err != nil {
		return err
	}
	log.Printf("[intel] task %d auto-refresh: %v lead(s), %d affected", taskID, payload["count"], affectedCount(payload))
	return nil
}

func affectedCount(payload map[string]any) int {
	ms, _ := payload["matches"].([]intelMatch)
	n := 0
	for _, m := range ms {
		if m.Status == "affected" {
			n++
		}
	}
	return n
}

func (s *Server) storeIntelSnapshot(ctx context.Context, taskID int64, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	count, _ := payload["count"].(int)
	_, err = s.m.pg.ExecContext(ctx, `INSERT INTO task_cve_intel_snapshots(task_id, generated_at, count, affected, payload)
VALUES($1, now(), $2, $3, $4)
ON CONFLICT (task_id) DO UPDATE SET generated_at=now(), count=EXCLUDED.count,
    affected=EXCLUDED.affected, payload=EXCLUDED.payload`,
		taskID, count, affectedCount(payload), string(raw))
	return err
}

func (s *Server) loadIntelSnapshot(ctx context.Context, taskID int64) (map[string]any, time.Time, bool) {
	var raw []byte
	var at time.Time
	err := s.m.pg.QueryRowContext(ctx,
		`SELECT payload, generated_at FROM task_cve_intel_snapshots WHERE task_id=$1`, taskID).Scan(&raw, &at)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("[intel] snapshot task %d: %v", taskID, err)
		}
		return nil, time.Time{}, false
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		log.Printf("[intel] snapshot task %d decode: %v", taskID, err)
		return nil, time.Time{}, false
	}
	return payload, at, true
}
