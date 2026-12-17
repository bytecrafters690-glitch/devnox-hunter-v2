package server

// Observability API + sweeps (Step 18): task timeline endpoint, stuck-run
// sweeps (tool_runs / browser_sessions / operation_jobs), activity retention,
// and taskAgents cache eviction.

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/flags"
)

// GET /api/tasks/{id}/timeline?limit=200 — merged chronological event stream:
// activity, findings, verification runs, operation jobs.
func (s *Server) taskTimeline(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.m.pg.TaskTimeline(r.Context(), taskID, limit)
	if err != nil {
		writeErr(w, 500, "timeline query failed")
		return
	}
	if events == nil {
		events = []*db.TimelineEvent{}
	}
	writeJSON(w, 200, map[string]any{"timeline": events, "count": len(events)})
}

// obsSweepInterval paces the observability sweeps.
const obsSweepInterval = 5 * time.Minute

// stuckToolRunMaxAge / stuckBrowserMaxAge / stuckJobMaxAge bound how long a
// queued/running row may sit before the sweep fails it.
const (
	stuckToolRunMaxAge   = 30 * time.Minute
	stuckBrowserMaxAge   = 2 * time.Hour
	stuckOperationMaxAge = 30 * time.Minute
	// taskAgentIdleTTL evicts cached per-task agent bundles idle this long.
	taskAgentIdleTTL = 30 * time.Minute
)

// runObsSweep is the Step-18 maintenance loop: stuck-run sweeps, activity
// retention pruning, and taskAgents cache eviction. All failures are logged,
// never fatal.
func (s *Server) runObsSweep(ctx context.Context) {
	ticker := time.NewTicker(obsSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.obsSweepOnce(ctx)
	}
}

func (s *Server) obsSweepOnce(ctx context.Context) {
	if n, err := s.m.pg.SweepStuckToolRuns(ctx, stuckToolRunMaxAge); err != nil {
		log.Printf("[obs] tool_runs sweep: %v", err)
	} else if n > 0 {
		log.Printf("[obs] tool_runs sweep: %d stuck runs failed", n)
	}
	if n, err := s.m.pg.SweepStuckBrowserSessions(ctx, stuckBrowserMaxAge); err != nil {
		log.Printf("[obs] browser_sessions sweep: %v", err)
	} else if n > 0 {
		log.Printf("[obs] browser_sessions sweep: %d stuck sessions failed", n)
	}
	if n, err := s.m.pg.SweepStuckOperationJobs(ctx, stuckOperationMaxAge); err != nil {
		log.Printf("[obs] operation_jobs sweep: %v", err)
	} else if n > 0 {
		log.Printf("[obs] operation_jobs sweep: %d stuck jobs failed", n)
	}
	if days := activityRetentionDays(); days > 0 && flags.Enabled("obs_retention") {
		if n, err := s.m.pg.PruneActivity(ctx, days); err != nil {
			log.Printf("[obs] activity prune: %v", err)
		} else if n > 0 {
			log.Printf("[obs] activity prune: %d rows older than %dd removed", n, days)
		}
	}
	s.evictIdleTaskAgents()
}

// activityRetentionDays reads ARTEX_RETENTION_DAYS; 0/unset disables pruning.
func activityRetentionDays() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_RETENTION_DAYS"))); err == nil && v > 0 {
		return v
	}
	return 0
}

// evictIdleTaskAgents drops agent bundles unused for taskAgentIdleTTL. The
// bundles are rebuilt lazily on next access, so eviction only costs a rebuild.
func (s *Server) evictIdleTaskAgents() {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	cutoff := time.Now().Add(-taskAgentIdleTTL)
	for id, b := range s.taskAgents {
		if b.lastUsed.Before(cutoff) {
			delete(s.taskAgents, id)
		}
	}
}
