package server

// Wiring between the intent engine and the host-aware scheduler (Step 5).
// The scheduler wraps claim order: intents are still claimed, heartbeated
// and settled exactly as before — Acquire only decides when a claimed
// intent's network work may start.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/sched"
)

// intentHosts resolves the scheduler host keys an intent will touch: the
// domains/URLs/IPs of the assets named in its payload asset_ids. Intents
// without resolvable assets get no host slots — they still consume the
// global parallel budget.
func (e *Engine) intentHosts(t *Task, intent *db.Node) []string {
	if intent == nil || t == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil || len(p.AssetIDs) == 0 {
		return nil
	}
	pg := e.m.PG()
	if pg == nil {
		return nil
	}
	assets, err := pg.Assets().GetByIDs(p.AssetIDs)
	if err != nil {
		log.Printf("[sched] task %s intent #%d asset lookup: %v", t.ID, intent.ID, err)
		return nil
	}
	var raw []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Domain != "" {
			raw = append(raw, a.Domain)
		}
		if a.RootDomain != "" {
			raw = append(raw, a.RootDomain)
		}
		if a.IP != "" {
			raw = append(raw, a.IP)
		}
		if a.URL != "" {
			raw = append(raw, a.URL)
		}
	}
	return sched.HostsFromURLs(raw)
}

// acquireIntentSlots blocks until the intent may start under the host-aware
// scheduler. The returned release must be called when the intent's work ends.
func (e *Engine) acquireIntentSlots(ctx context.Context, t *Task, intent *db.Node) (func(), error) {
	hosts := e.intentHosts(t, intent)
	return sched.Shared().Acquire(ctx, hosts)
}

// schedStatus exposes scheduler state for the dashboard/ops: per-host slots,
// strikes and penalty backoff.
func (s *Server) schedStatus(w http.ResponseWriter, r *http.Request) {
	sc := sched.Shared()
	hosts := sc.Hosts()
	out := make([]map[string]any, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, sc.Status(h))
	}
	writeJSON(w, 200, map[string]any{"hosts": out, "count": len(out)})
}
