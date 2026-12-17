package server

// Payload library API + decay sweep (Step 8). The agent-facing tools live in
// agent/payload_tool.go; this file exposes the library for operators and runs
// the promotion/decay maintenance job.

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// payloadDecayInterval paces the promotion/decay sweep. Payload confidence
// moves slowly; hourly is ample and keeps the job off the hot path.
const payloadDecayInterval = time.Hour

// runPayloadDecay sweeps authored payloads whose misses dominate hits until ctx
// ends. Failures are logged, never fatal.
func (s *Server) runPayloadDecay(ctx context.Context) {
	if s.m.pg == nil {
		return
	}
	t := time.NewTicker(payloadDecayInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := s.m.pg.SweepPayloadDecay(ctx)
			if err != nil {
				log.Printf("[payloads] decay sweep: %v", err)
			} else if n > 0 {
				log.Printf("[payloads] decay sweep: %d authored payloads decayed", n)
			}
		}
	}
}

// GET /api/payloads — browse the shared payload library.
// Query: class, source (seed|authored), limit. Rows carry effective_confidence.
func (s *Server) listPayloads(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListPayloads(r.Context(),
		r.URL.Query().Get("class"), r.URL.Query().Get("source"), limit)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if rows == nil {
		rows = []*db.PayloadEntry{}
	}
	writeJSON(w, 200, map[string]any{"payloads": rows, "count": len(rows)})
}

// POST /api/payloads/select — the same deterministic tiered selection the
// payload_select tool runs, for operators and eval harnesses.
func (s *Server) selectPayloads(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var in db.PayloadSelectInput
	if err := decode(w, r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rows, err := s.m.pg.SelectPayloads(r.Context(), in)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if rows == nil {
		rows = []*db.PayloadEntry{}
	}
	writeJSON(w, 200, map[string]any{"payloads": rows, "count": len(rows)})
}

