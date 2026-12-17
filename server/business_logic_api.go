package server

// Business-logic state machine API (Step 10): list flows and mutations per task.

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// GET /api/tasks/{id}/business-flows
func (s *Server) taskBusinessFlows(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if t.Store == nil {
		writeErr(w, 503, "exploration store not available")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	flows, err := t.Store.ListBusinessFlows(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if flows == nil {
		flows = []*db.BusinessFlow{}
	}
	writeJSON(w, 200, map[string]any{"business_flows": flows, "count": len(flows)})
}

// GET /api/tasks/{id}/state-mutations
func (s *Server) taskStateMutations(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if t.Store == nil {
		writeErr(w, 503, "exploration store not available")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	executedStr := r.URL.Query().Get("executed")
	var executed *bool
	if executedStr == "true" {
		v := true
		executed = &v
	} else if executedStr == "false" {
		v := false
		executed = &v
	}
	mutations, err := t.Store.ListStateMutations(r.Context(), taskIDInt(t), executed, limit)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if mutations == nil {
		mutations = []*db.StateMutation{}
	}
	writeJSON(w, 200, map[string]any{"state_mutations": mutations, "count": len(mutations)})
}
