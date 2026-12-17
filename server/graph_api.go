package server

// Milestone D.1: typed attack-graph APIs.
//
// Reads never write. The refresh endpoint derives a snapshot and persists it;
// ingest stores explicit identity/control-plane evidence and can never overwrite
// a derived row. Ingest never proves a path: a path still requires a recorded
// finding whose verification is independent.

import (
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/attackgraph"
)

// getTaskGraph lists the stored typed graph with optional filters.
func (s *Server) getTaskGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 500)
	offset := atoiDefault(q.Get("offset"), 0)
	entities, relationships, total, err := pg.ListGraph(r.Context(), taskIDInt(t),
		q.Get("kind"), q.Get("state"), q.Get("type"), limit, offset)
	if err != nil {
		writeErr(w, 500, "read typed graph: "+err.Error())
		return
	}
	byState := map[string]int{}
	byKind := map[string]int{}
	for _, e := range entities {
		byState[e.State]++
		byKind[e.Kind]++
	}
	writeJSON(w, 200, map[string]any{
		"task_id":       taskIDInt(t),
		"entities":      entities,
		"relationships": relationships,
		"total":         total,
		"limit":         limit,
		"offset":        offset,
		"by_state":      byState,
		"by_kind":       byKind,
		"note":          "the stored graph is a snapshot of recorded facts plus explicitly ingested evidence; a node is never proof of a path",
	})
}

// getTaskGraphEntity returns one node with its incident edges and history.
func (s *Server) getTaskGraphEntity(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	stable := strings.TrimSpace(r.PathValue("stableID"))
	if stable == "" {
		writeErr(w, 400, "entity id is required")
		return
	}
	entity, relationships, events, err := pg.GraphEntityDetail(r.Context(), taskIDInt(t), stable)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "graph entity not found")
		return
	}
	if err != nil {
		writeErr(w, 500, "read graph entity: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":       taskIDInt(t),
		"entity":        entity,
		"relationships": relationships,
		"events":        events,
	})
}

// getTaskGraphEvents lists the append-only graph history.
func (s *Server) getTaskGraphEvents(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	stable := strings.TrimSpace(r.URL.Query().Get("stable_id"))
	events, err := pg.ListGraphEventsFor(r.Context(), taskIDInt(t), stable,
		atoiDefault(r.URL.Query().Get("limit"), 100))
	if err != nil {
		writeErr(w, 500, "read graph events: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "events": events})
}

// ingestTaskGraph stores explicit identity/control-plane evidence. Every entity
// must pass the pure-model validation (stable id, known kind, source, confidence,
// and evidence when the state is validated); a derived row is never overwritten.
func (s *Server) ingestTaskGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	var req struct {
		Entities      []attackgraph.Entity       `json:"entities"`
		Relationships []attackgraph.Relationship `json:"relationships"`
		Source        string                     `json:"source"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "operator:ingest"
	}
	if len(source) > 100 {
		writeErr(w, 422, "source is too long")
		return
	}
	for i := range req.Entities {
		req.Entities[i].StableID = strings.TrimSpace(req.Entities[i].StableID)
		if strings.TrimSpace(req.Entities[i].Source) == "" {
			req.Entities[i].Source = source
		}
		req.Entities[i].Ingested = true
	}
	for i := range req.Relationships {
		req.Relationships[i].StableID = strings.TrimSpace(req.Relationships[i].StableID)
		if strings.TrimSpace(req.Relationships[i].Source) == "" {
			req.Relationships[i].Source = source
		}
		req.Relationships[i].Ingested = true
	}
	entities, relationships, err := pg.IngestGraph(r.Context(), taskIDInt(t),
		req.Entities, req.Relationships, "operator")
	if err != nil {
		log.Printf("[graph] task %d ingest: %v", taskIDInt(t), err)
		writeErr(w, 422, "ingest rejected: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":       taskIDInt(t),
		"entities":      entities,
		"relationships": relationships,
		"note":          "explicit ingestion records attributed evidence; it never validates an attack path and never overwrites a derived fact",
	})
}

// exportTaskGraph renders the derived graph and its assessed paths. Supported
// formats are json (full derivation), graphml and dot.
func (s *Server) exportTaskGraph(w http.ResponseWriter, r *http.Request) {
	facts, taskID, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	derived := deriveAttackPaths(facts)
	g := derived.Graph
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	var data []byte
	var contentType, ext string
	switch format {
	case "json":
		payload := map[string]any{
			"task_id":     taskID,
			"graph":       g,
			"assessments": derived.Assessments,
			"summary":     derived.Summary,
			"note":        "exported from recorded facts and independent verification; reachability alone is never a compromise",
		}
		var err error
		if data, err = json.MarshalIndent(payload, "", "  "); err != nil {
			writeErr(w, 500, "encode export: "+err.Error())
			return
		}
		contentType, ext = "application/json", "json"
	case "graphml":
		data = graphML(g)
		contentType, ext = "application/xml", "graphml"
	case "dot":
		data = graphDOT(g)
		contentType, ext = "text/vnd.graphviz", "dot"
	default:
		writeErr(w, 400, "unknown export format; use json, graphml or dot")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("task-%d-attack-graph.%s", taskID, ext)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

func graphML(g *attackgraph.Result) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<graphml xmlns="http://graphml.graphdrawing.org/xmlns">` + "\n")
	for _, k := range []struct{ id, name, typ string }{
		{"kind", "kind", "string"}, {"label", "label", "string"}, {"state", "state", "string"},
		{"source", "source", "string"}, {"confidence", "confidence", "double"},
		{"explanation", "explanation", "string"},
	} {
		fmt.Fprintf(&b, "  <key id=%q for=\"node\" attr.name=%q attr.type=%q/>\n",
			xmlEscape(k.id), xmlEscape(k.name), k.typ)
	}
	for _, k := range []struct{ id, name, typ string }{
		{"type", "type", "string"}, {"state", "state", "string"}, {"source", "source", "string"},
		{"confidence", "confidence", "double"}, {"explanation", "explanation", "string"},
	} {
		fmt.Fprintf(&b, "  <key id=%q for=\"edge\" attr.name=%q attr.type=%q/>\n",
			xmlEscape("e_"+k.id), xmlEscape(k.name), k.typ)
	}
	b.WriteString("  <graph id=\"attack-graph\" edgedefault=\"directed\">\n")
	for _, e := range g.Entities {
		fmt.Fprintf(&b, "    <node id=%q>\n", xmlEscape(e.StableID))
		writeGraphMLData(&b, "kind", string(e.Kind))
		writeGraphMLData(&b, "label", e.Label)
		writeGraphMLData(&b, "state", string(e.State))
		writeGraphMLData(&b, "source", e.Source)
		fmt.Fprintf(&b, "      <data key=\"confidence\">%g</data>\n", e.Confidence)
		writeGraphMLData(&b, "explanation", e.Explanation)
		b.WriteString("    </node>\n")
	}
	for i, r := range g.Relationships {
		fmt.Fprintf(&b, "    <edge id=%q source=%q target=%q>\n", strconv.Itoa(i),
			xmlEscape(r.From), xmlEscape(r.To))
		writeGraphMLData(&b, "e_type", string(r.Type))
		writeGraphMLData(&b, "e_state", string(r.State))
		writeGraphMLData(&b, "e_source", r.Source)
		fmt.Fprintf(&b, "      <data key=\"e_confidence\">%g</data>\n", r.Confidence)
		writeGraphMLData(&b, "e_explanation", r.Explanation)
		b.WriteString("    </edge>\n")
	}
	b.WriteString("  </graph>\n</graphml>\n")
	return []byte(b.String())
}

func writeGraphMLData(b *strings.Builder, key, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(b, "      <data key=%q>%s</data>\n", xmlEscape(key), xmlEscape(value))
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func graphDOT(g *attackgraph.Result) []byte {
	var b strings.Builder
	b.WriteString("digraph attack_graph {\n  rankdir=LR;\n  node [shape=box, style=rounded];\n")
	for _, e := range g.Entities {
		fmt.Fprintf(&b, "  %q [label=%q, kind=%q, state=%q, source=%q, confidence=%q];\n",
			e.StableID, dotLabel(e.Label), string(e.Kind), string(e.State), e.Source,
			strconv.FormatFloat(e.Confidence, 'g', -1, 64))
	}
	for _, r := range g.Relationships {
		fmt.Fprintf(&b, "  %q -> %q [label=%q, state=%q, confidence=%q];\n",
			r.From, r.To, string(r.Type), string(r.State),
			strconv.FormatFloat(r.Confidence, 'g', -1, 64))
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

func dotLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
