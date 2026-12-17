package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/db"
)

// TestTypedGraphAPI covers the routed typed-graph endpoints: explicit ingest,
// listing with filters, entity detail with history, and the three export
// formats. It also proves that a malformed ingest is rejected instead of being
// silently dropped.
func TestTypedGraphAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task := milestoneAPITask(t, s, "graph")
	base := "/api/tasks/" + task.ID + "/graph"

	ev := []attackgraph.EvidenceRef{{Kind: "manual", Ref: "lab:fixture", Note: "authorized fixture"}}
	body, _ := json.Marshal(map[string]any{
		"source": "lab",
		"entities": []attackgraph.Entity{
			{StableID: "x:alice", Kind: attackgraph.KindIdentity, Label: "alice", Source: "lab",
				Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
			{StableID: "x:role-admin", Kind: attackgraph.KindIAMRole, Label: "admin", Source: "lab",
				Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
		},
		"relationships": []attackgraph.Relationship{
			{From: "x:alice", To: "x:role-admin", Type: attackgraph.RelCanAssume, Source: "lab",
				Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
		},
	})
	ingest := request("POST", base+"/ingest", string(body))
	if ingest.Code != 200 {
		t.Fatalf("ingest: HTTP %d %s", ingest.Code, ingest.Body.String())
	}
	var ingested struct {
		Entities      []db.GraphEntity       `json:"entities"`
		Relationships []db.GraphRelationship `json:"relationships"`
	}
	if err := json.Unmarshal(ingest.Body.Bytes(), &ingested); err != nil {
		t.Fatal(err)
	}
	if len(ingested.Entities) != 2 || len(ingested.Relationships) != 1 {
		t.Fatalf("ingest returned %d/%d rows", len(ingested.Entities), len(ingested.Relationships))
	}

	list := request("GET", base, "")
	if list.Code != 200 {
		t.Fatalf("list: HTTP %d %s", list.Code, list.Body.String())
	}
	var listed struct {
		Entities      []db.GraphEntity       `json:"entities"`
		Relationships []db.GraphRelationship `json:"relationships"`
		Total         int                    `json:"total"`
		ByState       map[string]int         `json:"by_state"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Total != 2 || len(listed.Entities) != 2 || len(listed.Relationships) != 1 {
		t.Fatalf("list = total %d, %d entities, %d relationships",
			listed.Total, len(listed.Entities), len(listed.Relationships))
	}
	if listed.ByState["validated"] != 2 {
		t.Fatalf("by_state = %+v, want both validated", listed.ByState)
	}

	detail := request("GET", base+"/x:alice", "")
	if detail.Code != 200 {
		t.Fatalf("detail: HTTP %d %s", detail.Code, detail.Body.String())
	}
	var detailPayload struct {
		Entity        db.GraphEntity         `json:"entity"`
		Relationships []db.GraphRelationship `json:"relationships"`
		Events        []db.GraphEvent        `json:"events"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &detailPayload); err != nil {
		t.Fatal(err)
	}
	if detailPayload.Entity.StableID != "x:alice" || len(detailPayload.Relationships) != 1 || len(detailPayload.Events) == 0 {
		t.Fatalf("detail payload wrong: %s", detail.Body.String())
	}

	events := request("GET", base+"/events?stable_id=x:alice", "")
	if events.Code != 200 || !strings.Contains(events.Body.String(), "ingested") {
		t.Fatalf("events: HTTP %d %s", events.Code, events.Body.String())
	}

	// A malformed entity or an unresolved endpoint is refused, not skipped.
	badKind, _ := json.Marshal(map[string]any{"entities": []attackgraph.Entity{
		{StableID: "x:bad", Kind: "invented", Label: "bad", Source: "lab", Confidence: 0.5,
			State: attackgraph.StateHypothesized},
	}})
	if w := request("POST", base+"/ingest", string(badKind)); w.Code != 422 {
		t.Fatalf("unknown kind: HTTP %d, want 422 (%s)", w.Code, w.Body.String())
	}
	badRel, _ := json.Marshal(map[string]any{"relationships": []attackgraph.Relationship{
		{From: "x:alice", To: "x:missing", Type: attackgraph.RelGrants, Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
	}})
	if w := request("POST", base+"/ingest", string(badRel)); w.Code != 422 {
		t.Fatalf("unresolved endpoint: HTTP %d, want 422 (%s)", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		format   string
		contains string
	}{
		{"json", "\"entities\""},
		{"graphml", "<graphml"},
		{"dot", "digraph attack_graph"},
	} {
		w := request("GET", base+"/export?format="+tc.format, "")
		if w.Code != 200 {
			t.Fatalf("export %s: HTTP %d %s", tc.format, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), tc.contains) {
			t.Fatalf("export %s missing %q: %s", tc.format, tc.contains, w.Body.String())
		}
		if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("export %s has no attachment disposition", tc.format)
		}
	}
	if w := request("GET", base+"/export?format=csv", ""); w.Code != 400 {
		t.Fatalf("unknown export format: HTTP %d, want 400", w.Code)
	}

	if w := request("GET", "/api/tasks/999999999/graph", ""); w.Code != 404 {
		t.Fatalf("unknown task: HTTP %d, want 404", w.Code)
	}
}
