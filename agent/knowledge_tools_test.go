package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/cvekb"
	"github.com/Autumn-27/artex/knowledge"
)

func knowledgeFixture(t *testing.T) {
	t.Helper()
	previous := KnowledgeLibrary()
	l, err := knowledge.Load("../skills", "../wordlists/aboutsecurity")
	if err != nil {
		t.Fatal(err)
	}
	SetKnowledgeLibrary(l)
	t.Cleanup(func() { SetKnowledgeLibrary(previous) })
}

func TestKnowledgeToolsSearchAndDefaultBindings(t *testing.T) {
	knowledgeFixture(t)
	ts := NewToolSet(nil, "")
	for _, kind := range []string{knowledge.Vuln, knowledge.Payload, knowledge.Wordlist} {
		res, err := ts.knowledgeTool(kind).Call(context.Background(), json.RawMessage(`{"limit":1}`), nil)
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %s", kind, err, res.Flatten())
		}
		var out knowledge.Result
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil || out.Count != 1 {
			t.Fatalf("%s: %+v %v", kind, out, err)
		}
		seedFound := false
		for _, seed := range BuiltinToolSeeds() {
			if seed.Key != kind+"_lookup" {
				continue
			}
			seedFound = true
			for _, key := range []string{"mainagent", "planner", "worker", "auto", "pentest"} {
				found := false
				for _, binding := range seed.Agents {
					if binding == key {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s missing %s binding", kind, key)
				}
			}
		}
		if !seedFound {
			t.Fatalf("%s lookup tool not seeded", kind)
		}
	}
}

func TestVulnLookupUsesOnlyCurrentTaskFingerprints(t *testing.T) {
	knowledgeFixture(t)
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	ts.SetCVELoader(func(id int64) ([]cvekb.Asset, []cvekb.Finding, error) {
		if id != 42 {
			t.Fatalf("cross-task lookup: %d", id)
		}
		return []cvekb.Asset{{ID: 7, Technologies: []string{"Zabbix 5.4.8"}}}, nil, nil
	})
	res, err := ts.knowledgeTool(knowledge.Vuln).Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	var out struct {
		Matches []knowledge.Lead `json:"matches"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Matches) != 4 {
		t.Fatalf("want four Zabbix leads, got %d", len(out.Matches))
	}
	for _, lead := range out.Matches {
		if lead.AssetID != 7 || lead.Status != "review" {
			t.Fatal("invalid lead")
		}
	}
	if ts.knowledgeLeads() == nil {
		t.Fatal("automatic planner context absent")
	}
}

func TestKnowledgeToolsUnavailable(t *testing.T) {
	previous := KnowledgeLibrary()
	SetKnowledgeLibrary(nil)
	defer SetKnowledgeLibrary(previous)
	res, err := NewToolSet(nil, "").knowledgeTool(knowledge.Payload).Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !res.IsError {
		t.Fatal("missing library should be reported")
	}
}
