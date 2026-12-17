package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/attackgraph"
	actool "github.com/Autumn-27/norma/tool"
)

func attackGraphFixture() *attackgraph.Input {
	return &attackgraph.Input{
		TaskID: 42,
		Assets: []attackgraph.Asset{
			{ID: 1, Type: "root_domain", Domain: "example.com"},
			{ID: 2, Type: "subdomain", Domain: "app.example.com", RootDomain: "example.com"},
			{ID: 3, Type: "service", Domain: "app.example.com", URL: "https://app.example.com", HasAuth: true},
			{ID: 4, Type: "endpoint", URL: "https://app.example.com/admin", Method: "POST", ParamCount: 1},
			{ID: 5, Type: "subdomain", Domain: "internal.example.com", RootDomain: "example.com"},
		},
		Findings: []attackgraph.Finding{
			{ID: 101, Name: "SQL injection", Severity: "high", Verification: "verified", POE: 3, AssetIDs: []int64{2}},
			{ID: 102, Name: "Stored XSS", Severity: "medium", Verification: "unverified", AssetIDs: []int64{5}},
			{ID: 103, Name: "False alarm", Verification: "false_positive", AssetIDs: []int64{4}},
		},
		Credentials: []attackgraph.Credential{{ID: 201, Domain: "app.example.com", Username: "admin", Source: "agent"}},
	}
}

func callAttackGraph(t *testing.T, ts *ToolSet, raw string) actool.Result {
	t.Helper()
	res, err := ts.attackGraph().Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res
}

func TestAttackGraphSeededForPlanningAgents(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tool := range tools {
			if tool.Name() == attackGraphToolName {
				return true
			}
		}
		return false
	}
	if !has(ts.PlannerTools()) || !has(ts.MainAgentTools()) {
		t.Fatal("attack_graph is missing from the planner/mainagent tool sets")
	}
	bound := map[string]bool{}
	var seed *ToolSeed
	seeds := BuiltinToolSeeds()
	for i := range seeds {
		s := seeds[i]
		if s.Key != attackGraphToolName {
			continue
		}
		seed = &s
		for _, a := range s.Agents {
			bound[a] = true
		}
	}
	if seed == nil || strings.TrimSpace(seed.Desc) == "" || len(seed.Schema) == 0 {
		t.Fatal("attack_graph seed is missing a description or schema")
	}
	for _, a := range []string{"planner", "mainagent", "pentest"} {
		if !bound[a] {
			t.Errorf("attack_graph is not bound to %s by default (bindings %v)", a, seed.Agents)
		}
	}
	if bound["worker"] {
		t.Error("attack_graph should not be a worker default: it is a planning/analytics tool")
	}
}

func TestAttackGraphToolReturnsRankedPaths(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	ts.SetAttackGraphLoader(func(taskID int64) (*attackgraph.Input, error) {
		if taskID != 42 {
			t.Errorf("loader task = %d, want the current task 42", taskID)
		}
		return attackGraphFixture(), nil
	})
	res := callAttackGraph(t, ts, `{"max_paths":10}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	var out struct {
		Summary struct {
			Paths            int `json:"paths"`
			VerifiedFindings int `json:"verified_findings"`
		} `json:"summary"`
		Paths        []attackgraph.Path        `json:"paths"`
		Ranked       []attackgraph.FindingRank `json:"ranked_findings"`
		Hypotheses   []attackgraph.FindingRank `json:"hypotheses"`
		Excluded     []attackgraph.Exclusion   `json:"excluded"`
		ImpactAssets []attackgraph.ImpactAsset `json:"impact_assets"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if out.Summary.Paths == 0 || len(out.Paths) > 10 {
		t.Fatalf("paths = %d (summary %d), want 1..10", len(out.Paths), out.Summary.Paths)
	}
	if len(out.Ranked) != 1 || out.Ranked[0].FindingID != 101 {
		t.Fatalf("ranked = %+v, want only the verified finding", out.Ranked)
	}
	if len(out.Hypotheses) != 1 || out.Hypotheses[0].FindingID != 102 {
		t.Fatalf("hypotheses = %+v, want the unverified finding", out.Hypotheses)
	}
	if len(out.Excluded) != 1 || out.Excluded[0].FindingID != 103 {
		t.Fatalf("excluded = %+v, want the disposed finding 103 listed by default", out.Excluded)
	}
	quiet := callAttackGraph(t, ts, `{"include_excluded":false}`)
	var noExclusions struct {
		Excluded []attackgraph.Exclusion `json:"excluded"`
	}
	if err := json.Unmarshal([]byte(quiet.Flatten()), &noExclusions); err != nil {
		t.Fatalf("quiet result is not JSON: %v", err)
	}
	if noExclusions.Excluded != nil {
		t.Fatalf("excluded = %+v, want omitted when asked", noExclusions.Excluded)
	}
	var credential bool
	for _, ia := range out.ImpactAssets {
		if ia.Kind == attackgraph.KindCredential && ia.Compromised {
			credential = true
		}
	}
	if !credential {
		t.Fatalf("impact assets = %+v, want the compromised stored credential", out.ImpactAssets)
	}
}

func TestAttackGraphToolTaskSelection(t *testing.T) {
	ts := NewToolSet(nil, "pentest")
	var got int64
	ts.SetAttackGraphLoader(func(taskID int64) (*attackgraph.Input, error) {
		got = taskID
		in := attackGraphFixture()
		in.TaskID = taskID
		return in, nil
	})
	res := callAttackGraph(t, ts, `{"task_id":77}`)
	if res.IsError {
		t.Fatalf("cross-task read refused: %s", res.Flatten())
	}
	if got != 77 {
		t.Fatalf("loader task = %d, want the requested 77", got)
	}

	res = callAttackGraph(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "needs a task") {
		t.Fatalf("result = %+v, want a task requirement outside any task", res)
	}
}

func TestAttackGraphToolWithoutStore(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	res := callAttackGraph(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "asset store") {
		t.Fatalf("result = %+v, want an unavailable-store error", res)
	}
}
