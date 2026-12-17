package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cvekb"
	actool "github.com/Autumn-27/norma/tool"
)

func cveFixture(taskID int64) ([]cvekb.Asset, []cvekb.Finding, error) {
	return []cvekb.Asset{
			{ID: 11, Type: "service", URL: "https://web.example/", Domain: "web.example",
				Technologies: []string{"Apache/2.4.49 (Unix)"}},
		}, []cvekb.Finding{
			{ID: 5, Name: "CVE-2021-44228 in log4j-core", VulnClass: "dependency", AssetIDs: []int64{11}},
		}, nil
}

func callCVELookup(t *testing.T, ts *ToolSet, raw string) actool.Result {
	t.Helper()
	res, err := ts.cveLookup().Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res
}

func TestCVELookupSeededForPlanningAgents(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tool := range tools {
			if tool.Name() == cveLookupToolName {
				return true
			}
		}
		return false
	}
	if !has(ts.PlannerTools()) || !has(ts.MainAgentTools()) {
		t.Fatal("cve_lookup is missing from the planner/mainagent tool sets")
	}
	bound := map[string]bool{}
	var seed *ToolSeed
	seeds := BuiltinToolSeeds()
	for i := range seeds {
		s := seeds[i]
		if s.Key != cveLookupToolName {
			continue
		}
		seed = &s
		for _, a := range s.Agents {
			bound[a] = true
		}
	}
	if seed == nil || strings.TrimSpace(seed.Desc) == "" || len(seed.Schema) == 0 {
		t.Fatal("cve_lookup seed is missing a description or schema")
	}
	for _, a := range []string{"planner", "mainagent", "pentest"} {
		if !bound[a] {
			t.Errorf("cve_lookup is not bound to %s by default (bindings %v)", a, seed.Agents)
		}
	}
	if bound["worker"] {
		t.Error("cve_lookup should not be a worker default: it is a planning/analytics tool")
	}
}

func TestCVELookupReturnsMatchesAndCorpus(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	var gotTask int64
	ts.SetCVELoader(func(taskID int64) ([]cvekb.Asset, []cvekb.Finding, error) {
		gotTask = taskID
		return cveFixture(taskID)
	})
	res := callCVELookup(t, ts, `{"include_not_affected":true}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	if gotTask != 42 {
		t.Fatalf("loader task = %d, want the current task 42", gotTask)
	}
	var out struct {
		Corpus struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
			Entries int    `json:"entries"`
		} `json:"corpus"`
		Count        int           `json:"count"`
		Matches      []cvekb.Match `json:"matches"`
		AssetsSeen   int           `json:"assets_seen"`
		FindingsSeen int           `json:"findings_seen"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if out.Corpus.Entries < 10 || len(out.Corpus.SHA256) != 64 || out.Corpus.Version == "" {
		t.Fatalf("corpus block = %+v", out.Corpus)
	}
	if out.AssetsSeen != 1 || out.FindingsSeen != 1 || out.Count != len(out.Matches) || out.Count == 0 {
		t.Fatalf("counts: assets=%d findings=%d count=%d matches=%d", out.AssetsSeen, out.FindingsSeen, out.Count, len(out.Matches))
	}
	var apache *cvekb.Match
	var log4j *cvekb.Match
	for i := range out.Matches {
		switch out.Matches[i].CVE {
		case "CVE-2021-41773":
			apache = &out.Matches[i]
		case "CVE-2021-44228":
			log4j = &out.Matches[i]
		}
	}
	if apache == nil || apache.Status != "affected" || apache.Check == nil {
		t.Fatalf("apache match = %+v", apache)
	}
	if apache.Check.VerifyInput == nil {
		t.Fatal("an asset with a URL must produce a verify_finding input")
	}
	for _, k := range []string{"approve_intrusive", "approve_oob"} {
		if _, ok := apache.Check.VerifyInput[k]; ok {
			t.Fatalf("verify input presets %s", k)
		}
	}
	if !apache.Check.RequiresApproval {
		t.Error("the file-read probe must be reported as requiring approval")
	}
	// The finding names CVE-2021-44228 even though no technology names Log4j:
	// the finding is evidence, not just a fingerprint.
	if log4j == nil || log4j.Status != "affected" || len(log4j.FindingIDs) != 1 || log4j.FindingIDs[0] != 5 {
		t.Fatalf("log4j match = %+v", log4j)
	}
	if log4j.Check == nil || !log4j.Check.OOB || !log4j.Check.RequiresApproval {
		t.Fatalf("log4j check = %+v", log4j.Check)
	}
}

func TestCVELookupFindingOnlyMatchHasNoTarget(t *testing.T) {
	ts := NewToolSet(nil, "mainagent")
	ts.SetTaskID(7)
	ts.SetCVELoader(func(int64) ([]cvekb.Asset, []cvekb.Finding, error) {
		return nil, []cvekb.Finding{{ID: 9, Name: "CVE-2021-44228", VulnClass: "dependency"}}, nil
	})
	res := callCVELookup(t, ts, `{}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	var out struct {
		Matches []cvekb.Match `json:"matches"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if len(out.Matches) != 1 {
		t.Fatalf("matches = %+v", out.Matches)
	}
	m := out.Matches[0]
	if m.CVE != "CVE-2021-44228" || m.AssetID != 0 || len(m.FindingIDs) != 1 {
		t.Fatalf("match = %+v", m)
	}
	if m.Check != nil && (m.Check.TargetURL != "" || m.Check.VerifyInput != nil) {
		t.Fatalf("a finding with no asset must not yield a target: %+v", m.Check)
	}
}

func TestCVELookupRequiresTask(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	res := callCVELookup(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "inside a task") {
		t.Fatalf("result = %+v, want a task requirement outside any task", res)
	}
}

func TestCVELookupWithoutStore(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	res := callCVELookup(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "asset store") {
		t.Fatalf("result = %+v, want an unavailable-store error", res)
	}
}

func TestCVELookupReportsLoaderFailure(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	ts.SetCVELoader(func(int64) ([]cvekb.Asset, []cvekb.Finding, error) {
		return nil, nil, errors.New("connection reset")
	})
	res := callCVELookup(t, ts, `{}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "connection reset") {
		t.Fatalf("result = %+v, want the loader error surfaced", res)
	}
}

func TestCVELookupCVEAndProductFilters(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	ts.SetCVELoader(func(int64) ([]cvekb.Asset, []cvekb.Finding, error) {
		return []cvekb.Asset{
			{ID: 1, Technologies: []string{"Apache/2.4.49"}},
			{ID: 2, Domain: "portal.example", Technologies: []string{"log4j-core/2.14.1"}},
		}, nil, nil
	})
	res := callCVELookup(t, ts, `{"cve":"cve-2021-42013"}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	var out struct {
		Matches []cvekb.Match `json:"matches"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if len(out.Matches) != 0 {
		// 2.4.49 predates the 2.4.50 introduced range for 42013, so the entry
		// matches but is not_affected and is filtered out by default.
		t.Fatalf("cve filter returned a not_affected match: %+v", out.Matches)
	}
	res = callCVELookup(t, ts, `{"product":"log4j"}`)
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	if len(out.Matches) == 0 {
		t.Fatal("product filter matched nothing")
	}
	for _, m := range out.Matches {
		if m.CVE != "CVE-2021-44228" {
			t.Fatalf("product filter leaked %+v", m)
		}
	}
}
