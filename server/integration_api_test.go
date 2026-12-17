package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cvekb"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verification"
)

// integrationServer builds a bare server over a fresh manager. The handlers
// under test only need the manager; auth is exercised by the traffic fixture
// test below.
func integrationServer(t *testing.T) (*Server, *Task) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("integration API", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })
	return &Server{m: m}, task
}

func callIntegration(t *testing.T, h http.HandlerFunc, path, id string, query string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path+query, nil)
	if id != "" {
		r.SetPathValue("id", id)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func TestIntegrationVerificationHistorySanitizesEvidence(t *testing.T) {
	s, task := integrationServer(t)
	tid := mustTaskID(t, task.ID)
	fid, err := s.m.pg.AddFinding(tid, 0, "sqli", "verified injection", db.SeverityHigh, "summary", "proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal([]verification.Evidence{{
		Side: "test",
		Request: verification.EvidenceRequest{
			Method: "POST", URL: "http://target.local/login", SHA256: "req-digest",
			Headers: map[string]string{"Authorization": "Bearer SUPERSECRET"}, Body: "password=SUPERSECRET",
		},
		Response: verification.EvidenceResponse{
			Status: 200, SHA256: "resp-digest", DurationMS: 12,
			Headers: map[string]string{"Set-Cookie": "SUPERSECRET"}, Body: "SUPERSECRET",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.RecordFindingVerification(context.Background(), db.FindingVerificationInput{
		FindingID: fid, TaskID: tid, State: db.VerificationRunConfirmed, VulnClass: "sqli",
		Probe: "differential", POE: 3, Evidence: evidence, Requests: 2,
	}); err != nil {
		t.Fatal(err)
	}

	w := callIntegration(t, s.findingVerifications, "/api/exploration/findings/"+strconv.FormatInt(fid, 10)+"/verifications",
		strconv.FormatInt(fid, 10), "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "SUPERSECRET") {
		t.Fatalf("verification history leaked request material: %s", w.Body)
	}
	var out struct {
		Runs []verificationRunDTO `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Runs) != 1 {
		t.Fatalf("runs=%d, want 1", len(out.Runs))
	}
	run := out.Runs[0]
	if run.State != db.VerificationRunConfirmed || run.POE != 3 || run.Requests != 2 {
		t.Fatalf("unexpected run: %+v", run)
	}
	if len(run.Evidence) != 1 {
		t.Fatalf("evidence=%d, want 1", len(run.Evidence))
	}
	ev := run.Evidence[0]
	if ev.Method != "POST" || ev.URL != "http://target.local/login" || ev.ResponseStatus != 200 ||
		ev.RequestSHA256 != "req-digest" || ev.ResponseSHA256 != "resp-digest" || ev.DurationMS != 12 {
		t.Fatalf("unexpected evidence metadata: %+v", ev)
	}
	if ev.RequestBodyBytes == 0 || ev.ResponseBodyBytes == 0 {
		t.Fatalf("body lengths must be reported, got %+v", ev)
	}

	missing := callIntegration(t, s.findingVerifications, "/api/exploration/findings/999999999/verifications", "999999999", "")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing finding status=%d, want 404", missing.Code)
	}
}

func TestIntegrationTaskAnalyticsEndpoints(t *testing.T) {
	s, task := integrationServer(t)
	tid := mustTaskID(t, task.ID)
	if _, err := s.m.pg.AddFinding(tid, 0, "sqli", "SQL injection in login", db.SeverityCritical,
		"summary", "proof", "test", nil); err != nil {
		t.Fatal(err)
	}

	graph := callIntegration(t, s.taskAttackGraph, "/api/tasks/"+task.ID+"/attack-graph", task.ID, "")
	if graph.Code != http.StatusOK {
		t.Fatalf("attack graph status=%d body=%s", graph.Code, graph.Body)
	}
	var g map[string]json.RawMessage
	if err := json.Unmarshal(graph.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"summary", "paths", "ranked_findings", "hypotheses", "entry_points", "impact_assets"} {
		if _, ok := g[key]; !ok {
			t.Fatalf("attack graph response missing %q: %s", key, graph.Body)
		}
	}

	plan := callIntegration(t, s.taskFixPlan, "/api/tasks/"+task.ID+"/fix-plan", task.ID, "?max_items=5")
	if plan.Code != http.StatusOK {
		t.Fatalf("fix plan status=%d body=%s", plan.Code, plan.Body)
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(plan.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if _, ok := p["actions"]; !ok {
		t.Fatalf("fix plan response missing actions: %s", plan.Body)
	}

	unknown := callIntegration(t, s.taskAttackGraph, "/api/tasks/999999999/attack-graph", "999999999", "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown task status=%d, want 404", unknown.Code)
	}
}

func TestIntegrationTaskBudgetReportsSpend(t *testing.T) {
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "")
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "")
	s, task := integrationServer(t)
	if err := s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: task.ID, ExplorationID: task.ExpID, Worker: "planner", Model: "test",
		InputTokens: 100, OutputTokens: 20, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}

	w := callIntegration(t, s.taskBudget, "/api/tasks/"+task.ID+"/budget", task.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("budget status=%d body=%s", w.Code, w.Body)
	}
	var out taskBudgetDTO
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Configured || out.LedgerLive {
		t.Fatalf("no env budget: configured=%v live=%v, want false/false", out.Configured, out.LedgerLive)
	}
	if out.Limits.Tokens != nil || out.Limits.Turns != nil || out.Remaining.Tokens != nil || out.Remaining.Turns != nil {
		t.Fatalf("unlimited budget must serialize null dimensions: %+v", out)
	}
	if out.Spent.Tokens != 120 || out.Spent.Turns != 1 {
		t.Fatalf("spent=%+v, want tokens=120 turns=1", out.Spent)
	}
	if out.Exhausted || !out.DispatchAllowed {
		t.Fatalf("unlimited budget must stay dispatchable: %+v", out)
	}
}

func TestIntegrationCVEKnowledge(t *testing.T) {
	s, task := integrationServer(t)
	corpus, err := cvekb.Load()
	if err != nil {
		t.Fatal(err)
	}

	list := callIntegration(t, s.cveKnowledgeList, "/api/cve-knowledge", "", "")
	if list.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", list.Code, list.Body)
	}
	var page cveCorpusDTO
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Version == "" || len(page.SHA256) != 64 || page.Total != len(corpus.Entries) || page.Total != len(page.Entries) {
		t.Fatalf("unexpected corpus envelope: version=%q sha=%q total=%d entries=%d", page.Version, page.SHA256, page.Total, len(page.Entries))
	}

	first := corpus.Entries[0]
	r := httptest.NewRequest(http.MethodGet, "/api/cve-knowledge/"+first.CVE, nil)
	r.SetPathValue("cve", first.CVE)
	entry := httptest.NewRecorder()
	s.cveKnowledgeEntry(entry, r)
	if entry.Code != http.StatusOK {
		t.Fatalf("entry status=%d body=%s", entry.Code, entry.Body)
	}
	if !strings.Contains(entry.Body.String(), first.CVE) {
		t.Fatalf("entry response missing %s: %s", first.CVE, entry.Body)
	}
	missingReq := httptest.NewRequest(http.MethodGet, "/api/cve-knowledge/CVE-0000-0000", nil)
	missingReq.SetPathValue("cve", "CVE-0000-0000")
	missing := httptest.NewRecorder()
	s.cveKnowledgeEntry(missing, missingReq)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown CVE status=%d, want 404", missing.Code)
	}

	matches := callIntegration(t, s.taskCVEMatches, "/api/tasks/"+task.ID+"/cve-matches", task.ID, "?limit=5")
	if matches.Code != http.StatusOK {
		t.Fatalf("matches status=%d body=%s", matches.Code, matches.Body)
	}
	var res struct {
		Version   string        `json:"version"`
		SHA256    string        `json:"sha256"`
		Matches   []cvekb.Match `json:"matches"`
		Truncated bool          `json:"truncated"`
	}
	if err := json.Unmarshal(matches.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Version == "" || len(res.SHA256) != 64 {
		t.Fatalf("matches missing corpus identity: %+v", res)
	}
}
