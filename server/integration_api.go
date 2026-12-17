package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/cvekb"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/verification"
)

// This file exposes the already-implemented analytics and verification
// capabilities to the dashboard. Every handler here is read-only: it renders
// stored runs, derives a graph or plan over recorded facts, or serves the
// embedded CVE corpus. Nothing writes findings, sends traffic or changes a
// verdict. Authentication is the same JWT middleware as every other /api route.

// ---- verification history ----

type verificationEvidenceDTO struct {
	Side              string `json:"side"`
	Method            string `json:"method"`
	URL               string `json:"url"`
	RequestSHA256     string `json:"request_sha256"`
	RequestBodyBytes  int    `json:"request_body_bytes,omitempty"`
	ResponseStatus    int    `json:"response_status,omitempty"`
	ResponseSHA256    string `json:"response_sha256"`
	ResponseBodyBytes int    `json:"response_body_bytes,omitempty"`
	DurationMS        int64  `json:"duration_ms,omitempty"`
	FinalURL          string `json:"final_url,omitempty"`
	Error             string `json:"error,omitempty"`
}

type verificationRunDTO struct {
	ID          int64                     `json:"id"`
	FindingID   int64                     `json:"finding_id"`
	TaskID      *int64                    `json:"task_id"`
	State       string                    `json:"state"`
	VulnClass   string                    `json:"vuln_class"`
	Probe       string                    `json:"probe"`
	POE         int                       `json:"poe"`
	Adapter     string                    `json:"adapter,omitempty"`
	Method      string                    `json:"method,omitempty"`
	Outcome     string                    `json:"outcome,omitempty"`
	Risk        string                    `json:"risk,omitempty"`
	Confidence  float64                   `json:"confidence,omitempty"`
	Comparison  json.RawMessage           `json:"comparison"`
	Reasoning   string                    `json:"reasoning"`
	Limitations json.RawMessage           `json:"limitations"`
	Evidence    []verificationEvidenceDTO `json:"evidence"`
	Error       string                    `json:"error,omitempty"`
	Requests    int                       `json:"requests"`
	CreatedAt   time.Time                 `json:"created_at"`
}

// findingVerifications returns one finding's stored verification runs, newest
// first. Evidence is reduced to exchange metadata (method/URL/status/hashes):
// request headers and bodies are intentionally not returned, so credentials a
// probe carried never reach the browser. The finding itself is fetched first so
// an unknown id is a 404 rather than an empty history.
func (s *Server) findingVerifications(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	finding, err := pg.GetFinding(id)
	if err != nil {
		log.Printf("[verification] finding %d lookup: %v", id, err)
		writeErr(w, 500, "verification history unavailable")
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	runs, err := pg.ListFindingVerifications(r.Context(), id, limit)
	if err != nil {
		log.Printf("[verification] finding %d history: %v", id, err)
		writeErr(w, 500, "verification history unavailable")
		return
	}
	out := make([]verificationRunDTO, 0, len(runs))
	for _, run := range runs {
		dto := verificationRunDTO{
			ID: run.ID, FindingID: run.FindingID, TaskID: run.TaskID,
			State: run.State, VulnClass: run.VulnClass, Probe: run.Probe,
			POE: run.POE, Adapter: run.Adapter, Method: run.Method, Outcome: run.Outcome,
			Risk: run.Risk, Confidence: run.Confidence,
			Comparison: run.Comparison, Reasoning: run.Reasoning,
			Limitations: run.Limitations, Error: run.Error, Requests: run.Requests,
			CreatedAt: run.CreatedAt, Evidence: []verificationEvidenceDTO{},
		}
		var evidence []verification.Evidence
		if len(run.Evidence) > 0 && json.Unmarshal(run.Evidence, &evidence) == nil {
			for _, e := range evidence {
				dto.Evidence = append(dto.Evidence, verificationEvidenceDTO{
					Side: e.Side, Method: e.Request.Method, URL: e.Request.URL,
					RequestSHA256: e.Request.SHA256, RequestBodyBytes: len(e.Request.Body),
					ResponseStatus: e.Response.Status, ResponseSHA256: e.Response.SHA256,
					ResponseBodyBytes: len(e.Response.Body), DurationMS: e.Response.DurationMS,
					FinalURL: e.Response.FinalURL, Error: e.Response.Error,
				})
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, 200, map[string]any{"runs": out})
}

// ---- verification adapters (Milestone D) ----

// verificationAdapters serves the adapter catalogue: method, risk, prerequisites,
// target/auth requirements, timeout, schemas and cleanup for each verification
// method. The catalogue is static and read-only; selecting an adapter does not
// execute it.
func (s *Server) verificationAdapters(w http.ResponseWriter, r *http.Request) {
	class := strings.TrimSpace(r.URL.Query().Get("class"))
	requestedIntrusive := r.URL.Query().Get("allow_intrusive") == "true"
	allowIntrusive := requestedIntrusive && s.verificationAllowed("intrusive")
	note := ""
	if requestedIntrusive && !allowIntrusive {
		note = "intrusive verification is disabled by configuration; only non-intrusive adapters are offered"
	}
	list := verification.Adapters()
	if class != "" {
		selected, ok := verification.AdapterForClass(class, allowIntrusive)
		resp := map[string]any{"class": class, "selected": selected, "found": ok, "adapters": list,
			"allow_intrusive": allowIntrusive}
		if note != "" {
			resp["note"] = note
		}
		writeJSON(w, 200, resp)
		return
	}
	writeJSON(w, 200, map[string]any{"adapters": list, "count": len(list), "allow_intrusive": allowIntrusive, "note": note})
}

// ---- attack graph and fix plan ----

// taskGraphInput resolves a task and loads the recorded facts both the attack
// graph and the fix plan are derived from. The bool result reports whether the
// response has already been written.
func (s *Server) taskGraphInput(w http.ResponseWriter, r *http.Request) (*attackgraph.Input, int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return nil, 0, false
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return nil, 0, false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return nil, 0, false
	}
	facts, err := pg.AttackGraphInput(taskID)
	if err != nil {
		log.Printf("[attack-graph] task %d input: %v", taskID, err)
		writeErr(w, 500, "attack graph unavailable")
		return nil, 0, false
	}
	return facts, taskID, true
}

func (s *Server) taskAttackGraph(w http.ResponseWriter, r *http.Request) {
	facts, _, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, attackgraph.Build(*facts, attackgraph.DefaultLimits()))
}

func (s *Server) taskFixPlan(w http.ResponseWriter, r *http.Request) {
	facts, taskID, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	opts := remediation.DefaultOptions()
	if n := atoiDefault(r.URL.Query().Get("max_items"), 0); n > 0 {
		if n > 100 {
			n = 100
		}
		opts.MaxItems = n
	}
	plan := remediation.Plan(remediation.Input{
		TaskID:   taskID,
		Findings: facts.Findings,
		Assets:   facts.Assets,
		Graph:    attackgraph.Build(*facts, attackgraph.DefaultLimits()),
	}, opts)
	writeJSON(w, 200, plan)
}

// ---- CVE knowledge ----

type cveCorpusDTO struct {
	Version string        `json:"version"`
	Source  string        `json:"source"`
	SHA256  string        `json:"sha256"`
	Total   int           `json:"total"`
	Entries []cvekb.Entry `json:"entries"`
}

func cveMatchesQuery(e cvekb.Entry, query, severity, product string) bool {
	if severity != "" && severity != "all" && !strings.EqualFold(e.Severity, severity) {
		return false
	}
	if product != "" {
		found := strings.EqualFold(e.Product.Key, product) || strings.Contains(strings.ToLower(e.Product.Name), strings.ToLower(product))
		for _, a := range e.Product.Aliases {
			if strings.EqualFold(a, product) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		e.CVE, e.Title, e.Product.Key, e.Product.Name, strings.Join(e.Product.Aliases, " "),
		e.AffectedNote, e.Remediation, e.ManualReview, strings.Join(e.Related, " "),
		strings.Join(e.References, " "),
	}, "\n"))
	return strings.Contains(hay, q)
}

// cveKnowledgeList serves the embedded curated corpus. It is deliberately not
// presented as a global CVE database: version, source, digest and the actual
// entry count travel with the response.
func (s *Server) cveKnowledgeList(w http.ResponseWriter, r *http.Request) {
	corpus, err := cvekb.Load()
	if err != nil {
		log.Printf("[cve] corpus load: %v", err)
		writeErr(w, 500, "CVE knowledge unavailable")
		return
	}
	q := r.URL.Query()
	query, severity, product := q.Get("q"), q.Get("severity"), q.Get("product")
	entries := make([]cvekb.Entry, 0, len(corpus.Entries))
	for _, e := range corpus.Entries {
		if cveMatchesQuery(e, query, severity, product) {
			entries = append(entries, e)
		}
	}
	writeJSON(w, 200, cveCorpusDTO{
		Version: corpus.Version, Source: corpus.Source, SHA256: cvekb.SHA256(),
		Total: len(entries), Entries: entries,
	})
}

func (s *Server) cveKnowledgeEntry(w http.ResponseWriter, r *http.Request) {
	want := strings.ToUpper(strings.TrimSpace(r.PathValue("cve")))
	if want == "" {
		writeErr(w, 400, "CVE id required")
		return
	}
	corpus, err := cvekb.Load()
	if err != nil {
		log.Printf("[cve] corpus load: %v", err)
		writeErr(w, 500, "CVE knowledge unavailable")
		return
	}
	for _, e := range corpus.Entries {
		if strings.EqualFold(e.CVE, want) {
			payload := map[string]any{
				"version": corpus.Version, "source": corpus.Source,
				"sha256": cvekb.SHA256(), "entry": e,
			}
			if refs := s.exploitRefsByCVE(r.Context(), []string{e.CVE}, 10); len(refs) > 0 {
				payload["exploit_refs"] = refs
			}
			s.attachIntel(r.Context(), payload, []string{e.CVE})
			writeJSON(w, 200, payload)
			return
		}
	}
	writeErr(w, 404, "CVE not in the curated corpus")
}

// taskCVEMatches applies the curated corpus to the task's recorded assets and
// dependency findings. Match derivation stays in cvekb; this handler only loads
// the bounded input and passes the filters through.
func (s *Server) taskCVEMatches(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assets := s.m.Assets()
	if assets == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	corpus, err := cvekb.Load()
	if err != nil {
		log.Printf("[cve] corpus load: %v", err)
		writeErr(w, 500, "CVE knowledge unavailable")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	cveAssets, cveFindings, err := assets.CVEMatchInput(taskID)
	if err != nil {
		log.Printf("[cve] task %d input: %v", taskID, err)
		writeErr(w, 500, "CVE matches unavailable")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 20)
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	res := cvekb.Lookup(corpus, cveAssets, cveFindings, cvekb.Filters{
		CVE: q.Get("cve"), Product: q.Get("product"), Limit: limit,
		IncludeNotAffected: q.Get("include_not_affected") == "1",
	})
	payload := map[string]any{
		"version": corpus.Version, "sha256": cvekb.SHA256(),
		"matches": res.Matches, "truncated": res.Truncated,
	}
	cves := make([]string, 0, len(res.Matches))
	for _, m := range res.Matches {
		cves = append(cves, m.CVE)
	}
	s.attachExploitRefs(r.Context(), payload, cves)
	s.attachIntel(r.Context(), payload, cves)
	writeJSON(w, 200, payload)
}

// ---- AI budget ----

type budgetDimensionDTO struct {
	Tokens *int64 `json:"tokens"` // null = unlimited
	Turns  *int64 `json:"turns"`
}

type budgetSpendDTO struct {
	Tokens int64 `json:"tokens"`
	Turns  int64 `json:"turns"`
}

type taskBudgetDTO struct {
	Configured      bool               `json:"configured"`
	Limits          budgetDimensionDTO `json:"limits"`
	IntentLimits    budgetDimensionDTO `json:"intent_limits"`
	Spent           budgetSpendDTO     `json:"spent"`
	Remaining       budgetDimensionDTO `json:"remaining"`
	Exhausted       bool               `json:"exhausted"`
	LedgerLive      bool               `json:"ledger_live"`
	DispatchAllowed bool               `json:"dispatch_allowed"`
	AtWrapupReserve bool               `json:"at_wrapup_reserve"`
	WorkerEstimate  budgetSpendDTO     `json:"worker_estimate"`
}

func budgetDimension(b agent.Budget) budgetDimensionDTO {
	var tokens, turns *int64
	if b.Tokens != agent.Unlimited {
		v := b.Tokens
		tokens = &v
	}
	if b.Turns != agent.Unlimited {
		v := b.Turns
		turns = &v
	}
	return budgetDimensionDTO{Tokens: tokens, Turns: turns}
}

func budgetSpend(s agent.Spend) budgetSpendDTO {
	return budgetSpendDTO{Tokens: s.Tokens, Turns: s.Turns}
}

// taskBudget reports the configured caps and the spend the enforcement layer
// sees. Limits remain environment-only (there is no write path); the response
// is a view of backend state, never a frontend-enforced budget.
func (s *Server) taskBudget(w http.ResponseWriter, r *http.Request) {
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
	taskCap, intentCap := agent.BudgetsFromEnv()
	out := taskBudgetDTO{
		Configured:   taskCap != agent.NewBudget(0, 0) || intentCap != agent.NewBudget(0, 0),
		Limits:       budgetDimension(taskCap),
		IntentLimits: budgetDimension(intentCap),
	}
	spentTokens, spentTurns, err := pg.TaskLLMSpend(t.ID)
	if err != nil {
		log.Printf("[budget] task %s spend: %v", t.ID, err)
		writeErr(w, 500, "budget unavailable")
		return
	}
	if state, live := s.engine.budgetState(t.ID); live {
		out.LedgerLive = true
		out.Spent = budgetSpend(state.Spent)
		out.Remaining = budgetDimension(state.Remaining)
		out.Exhausted = state.Remaining.Tokens == 0 || state.Remaining.Turns == 0
		out.DispatchAllowed = state.Dispatch
		out.AtWrapupReserve = state.AtMargin
		out.WorkerEstimate = budgetSpend(state.Estimate)
		writeJSON(w, 200, out)
		return
	}
	out.Spent = budgetSpendDTO{Tokens: spentTokens, Turns: spentTurns}
	out.Remaining = budgetDimension(taskCap.Remaining(agent.Spend{Tokens: spentTokens, Turns: spentTurns}))
	out.Exhausted = (out.Remaining.Tokens != nil && *out.Remaining.Tokens == 0) ||
		(out.Remaining.Turns != nil && *out.Remaining.Turns == 0)
	out.DispatchAllowed = !out.Exhausted
	writeJSON(w, 200, out)
}
