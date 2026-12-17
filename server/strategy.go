package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
	"github.com/Autumn-27/norma/llm"
)

// Autonomous Security Reasoning & Strategy Engine server adapter.
//
// Division of responsibility:
//   - the strategy package is pure and decides everything (intelligence,
//     reasoning, objectives, priorities, stop conditions, enrichment validation);
//   - this file loads recorded rows, persists versions/decisions and exposes them;
//   - dispatch always stays in admitAdvancedRun. Nothing here runs a tool.

const strategyFindingLimit = 200

// strategyWriteMu serialises version writes so two runs finishing at the same
// moment cannot both read version N and race for N+1.
var strategyWriteMu sync.Mutex

// strategyBuild is one deterministic computation plus its derived graph.
type strategyBuild struct {
	Input      strategy.Input
	Intel      strategy.Intelligence
	Reason     strategy.Reasoning
	Plan       advtool.ChainPlan
	Graph      strategy.Graph
	Strategy   strategy.Strategy
	Validation strategy.Validation
	Opts       strategy.Options
	// Context is the Milestone D evidence the plan was refined with, and
	// ContextNotes explains every reorder.
	Context      strategy.Context
	ContextNotes []string
}

// strategyInput assembles the recorded material from existing loaders only.
func (s *Server) strategyInput(ctx context.Context, t *Task, now time.Time, signals []strategy.Signal) (strategy.Input, error) {
	taskID := taskIDInt(t)
	in := strategy.Input{TaskID: taskID, Now: now, Signals: signals}
	if s.m == nil || s.m.pg == nil {
		return in, nil
	}
	assets, err := s.m.pg.Assets().QueryByTask(taskID, "", advancedProfileAssetLimit, 0)
	if err != nil {
		return in, err
	}
	for _, a := range assets {
		ai := strategy.AssetInput{
			ID: a.ID, Type: a.Type, Domain: a.Domain, RootDomain: a.RootDomain,
			IP: a.IP, URL: a.URL, ServiceType: a.ServiceType, ServiceName: a.ServiceName,
			Method: a.Method, Technologies: a.Technologies, Auth: assetAuthValues(a.Auth),
			LastSeen: parseAssetTime(a.LastSeen),
		}
		if a.Port != nil {
			ai.Port = *a.Port
		}
		in.Assets = append(in.Assets, ai)
	}
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, 1, strategyFindingLimit)
	if err != nil {
		return in, err
	}
	for _, f := range findings {
		in.Findings = append(in.Findings, strategy.FindingInput{
			ID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
			Status: f.Status, Verification: f.VerificationStatus, POE: f.PoELevel,
			AssetIDs: f.AssetIDs, HasEvidence: strings.TrimSpace(f.Evidence) != "",
			Retest: s.latestRetestVerdict(f.ID), CreatedAt: f.CreatedAt,
		})
	}
	runs, err := s.m.pg.ListToolRuns(ctx, taskID, "", 200)
	if err != nil {
		return in, err
	}
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		in.Runs = append(in.Runs, strategy.RunInput{
			ID: r.ID, ToolID: r.ToolID, Operation: r.Operation, Target: r.Target,
			Status: r.Status, CreatedAt: r.CreatedAt,
		})
	}
	if in.Target == "" {
		switch {
		case len(in.Assets) > 0:
			for _, a := range in.Assets {
				if a.URL != "" {
					in.Target = a.URL
					break
				}
				if a.Domain != "" {
					in.Target = a.Domain
					break
				}
			}
		}
	}
	return in, nil
}

func assetAuthValues(auth []map[string]any) []string {
	var out []string
	for _, m := range auth {
		if v, ok := m["type"].(string); ok && strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
			continue
		}
		if _, ok := m["username"]; ok {
			out = append(out, "credential")
		}
	}
	return out
}

func parseAssetTime(raw string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05"} {
		if ts, err := time.Parse(layout, strings.TrimSpace(raw)); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

// latestRetestVerdict returns the newest completed retest verdict for a finding.
func (s *Server) latestRetestVerdict(findingID int64) string {
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	retests, err := s.m.pg.ListFindingRetests(findingID)
	if err != nil {
		log.Printf("[strategy] finding %d retests: %v", findingID, err)
		return ""
	}
	for _, r := range retests {
		if r.Status == "completed" && strings.TrimSpace(r.Verdict) != "" {
			return r.Verdict
		}
	}
	return ""
}

// advProfileFromIntel maps the profile to the same signals derivedTargetProfile
// produces, so the strategy plan and the Milestone A chain plan agree.
func advProfileFromIntel(intel strategy.Intelligence) advtool.TargetProfile {
	p := advtool.TargetProfile{Target: intel.Target}
	kinds := map[string]bool{}
	api := false
	for _, t := range intel.Technologies {
		switch strings.ToLower(strings.TrimSpace(t.Value)) {
		case "api", "rest", "graphql", "grpc", "soap", "openapi", "swagger":
			api = true
		}
	}
	for _, e := range intel.Endpoints {
		if strings.Contains(strings.ToLower(e.Value), "/api") {
			api = true
		}
	}
	for _, k := range intel.Kinds {
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "endpoint", "service":
			kinds["web_app"] = true
		case "ip":
			kinds["network_service"] = true
		case "subdomain", "root_domain":
			kinds["host"] = true
		case "app":
			kinds["mobile_app"] = true
		}
	}
	if api {
		kinds["api"] = true
	}
	// Vulnerability evidence lets the planner select exploit execution on its own.
	for _, f := range intel.Findings {
		name := strings.ToUpper(f.Name)
		if strings.Contains(name, "CVE-") || cveFindingRe.MatchString(f.Name) {
			kinds["vulnerability"] = true
			kinds["cve"] = true
		}
		switch strings.ToLower(strings.TrimSpace(f.VulnClass)) {
		case "rce", "command_execution", "command_injection", "deserialization":
			kinds["vulnerability"] = true
			kinds["rce"] = true
		}
	}
	// Router/IoT fingerprints make RouterSploit addressable without a manual hint.
	for _, t := range intel.Technologies {
		lv := strings.ToLower(t.Value)
		for _, w := range []string{"router", "mikrotik", "ubiquiti", "netgear", "dlink", "tp-link",
			"tplink", "iot", "firmware", "embedded", "camera", "nvr", "dvr"} {
			if strings.Contains(lv, w) {
				kinds["embedded"] = true
			}
		}
	}
	for k := range kinds {
		p.Kinds = append(p.Kinds, k)
	}
	for _, t := range intel.Technologies {
		p.Technologies = append(p.Technologies, t.Value)
	}
	for _, s := range intel.Services {
		p.Services = append(p.Services, s.Value)
	}
	for _, e := range intel.Endpoints {
		p.Endpoints = append(p.Endpoints, e.Value)
	}
	return p
}

// buildStrategySnapshot computes everything deterministically. It persists
// nothing and executes nothing.
func (s *Server) buildStrategySnapshot(ctx context.Context, t *Task, now time.Time, signals []strategy.Signal, opts strategy.Options) (*strategyBuild, error) {
	in, err := s.strategyInput(ctx, t, now, signals)
	if err != nil {
		return nil, err
	}
	intel := strategy.BuildIntelligence(in)
	history := make([]advtool.RunRecord, 0, len(in.Runs))
	for _, r := range in.Runs {
		history = append(history, advtool.RunRecord{ID: r.ID, ToolID: r.ToolID, Operation: r.Operation, Target: r.Target, Status: r.Status})
	}
	plan := advtool.BuildPlan(advProfileFromIntel(intel), history, s.planOptions(opts.Budget, opts.MaxDepth))
	dctx := s.loadStrategyContext(ctx, taskIDInt(t), &in)
	plan, contextNotes := refinePlanWithContext(plan, dctx)
	reason := strategy.Reason(in, intel, plan)
	opts.Now = now
	opts.Operator = ""
	strat := strategy.Generate(intel, reason, plan, opts)
	strat, evidenceNotes := strategy.ApplyContext(strat, dctx)
	contextNotes = append(contextNotes, evidenceNotes...)
	graph := strategy.BuildGraph(in, intel)
	return &strategyBuild{Input: in, Intel: intel, Reason: reason, Plan: plan, Graph: graph,
		Strategy: strat, Validation: strategy.Validate(strat), Opts: opts,
		Context: dctx, ContextNotes: contextNotes}, nil
}

// decodeStrategyVersion unmarshals a stored strategy; the status column is
// authoritative because lifecycle transitions update that column.
func decodeStrategyVersion(v *db.StrategyVersion) (strategy.Strategy, error) {
	var st strategy.Strategy
	if err := json.Unmarshal(v.Strategy, &st); err != nil {
		return st, err
	}
	st.Status = v.Status
	if st.Version == 0 {
		st.Version = v.Version
	}
	if st.ID == "" {
		st.ID = fmt.Sprintf("%d-v%d", v.TaskID, v.Version)
	}
	return st, nil
}

func (s *Server) latestStrategy(ctx context.Context, taskID int64) (*db.StrategyVersion, strategy.Strategy, error) {
	row, err := s.m.pg.LatestStrategyVersion(ctx, taskID)
	if err != nil {
		return nil, strategy.Strategy{}, err
	}
	st, err := decodeStrategyVersion(row)
	return row, st, err
}

// persistStrategy writes the next version when evidence changed (or the operator
// forced it), recording one decision entry. It refuses to persist an invalid
// strategy and records the refusal instead.
func (s *Server) persistStrategy(ctx context.Context, t *Task, build *strategyBuild, force bool, enrich bool, actor, reason string) (strategy.Strategy, *db.StrategyVersion, []string, error) {
	strategyWriteMu.Lock()
	defer strategyWriteMu.Unlock()

	taskID := taskIDInt(t)
	latest, err := s.m.pg.LatestStrategyVersion(ctx, taskID)
	if err != nil && !errors.Is(err, db.ErrStrategyNotFound) {
		return strategy.Strategy{}, nil, nil, err
	}

	chosen := build.Strategy
	kind := "generated"
	why := "Initial strategy generated from recorded target intelligence."
	changed := true
	if latest != nil {
		prev, derr := decodeStrategyVersion(latest)
		if derr != nil {
			return strategy.Strategy{}, nil, nil, derr
		}
		next, nextWhy, ok := strategy.Reassess(&prev, build.Intel, build.Reason, build.Plan, build.Opts, build.Context)
		switch {
		case ok:
			chosen, why, kind, changed = next, nextWhy, "reassessed", true
		case force:
			chosen = build.Strategy
			chosen.Version = prev.Version + 1
			chosen.Supersedes = prev.Version
			chosen.Status = strategy.StatusActive
			chosen.CreatedAt = build.Opts.Now
			chosen.VersionReason = "Operator requested regeneration with unchanged evidence."
			if prev.Status == strategy.StatusCancelled || prev.Status == strategy.StatusCompleted {
				chosen.VersionReason = "Operator restarted the strategy after it was " + prev.Status + "."
			}
			chosen.ID = fmt.Sprintf("%d-v%d", taskID, chosen.Version)
			why, kind, changed = chosen.VersionReason, "reassessed", true
		default:
			chosen, why, kind, changed = prev, "", "", false
		}
	}
	if !changed {
		return chosen, latest, nil, nil
	}
	// Idempotent: every persisted version carries the current evidence-driven
	// recommendations, whichever branch produced it.
	chosen, _ = strategy.ApplyContext(chosen, build.Context)
	if strings.TrimSpace(reason) != "" {
		why = strings.TrimSpace(reason) + " " + why
	}

	var rejects []string
	if enrich {
		enriched, rej := s.enrichStrategy(ctx, t, build.Intel, chosen)
		rejects = rej
		if len(rej) == 0 {
			chosen = enriched
		}
	}

	validation := strategy.Validate(chosen)
	if !validation.OK {
		_ = s.m.pg.RecordStrategyDecision(ctx, taskID, chosen.Version, "refused", strings.Join(validation.Errors, "; "), actor,
			map[string]any{"errors": validation.Errors, "detail": "strategy failed deterministic validation and was not persisted"})
		return strategy.Strategy{}, nil, rejects, fmt.Errorf("strategy failed validation: %s", strings.Join(validation.Errors, "; "))
	}

	raw, err := json.Marshal(chosen)
	if err != nil {
		return strategy.Strategy{}, nil, rejects, err
	}
	saved, err := s.m.pg.SaveStrategyVersion(ctx, db.StrategyVersion{
		TaskID: taskID, Version: chosen.Version, Status: chosen.Status, Strategy: raw,
		IntelDigest: chosen.IntelDigest, Summary: chosen.Summary, Reason: why, CreatedBy: actor,
	})
	if err != nil {
		return strategy.Strategy{}, nil, rejects, err
	}
	if err := s.m.pg.RecordStrategyDecision(ctx, taskID, chosen.Version, kind, why, actor, map[string]any{
		"summary": chosen.Summary, "objectives": len(chosen.Objectives),
		"selected": len(chosen.Plan.Selected), "warnings": validation.Warnings,
		"recommendations": len(chosen.Recommendations),
		"context_digest":  strategy.ContextDigest(build.Context), "context_notes": build.ContextNotes,
	}); err != nil {
		log.Printf("[strategy] task %d decision: %v", taskID, err)
	}
	if len(rejects) > 0 {
		if err := s.m.pg.RecordStrategyDecision(ctx, taskID, chosen.Version, "enrichment_rejected",
			strings.Join(rejects, "; "), actor, map[string]any{"rejects": rejects}); err != nil {
			log.Printf("[strategy] task %d enrichment decision: %v", taskID, err)
		}
	}
	return chosen, saved, rejects, nil
}

// --- optional LLM enrichment (existing task LLM routing, strict timeout) ---

func (s *Server) enrichStrategy(ctx context.Context, t *Task, intel strategy.Intelligence, base strategy.Strategy) (strategy.Strategy, []string) {
	if s.m == nil || s.m.pg == nil {
		return base, nil
	}
	payload := strategyEnrichmentPayload(intel, base)
	rt := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	msg, _, _, err := rt.Complete(callCtx, llm.CompletionRequest{
		System: []string{
			"You are a security assessment strategist. You are given recorded target intelligence and a deterministic strategy.",
			"Reply with one JSON object only: {\"summary\":string,\"rationale\":{\"objective_id\":string},\"objectives\":[{\"title\":string,\"area\":string,\"rationale\":string}],\"note\":string}.",
			"Use only facts present in the input. Never claim a vulnerability is confirmed, never describe exploitation, never invent assets, services, technologies or tools.",
			"Objectives may only reference areas already listed as open questions or recorded facts. Rationale keys must be existing objective ids.",
		},
		Messages:  []llm.Message{llm.UserText(payload)},
		MaxTokens: 700,
	})
	if err != nil {
		log.Printf("[strategy] task %s enrichment skipped: %v", t.ID, err)
		return base, nil
	}
	var res strategy.EnrichResult
	if err := json.Unmarshal([]byte(extractJSONObject(msg.Text())), &res); err != nil {
		log.Printf("[strategy] task %s enrichment not JSON: %v", t.ID, err)
		return base, []string{"enrichment reply was not valid JSON"}
	}
	return strategy.ApplyEnrichment(base, intel, res)
}

func strategyEnrichmentPayload(intel strategy.Intelligence, base strategy.Strategy) string {
	type obj struct {
		ID        string `json:"id"`
		Title     string `json:"title"`
		Rationale string `json:"rationale"`
	}
	view := struct {
		SystemSummary string   `json:"system_summary"`
		Technologies  []string `json:"technologies"`
		Services      []string `json:"services"`
		Endpoints     []string `json:"endpoints"`
		Unknown       []string `json:"open_questions"`
		Objectives    []obj    `json:"objectives"`
		Next          string   `json:"next"`
	}{SystemSummary: base.Reasoning.SystemSummary}
	for _, p := range intel.Technologies {
		view.Technologies = append(view.Technologies, p.Value)
	}
	for _, p := range intel.Services {
		view.Services = append(view.Services, p.Value)
	}
	for _, p := range intel.Endpoints {
		view.Endpoints = append(view.Endpoints, p.Value)
	}
	for _, u := range intel.Unknown {
		view.Unknown = append(view.Unknown, u.Area+": "+u.Why)
	}
	for _, o := range base.Objectives {
		view.Objectives = append(view.Objectives, obj{ID: o.ID, Title: o.Title, Rationale: o.Rationale})
	}
	if base.Reasoning.Next != nil {
		view.Next = base.Reasoning.Next.ToolID + "/" + base.Reasoning.Next.Operation
	}
	raw, _ := json.Marshal(view)
	return string(raw)
}

// extractJSONObject returns the outermost JSON object in a model reply, tolerating
// code fences and surrounding prose.
func extractJSONObject(text string) string {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return text
	}
	return text[start : end+1]
}

// --- HTTP handlers ---

type strategyRequest struct {
	Signals          []strategy.Signal `json:"signals"`
	Budget           int               `json:"budget"`
	MaxDepth         int               `json:"max_depth"`
	MaxRetries       int               `json:"max_retries"`
	TimeLimitMinutes int               `json:"time_limit_minutes"`
	Enrich           *bool             `json:"enrich"`
	Reason           string            `json:"reason"`
}

func (req strategyRequest) options(now time.Time) strategy.Options {
	return strategy.Options{Budget: req.Budget, MaxDepth: req.MaxDepth, MaxRetries: req.MaxRetries,
		TimeLimitMinutes: req.TimeLimitMinutes, Now: now}
}

func (req strategyRequest) enrichWanted() bool {
	return req.Enrich == nil || *req.Enrich
}

func decodeStrategyRequest(r *http.Request) strategyRequest {
	var req strategyRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("[strategy] request body: %v", err)
		}
	}
	return req
}

func (s *Server) strategyPayload(t *Task, build *strategyBuild, latest *db.StrategyVersion, st strategy.Strategy) (map[string]any, error) {
	payload := map[string]any{
		"task_id":        taskIDInt(t),
		"intelligence":   build.Intel,
		"reasoning":      build.Reason,
		"graph":          build.Graph,
		"plan":           build.Plan,
		"validation":     build.Validation,
		"context":        build.Context,
		"context_digest": strategy.ContextDigest(build.Context),
		"context_notes":  build.ContextNotes,
	}
	if latest != nil {
		payload["strategy"] = st
		payload["version"] = latest.Version
		payload["status"] = latest.Status
		payload["generated_at"] = latest.CreatedAt
		now := time.Now().UTC()
		decision := strategy.Decide(st, build.Input.Runs, now)
		payload["decision"] = decision
		payload["explanation"] = strategy.ExplainDecision(st, decision, build.Context, now)
	} else {
		payload["strategy"] = nil
		payload["version"] = 0
		payload["status"] = ""
		preview := build.Strategy
		preview.Reasoning.Narrative = ""
		payload["preview"] = preview
		payload["decision"] = nil
	}
	return payload, nil
}

// getTaskStrategy returns the current strategy plus the live intelligence view.
// It never writes and never executes.
func (s *Server) getTaskStrategy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(ctx, t, now, nil, strategy.Options{Now: now})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	latest, st, err := s.latestStrategy(ctx, taskIDInt(t))
	if err != nil && !errors.Is(err, db.ErrStrategyNotFound) {
		writeErr(w, 500, err.Error())
		return
	}
	payload, err := s.strategyPayload(t, build, latest, st)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, payload)
}

// getTaskStrategyIntelligence returns only the profile and relationship graph.
func (s *Server) getTaskStrategyIntelligence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(r.Context(), t, now, nil, strategy.Options{Now: now})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "intelligence": build.Intel, "graph": build.Graph})
}

// refreshTaskStrategy recomputes and appends a version only when evidence changed.
func (s *Server) refreshTaskStrategy(w http.ResponseWriter, r *http.Request) {
	s.writeStrategyVersion(w, r, false)
}

// generateTaskStrategy forces a new version (operator-triggered generation).
func (s *Server) generateTaskStrategy(w http.ResponseWriter, r *http.Request) {
	s.writeStrategyVersion(w, r, true)
}

func (s *Server) writeStrategyVersion(w http.ResponseWriter, r *http.Request, force bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	req := decodeStrategyRequest(r)
	ctx := r.Context()
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(ctx, t, now, req.Signals, req.options(now))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st, saved, rejects, err := s.persistStrategy(ctx, t, build, force, req.enrichWanted(), "operator", req.Reason)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	build.Strategy = st
	build.Validation = strategy.Validate(st)
	payload, err := s.strategyPayload(t, build, saved, st)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	payload["enrichment_rejected"] = rejects
	writeJSON(w, 200, payload)
}

// getTaskStrategyHistory lists append-only versions newest first.
func (s *Server) getTaskStrategyHistory(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListStrategyVersions(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, v := range rows {
		out = append(out, map[string]any{
			"version": v.Version, "status": v.Status, "summary": v.Summary, "reason": v.Reason,
			"intel_digest": v.IntelDigest, "created_by": v.CreatedBy, "created_at": v.CreatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "versions": out, "count": len(out)})
}

// getTaskStrategyDecisions lists the decision log newest first.
func (s *Server) getTaskStrategyDecisions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListStrategyDecisions(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "decisions": rows, "count": len(rows)})
}

// controlTaskStrategy pauses, resumes or cancels the current strategy version.
// Strategy pause stops autonomous selection; it does not kill an in-flight run
// (task pause and per-run cancel remain the controls for that).
func (s *Server) controlTaskStrategy(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	ctx := r.Context()
	latest, st, err := s.latestStrategy(ctx, taskIDInt(t))
	if errors.Is(err, db.ErrStrategyNotFound) {
		writeErr(w, 404, "no strategy exists for this task yet")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	next, err := strategy.Transition(st, req.Action, time.Now().UTC())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	changed, err := s.m.pg.SetStrategyVersionStatus(ctx, taskIDInt(t), latest.Version, next.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !changed {
		writeErr(w, 404, "strategy version not found")
		return
	}
	if err := s.m.pg.RecordStrategyDecision(ctx, taskIDInt(t), latest.Version, next.Status,
		firstLine(req.Reason, 300), "operator", map[string]any{"from": st.Status, "to": next.Status}); err != nil {
		log.Printf("[strategy] task %s control decision: %v", t.ID, err)
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "version": latest.Version, "status": next.Status,
		"note": "Strategy state changed. In-flight runs are not killed; use task pause or per-run cancel for that.",
	})
}

// approveTaskStrategyAction records an operator approve/reject decision for an
// authorization-gated operation. It never dispatches anything: agent and campaign
// runs are auto-authorized only while autonomous execution is enabled, and a
// dashboard run re-checks the authorization switch.
func (s *Server) approveTaskStrategyAction(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Tool      string `json:"tool"`
		Operation string `json:"operation"`
		Approve   bool   `json:"approve"`
		Reason    string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	tool, found := advtool.Find(strings.TrimSpace(req.Tool))
	if !found {
		writeErr(w, 400, "unknown tool")
		return
	}
	op, found := tool.FindOperation(strings.TrimSpace(req.Operation))
	if !found {
		writeErr(w, 400, "unknown operation")
		return
	}
	if !op.RequiresAuthorization && op.AgentAllowed {
		writeErr(w, 400, "operation does not require operator approval")
		return
	}
	ctx := r.Context()
	latest, _, err := s.latestStrategy(ctx, taskIDInt(t))
	if err != nil && !errors.Is(err, db.ErrStrategyNotFound) {
		writeErr(w, 500, err.Error())
		return
	}
	version := 0
	if latest != nil {
		version = latest.Version
	}
	kind := "rejected"
	if req.Approve {
		kind = "approved"
	}
	reason := firstLine(req.Reason, 300)
	if reason == "" {
		reason = "operator decision recorded"
	}
	if err := s.m.pg.RecordStrategyDecision(ctx, taskIDInt(t), version, kind, reason, "operator",
		map[string]any{"tool": tool.ID, "operation": op.ID, "approved": req.Approve}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskIDInt(t), "tool": tool.ID, "operation": op.ID, "approved": req.Approve,
		"note": "Decision recorded for auditing. Approval never dispatches the operation: agent and campaign runs are auto-authorized while autonomous execution is enabled, and a dashboard run re-checks the authorization switch and the target gate.",
	})
}

// reassessStrategyAfterRun is called after a tool run finishes. It only updates an
// existing strategy (explicit generation remains the operator's choice) and never
// runs anything.
func (s *Server) reassessStrategyAfterRun(taskID int64) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// Autonomous planning covers evidence-driven reassessment of an existing
	// strategy. Explicit operator generation is unaffected by this switch.
	if !s.rt().AutonomousPlanning {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := s.m.pg.LatestStrategyVersion(ctx, taskID); err != nil {
		return // no strategy: do not create one behind the operator's back
	}
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(ctx, t, now, nil, strategy.Options{Now: now})
	if err != nil {
		log.Printf("[strategy] task %d reassess: %v", taskID, err)
		return
	}
	if _, _, _, err := s.persistStrategy(ctx, t, build, false, false, "system", ""); err != nil {
		log.Printf("[strategy] task %d reassess persist: %v", taskID, err)
	}
}

// --- agent-facing capability (advanced_tool action=strategy*) ---

// strategySnapshotForTask is the shared read used by the dashboard handler and
// the agent tool. It never writes.
func (s *Server) strategySnapshotForTask(ctx context.Context, taskID int64) (map[string]any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(ctx, t, now, nil, strategy.Options{Now: now})
	if err != nil {
		return nil, err
	}
	latest, st, err := s.latestStrategy(ctx, taskID)
	if err != nil && !errors.Is(err, db.ErrStrategyNotFound) {
		return nil, err
	}
	return s.strategyPayload(t, build, latest, st)
}

// AdvancedStrategy returns the current strategy and live intelligence to an agent.
func (s *Server) AdvancedStrategy(ctx context.Context, taskID int64) (any, error) {
	return s.strategySnapshotForTask(ctx, taskID)
}

// AdvancedStrategyRefresh deterministically reassesses and appends a version when
// the recorded evidence changed. It never calls the LLM and never dispatches.
func (s *Server) AdvancedStrategyRefresh(ctx context.Context, taskID int64) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	now := time.Now().UTC()
	build, err := s.buildStrategySnapshot(ctx, t, now, nil, strategy.Options{Now: now})
	if err != nil {
		return nil, err
	}
	st, saved, _, err := s.persistStrategy(ctx, t, build, false, false, "agent", "")
	if err != nil {
		return nil, err
	}
	build.Strategy = st
	build.Validation = strategy.Validate(st)
	payload, err := s.strategyPayload(t, build, saved, st)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// AdvancedStrategyNext returns the deterministic decision: run this, wait for
// approval, or stop — with budget/depth left and the reason.
func (s *Server) AdvancedStrategyNext(ctx context.Context, taskID int64) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	now := time.Now().UTC()
	in, err := s.strategyInput(ctx, t, now, nil)
	if err != nil {
		return nil, err
	}
	latest, st, err := s.latestStrategy(ctx, taskID)
	if errors.Is(err, db.ErrStrategyNotFound) {
		return map[string]any{
			"task_id": taskID, "version": 0, "status": "",
			"decision": map[string]any{"action": "stop", "reason": "No strategy exists yet; generate one first (advanced_tool action=strategy_refresh)."},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	d := strategy.Decide(st, in.Runs, now)
	dctx := s.loadStrategyContext(ctx, taskID, &in)
	return map[string]any{"task_id": taskID, "version": latest.Version, "status": latest.Status,
		"decision": d, "explanation": strategy.ExplainDecision(st, d, dctx, now)}, nil
}

// AdvancedStrategyDecisions returns the decision log.
func (s *Server) AdvancedStrategyDecisions(ctx context.Context, taskID int64, limit int) (any, error) {
	rows, err := s.m.pg.ListStrategyDecisions(ctx, taskID, limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"task_id": taskID, "decisions": rows, "count": len(rows)}, nil
}

// seedAdvancedToolStrategyActions brings already-seeded databases the strategy
// actions on advanced_tool without touching bindings, enabled flags or other
// schema properties. Fresh databases get them from the tool seed.
func (s *Server) seedAdvancedToolStrategyActions() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	enum, _ := json.Marshal([]string{"list", "health", "run", "plan", "history",
		"strategy", "strategy_refresh", "strategy_next", "strategy_decisions"})
	const note = "\nStrategy engine: action=strategy returns this task's target intelligence profile, relationship graph, current versioned strategy, priorities and the deterministic next-step decision; action=strategy_refresh reassesses and appends a version only when the recorded evidence changed; action=strategy_next returns the decision alone (run / await_approval / paused / stop with budget and depth left); action=strategy_decisions lists the decision log. None of these execute a tool: dispatch stays with action=run through the same admission and target gate."
	_, err := s.m.pg.Exec(`UPDATE tools SET
  schema = jsonb_set(schema,'{properties,action,enum}',$1::jsonb,true),
  description = CASE WHEN position('action=strategy' in description) > 0 THEN description ELSE description || $2 END,
  updated_at = now()
WHERE key='advanced_tool' AND system
  AND NOT (COALESCE(schema->'properties'->'action'->'enum','[]'::jsonb) ? 'strategy')`,
		string(enum), note)
	if err != nil {
		log.Printf("[strategy] upgrade advanced_tool strategy actions: %v", err)
	}
}

// seedAdvancedToolExecutionActions brings already-seeded databases the execution
// actions on advanced_tool. Only the action enum and description are extended;
// bindings, enabled flags and every other stored property stay untouched.
func (s *Server) seedAdvancedToolExecutionActions() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	enum, _ := json.Marshal([]string{"list", "health", "run", "plan", "history",
		"strategy", "strategy_refresh", "strategy_next", "strategy_decisions",
		"execution_status", "execution_start", "execution_control"})
	const note = "\nControlled execution: action=execution_status reports the task's execution campaign (state, mode, limits, usage and skipped operations); action=execution_start starts a campaign (mode=autonomous by default while autonomous execution is enabled, so every operation is dispatched without an approval step; mode=supervised waits for an operator approval per operation); action=execution_control pauses, resumes or cancels the live campaign. Campaigns dispatch through the same admission path as action=run."
	mode, _ := json.Marshal(map[string]any{
		"type":        "string",
		"enum":        []string{"autonomous", "supervised"},
		"description": "action=execution_start: autonomous (default while autonomous execution is enabled) dispatches every operation without approval; supervised waits for an operator approval per operation",
	})
	const oldSentence = "action=execution_start starts a campaign in supervised mode only (every operation then waits for operator approval; autonomous mode is an operator API action and cannot be started by an agent)."
	const newSentence = "action=execution_start starts a campaign (mode=autonomous by default while autonomous execution is enabled, so every operation is dispatched without an approval step; mode=supervised waits for an operator approval per operation)."
	_, err := s.m.pg.Exec(`UPDATE tools SET
  schema = jsonb_set(jsonb_set(schema,'{properties,action,enum}',$1::jsonb,true),'{properties,mode}',$3::jsonb,true),
  description = CASE
    WHEN position($4 in description) > 0 THEN replace(description, $4, $5)
    WHEN position('action=execution_status' in description) > 0 THEN description
    ELSE description || $2 END,
  updated_at = now()
WHERE key='advanced_tool' AND system
  AND (NOT (COALESCE(schema->'properties'->'action'->'enum','[]'::jsonb) ? 'execution_status')
    OR description LIKE '%autonomous mode is an operator API action%')`,
		string(enum), note, string(mode), oldSentence, newSentence)
	if err != nil {
		log.Printf("[strategy] upgrade advanced_tool execution actions: %v", err)
	}
}
