package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Advanced toolchain API. Every run is admitted through the same rules as the
// agent tools: the tool must be enabled, the operation must exist, network
// operations pass the task's target gate first, authorization-gated operations
// need the dashboard switch or enabled autonomous execution, and a run is
// persisted before it starts so the history survives a restart. Results are
// observations; nothing here records a finding on its own.

const advancedRequestLimit = 256 << 10

type advJobs struct {
	s      *Server
	mu     sync.Mutex
	cancel map[int64]context.CancelFunc
}

func newAdvJobs(s *Server) *advJobs { return &advJobs{s: s, cancel: map[int64]context.CancelFunc{}} }

func (s *Server) advJobs() *advJobs {
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if s.adv == nil {
		s.adv = newAdvJobs(s)
	}
	return s.adv
}

func (j *advJobs) register(id int64, cancel context.CancelFunc) {
	j.mu.Lock()
	j.cancel[id] = cancel
	j.mu.Unlock()
}

func (j *advJobs) forget(id int64) {
	j.mu.Lock()
	delete(j.cancel, id)
	j.mu.Unlock()
}

func (j *advJobs) cancelRun(id int64) {
	j.mu.Lock()
	cancel := j.cancel[id]
	j.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// advState is the effective enable flag and configuration of a tool.
type advState struct {
	Enabled bool
	Config  map[string]string
	Row     *db.ToolModule
}

func (s *Server) advState(ctx context.Context, toolID string) advState {
	st := advState{Enabled: true}
	tool, ok := advtool.Find(toolID)
	if !ok {
		return st
	}
	st.Config = tool.DefaultConfig()
	row, found, err := s.m.pg.GetToolModule(ctx, toolID)
	if err != nil {
		log.Printf("[advanced-tools] read module %s: %v", toolID, err)
		return st
	}
	if found {
		st.Enabled = row.Enabled
		st.Row = row
		for k, v := range row.Config {
			st.Config[k] = v
		}
	}
	// A DEVNOX_<TOOL>_ENABLED override wins over the stored dashboard setting.
	st.Enabled = s.rt().ToolEnabled(toolID, st.Enabled)
	return st
}

// captureToolCredentials copies the environment-only credentials the advanced
// toolchain uses into the in-process clients. It must run before
// ScrubSecretEnv: the Empire REST client needs the values later, while agent
// shells must never see them.
func captureToolCredentials() {
	advtool.SetEmpireCredentials(os.Getenv("ARTEX_EMPIRE_USER"), os.Getenv("ARTEX_EMPIRE_PASSWORD"))
}

// advancedConfig returns the effective configuration of a tool for capability
// reporting and execution. Starkiller's empire_sync talks to the same
// operator-managed Empire REST API, so it inherits the Empire tool's api_url
// instead of duplicating it in a second setting.
func (s *Server) advancedConfig(ctx context.Context, toolID string) map[string]string {
	cfg := s.advState(ctx, toolID).Config
	if toolID == "starkiller" && strings.TrimSpace(cfg["api_url"]) == "" {
		if u := strings.TrimSpace(s.advState(ctx, "empire").Config["api_url"]); u != "" {
			cfg["api_url"] = u
		}
	}
	return cfg
}

// advtoolRunner builds a runner bound to one task. The dependency-scan operation
// delegates to the existing pipeline, so OSV has exactly one implementation.
func (s *Server) advtoolRunner(t *Task) *advtool.Runner {
	proxy := s.m.ProxyAddr
	if t != nil {
		proxy = func() string { return s.m.ProxyAddrForOwner(t.OwnerUserID) }
	}
	r := &advtool.Runner{Proxy: proxy}
	if t != nil {
		workDir := agent.EnsureRunDir(s.m.dir, taskIDInt(t), 0)
		r.HomeDir = workDir
		r.Delegate = func(ctx context.Context, name, target string, input json.RawMessage) (map[string]any, error) {
			if name == "browser" {
				return s.advancedBrowserDelegate(ctx, t, input)
			}
			return s.advancedDependencyDelegate(ctx, t, target, input)
		}
	}
	return r
}

func (s *Server) advancedDependencyDelegate(ctx context.Context, t *Task, target string, input json.RawMessage) (map[string]any, error) {
	var in map[string]any
	if len(input) > 0 {
		if err := json.Unmarshal(input, &in); err != nil {
			return nil, errors.New("invalid dependency-scan input")
		}
	}
	if in == nil {
		in = map[string]any{}
	}
	in["record_findings"] = true
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	runDir := agent.EnsureRunDir(s.m.dir, taskIDInt(t), 0)
	res, err := s.operationToolSet(t).DependencyScanTool().Call(ctx, raw, &actool.ToolContext{WorkingDir: runDir})
	if err != nil {
		return nil, err
	}
	text := res.Flatten()
	if res.IsError {
		return nil, errors.New(text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, errors.New("the dependency scanner returned an unexpected result")
	}
	if _, ok := out["target"]; !ok && target != "" {
		out["target"] = target
	}
	return out, nil
}

// --- admission ---

type advancedRunInput struct {
	Operation string          `json:"operation"`
	Input     json.RawMessage `json:"input"`
	Authorize bool            `json:"authorize"`
}

// advPrepare validates the operation input and returns the planned invocation
// plus the effective configuration. It runs before admission so a bad request
// fails with 400 and never creates a run row.
func (s *Server) advPrepare(t *Task, toolID, opID string, input json.RawMessage) (*advtool.Invocation, advState, error) {
	tool, ok := advtool.Find(toolID)
	if !ok {
		return nil, advState{}, &advtool.InputError{Msg: "unknown tool"}
	}
	if _, ok := tool.FindOperation(opID); !ok {
		return nil, advState{}, &advtool.InputError{Msg: "the tool has no operation " + opID}
	}
	st := s.advState(context.Background(), toolID)
	workDir := ""
	if t != nil {
		workDir = agent.EnsureRunDir(s.m.dir, taskIDInt(t), 0)
	}
	tempDir, err := os.MkdirTemp(workDir, ".artex-adv-pre-")
	if err != nil {
		return nil, st, fmt.Errorf("prepare working directory: %w", err)
	}
	defer os.RemoveAll(tempDir)
	assets, err := advtool.PlanAssets(tool, st.Config, tempDir)
	if err != nil {
		return nil, st, err
	}
	proxy := s.m.ProxyAddr()
	if t != nil {
		proxy = s.m.ProxyAddrForOwner(t.OwnerUserID)
	}
	inv, err := advtool.Plan(tool, opID, input, advtool.PlanEnv{
		WorkDir: workDir, TempDir: tempDir, Assets: assets, Proxy: proxy,
	})
	if err != nil {
		return nil, st, err
	}
	return inv, st, nil
}

// cveInputRe matches a CVE id carried by an exploit input.
var cveInputRe = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

// resolveExploitInput fills in the module of an exploit run when the caller
// supplied only a CVE. It searches the tool's own installed modules and picks
// the highest-ranked match; when nothing matches it refuses instead of guessing.
// The target is untouched, so the target gate still applies to the same host.
func (s *Server) resolveExploitInput(ctx context.Context, t *Task, toolID, opID string, input json.RawMessage) (json.RawMessage, error) {
	prefix := ""
	switch {
	case toolID == "metasploit" && opID == "exploit":
		prefix = "exploit/"
	case toolID == "routersploit" && (opID == "module_check" || opID == "exploit"):
		prefix = "exploits/"
	default:
		return input, nil
	}
	var in map[string]any
	if len(input) > 0 {
		if err := json.Unmarshal(input, &in); err != nil {
			return nil, &advtool.InputError{Msg: "input must be a JSON object"}
		}
	}
	if in == nil {
		in = map[string]any{}
	}
	if m, _ := in["module"].(string); strings.TrimSpace(m) != "" {
		return input, nil
	}
	cve, _ := in["cve"].(string)
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return input, nil
	}
	if !cveInputRe.MatchString(cve) {
		return nil, &advtool.InputError{Msg: "cve must look like CVE-2021-44228"}
	}
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	query, err := json.Marshal(map[string]any{"query": cve})
	if err != nil {
		return nil, err
	}
	res := s.advtoolRunner(t).Run(runCtx, advtool.RunRequest{
		ToolID: toolID, Operation: "search", Input: query,
		Config: s.advancedConfig(ctx, toolID), Enabled: true, Authorized: true, FromAgent: true,
	})
	if res.Status != advtool.StatusCompleted {
		return nil, fmt.Errorf("could not search %s modules for %s: %s", toolID, cve, firstLine(res.Error, 200))
	}
	module := advtool.PickModuleByPrefix(res.Observations, prefix)
	if module == "" {
		return nil, fmt.Errorf("no installed %s exploit module matched %s; pass the module path explicitly", toolID, cve)
	}
	in["module"] = module
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// advGateTargets returns the absolute URLs a network operation will contact.
func advGateTargets(toolID string, input json.RawMessage) []string {
	var in struct {
		Target    string   `json:"target"`
		TargetURL string   `json:"target_url"`
		Targets   []string `json:"targets"`
	}
	_ = json.Unmarshal(input, &in)
	add := func(raw string) []string {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		if strings.Contains(raw, "://") {
			return []string{raw}
		}
		return []string{"https://" + raw, "http://" + raw}
	}
	var out []string
	switch toolID {
	case "browser":
		out = append(out, add(in.TargetURL)...)
	case "nuclei_templates":
		for _, t := range in.Targets {
			out = append(out, add(t)...)
		}
	default:
		out = append(out, add(in.Target)...)
	}
	return out
}

// advGatePrecheck runs the task's target gate for every host the operation will
// contact. It is the authorization moment for tool traffic that does not pass
// through the agent's per-call gate.
func (s *Server) advGatePrecheck(ctx context.Context, t *Task, toolID string, input json.RawMessage) string {
	for _, u := range advGateTargets(toolID, input) {
		if msg, _ := gatePrecheck(ctx, t, "advanced_tool:"+toolID, u); msg != "" {
			return msg
		}
	}
	return ""
}

func advDedupKey(toolID, opID string, input json.RawMessage) string {
	canon := input
	var v any
	if len(input) > 0 && json.Unmarshal(input, &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			canon = b
		}
	}
	sum := sha256.Sum256(append([]byte(toolID+"|"+opID+"|"), canon...))
	return hex.EncodeToString(sum[:8])
}

// admitAdvancedRun validates, gates, persists and (optionally) launches a run.
// The effective input it returns is the resolved one (a CVE-only exploit input
// becomes {module, cve, target}) and must be the input the caller executes.
func (s *Server) admitAdvancedRun(ctx context.Context, t *Task, toolID string, in advancedRunInput, source, requestedBy string) (*db.ToolRun, bool, json.RawMessage, error) {
	tool, ok := advtool.Find(toolID)
	if !ok {
		return nil, false, nil, &advtool.InputError{Msg: "unknown tool"}
	}
	op, ok := tool.FindOperation(in.Operation)
	if !ok {
		return nil, false, nil, &advtool.InputError{Msg: "the tool has no operation " + in.Operation}
	}
	// Policy comes before input validation so a refused run reports the policy
	// reason (and never plans or touches the filesystem).
	if !s.rt().ToolExecution {
		return nil, false, nil, errors.New("advanced-tool execution is disabled by configuration (DEVNOX_TOOL_EXECUTION=false)")
	}
	if st := s.advState(ctx, toolID); !st.Enabled {
		return nil, false, nil, errors.New("the tool is disabled in the advanced-tool settings")
	}
	if op.RequiresAuthorization && !in.Authorize {
		return nil, false, nil, errors.New("this operation requires explicit operator authorization (authorize=true)")
	}
	if t == nil && op.Kind == advtool.KindNetwork {
		return nil, false, nil, errors.New("network operations need a task so the target gate and scope apply")
	}
	if t != nil && op.Kind == advtool.KindNetwork {
		if msg := s.advGatePrecheck(ctx, t, toolID, in.Input); msg != "" {
			return nil, false, nil, errors.New(msg)
		}
	}
	if toolID == "browser" {
		var mode struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(in.Input, &mode)
		if mode.Mode == "visible" && !s.browserCapabilities().VisibleSupported {
			return nil, false, nil, errors.New("visible browser mode requires Xvfb on the server")
		}
	}
	// A CVE-only exploit input is resolved to a concrete module before planning,
	// so the recorded input, dedup key and run all agree on what executed.
	resolved, err := s.resolveExploitInput(ctx, t, toolID, in.Operation, in.Input)
	if err != nil {
		return nil, false, nil, err
	}
	in.Input = resolved
	inv, _, err := s.advPrepare(t, toolID, in.Operation, in.Input)
	if err != nil {
		return nil, false, nil, err
	}
	create := db.ToolRunCreate{
		ToolID: toolID, Operation: in.Operation, Source: source,
		Target: inv.Target, Parser: inv.Parser, Command: inv.Argv,
		DedupKey: advDedupKey(toolID, in.Operation, in.Input), RequestedBy: requestedBy,
	}
	if toolID == "browser" {
		create.Target = redactBrowserURL(create.Target)
	}
	if t != nil {
		create.TaskID = taskIDInt(t)
	}
	run, created, err := s.m.pg.CreateToolRun(ctx, create)
	return run, created, in.Input, err
}

// performAdvancedRun is the single run→finish lifecycle shared by the dashboard
// launcher, the agent runner and the campaign loop. The run must already be
// started: each caller keeps its own start semantics and error reporting.
// adjust, when set, inspects or rewrites the result before it is persisted; the
// campaign path uses it to attribute a deadline stop to the campaign limit.
func (s *Server) performAdvancedRun(ctx context.Context, t *Task, run *db.ToolRun, input json.RawMessage, authorized, fromAgent bool, adjust func(*advtool.Result)) advtool.Result {
	rt := s.rt()
	// The run gate bounds concurrency and the minimum interval between run
	// starts. Both are no-ops with the default (zero) limits.
	release, err := s.runtime.gate.acquire(ctx)
	if err != nil {
		res := advtool.Result{ToolID: run.ToolID, Operation: run.Operation, Status: advtool.StatusCancelled,
			Error: "the run was cancelled before it started"}
		var runTask int64
		if run.TaskID != nil {
			runTask = *run.TaskID
		}
		s.finishAdvancedRun(run.ID, runTask, res)
		return res
	}
	defer release()
	req := advtool.RunRequest{
		ToolID: run.ToolID, Operation: run.Operation, Input: input,
		WorkDir: s.advWorkDir(t), Config: s.advancedConfig(context.Background(), run.ToolID),
		Enabled: true, Authorized: authorized, FromAgent: fromAgent,
	}
	if rt.ToolTimeoutSec > 0 {
		req.Timeout = time.Duration(rt.ToolTimeoutSec) * time.Second
	}
	// Retries apply only to idempotent scanners, never to credential testing or
	// binary analysis where a retry repeats real side effects.
	attempts := 1
	if retryableTool(run.ToolID) {
		attempts += rt.ToolRetries
	}
	var res advtool.Result
	for attempt := 1; attempt <= attempts; attempt++ {
		res = s.advtoolRunner(t).Run(ctx, req)
		if res.Status != advtool.StatusFailed || attempt == attempts || ctx.Err() != nil {
			break
		}
		timer := time.NewTimer(time.Duration(attempt) * 500 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
		if ctx.Err() != nil {
			break
		}
		log.Printf("[advanced-tools] run %d: attempt %d failed, retrying: %s", run.ID, attempt, res.Error)
	}
	if adjust != nil {
		adjust(&res)
	}
	var runTask int64
	if run.TaskID != nil {
		runTask = *run.TaskID
	}
	s.finishAdvancedRun(run.ID, runTask, res)
	return res
}

// launchAdvanced executes a run asynchronously on the server context.
func (s *Server) launchAdvanced(run *db.ToolRun, t *Task, in advancedRunInput, source string, authorized bool) {
	j := s.advJobs()
	ctx, cancel := context.WithCancel(s.ctx)
	j.register(run.ID, cancel)
	go func() {
		defer func() {
			cancel()
			j.forget(run.ID)
		}()
		started, err := s.m.pg.StartToolRun(context.Background(), run.ID)
		if err != nil {
			log.Printf("[advanced-tools] run %d: start: %v", run.ID, err)
			return
		}
		if !started {
			return
		}
		s.performAdvancedRun(ctx, t, run, in.Input, authorized, source == "agent", nil)
	}()
}

func (s *Server) advWorkDir(t *Task) string {
	if t == nil {
		return ""
	}
	return agent.EnsureRunDir(s.m.dir, taskIDInt(t), 0)
}

func (s *Server) finishAdvancedRun(id int64, taskID int64, res advtool.Result) {
	if res.ToolID == "browser" {
		res.Target = redactBrowserURL(res.Target)
		res.Error = sanitizeBrowserText(res.Error)
	}
	finishCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	summary := cappedAdvancedJSON(res.Summary)
	observations := cappedAdvancedJSON(res.Observations)
	if err := s.m.pg.FinishToolRun(finishCtx, id, db.ToolRunResult{
		Status: res.Status, Parser: res.Parser, Target: res.Target, Command: res.Command,
		Summary: summary, Observations: observations,
		Stdout: truncateOperationText(res.Stdout), Stderr: truncateOperationText(res.Stderr),
		ExitCode: res.ExitCode, ExitCodeSet: res.ExitCode != 0,
		DurationMS: res.DurationMS, Note: truncateOperationText(res.Note),
		Error: truncateOperationText(res.Error),
	}); err != nil {
		log.Printf("[advanced-tools] run %d: finish: %v", id, err)
	}
	// Adaptive reassessment: a finished run is new evidence. This only updates an
	// existing strategy version; it never dispatches anything.
	if taskID > 0 {
		go s.reassessStrategyAfterRun(taskID)
	}
}

func cappedAdvancedJSON(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	if len(b) > 128<<10 {
		return map[string]any{"truncated": true, "bytes": len(b)}
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// --- catalog / configuration ---

func (s *Server) advToolView(ctx context.Context, tool advtool.Tool) map[string]any {
	st := s.advState(ctx, tool.ID)
	raw, _ := json.Marshal(tool)
	var view map[string]any
	_ = json.Unmarshal(raw, &view)
	view["enabled"] = st.Enabled
	effCfg := s.advancedConfig(ctx, tool.ID)
	cfg := map[string]any{}
	for k, v := range effCfg {
		cfg[k] = v
	}
	for _, f := range tool.ConfigFields {
		if f.Secret {
			if _, ok := cfg[f.Key]; ok {
				cfg[f.Key] = "[stored]"
			}
		}
	}
	view["config"] = cfg
	if st.Row != nil {
		view["updated_by"] = st.Row.UpdatedBy
		view["updated_at"] = st.Row.UpdatedAt
	}
	caps := advtool.DescribeTool(tool, effCfg, st.Enabled)
	view["capabilities"] = s.advCapabilityRuns(ctx, tool.ID, caps)
	view["capability_summary"] = advtool.SummarizeCapabilities(caps)
	return view
}

// advCapabilityRuns merges recent global run history into the capability list.
// "executed" means a run reached a terminal state; "verified" means at least one
// completed run produced parsed observations (evidence), never merely a status
// probe or a queue entry.
func (s *Server) advCapabilityRuns(ctx context.Context, toolID string, caps []advtool.Capability) []map[string]any {
	runs, err := s.m.pg.ListToolRuns(ctx, 0, toolID, 200)
	if err != nil {
		log.Printf("[advanced-tools] read runs for %s: %v", toolID, err)
		runs = nil
	}
	type stats struct {
		total, completed, failed, rejected, cancelled int
		lastStatus, lastAt                            string
		observed                                      bool
	}
	byOp := map[string]*stats{}
	for _, run := range runs {
		st := byOp[run.Operation]
		if st == nil {
			st = &stats{}
			byOp[run.Operation] = st
		}
		st.total++
		switch run.Status {
		case db.ToolRunCompleted:
			st.completed++
			if evidencePresent(run.Observations) {
				st.observed = true
			}
		case db.ToolRunFailed:
			st.failed++
		case db.ToolRunRejected:
			st.rejected++
		case db.ToolRunCancelled:
			st.cancelled++
		}
		if st.lastStatus == "" {
			st.lastStatus = run.Status
			st.lastAt = run.CreatedAt.UTC().Format(time.RFC3339)
		}
	}
	out := make([]map[string]any, 0, len(caps))
	for _, c := range caps {
		raw, _ := json.Marshal(c)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		r := byOp[c.Operation]
		view := map[string]any{
			"total": 0, "completed": 0, "failed": 0, "rejected": 0, "cancelled": 0,
			"executed": false, "verified": false,
		}
		if r != nil {
			view = map[string]any{
				"total": r.total, "completed": r.completed, "failed": r.failed,
				"rejected": r.rejected, "cancelled": r.cancelled,
				"last_status": r.lastStatus, "last_at": r.lastAt,
				"executed": r.total > 0, "verified": r.observed,
			}
		}
		m["runs"] = view
		out = append(out, m)
	}
	return out
}

// evidencePresent reports whether a completed run stored at least one parsed
// observation.
func evidencePresent(obs json.RawMessage) bool {
	if len(obs) == 0 {
		return false
	}
	var arr []any
	if json.Unmarshal(obs, &arr) != nil {
		return false
	}
	return len(arr) > 0
}

func (s *Server) listAdvancedTools(w http.ResponseWriter, r *http.Request) {
	out := make([]map[string]any, 0, len(advtool.Tools()))
	for _, tool := range advtool.Tools() {
		out = append(out, s.advToolView(r.Context(), tool))
	}
	writeJSON(w, 200, map[string]any{
		"tools":      out,
		"categories": advtool.Categories(),
		"notes": []string{
			"All tools are enabled by default: enabled means installed, discoverable and configurable.",
			"Exploit, implant, server-start and credential-testing operations are authorization-gated: agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the explicit authorization switch.",
			"Empire listener, module and agent metadata is read-only; nothing is created, tasked or killed.",
			"Every operation passes the task's target gate and scope before execution, whichever caller dispatches it.",
		},
	})
}

func (s *Server) getAdvancedTool(w http.ResponseWriter, r *http.Request) {
	tool, ok := advtool.Find(r.PathValue("tool"))
	if !ok {
		writeErr(w, 404, "unknown tool")
		return
	}
	writeJSON(w, 200, s.advToolView(r.Context(), tool))
}

// listAdvancedCapabilities is the central capability report: every tool and
// operation with its adapter, readiness state and real run evidence. It never
// claims a tool is fully integrated just because its binary is present.
func (s *Server) listAdvancedCapabilities(w http.ResponseWriter, r *http.Request) {
	out := make([]map[string]any, 0, len(advtool.Tools()))
	for _, tool := range advtool.Tools() {
		st := s.advState(r.Context(), tool.ID)
		caps := advtool.DescribeTool(tool, s.advancedConfig(r.Context(), tool.ID), st.Enabled)
		out = append(out, map[string]any{
			"tool_id":      tool.ID,
			"name":         tool.Name,
			"category":     tool.Category,
			"enabled":      st.Enabled,
			"capabilities": s.advCapabilityRuns(r.Context(), tool.ID, caps),
			"summary":      advtool.SummarizeCapabilities(caps),
		})
	}
	writeJSON(w, 200, map[string]any{"tools": out})
}

func (s *Server) updateAdvancedTool(w http.ResponseWriter, r *http.Request) {
	tool, ok := advtool.Find(r.PathValue("tool"))
	if !ok {
		writeErr(w, 404, "unknown tool")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var in struct {
		Enabled *bool             `json:"enabled"`
		Config  map[string]string `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	allowed := map[string]bool{}
	for _, f := range tool.ConfigFields {
		allowed[f.Key] = true
	}
	if len(in.Config) > 32 {
		writeErr(w, 400, "at most 32 config keys")
		return
	}
	st := s.advState(r.Context(), tool.ID)
	cfg := st.Config
	for k, v := range in.Config {
		if !allowed[k] {
			writeErr(w, 400, fmt.Sprintf("config key %q is not configurable for %s", k, tool.ID))
			return
		}
		if len(v) > 2048 {
			writeErr(w, 400, fmt.Sprintf("config value %q is too long", k))
			return
		}
		if len(v) > 0 && (strings.ContainsRune(v, 0) || strings.ContainsAny(v, "\r\n")) {
			writeErr(w, 400, fmt.Sprintf("config value %q contains invalid characters", k))
			return
		}
		cfg[k] = v
	}
	enabled := st.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if _, err := s.m.pg.SetToolModule(r.Context(), tool.ID, enabled, cfg, s.approver(r)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.advToolView(r.Context(), tool))
}

func (s *Server) advancedToolHealth(w http.ResponseWriter, r *http.Request) {
	tool, ok := advtool.Find(r.PathValue("tool"))
	if !ok {
		writeErr(w, 404, "unknown tool")
		return
	}
	st := s.advState(r.Context(), tool.ID)
	h := advtool.CheckHealth(r.Context(), tool.ID, st.Config)
	writeJSON(w, 200, map[string]any{"health": h, "enabled": st.Enabled})
}

// --- task-scoped runs ---

func (s *Server) runTaskAdvancedTool(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	tool, ok := advtool.Find(r.PathValue("tool"))
	if !ok {
		writeErr(w, 404, "unknown tool")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, advancedRequestLimit)
	var in advancedRunInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	run, created, effective, err := s.admitAdvancedRun(r.Context(), t, tool.ID, in, "dashboard", s.approver(r))
	if err != nil {
		code := 400
		var ie *advtool.InputError
		if !errors.As(err, &ie) {
			code = 403
		}
		writeErr(w, code, err.Error())
		return
	}
	if created {
		in.Input = effective
		s.launchAdvanced(run, t, in, "dashboard", in.Authorize)
	}
	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"run": run, "deduplicated": !created})
}

func (s *Server) runSystemAdvancedTool(w http.ResponseWriter, r *http.Request) {
	tool, ok := advtool.Find(r.PathValue("tool"))
	if !ok {
		writeErr(w, 404, "unknown tool")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, advancedRequestLimit)
	var in advancedRunInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	run, created, effective, err := s.admitAdvancedRun(r.Context(), nil, tool.ID, in, "system", s.approver(r))
	if err != nil {
		code := 400
		var ie *advtool.InputError
		if !errors.As(err, &ie) {
			code = 409
		}
		writeErr(w, code, err.Error())
		return
	}
	if created {
		in.Input = effective
		s.launchAdvanced(run, nil, in, "system", false)
	}
	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"run": run, "deduplicated": !created})
}

func (s *Server) listTaskAdvancedRuns(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	runs, err := s.m.pg.ListToolRuns(r.Context(), taskIDInt(t), strings.TrimSpace(r.URL.Query().Get("tool")), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) listSystemAdvancedRuns(w http.ResponseWriter, r *http.Request) {
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	runs, err := s.m.pg.ListToolRuns(r.Context(), 0, strings.TrimSpace(r.URL.Query().Get("tool")), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *Server) getTaskAdvancedRun(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	runID, ok := parsePathID(w, r, "run")
	if !ok {
		return
	}
	run, err := s.m.pg.GetTaskToolRun(r.Context(), taskIDInt(t), runID)
	if errors.Is(err, db.ErrToolRunNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"run": run})
}

func (s *Server) getSystemAdvancedRun(w http.ResponseWriter, r *http.Request) {
	runID, ok := parsePathID(w, r, "run")
	if !ok {
		return
	}
	run, err := s.m.pg.GetToolRun(r.Context(), runID)
	if errors.Is(err, db.ErrToolRunNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"run": run})
}

func (s *Server) cancelTaskAdvancedRun(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	runID, ok := parsePathID(w, r, "run")
	if !ok {
		return
	}
	run, err := s.m.pg.GetTaskToolRun(r.Context(), taskIDInt(t), runID)
	if errors.Is(err, db.ErrToolRunNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.cancelAdvanced(w, r, run)
}

func (s *Server) cancelSystemAdvancedRun(w http.ResponseWriter, r *http.Request) {
	runID, ok := parsePathID(w, r, "run")
	if !ok {
		return
	}
	run, err := s.m.pg.GetToolRun(r.Context(), runID)
	if errors.Is(err, db.ErrToolRunNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.cancelAdvanced(w, r, run)
}

func (s *Server) cancelAdvanced(w http.ResponseWriter, r *http.Request, run *db.ToolRun) {
	if run.Status == db.ToolRunRunning {
		s.advJobs().cancelRun(run.ID)
	}
	updated, err := s.m.pg.CancelToolRun(r.Context(), run.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"run": updated})
}

// --- agent-facing capability (agent.AdvancedToolRunner) ---

func (s *Server) AdvancedCatalog(ctx context.Context) (any, error) {
	out := make([]map[string]any, 0, len(advtool.Tools()))
	for _, tool := range advtool.Tools() {
		out = append(out, s.advToolView(ctx, tool))
	}
	return map[string]any{"tools": out}, nil
}

func (s *Server) AdvancedHealth(ctx context.Context, toolID string) (any, error) {
	tool, ok := advtool.Find(toolID)
	if !ok {
		return nil, errors.New(advtool.UnknownToolMessage(toolID))
	}
	st := s.advState(ctx, tool.ID)
	return map[string]any{"health": advtool.CheckHealth(ctx, toolID, st.Config), "enabled": st.Enabled}, nil
}

// RunAdvancedTool executes an agent-dispatched run synchronously and returns the
// stored run (including the structured result). Policy refusals are data in the
// returned run, not transport errors.
func (s *Server) RunAdvancedTool(ctx context.Context, taskID int64, toolID, operation string, input json.RawMessage) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	tool, ok := advtool.Find(toolID)
	if !ok {
		return nil, errors.New(advtool.UnknownToolMessage(toolID))
	}
	op, ok := tool.FindOperation(operation)
	if !ok {
		return nil, errors.New("the tool has no operation " + operation)
	}
	if !op.AgentAllowed {
		return nil, errors.New("agents may not run " + toolID + " " + operation + ": the operation is not agent-dispatchable")
	}
	// Authorization-gated operations (exploit, implant, server start, credential
	// testing) are auto-authorized for agent dispatches only while autonomous
	// execution and advanced-tool execution are both enabled.
	authorized := s.autonomousAdvancedAuthorized()
	if op.RequiresAuthorization && !authorized {
		return nil, errors.New("agents may not run " + toolID + " " + operation + ": autonomous execution is disabled (DEVNOX_AUTONOMOUS_EXECUTION/DEVNOX_TOOL_EXECUTION); run it from the dashboard with explicit authorization")
	}
	in := advancedRunInput{Operation: operation, Input: input, Authorize: authorized}
	run, created, effective, err := s.admitAdvancedRun(ctx, t, tool.ID, in, "agent", "agent")
	if err != nil {
		return nil, err
	}
	if !created {
		return map[string]any{"run": run, "deduplicated": true}, nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.advJobs().register(run.ID, cancel)
	defer func() {
		cancel()
		s.advJobs().forget(run.ID)
	}()
	started, err := s.m.pg.StartToolRun(context.Background(), run.ID)
	if err != nil {
		return nil, err
	}
	if !started {
		return map[string]any{"run": run, "cancelled": true}, nil
	}
	res := s.performAdvancedRun(runCtx, t, run, effective, authorized, true, nil)
	stored, getErr := s.m.pg.GetToolRun(context.Background(), run.ID)
	if getErr != nil || stored == nil {
		return map[string]any{"run_id": run.ID, "status": res.Status, "summary": res.Summary,
			"observations": res.Observations, "note": res.Note, "error": res.Error}, nil
	}
	return map[string]any{"run": stored}, nil
}

// --- Starkiller static GUI ---

// starkillerTicketTTL / starkillerSessionTTL bound the one-time launch ticket
// and the static-file session. The GUI is served only under /starkiller/ and
// only with a session minted by an authenticated API call; no token ever appears
// in a URL.
const (
	starkillerTicketTTL  = 90 * time.Second
	starkillerSessionTTL = 2 * time.Hour
	starkillerCookieName = "artex_sk"
)

func (s *Server) starkillerLaunch(w http.ResponseWriter, r *http.Request) {
	st := s.advState(r.Context(), "starkiller")
	if !st.Enabled {
		writeErr(w, 409, "Starkiller is disabled in the advanced-tool settings")
		return
	}
	tool, _ := advtool.Find("starkiller")
	resolved := advtool.Resolve(tool, st.Config)
	dist := resolved.Assets["dist"]
	if fi, err := os.Stat(dist); err != nil || !fi.IsDir() {
		writeErr(w, 409, "the Starkiller build is missing (dist_dir is not a directory)")
		return
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		writeErr(w, 500, "could not mint a launch ticket")
		return
	}
	ticket := hex.EncodeToString(buf)
	s.advStaticMu.Lock()
	if s.advTickets == nil {
		s.advTickets = map[string]time.Time{}
	}
	s.advTickets[ticket] = time.Now().Add(starkillerTicketTTL)
	s.advStaticMu.Unlock()
	writeJSON(w, 200, map[string]any{"url": "/starkiller/?ticket=" + ticket, "expires_in_seconds": int(starkillerTicketTTL / time.Second)})
}

func (s *Server) consumeStarkillerTicket(ticket string) bool {
	s.advStaticMu.Lock()
	defer s.advStaticMu.Unlock()
	exp, ok := s.advTickets[ticket]
	if !ok {
		return false
	}
	delete(s.advTickets, ticket)
	return time.Now().Before(exp)
}

func (s *Server) newStarkillerSession() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	id := hex.EncodeToString(buf)
	s.advStaticMu.Lock()
	if s.advSessions == nil {
		s.advSessions = map[string]time.Time{}
	}
	s.advSessions[id] = time.Now().Add(starkillerSessionTTL)
	s.advStaticMu.Unlock()
	return id
}

func (s *Server) starkillerSessionOK(id string) bool {
	if id == "" {
		return false
	}
	s.advStaticMu.Lock()
	defer s.advStaticMu.Unlock()
	exp, ok := s.advSessions[id]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.advSessions, id)
		return false
	}
	return true
}

func (s *Server) starkillerHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.advState(r.Context(), "starkiller")
		if !st.Enabled {
			http.Error(w, "Starkiller is disabled", http.StatusForbidden)
			return
		}
		tool, _ := advtool.Find("starkiller")
		dist := advtool.Resolve(tool, st.Config).Assets["dist"]
		if fi, err := os.Stat(dist); err != nil || !fi.IsDir() {
			http.Error(w, "the Starkiller build is missing", http.StatusNotFound)
			return
		}
		if r.URL.Path == "/starkiller" {
			http.Redirect(w, r, "/starkiller/", http.StatusFound)
			return
		}
		if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
			if !s.consumeStarkillerTicket(ticket) {
				http.Error(w, "launch ticket is invalid or expired; open Starkiller again from Advanced Tools", http.StatusForbidden)
				return
			}
			id := s.newStarkillerSession()
			if id == "" {
				http.Error(w, "could not start a session", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name: starkillerCookieName, Value: id, Path: "/starkiller/",
				HttpOnly: true, SameSite: http.SameSiteLaxMode,
				MaxAge: int(starkillerSessionTTL / time.Second),
			})
			http.Redirect(w, r, "/starkiller/", http.StatusFound)
			return
		}
		c, err := r.Cookie(starkillerCookieName)
		if err != nil || !s.starkillerSessionOK(c.Value) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("Starkiller needs an authenticated launch: open it from the Advanced Tools page in DEVNOX HUNTER.\n"))
			return
		}
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		http.StripPrefix("/starkiller/", http.FileServer(http.Dir(filepath.Clean(dist)))).ServeHTTP(w, r)
	})
}
