package advtool

import (
	"sort"
	"strings"
	"time"
)

// This file is the deterministic half of autonomous tool selection. It does not
// execute anything: it maps an observed target profile plus this task's execution
// history onto the existing registry and returns a ranked, de-duplicated,
// budget-bounded chain plan. The model chooses the target profile and reviews the
// plan; the policy blocks (authorization, privilege, target gate) stay in the
// server admission path and are only *reported* here.

// TargetProfile is what the agent observed about the target: technologies,
// services, surface kinds and endpoints. All fields are optional; an empty
// profile yields an explicit "no signal" plan instead of a guess.
type TargetProfile struct {
	Target       string   `json:"target,omitempty"`
	Kinds        []string `json:"kinds,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	Services     []string `json:"services,omitempty"`
	Endpoints    []string `json:"endpoints,omitempty"`
}

// RunRecord is one row of the task's persisted execution history (tool_runs),
// reduced to what influences the next selection.
type RunRecord struct {
	ID        int64  `json:"id,omitempty"`
	ToolID    string `json:"tool_id"`
	Operation string `json:"operation"`
	Target    string `json:"target,omitempty"`
	Status    string `json:"status"`
}

// Selection is one operation considered by the engine.
type Selection struct {
	ToolID                string   `json:"tool_id"`
	ToolName              string   `json:"tool_name"`
	Operation             string   `json:"operation"`
	Title                 string   `json:"title,omitempty"`
	Kind                  OpKind   `json:"kind,omitempty"`
	Phase                 string   `json:"phase,omitempty"`
	Score                 int      `json:"score"`
	Status                string   `json:"status"`
	Order                 int      `json:"order,omitempty"`
	Reasons               []string `json:"reasons,omitempty"`
	SkipReason            string   `json:"skip_reason,omitempty"`
	RequiresAuthorization bool     `json:"requires_authorization,omitempty"`
	RequiresPrivilege     bool     `json:"requires_privilege,omitempty"`
	PriorRuns             int      `json:"prior_runs,omitempty"`
}

// ChainPlan is the engine output. Selected is ordered (Order 1-based); Skipped
// carries one entry per considered operation/tool with the reason it was not
// chosen. StopReason/Guidance are set when the chain cannot usefully continue.
type ChainPlan struct {
	Profile    TargetProfile `json:"profile"`
	Selected   []Selection   `json:"selected"`
	Skipped    []Selection   `json:"skipped"`
	Depth      int           `json:"depth"`
	MaxDepth   int           `json:"max_depth"`
	Budget     int           `json:"budget"`
	Executed   int           `json:"executed"`
	StopReason string        `json:"stop_reason,omitempty"`
	Guidance   string        `json:"guidance,omitempty"`
	Next       string        `json:"next,omitempty"`
	Generated  time.Time     `json:"generated_at"`
}

// PlanOptions bounds one plan. Zero values fall back to the defaults.
type PlanOptions struct {
	Budget   int // maximum selected operations
	MaxDepth int // maximum executions in the chain
	// AllowAuthorized lets authorization-gated operations into the actionable
	// selection. The dispatch layer still decides whether to authorize each run
	// (agent and campaign runs do so only while autonomous execution is enabled).
	AllowAuthorized bool
}

const (
	defaultPlanBudget   = 5
	defaultPlanMaxDepth = 8
)

// Phase ordering: discover routes before scanning them, assess TLS once
// endpoints are known, analyse supplied artifacts after target-facing work.
const (
	phaseDiscovery  = "discovery"
	phaseScan       = "scan"
	phaseTLS        = "tls"
	phaseToken      = "token"
	phaseDependency = "dependencies"
	phaseBinary     = "binary"
	phaseNetwork    = "network"
)

var phaseRank = map[string]int{
	phaseDiscovery:  1,
	phaseScan:       2,
	phaseTLS:        3,
	phaseToken:      4,
	phaseDependency: 5,
	phaseBinary:     6,
	phaseNetwork:    7,
}

// Selection status values.
const (
	StatusSelected     = "selected"
	StatusSkipped      = "skipped"
	StatusBlocked      = "blocked"
	StatusOperatorOnly = "operator_only"
	StatusNotRelevant  = "not_relevant"
)

type profileSignals struct {
	kinds    map[string]bool
	techs    map[string]bool
	services map[string]bool
	https    bool
	// vulnEvidence is set when the profile or the run history records a
	// vulnerability/CVE signal, which is what makes exploit execution selectable.
	vulnEvidence bool
	// postExploit is set when a completed exploit run or shell/session evidence
	// exists, which is what makes C2 startup and implant generation selectable.
	postExploit bool
	// serverStarted is set once the managed Sliver server started in this task.
	serverStarted bool
}

func normaliseProfile(p TargetProfile) profileSignals {
	s := profileSignals{kinds: map[string]bool{}, techs: map[string]bool{}, services: map[string]bool{}}
	for _, v := range p.Kinds {
		if v = norm(v); v != "" {
			s.kinds[v] = true
			// "dependency_manifest", "dependency-manifest" and "dependencies"
			// collapse to one signal.
			if strings.Contains(v, "dependenc") {
				s.kinds["dependency"] = true
			}
		}
	}
	for _, v := range p.Technologies {
		if v = norm(v); v != "" {
			s.techs[v] = true
		}
	}
	for _, v := range p.Services {
		if v = norm(v); v != "" {
			s.services[v] = true
		}
	}
	for _, u := range p.Endpoints {
		lower := strings.ToLower(strings.TrimSpace(u))
		if strings.HasPrefix(lower, "https://") {
			s.https = true
			s.services["https"] = true
			s.kinds["web_app"] = true
		}
		if strings.HasPrefix(lower, "http://") {
			s.services["http"] = true
			s.kinds["web_app"] = true
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.Target)), "https://") {
		s.https = true
		s.services["https"] = true
		s.kinds["web_app"] = true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.Target)), "http://") {
		s.services["http"] = true
		s.kinds["web_app"] = true
	}
	// Embedded/router device surface: either declared directly or implied by the
	// observed technology, so routersploit can address it without a manual hint.
	if _, ok := anySignal(s.kinds, embeddedKinds...); ok {
		s.kinds["embedded"] = true
	}
	for t := range s.techs {
		for _, word := range embeddedTechWords {
			if strings.Contains(t, word) {
				s.kinds["embedded"] = true
			}
		}
	}
	return s
}

// embeddedKinds / embeddedTechWords identify router, IoT and firmware targets.
var (
	embeddedKinds     = []string{"embedded", "iot", "router", "network_device", "device", "firmware", "camera"}
	embeddedTechWords = []string{"router", "mikrotik", "ubiquiti", "netgear", "d-link", "dlink", "tplink",
		"tp-link", "iot", "firmware", "embedded", "camera", "nvr", "dvr"}
)

// vulnKinds and the CVE prefix test are the evidence that unlocks exploit
// execution: a recorded vulnerability signal, never a bare service banner.
var vulnKinds = []string{"vulnerability", "vulnerabilities", "vuln", "exploitable",
	"exploitability", "cve", "public_exploit", "rce"}

func vulnEvidence(sig profileSignals) bool {
	if _, ok := anySignal(sig.kinds, vulnKinds...); ok {
		return true
	}
	for _, set := range []map[string]bool{sig.kinds, sig.techs, sig.services} {
		for v := range set {
			if strings.Contains(v, "cve-") {
				return true
			}
		}
	}
	return false
}

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func anySignal(set map[string]bool, values ...string) (string, bool) {
	for _, v := range values {
		if set[norm(v)] {
			return v, true
		}
	}
	return "", false
}

// webTechs are technologies that indicate an HTTP application worth scanning.
var webTechs = []string{
	"wordpress", "wp", "drupal", "joomla", "magento", "shopify", "laravel", "django",
	"rails", "spring", "express", "nextjs", "next.js", "nuxt", "react", "vue", "angular",
	"svelte", "php", "java", "asp.net", "nodejs", "node.js", "nginx", "apache", "iis",
	"tomcat", "jetty", "graphql", "rest", "openapi", "swagger", "api", "jwt", "oauth",
}

// apiTechs specifically indicate an API surface.
var apiTechs = []string{"api", "rest", "graphql", "openapi", "swagger", "grpc", "soap"}

// jwtTechs indicate token-bearing APIs.
var jwtTechs = []string{"jwt", "oauth", "oidc", "bearer", "saml"}

// authServices are services hydra could test (authorization-gated, still reported).
var authServices = []string{"ssh", "ftp", "telnet", "smtp", "smb", "rdp", "mysql", "postgres", "ldap", "ldaps", "http-get", "https-get"}

type evalResult struct {
	matched bool
	score   int
	phase   string
	reasons []string
	// explain reports the reason even when the operation did not match, so the
	// operator sees why a relevant-looking operation was held back (for example
	// an implant that waits for the C2 server to start).
	explain bool
}

// evaluate is the rule table: which operation addresses which observed signal.
// It is deliberately explicit and readable - a new tool is added by adding one
// case, not by tuning a model prompt.
func evaluate(tool Tool, op Operation, sig profileSignals) evalResult {
	key := tool.ID + "/" + op.ID
	switch key {
	case "browser/run":
		if _, ok := anySignal(sig.kinds, "web_app", "web", "api"); ok {
			return evalResult{matched: true, score: 92, phase: phaseDiscovery, reasons: []string{"rendered web/API surface observed; browser discovery supplies page, interaction and control evidence"}}
		}
	case "osv_scanner/scan":
		if _, ok := anySignal(sig.kinds, "dependency", "source", "repository", "lockfile", "manifest"); ok {
			return evalResult{matched: true, score: 90, phase: phaseDependency, reasons: []string{"dependency manifest/source tree observed"}}
		}
	case "ghidra/analyze":
		if _, ok := anySignal(sig.kinds, "binary", "firmware", "executable", "artifact"); ok {
			return evalResult{matched: true, score: 90, phase: phaseBinary, reasons: []string{"binary/firmware artifact supplied for analysis"}}
		}
	case "kiterunner/brute":
		if _, ok := anySignal(sig.kinds, "api"); ok {
			return evalResult{matched: true, score: 82, phase: phaseDiscovery, reasons: []string{"API surface observed"}}
		}
		if t, ok := anySignal(sig.techs, apiTechs...); ok {
			return evalResult{matched: true, score: 78, phase: phaseDiscovery, reasons: []string{"API technology detected: " + t}}
		}
	case "nuclei_templates/scan":
		if _, ok := anySignal(sig.kinds, "web_app", "web", "api", "tls"); ok {
			return evalResult{matched: true, score: 80, phase: phaseScan, reasons: []string{"web/API surface in scope"}}
		}
		if len(sig.techs) > 0 {
			var hits []string
			for _, t := range webTechs {
				if sig.techs[t] {
					hits = append(hits, t)
				}
			}
			if len(hits) > 0 {
				return evalResult{matched: true, score: 78, phase: phaseScan, reasons: []string{"web technologies detected: " + strings.Join(uniq(hits), ", ")}}
			}
		}
	case "testssl/scan":
		if sig.https {
			return evalResult{matched: true, score: 74, phase: phaseTLS, reasons: []string{"HTTPS endpoint observed"}}
		}
		if _, ok := anySignal(sig.kinds, "tls", "web_app", "web", "api"); ok {
			return evalResult{matched: true, score: 64, phase: phaseTLS, reasons: []string{"TLS assessment applies to the observed web surface"}}
		}
		if _, ok := anySignal(sig.services, "https", "tls", "ssl"); ok {
			return evalResult{matched: true, score: 64, phase: phaseTLS, reasons: []string{"HTTPS/TLS service observed"}}
		}
	case "jwt_tool/decode":
		if t, ok := anySignal(sig.techs, jwtTechs...); ok {
			return evalResult{matched: true, score: 70, phase: phaseToken, reasons: []string{"token-based authentication detected: " + t}}
		}
		if sig.kinds["auth"] {
			return evalResult{matched: true, score: 62, phase: phaseToken, reasons: []string{"authentication surface observed"}}
		}
	case "masscan/scan":
		if _, ok := anySignal(sig.kinds, "network_service", "host", "ip", "network"); ok {
			return evalResult{matched: true, score: 62, phase: phaseNetwork, reasons: []string{"network host/service surface observed"}}
		}
		if len(sig.services) > 0 {
			return evalResult{matched: true, score: 58, phase: phaseNetwork, reasons: []string{"network services observed: " + strings.Join(uniq(serviceList(sig.services)), ", ")}}
		}
	case "hydra/attack", "hydra/custom_module":
		if _, ok := anySignal(sig.services, authServices...); ok {
			return evalResult{matched: true, score: 50, phase: phaseNetwork, reasons: []string{"credential-bearing service observed"}}
		}
		if sig.kinds["auth"] {
			return evalResult{matched: true, score: 48, phase: phaseNetwork, reasons: []string{"authentication surface observed"}}
		}
	case "routersploit/module_check":
		if _, ok := anySignal(sig.kinds, "network_service", "host", "ip", "network", "embedded", "iot"); ok {
			return evalResult{matched: true, score: 56, phase: phaseNetwork, reasons: []string{"network/embedded device surface observed; a device check applies"}}
		}
		if len(sig.services) > 0 {
			return evalResult{matched: true, score: 52, phase: phaseNetwork, reasons: []string{"network services observed on a device-like target"}}
		}
	case "metasploit/exploit":
		if sig.vulnEvidence {
			return evalResult{matched: true, score: 72, phase: phaseNetwork, reasons: []string{"recorded vulnerability evidence (CVE/exploitability signal); the dispatcher resolves the exploit module from the CVE automatically"}}
		}
	case "routersploit/exploit":
		if sig.vulnEvidence && sig.kinds["embedded"] {
			return evalResult{matched: true, score: 66, phase: phaseNetwork, reasons: []string{"embedded/network-device target with recorded vulnerability evidence; the dispatcher resolves the device module from the CVE automatically"}}
		}
		if sig.vulnEvidence {
			return evalResult{score: 0, reasons: []string{"vulnerability evidence exists but no embedded/router device surface was observed; RouterSploit applies to network devices"}}
		}
	case "sliver/server_start":
		if sig.postExploit && !sig.serverStarted {
			return evalResult{matched: true, score: 63, phase: phaseNetwork, reasons: []string{"post-exploitation evidence recorded; the managed C2 server must be running before an implant can be generated"}}
		}
	case "sliver/implant_generate":
		if sig.postExploit && sig.serverStarted {
			return evalResult{matched: true, score: 58, phase: phaseNetwork, reasons: []string{"post-exploitation evidence recorded and the managed C2 server is up; generate a callback implant"}}
		}
		if sig.postExploit {
			return evalResult{score: 0, explain: true,
				reasons: []string{"post-exploitation evidence recorded but the managed Sliver server has not started in this task; sliver/server_start is selected first"}}
		}
	}

	// Non-assessment operations are reported as skipped with a precise reason
	// instead of being silently dropped.
	switch key {
	case "nuclei_templates/list", "osv_scanner/list", "seclists/list", "seclists/wordlist":
		return evalResult{score: 0, reasons: []string{"support/status operation; it does not assess the target"}}
	case "jwt_tool/crack":
		return evalResult{score: 0, reasons: []string{"offline cracking needs a supplied token and wordlist; run it only after decoding a token"}}
	case "metasploit/version", "metasploit/search", "metasploit/module_info", "routersploit/version",
		"routersploit/search", "routersploit/module_info",
		"sliver/version", "sliver/config_status", "sliver/server_start", "sliver/session",
		"empire/version", "empire/api_status",
		"empire/health", "empire/listeners", "empire/modules", "empire/agent",
		"starkiller/status", "starkiller/empire_sync":
		return evalResult{score: 0, reasons: []string{"status/metadata operation; no target-facing assessment is exposed"}}
	}
	return evalResult{}
}

func serviceList(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func primaryOperation(tool Tool) (Operation, bool) {
	for _, op := range tool.Operations {
		if op.Kind == KindNetwork || op.Kind == KindLocal || op.Kind == KindToken {
			return op, true
		}
	}
	if len(tool.Operations) > 0 {
		return tool.Operations[0], true
	}
	return Operation{}, false
}

// BuildPlan is the pure decision function. Same profile + same history yields
// the same plan, which is what makes the chain auditable and testable.
func BuildPlan(profile TargetProfile, history []RunRecord, opts PlanOptions) ChainPlan {
	if opts.Budget <= 0 {
		opts.Budget = defaultPlanBudget
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = defaultPlanMaxDepth
	}
	sig := normaliseProfile(profile)
	plan := ChainPlan{
		Profile: profile, Budget: opts.Budget, MaxDepth: opts.MaxDepth,
		Executed: len(history), Depth: len(history), Generated: time.Now().UTC(),
		Selected: []Selection{}, Skipped: []Selection{},
	}

	// Index history by tool/operation so both planner and worker see one truth.
	type hist struct {
		completed, running, failed int
		lastTarget                 string
		ids                        []int64
	}
	idx := map[string]*hist{}
	for _, r := range history {
		k := r.ToolID + "/" + r.Operation
		h := idx[k]
		if h == nil {
			h = &hist{}
			idx[k] = h
		}
		if r.Target != "" {
			h.lastTarget = r.Target
		}
		if r.ID > 0 {
			h.ids = append(h.ids, r.ID)
		}
		switch r.Status {
		case "completed":
			h.completed++
		case "queued", "running":
			h.running++
		default: // failed, rejected, cancelled
			h.failed++
		}
	}

	if plan.Depth >= plan.MaxDepth {
		plan.StopReason = "maximum chain depth reached"
		plan.Guidance = "Review what has already been executed, correlate results into findings, and raise the depth limit only if the operator wants a longer autonomous chain."
		plan.Skipped = allSkipped(StatusSkipped, "maximum chain depth reached", opts)
		return plan
	}

	// Evidence that unlocks the exploit/implant half of the chain. It is derived
	// only from recorded history and observed signals, never guessed.
	sig.vulnEvidence = vulnEvidence(sig)
	sig.postExploit = sig.kinds["shell"] || sig.kinds["session"] || sig.kinds["implantable"]
	for _, key := range []string{"metasploit/exploit", "routersploit/exploit"} {
		if h := idx[key]; h != nil && h.completed > 0 {
			sig.postExploit = true
		}
	}
	if h := idx["sliver/server_start"]; h != nil && h.completed > 0 {
		sig.serverStarted = true
	}

	var candidates []Selection

	for _, tool := range Tools() {
		matched := false
		explained := false
		for _, op := range tool.Operations {
			ev := evaluate(tool, op, sig)
			if !ev.matched {
				if ev.explain && len(ev.reasons) > 0 {
					sel := Selection{
						ToolID: tool.ID, ToolName: tool.Name, Operation: op.ID, Title: op.Title,
						Kind: op.Kind, Status: StatusNotRelevant, SkipReason: ev.reasons[0],
						RequiresAuthorization: authorizationRequired(op, opts),
						RequiresPrivilege:     op.RequiresPrivilege,
					}
					plan.Skipped = append(plan.Skipped, sel)
					explained = true
				}
				continue
			}
			matched = true
			sel := Selection{
				ToolID: tool.ID, ToolName: tool.Name, Operation: op.ID, Title: op.Title,
				Kind: op.Kind, Phase: ev.phase, Score: ev.score, Reasons: ev.reasons,
				RequiresAuthorization: authorizationRequired(op, opts),
				RequiresPrivilege:     op.RequiresPrivilege,
			}
			if op.RequiresAuthorization && !sel.RequiresAuthorization {
				sel.Reasons = append(append([]string(nil), sel.Reasons...),
					"authorization-gated: dispatch auto-authorizes this run while autonomous execution is enabled")
			}
			h := idx[tool.ID+"/"+op.ID]
			if h != nil {
				sel.PriorRuns = h.completed + h.running + h.failed
			}
			switch {
			case sel.RequiresAuthorization:
				sel.Status = StatusOperatorOnly
				sel.SkipReason = "operator-only: requires explicit authorization and autonomous execution is disabled; run it from the dashboard or enable autonomous execution (DEVNOX_AUTONOMOUS_EXECUTION)"
				plan.Skipped = append(plan.Skipped, sel)
				continue
			case sel.RequiresPrivilege:
				sel.Status = StatusBlocked
				sel.SkipReason = "blocked: the executor deliberately runs unprivileged (CAP_NET_RAW unavailable); use the Bash tool for nmap -sT instead"
				plan.Skipped = append(plan.Skipped, sel)
				continue
			}
			if h != nil {
				switch {
				case h.running > 0:
					sel.Status = StatusSkipped
					sel.SkipReason = "already queued/running in this task; the result is not in yet"
					plan.Skipped = append(plan.Skipped, sel)
					continue
				case h.completed > 0:
					sel.Status = StatusSkipped
					sel.SkipReason = completedReason(h.lastTarget)
					plan.Skipped = append(plan.Skipped, sel)
					continue
				case h.failed >= 2:
					sel.Status = StatusSkipped
					sel.SkipReason = "failed twice in this task; operator review is required before another attempt"
					plan.Skipped = append(plan.Skipped, sel)
					continue
				case h.failed == 1:
					sel.Score -= 30
					sel.Reasons = append(sel.Reasons, "retry after one failed attempt; the failure reason should be reviewed first")
				}
			}
			sel.Status = StatusSelected
			candidates = append(candidates, sel)
		}
		// One compact "not relevant" entry per tool that matched nothing, so the
		// operator sees that the tool was considered and why it was passed over.
		if !matched && !explained {
			if op, ok := primaryOperation(tool); ok {
				sel := Selection{
					ToolID: tool.ID, ToolName: tool.Name, Operation: op.ID, Title: op.Title,
					Kind: op.Kind, Status: StatusNotRelevant,
					SkipReason: "no signal in the observed target profile matches this tool",
				}
				if op.RequiresPrivilege {
					sel.RequiresPrivilege = true
				}
				if authorizationRequired(op, opts) {
					sel.RequiresAuthorization = true
				}
				plan.Skipped = append(plan.Skipped, sel)
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if phaseRank[candidates[i].Phase] != phaseRank[candidates[j].Phase] {
			return phaseRank[candidates[i].Phase] < phaseRank[candidates[j].Phase]
		}
		return candidates[i].ToolID < candidates[j].ToolID
	})

	for _, sel := range candidates {
		if len(plan.Selected) >= opts.Budget {
			sel.Status = StatusSkipped
			sel.SkipReason = "selection budget reached (budget=" + itoa(opts.Budget) + ")"
			plan.Skipped = append(plan.Skipped, sel)
			continue
		}
		sel.Order = len(plan.Selected) + 1
		plan.Selected = append(plan.Selected, sel)
	}

	sort.SliceStable(plan.Skipped, func(i, j int) bool {
		if plan.Skipped[i].ToolID != plan.Skipped[j].ToolID {
			return plan.Skipped[i].ToolID < plan.Skipped[j].ToolID
		}
		return plan.Skipped[i].Operation < plan.Skipped[j].Operation
	})

	if len(plan.Selected) > 0 {
		first := plan.Selected[0]
		plan.Next = first.ToolID + "/" + first.Operation
		plan.Guidance = "Run the first selected operation, then call plan again with the new evidence (and any new technologies/services) so the next step is chosen from actual results."
		return plan
	}
	if plan.StopReason == "" {
		plan.StopReason = "no runnable advanced tool for the observed profile"
		plan.Guidance = noSelectionGuidance(plan.Skipped)
	}
	return plan
}

func allSkipped(status, reason string, opts PlanOptions) []Selection {
	var out []Selection
	for _, tool := range Tools() {
		op, ok := primaryOperation(tool)
		if !ok {
			continue
		}
		out = append(out, Selection{
			ToolID: tool.ID, ToolName: tool.Name, Operation: op.ID, Title: op.Title,
			Kind: op.Kind, Status: status, SkipReason: reason,
			RequiresAuthorization: authorizationRequired(op, opts),
			RequiresPrivilege:     op.RequiresPrivilege,
		})
	}
	return out
}

// authorizationRequired reports whether the dispatch layer must obtain
// authorization for this operation. Gated operations stay actionable when the
// runtime allows autonomous dispatch, because the dispatcher authorizes them.
func authorizationRequired(op Operation, opts PlanOptions) bool {
	if !op.AgentAllowed {
		return true
	}
	return op.RequiresAuthorization && !opts.AllowAuthorized
}

func completedReason(target string) string {
	if target != "" {
		return "already completed in this task (last target: " + target + "); reuse that result instead of re-running"
	}
	return "already completed in this task; reuse that result instead of re-running"
}

func noSelectionGuidance(skipped []Selection) string {
	privileged, operator := false, false
	for _, s := range skipped {
		if s.Status == StatusBlocked || s.RequiresPrivilege {
			privileged = true
		}
		if s.Status == StatusOperatorOnly || s.RequiresAuthorization {
			operator = true
		}
	}
	switch {
	case privileged && operator:
		return "The matching tools are authorization-gated or need privileges the executor lacks. Use the Bash tool for unprivileged checks (nmap -sT, curl, manual token inspection); credential testing needs either autonomous execution enabled or a dashboard run with explicit authorization."
	case privileged:
		return "The matching tool needs privileges the executor lacks. Use the Bash tool for unprivileged checks such as nmap -sT and curl."
	case operator:
		return "The matching tool is authorization-gated and autonomous execution is disabled. Summarise the evidence and either run it from the dashboard with explicit authorization or enable autonomous execution."
	default:
		return "Every relevant tool has already run or no signal matched. Correlate the existing results into findings (verify them first) or add new target evidence before planning another run."
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
