package strategy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

// Strategy status values (the state machine).
const (
	StatusActive    = "active"
	StatusPaused    = "paused"
	StatusCancelled = "cancelled"
	StatusCompleted = "completed"
)

// Objective kinds.
const (
	ObjectiveInvestigate = "investigate"
	ObjectiveAssess      = "assess"
	ObjectiveVerify      = "verify"
)

// Objective is one assessment goal with its evidence and stop conditions.
type Objective struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Kind             string   `json:"kind"`
	Area             string   `json:"area"`
	Rationale        string   `json:"rationale"`
	Priority         int      `json:"priority"`
	ToolOps          []string `json:"tool_ops,omitempty"`
	ExpectedEvidence []string `json:"expected_evidence"`
	SuccessCriteria  []string `json:"success_criteria"`
	StopConditions   []string `json:"stop_conditions"`
	Status           string   `json:"status"` // planned|in_progress|completed|blocked
	Source           string   `json:"source"` // deterministic|llm|context
	// Milestone D.1: an evidence-driven objective explains itself. Evidence is
	// what the record shows now, Missing is what is still unknown, and the
	// remaining fields state the operational boundary the objective must respect.
	Evidence        []string `json:"evidence,omitempty"`
	MissingEvidence []string `json:"missing_evidence,omitempty"`
	Prerequisites   []string `json:"prerequisites,omitempty"`
	Risk            string   `json:"risk,omitempty"`
	Authorization   string   `json:"authorization,omitempty"`
	ExpectedResult  string   `json:"expected_result,omitempty"`
	Alternatives    []string `json:"alternatives,omitempty"`
}

// Constraints bound autonomous execution.
type Constraints struct {
	Budget           int `json:"budget"`
	MaxDepth         int `json:"max_depth"`
	MaxRetries       int `json:"max_retries"`
	TimeLimitMinutes int `json:"time_limit_minutes"`
}

// Strategy is one versioned assessment strategy.
type Strategy struct {
	ID                        string            `json:"id"`
	Version                   int               `json:"version"`
	TaskID                    int64             `json:"task_id"`
	Status                    string            `json:"status"`
	Target                    string            `json:"target,omitempty"`
	Summary                   string            `json:"summary"`
	Objectives                []Objective       `json:"objectives"`
	Reasoning                 Reasoning         `json:"reasoning"`
	Plan                      advtool.ChainPlan `json:"plan"`
	Constraints               Constraints       `json:"constraints"`
	AuthorizationRequirements []string          `json:"authorization_requirements"`
	Unresolved                []string          `json:"unresolved"`
	CreatedAt                 time.Time         `json:"created_at"`
	StatusChangedAt           time.Time         `json:"status_changed_at,omitempty"`
	Supersedes                int               `json:"supersedes,omitempty"`
	VersionReason             string            `json:"version_reason,omitempty"`
	IntelDigest               string            `json:"intel_digest"`
	// Milestone D.1: ContextDigest fingerprints the attack-path, verification,
	// remediation and detection evidence the version was generated from, and
	// Recommendations are the non-executing suggestions it cites.
	ContextDigest   string                  `json:"context_digest,omitempty"`
	Recommendations []ContextRecommendation `json:"recommendations,omitempty"`
	Enriched        bool                    `json:"enriched"`
}

// Options tunes one generation. Zero values fall back to plan/default values.
type Options struct {
	Budget           int
	MaxDepth         int
	MaxRetries       int
	TimeLimitMinutes int
	Operator         string
	Now              time.Time
}

func (o Options) withDefaults(plan advtool.ChainPlan) Options {
	if o.Budget <= 0 {
		if plan.Budget > 0 {
			o.Budget = plan.Budget
		} else {
			o.Budget = 5
		}
	}
	if o.MaxDepth <= 0 {
		if plan.MaxDepth > 0 {
			o.MaxDepth = plan.MaxDepth
		} else {
			o.MaxDepth = 8
		}
	}
	if o.MaxRetries < 0 {
		o.MaxRetries = 0
	}
	if o.MaxRetries == 0 {
		o.MaxRetries = 1
	}
	if o.TimeLimitMinutes <= 0 {
		o.TimeLimitMinutes = 60
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	} else {
		o.Now = o.Now.UTC()
	}
	return o
}

type phasePlan struct {
	area     string
	title    string
	priority int
	evidence []string
	success  []string
}

var objectiveByPhase = map[string]phasePlan{
	"discovery": {"Application and API surface", "Map the exposed application and API surface", 50,
		[]string{"discovered routes, parameters or endpoints"},
		[]string{"the discovered surface is recorded as assets or endpoints"}},
	"scan": {"Known-vulnerability exposure", "Scan the observed surface for known vulnerability classes", 48,
		[]string{"template matches with request/response evidence"},
		[]string{"the selected template classes have run against confirmed endpoints"}},
	"tls": {"Transport security", "Assess TLS configuration and certificate exposure", 40,
		[]string{"protocol, cipher and certificate findings"},
		[]string{"a TLS configuration result exists for the HTTPS endpoint"}},
	"token": {"Token handling", "Assess token and JWT handling", 36,
		[]string{"token structure and algorithm observations"},
		[]string{"observed tokens have been decoded and their properties recorded"}},
	"dependencies": {"Dependency risk", "Assess dependency manifests for vulnerable components", 38,
		[]string{"component versions and advisory matches"},
		[]string{"available manifests have been analysed for known vulnerabilities"}},
	"binary": {"Binary artefacts", "Analyse supplied binaries for security-relevant properties", 30,
		[]string{"binary metadata, imports and notable routines"},
		[]string{"available artefacts have been analysed or explicitly ruled out"}},
	"network": {"Network exposure", "Confirm network exposure and service inventory", 34,
		[]string{"open ports and service banners"},
		[]string{"the recorded service inventory is confirmed or corrected"}},
}

var defaultStopConditions = []string{
	"the objective's evidence is recorded",
	"the operation fails and its retry limit is reached",
	"the strategy budget or depth limit is reached",
	"the operator pauses, cancels or rejects the strategy",
}

// Generate builds a strategy from the profile, reasoning and plan. It is pure and
// deterministic; the same inputs produce the same objectives and identifiers.
func Generate(intel Intelligence, reasoning Reasoning, plan advtool.ChainPlan, opts Options) Strategy {
	opts = opts.withDefaults(plan)
	s := Strategy{
		Version:     1,
		TaskID:      intel.TaskID,
		Status:      StatusActive,
		Target:      intel.Target,
		Reasoning:   reasoning,
		Plan:        plan,
		CreatedAt:   opts.Now,
		IntelDigest: intel.Digest,
	}
	s.Constraints = Constraints{Budget: opts.Budget, MaxDepth: opts.MaxDepth,
		MaxRetries: opts.MaxRetries, TimeLimitMinutes: opts.TimeLimitMinutes}

	// One objective per phase that has a selected operation, carrying that
	// phase's operations in plan order.
	phaseOrder := make([]string, 0, len(plan.Selected))
	opsByPhase := map[string][]string{}
	for _, sel := range plan.Selected {
		if _, seen := opsByPhase[sel.Phase]; !seen {
			phaseOrder = append(phaseOrder, sel.Phase)
		}
		opsByPhase[sel.Phase] = append(opsByPhase[sel.Phase], sel.ToolID+"/"+sel.Operation)
	}
	for _, phase := range phaseOrder {
		pp, ok := objectiveByPhase[phase]
		if !ok {
			pp = phasePlan{area: phase, title: "Assess " + phase, priority: 25}
		}
		why := "Selected because the observed profile points at this area: " + phase + "."
		if phase == "discovery" && len(intel.Endpoints) > 0 {
			why = fmt.Sprintf("%d observed endpoint(s) still need route and parameter discovery.", len(intel.Endpoints))
		}
		s.Objectives = append(s.Objectives, Objective{
			ID:               "obj-" + slug(phase),
			Title:            pp.title,
			Kind:             ObjectiveAssess,
			Area:             pp.area,
			Rationale:        why,
			Priority:         pp.priority,
			ToolOps:          opsByPhase[phase],
			ExpectedEvidence: pp.evidence,
			SuccessCriteria:  pp.success,
			StopConditions:   append([]string(nil), defaultStopConditions...),
			Status:           "planned",
			Source:           "deterministic",
		})
	}

	// Every unanswered question becomes an investigation objective.
	for i, u := range intel.Unknown {
		if i >= 6 {
			break
		}
		kind := ObjectiveInvestigate
		priority := 25
		evidence := []string{"recorded observation that answers the question"}
		if strings.Contains(strings.ToLower(u.Area), "verification") {
			kind = ObjectiveVerify
			priority = 35
			evidence = []string{"verification verdict or retest result"}
		}
		s.Objectives = append(s.Objectives, Objective{
			ID:               "obj-unknown-" + slug(u.Area),
			Title:            "Investigate " + strings.ToLower(u.Area),
			Kind:             kind,
			Area:             u.Area,
			Rationale:        u.Why,
			Priority:         priority,
			ExpectedEvidence: evidence,
			SuccessCriteria:  []string{u.SuggestedAction},
			StopConditions:   []string{"the question is answered or explicitly deferred by the operator"},
			Status:           "planned",
			Source:           "deterministic",
		})
	}

	// Unverified findings get an explicit verification objective, not a claim.
	verified := 0
	for _, f := range intel.Findings {
		if f.Confirmed || f.Contradicted || verified >= 5 {
			continue
		}
		verified++
		p := ScoreFinding(f, nil)
		priority := 30 + p.Score/5
		if priority > 45 {
			priority = 45
		}
		s.Objectives = append(s.Objectives, Objective{
			ID:               fmt.Sprintf("obj-verify-%d", f.ID),
			Title:            fmt.Sprintf("Verify or reject finding %d: %s", f.ID, firstNonEmpty(f.Name, f.VulnClass)),
			Kind:             ObjectiveVerify,
			Area:             "Finding verification",
			Rationale:        fmt.Sprintf("Finding %d has no verification verdict; tool output alone is an observation, not a confirmed vulnerability.", f.ID),
			Priority:         priority,
			ExpectedEvidence: []string{"verification verdict (verified/blocked/false positive) with evidence"},
			SuccessCriteria:  []string{"verification_status is no longer unverified"},
			StopConditions:   []string{"a verdict is recorded or the finding is dismissed"},
			Status:           "planned",
			Source:           "deterministic",
		})
	}

	sort.SliceStable(s.Objectives, func(i, j int) bool {
		if s.Objectives[i].Priority != s.Objectives[j].Priority {
			return s.Objectives[i].Priority > s.Objectives[j].Priority
		}
		return s.Objectives[i].ID < s.Objectives[j].ID
	})

	for _, sk := range plan.Skipped {
		switch sk.Status {
		case advtool.StatusOperatorOnly:
			s.AuthorizationRequirements = append(s.AuthorizationRequirements,
				fmt.Sprintf("%s/%s is authorization-gated and autonomous execution is disabled; run it from the dashboard with explicit authorization or enable autonomous execution.", sk.ToolID, sk.Operation))
		case advtool.StatusBlocked:
			if sk.RequiresPrivilege {
				s.AuthorizationRequirements = append(s.AuthorizationRequirements,
					fmt.Sprintf("%s/%s requires elevated privileges; the platform reports the requirement and does not grant it.", sk.ToolID, sk.Operation))
			}
		}
	}
	s.AuthorizationRequirements = cleanStrings(s.AuthorizationRequirements)

	for _, u := range intel.Unknown {
		s.Unresolved = append(s.Unresolved, u.Area+": "+u.Why)
	}
	s.Unresolved = cleanStrings(s.Unresolved)

	s.Summary = fmt.Sprintf("%s %d objective(s), %d planned operation(s), %d unanswered question(s).",
		strings.TrimSpace(reasoning.SystemSummary), len(s.Objectives), len(plan.Selected), len(intel.Unknown))
	s.ID = fmt.Sprintf("%d-v%d", intel.TaskID, s.Version)
	return s
}

// Validation is the deterministic verdict on a strategy.
type Validation struct {
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Validate checks that a strategy only plans operations the agent is actually
// allowed to dispatch. An operator-only or unregistered operation is an error,
// never a warning: the strategy must not carry executable hydra/etc. entries.
func Validate(s Strategy) Validation {
	v := Validation{OK: true}
	fail := func(msg string) { v.OK = false; v.Errors = append(v.Errors, msg) }
	warn := func(msg string) { v.Warnings = append(v.Warnings, msg) }

	switch s.Status {
	case StatusActive, StatusPaused, StatusCancelled, StatusCompleted:
	default:
		fail("invalid strategy status " + strconvQuote(s.Status))
	}
	if s.Version <= 0 {
		fail("strategy version must be positive")
	}
	if s.TaskID <= 0 {
		fail("strategy needs a task id")
	}
	if s.Supersedes > 0 && s.Supersedes != s.Version-1 {
		fail(fmt.Sprintf("superseded version %d does not precede version %d", s.Supersedes, s.Version))
	}
	if len(s.Objectives) == 0 {
		fail("strategy has no objectives")
	}
	if s.Constraints.Budget < 1 || s.Constraints.Budget > 50 {
		fail("budget out of range (1-50)")
	}
	if s.Constraints.MaxDepth < 1 || s.Constraints.MaxDepth > 100 {
		fail("max depth out of range (1-100)")
	}
	if s.Constraints.MaxRetries < 0 || s.Constraints.MaxRetries > 5 {
		fail("max retries out of range (0-5)")
	}
	if s.Constraints.TimeLimitMinutes < 1 || s.Constraints.TimeLimitMinutes > 1440 {
		fail("time limit out of range (1-1440 minutes)")
	}
	for _, op := range plannedOps(s) {
		toolID, opID, ok := splitOp(op)
		if !ok {
			fail("malformed planned operation " + strconvQuote(op))
			continue
		}
		tool, found := advtool.Find(toolID)
		if !found {
			fail("planned operation references unregistered tool " + strconvQuote(toolID))
			continue
		}
		o, found := tool.FindOperation(opID)
		if !found {
			fail("tool " + toolID + " has no operation " + strconvQuote(opID))
			continue
		}
		if !o.AgentAllowed {
			fail("planned operation " + op + " is not dispatchable by an agent")
		}
	}
	for _, sel := range s.Plan.Selected {
		if sel.RequiresAuthorization || sel.Status == advtool.StatusOperatorOnly {
			fail("plan selection " + sel.ToolID + "/" + sel.Operation + " requires operator authorization")
		}
	}
	for _, o := range s.Objectives {
		if strings.TrimSpace(o.Rationale) == "" {
			warn("objective " + o.ID + " has no rationale")
		}
		if len(o.ExpectedEvidence) == 0 {
			warn("objective " + o.ID + " declares no expected evidence")
		}
	}
	return v
}

func plannedOps(s Strategy) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range s.Objectives {
		for _, op := range o.ToolOps {
			if !seen[op] {
				seen[op] = true
				out = append(out, op)
			}
		}
	}
	return out
}

func splitOp(op string) (string, string, bool) {
	parts := strings.SplitN(strings.TrimSpace(op), "/", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

// Reassess produces the next version when the recorded evidence changed. The
// intelligence digest covers observations; the Milestone D.1 context digest
// covers attack paths, verification outcomes, remediation states and detection
// coverage. It returns ok=false when neither changed (or the strategy is
// terminal), so callers never write a meaningless version.
func Reassess(prev *Strategy, intel Intelligence, reasoning Reasoning, plan advtool.ChainPlan, opts Options, dctx Context) (Strategy, string, bool) {
	if prev == nil {
		s := Generate(intel, reasoning, plan, opts)
		s, _ = ApplyContext(s, dctx)
		s.VersionReason = "Initial strategy generated from recorded target intelligence."
		s.ID = fmt.Sprintf("%d-v%d", intel.TaskID, s.Version)
		return s, s.VersionReason, true
	}
	if prev.Status == StatusCancelled || prev.Status == StatusCompleted {
		return *prev, "", false
	}
	opts = opts.withDefaults(plan)
	next := Generate(intel, reasoning, plan, opts)
	next, _ = ApplyContext(next, dctx)
	contextChanged := next.ContextDigest != prev.ContextDigest
	if next.IntelDigest == prev.IntelDigest && !contextChanged {
		return *prev, "", false
	}
	next.Version = prev.Version + 1
	next.Supersedes = prev.Version
	next.Status = prev.Status
	next.CreatedAt = opts.Now
	next.VersionReason = diffStrategy(prev, &next)
	if contextChanged {
		next.VersionReason = "Milestone D.1 evidence changed (attack paths, verification, remediation or detection coverage). " + next.VersionReason
	}
	next.ID = fmt.Sprintf("%d-v%d", intel.TaskID, next.Version)
	return next, next.VersionReason, true
}

// diffStrategy explains what evidence changed between two versions.
func diffStrategy(prev, next *Strategy) string {
	var parts []string
	prevOps, nextOps := opSet(prev.Plan.Selected), opSet(next.Plan.Selected)
	for _, op := range sortedKeys(nextOps) {
		if !prevOps[op] {
			parts = append(parts, "added operation "+op)
		}
	}
	for _, op := range sortedKeys(prevOps) {
		if !nextOps[op] {
			parts = append(parts, "dropped operation "+op)
		}
	}
	prevObj, nextObj := objSet(prev.Objectives), objSet(next.Objectives)
	for _, id := range sortedKeys(nextObj) {
		if !prevObj[id] {
			parts = append(parts, "added objective "+id)
		}
	}
	for _, id := range sortedKeys(prevObj) {
		if !nextObj[id] {
			parts = append(parts, "removed objective "+id)
		}
	}
	prevUnk, nextUnk := strings.Join(prev.Unresolved, "|"), strings.Join(next.Unresolved, "|")
	if prevUnk != nextUnk {
		parts = append(parts, "unresolved questions changed")
	}
	if len(parts) == 0 {
		parts = append(parts, "recorded evidence changed (intelligence or execution history)")
	}
	return strings.Join(parts, "; ") + "."
}

func opSet(sels []advtool.Selection) map[string]bool {
	out := map[string]bool{}
	for _, s := range sels {
		out[s.ToolID+"/"+s.Operation] = true
	}
	return out
}

func objSet(objs []Objective) map[string]bool {
	out := map[string]bool{}
	for _, o := range objs {
		out[o.ID] = true
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Transition applies a lifecycle action to a strategy copy.
func Transition(s Strategy, action string, now time.Time) (Strategy, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pause":
		if s.Status != StatusActive {
			return s, fmt.Errorf("only an active strategy can be paused (current: %s)", s.Status)
		}
		s.Status = StatusPaused
	case "resume":
		if s.Status != StatusPaused {
			return s, fmt.Errorf("only a paused strategy can be resumed (current: %s)", s.Status)
		}
		s.Status = StatusActive
	case "cancel":
		if s.Status != StatusActive && s.Status != StatusPaused {
			return s, fmt.Errorf("cannot cancel a strategy in state %s", s.Status)
		}
		s.Status = StatusCancelled
	case "complete":
		if s.Status != StatusActive && s.Status != StatusPaused {
			return s, fmt.Errorf("cannot complete a strategy in state %s", s.Status)
		}
		s.Status = StatusCompleted
	default:
		return s, fmt.Errorf("action must be pause|resume|cancel|complete")
	}
	s.StatusChangedAt = now
	return s, nil
}

// Approval is one operator checkpoint. It is informational: approving it records
// a decision, it never dispatches the operation.
type Approval struct {
	ToolID    string `json:"tool_id"`
	Operation string `json:"operation"`
	Reason    string `json:"reason"`
}

// Decision is the deterministic answer to "what may happen next".
type Decision struct {
	Action     string     `json:"action"` // run|await_approval|paused|stop
	ToolID     string     `json:"tool_id,omitempty"`
	Operation  string     `json:"operation,omitempty"`
	Reason     string     `json:"reason"`
	StopReason string     `json:"stop_reason,omitempty"`
	Budget     int        `json:"budget"`
	BudgetLeft int        `json:"budget_left"`
	Executions int        `json:"executions"`
	DepthLeft  int        `json:"depth_left"`
	Approvals  []Approval `json:"approvals,omitempty"`
}

// Decide enforces pause/cancel, time, depth, budget, retry, duplicate and
// approval rules. It recommends; it never executes.
func Decide(s Strategy, runs []RunInput, now time.Time) Decision {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	d := Decision{Action: "stop", Budget: s.Constraints.Budget, BudgetLeft: s.Constraints.Budget,
		DepthLeft: s.Constraints.MaxDepth}
	if s.Status == StatusPaused {
		d.Action = "paused"
		d.Reason = "The strategy is paused; no autonomous selection happens until an operator resumes it."
		return d
	}
	if s.Status == StatusCancelled {
		d.StopReason = "The strategy was cancelled."
		d.Reason = d.StopReason
		return d
	}
	if s.Status == StatusCompleted {
		d.StopReason = "The strategy is complete."
		d.Reason = d.StopReason
		return d
	}
	if s.Constraints.TimeLimitMinutes > 0 && !s.CreatedAt.IsZero() {
		if now.Sub(s.CreatedAt) > time.Duration(s.Constraints.TimeLimitMinutes)*time.Minute {
			d.StopReason = fmt.Sprintf("The %d-minute time limit for this strategy version was reached.", s.Constraints.TimeLimitMinutes)
			d.Reason = d.StopReason
			return d
		}
	}

	completed := map[string]bool{}
	running := map[string]bool{}
	failed := map[string]int{}
	cancelled := map[string]bool{}
	rejected := map[string]bool{}
	executions := 0
	for _, r := range runs {
		if !s.CreatedAt.IsZero() && !r.CreatedAt.IsZero() && r.CreatedAt.Before(s.CreatedAt) {
			continue
		}
		op := r.ToolID + "/" + r.Operation
		switch r.Status {
		case "completed":
			completed[op] = true
			executions++
		case "failed":
			failed[op]++
			executions++
		case "cancelled":
			cancelled[op] = true
			executions++
		case "rejected":
			rejected[op] = true
			executions++
		case "queued", "running":
			running[op] = true
		}
	}
	d.Executions = executions
	d.DepthLeft = s.Constraints.MaxDepth - executions
	executedSelected := 0
	for _, sel := range s.Plan.Selected {
		op := sel.ToolID + "/" + sel.Operation
		if completed[op] || failed[op] > 0 || cancelled[op] || rejected[op] {
			executedSelected++
		}
	}
	d.BudgetLeft = s.Constraints.Budget - executedSelected
	if d.BudgetLeft < 0 {
		d.BudgetLeft = 0
	}
	if d.DepthLeft <= 0 {
		d.StopReason = fmt.Sprintf("The depth limit (%d executions) for this strategy version was reached.", s.Constraints.MaxDepth)
		d.Reason = d.StopReason
		return d
	}

	var candidate *advtool.Selection
	for i := range s.Plan.Selected {
		sel := &s.Plan.Selected[i]
		op := sel.ToolID + "/" + sel.Operation
		switch {
		case completed[op]:
			continue // already produced its evidence
		case running[op]:
			continue // already in flight
		case rejected[op]:
			continue // admission/policy refused it; do not retry silently
		case cancelled[op]:
			continue // human stopped it; a rerun needs an explicit justification
		case failed[op] >= s.Constraints.MaxRetries+1:
			continue // retry limit reached
		}
		candidate = sel
		break
	}

	if candidate != nil {
		if d.BudgetLeft <= 0 {
			d.StopReason = fmt.Sprintf("The operation budget (%d) for this strategy version is exhausted.", s.Constraints.Budget)
			d.Reason = d.StopReason
			return d
		}
		op := candidate.ToolID + "/" + candidate.Operation
		reason := strings.Join(candidate.Reasons, "; ")
		if reason == "" {
			reason = "highest-scoring applicable operation for the observed profile"
		}
		if failed[op] > 0 {
			reason += fmt.Sprintf(" (retry %d of %d after failure)", failed[op], s.Constraints.MaxRetries)
		}
		d.Action = "run"
		d.ToolID = candidate.ToolID
		d.Operation = candidate.Operation
		d.Reason = reason
		return d
	}

	var approvals []Approval
	for _, sk := range s.Plan.Skipped {
		if sk.Status == advtool.StatusOperatorOnly {
			approvals = append(approvals, Approval{ToolID: sk.ToolID, Operation: sk.Operation,
				Reason: firstNonEmpty(sk.SkipReason, "operator authorization required")})
		}
	}
	if len(approvals) > 0 {
		d.Action = "await_approval"
		d.Approvals = approvals
		d.Reason = "No agent-allowed operation remains; the next relevant operation is operator-only and must be authorized and run by an operator."
		return d
	}
	if s.Plan.StopReason != "" {
		d.StopReason = s.Plan.StopReason
	} else {
		d.StopReason = "Every selected operation has run; no further operation is justified by the current evidence."
	}
	d.Reason = d.StopReason
	return d
}

func strconvQuote(s string) string { return "\"" + s + "\"" }
