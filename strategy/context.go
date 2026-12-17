// Milestone D: strategy context integration.
//
// The strategy package stays the only planner. Milestone D contributes a
// deterministic context — understanding, validated paths, verification outcomes,
// remediation states and detection coverage — that can (a) reorder the already
// selected operations and (b) explain why the chosen next action was chosen. It
// never adds an operation the Milestone A planner did not select, never changes
// the budget and never executes anything.
package strategy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/advtool"
)

// PathContext is the attack-path material planning may use.
type PathContext struct {
	Signature string   `json:"signature"`
	State     string   `json:"state"`
	Risk      float64  `json:"risk"`
	Findings  []int64  `json:"findings,omitempty"`
	Missing   []string `json:"missing_evidence,omitempty"`
	Target    string   `json:"target,omitempty"`
}

// VerificationContext is the latest explicit outcome for one finding.
type VerificationContext struct {
	FindingID int64  `json:"finding_id"`
	Outcome   string `json:"outcome"`
	Adapter   string `json:"adapter,omitempty"`
}

// RemediationContext is the lifecycle state of one finding.
type RemediationContext struct {
	FindingID int64  `json:"finding_id"`
	State     string `json:"state"`
}

// DetectionContext is the aggregate detection evidence.
type DetectionContext struct {
	Runs             int      `json:"runs"`
	Detected         int      `json:"detected"`
	NotDetected      int      `json:"not_detected"`
	TelemetryMissing int      `json:"telemetry_missing"`
	Unavailable      int      `json:"unavailable"`
	RepeatedFailures []string `json:"repeated_failures,omitempty"`
}

// Context is the Milestone D material handed to refinement/explanation.
type Context struct {
	Understanding *Understanding        `json:"understanding,omitempty"`
	Paths         []PathContext         `json:"paths,omitempty"`
	Verifications []VerificationContext `json:"verifications,omitempty"`
	Remediations  []RemediationContext  `json:"remediations,omitempty"`
	Detection     DetectionContext      `json:"detection,omitempty"`
}

// Empty reports whether the context carries no decision-relevant material.
func (c Context) Empty() bool {
	return c.Understanding == nil && len(c.Paths) == 0 && len(c.Verifications) == 0 &&
		len(c.Remediations) == 0 && c.Detection.Runs == 0
}

// Digest is a stable fingerprint of the decision-relevant context. It excludes
// timestamps so re-observation does not churn versions.
func ContextDigest(c Context) string {
	var b strings.Builder
	if c.Understanding != nil {
		b.WriteString("u:" + c.Understanding.Digest + ";")
	}
	for _, p := range c.Paths {
		fmt.Fprintf(&b, "p:%s|%s|%.2f;", p.Signature, p.State, p.Risk)
	}
	for _, v := range c.Verifications {
		fmt.Fprintf(&b, "v:%d|%s;", v.FindingID, v.Outcome)
	}
	for _, r := range c.Remediations {
		fmt.Fprintf(&b, "m:%d|%s;", r.FindingID, r.State)
	}
	fmt.Fprintf(&b, "d:%d|%d|%d|%d|%d;", c.Detection.Runs, c.Detection.Detected,
		c.Detection.NotDetected, c.Detection.TelemetryMissing, c.Detection.Unavailable)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}

// Recommendation kinds. A recommendation never names an operation: the single
// planner still decides every planned operation, and dispatch stays behind the
// target gate, approval and egress policies.
const (
	RecommendDiscovery    = "discovery"
	RecommendVerification = "verification"
	RecommendRetest       = "retest"
	RecommendDetection    = "detection"
)

// Recommendation is one bounded, non-executing suggestion derived from the
// Milestone D.1 evidence. It carries its own why/evidence/prerequisites/risk/
// authorization/expected-result/alternatives so the record explains itself.
type ContextRecommendation struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	Area           string   `json:"area"`
	Priority       int      `json:"priority"`
	Title          string   `json:"title"`
	Rationale      string   `json:"rationale"`
	Evidence       []string `json:"evidence,omitempty"`
	Missing        []string `json:"missing_evidence,omitempty"`
	Prerequisites  []string `json:"prerequisites,omitempty"`
	Risk           string   `json:"risk"`
	Authorization  string   `json:"authorization"`
	ExpectedResult string   `json:"expected_result"`
	Alternatives   []string `json:"alternatives,omitempty"`
}

var objectiveCountPattern = regexp.MustCompile(`\b\d+ objective\(s\)`)

// Recommend derives bounded recommendations from recorded evidence. It never
// invents reachability, credentials, privileges or exploitation: a path gap is a
// missing verification, a pending remediation is a retest suggestion, and a
// missing telemetry record is a gap rather than a control failure.
func Recommend(ctx Context) []ContextRecommendation {
	recs := append(pathRecommendations(ctx), remediationRecommendations(ctx)...)
	recs = append(recs, detectionRecommendations(ctx)...)
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Priority != recs[j].Priority {
			return recs[i].Priority > recs[j].Priority
		}
		return recs[i].ID < recs[j].ID
	})
	if len(recs) > 10 {
		recs = recs[:10]
	}
	return recs
}

func pathRecommendations(ctx Context) []ContextRecommendation {
	paths := append([]PathContext(nil), ctx.Paths...)
	sort.SliceStable(paths, func(i, j int) bool {
		if paths[i].Risk != paths[j].Risk {
			return paths[i].Risk > paths[j].Risk
		}
		return paths[i].Signature < paths[j].Signature
	})
	var out []ContextRecommendation
	n := 0
	for _, p := range paths {
		if n >= 4 {
			break
		}
		if p.State == "unknown" {
			n++
			key := firstNonEmpty(p.Signature, slug(firstNonEmpty(p.Target, "path")))
			out = append(out, ContextRecommendation{
				ID:       "rec-discovery-" + key,
				Kind:     RecommendDiscovery,
				Area:     "Attack-path discovery",
				Priority: 32,
				Title:    "Discover assessable weaknesses on " + firstNonEmpty(p.Target, "the recorded target"),
				Rationale: fmt.Sprintf("Route %s is recorded as unknown: reachability exists but no weakness edge does. Reachability alone is not exposure, so discovery must confirm whether an assessable weakness exists before the route is ranked.",
					p.Signature),
				Evidence:       []string{fmt.Sprintf("path %s state is unknown with risk %.2f/10", p.Signature, p.Risk)},
				Missing:        append([]string(nil), p.Missing...),
				Prerequisites:  []string{"discovery runs through the target gate and scope validation", "the discovered surface is recorded as assets or endpoints"},
				Risk:           "low: discovery is read-oriented and non-destructive",
				Authorization:  "no bypass: discovery still needs target-gate admission and respects egress policy",
				ExpectedResult: "the route either gains a weakness edge that can be tested or is explicitly rejected as reachability only",
				Alternatives:   []string{"leave the route marked unknown and exclude it from exposure claims"},
			})
			continue
		}
		if p.State != "hypothesized" && p.State != "partially_validated" {
			continue
		}
		if len(p.Missing) == 0 {
			continue
		}
		n++
		priority := 34 + int(math.Round(p.Risk*1.6))
		if priority > 48 {
			priority = 48
		}
		key := firstNonEmpty(p.Signature, slug(firstNonEmpty(p.Target, "path")))
		label := firstNonEmpty(p.Target, "the recorded target")
		rec := ContextRecommendation{
			ID:       "rec-path-" + key,
			Kind:     RecommendVerification,
			Area:     "Attack-path validation",
			Priority: priority,
			Title:    "Close attack-path evidence gaps on " + label,
			Rationale: fmt.Sprintf("The route %s is %s at risk %.2f/10 with %d piece(s) of missing evidence. A hypothesis or partially validated path is not a confirmed compromise until every weakness edge has a verification verdict.",
				p.Signature, p.State, p.Risk, len(p.Missing)),
			Evidence:       []string{fmt.Sprintf("path %s state is %s with risk %.2f/10", p.Signature, p.State, p.Risk)},
			Missing:        append([]string(nil), firstNStrings(p.Missing, 4)...),
			Prerequisites:  []string{"a supported safe adapter must cover each finding's vulnerability class", "every probe passes the target gate, scope validation and egress policy"},
			Risk:           "bounded: safe-profile probes are non-destructive; intrusive checks are never auto-dispatched",
			Authorization:  "no bypass: the operation still needs target-gate admission and operator approval where the adapter is intrusive",
			ExpectedResult: "each weakness edge gains a verification verdict; the path becomes validated, rejected or blocked with recorded evidence, never automatically confirmed",
			Alternatives:   []string{"refresh the graph after new independent evidence instead of re-probing unchanged edges"},
		}
		if len(p.Findings) > 0 {
			rec.Evidence = append(rec.Evidence, "path findings: "+idList(p.Findings))
		}
		out = append(out, rec)
	}
	return out
}

func remediationRecommendations(ctx Context) []ContextRecommendation {
	seen := map[int64]bool{}
	var ids []int64
	for _, r := range ctx.Remediations {
		switch strings.ToLower(strings.TrimSpace(r.State)) {
		case "applied", "verification_pending", "reopened":
		default:
			continue
		}
		if r.FindingID <= 0 || seen[r.FindingID] {
			continue
		}
		seen[r.FindingID] = true
		ids = append(ids, r.FindingID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) > 3 {
		ids = ids[:3]
	}
	var out []ContextRecommendation
	for _, id := range ids {
		state := ""
		for _, r := range ctx.Remediations {
			if r.FindingID == id {
				state = r.State
				break
			}
		}
		out = append(out, ContextRecommendation{
			ID:       fmt.Sprintf("rec-retest-%d", id),
			Kind:     RecommendRetest,
			Area:     "Remediation verification",
			Priority: 42,
			Title:    fmt.Sprintf("Independently retest the remediation of finding #%d", id),
			Rationale: fmt.Sprintf("Finding #%d's remediation state is %s. A fix is never assumed: only an independent successful retest that compares before and after evidence can establish it.",
				id, firstNonEmpty(state, "not fixed")),
			Evidence:       []string{fmt.Sprintf("finding #%d remediation state is %s", id, firstNonEmpty(state, "unknown"))},
			Prerequisites:  []string{"a stored before-verification run exists for the comparison", "the stored retest plan revalidates task, scope and authorization at execution time", "an independent adapter can produce the after observation"},
			Risk:           "bounded: the retest reuses the stored plan and the existing verification engine; no new traffic profile is introduced",
			Authorization:  "the retest runs only through the target gate, scope and approval policies; it never modifies the target",
			ExpectedResult: "a fixed verdict only after an independent retest reproduces the removal; a failed or inconclusive run leaves the finding unchanged",
			Alternatives:   []string{"record why an independent retest is not possible instead of asserting the fix"},
		})
	}
	return out
}

func detectionRecommendations(ctx Context) []ContextRecommendation {
	d := ctx.Detection
	var out []ContextRecommendation
	if d.NotDetected > 0 {
		out = append(out, ContextRecommendation{
			ID:       "rec-detection-coverage",
			Kind:     RecommendDetection,
			Area:     "Detection validation",
			Priority: 44,
			Title:    fmt.Sprintf("Validate %d undetected scenario(s) before treating them as control gaps", d.NotDetected),
			Rationale: fmt.Sprintf("%d of %d evaluated scenario(s) were observable but not detected. Confirm scenario attribution, query scope and thresholds before recording a coverage weakness.",
				d.NotDetected, d.Runs),
			Evidence:       []string{fmt.Sprintf("%d undetected and %d detected scenario run(s)", d.NotDetected, d.Detected)},
			Prerequisites:  []string{"an authenticated read-only connector with least-privilege search access", "the scenario's telemetry is live for the queried window"},
			Risk:           "low: bounded read-only queries against the SIEM; no target traffic",
			Authorization:  "the connector credential must already be stored and sealed; the query path never returns secrets",
			ExpectedResult: "each undetected scenario is confirmed as a coverage gap or corrected by query/hreshold evidence",
			Alternatives:   []string{"re-run the scenario at a later window before concluding the control cannot detect it"},
		})
	}
	if d.TelemetryMissing > 0 {
		out = append(out, ContextRecommendation{
			ID:             "rec-detection-telemetry",
			Kind:           RecommendDetection,
			Area:           "Detection validation",
			Priority:       41,
			Title:          fmt.Sprintf("Close %d missing-telemetry gap(s) for detection scenarios", d.TelemetryMissing),
			Rationale:      "Missing telemetry means the activity could not be observed, so the scenario is a coverage gap and not a detection failure. The gap must be resolved before any control claim is made.",
			Evidence:       []string{fmt.Sprintf("%d scenario run(s) reported telemetry missing out of %d", d.TelemetryMissing, d.Runs)},
			Prerequisites:  []string{"an authenticated read-only connector with least-privilege search access", "the scenario's telemetry source and time window are configured"},
			Risk:           "low: bounded read-only queries against the SIEM; no target traffic",
			Authorization:  "the connector credential must already be stored and sealed; queries never return secrets",
			ExpectedResult: "the scenario has an observable telemetry source, or the gap stays visible and excluded from the coverage rate",
			Alternatives:   []string{"keep the scenario marked telemetry-unavailable and exclude it from success rates"},
		})
	}
	if d.Unavailable > 0 {
		out = append(out, ContextRecommendation{
			ID:             "rec-detection-connector",
			Kind:           RecommendDetection,
			Area:           "Detection validation",
			Priority:       33,
			Title:          fmt.Sprintf("Restore %d unavailable detection integration(s)", d.Unavailable),
			Rationale:      "An unavailable integration produces no observation. Its runs stay excluded from the coverage rate instead of being counted as a failed detection.",
			Evidence:       append([]string{fmt.Sprintf("%d scenario run(s) reported the integration unavailable", d.Unavailable)}, d.RepeatedFailures...),
			Prerequisites:  []string{"connector health can be probed with least-privilege credentials"},
			Risk:           "low: health probes are read-only and bounded",
			Authorization:  "the probe uses the stored sealed credential and never returns it",
			ExpectedResult: "the integration is healthy and its scenarios return detected/not-detected/inconclusive again",
			Alternatives:   []string{"leave the integration unavailable and require another connector before claiming coverage"},
		})
	}
	if d.Runs == 0 && len(ctx.Paths) > 0 {
		out = append(out, ContextRecommendation{
			ID:             "rec-detection-baseline",
			Kind:           RecommendDetection,
			Area:           "Detection validation",
			Priority:       30,
			Title:          "Establish a detection-validation baseline",
			Rationale:      "Attack paths are recorded but no detection scenario has been evaluated. Coverage is unknown rather than zero: a missing test is not a control failure.",
			Evidence:       []string{fmt.Sprintf("%d recorded attack path(s) and %d detection run(s)", len(ctx.Paths), d.Runs)},
			Prerequisites:  []string{"an authenticated read-only connector with least-privilege search access", "at least one safe scenario whose activity is attributable and cleaned up"},
			Risk:           "low: bounded read-only queries against the SIEM; no target traffic",
			Authorization:  "the connector credential must already be stored and sealed; queries never return secrets",
			ExpectedResult: "each scenario receives a detected/not-detected/inconclusive result with normalized evidence and a query audit",
			Alternatives:   []string{"record telemetry-unavailable instead of claiming a detection failure"},
		})
	}
	return out
}

// ApplyContext attaches the context recommendations to a strategy as
// recommendation-only objectives. It is idempotent, never adds a planned
// operation, and never changes the plan, budget, constraints or authorization
// requirements. The strategy summary's objective count is kept accurate.
func ApplyContext(s Strategy, ctx Context) (Strategy, []string) {
	recs := Recommend(ctx)
	kept := make([]Objective, 0, len(s.Objectives)+len(recs))
	for _, o := range s.Objectives {
		if o.Source != "context" {
			kept = append(kept, o)
		}
	}
	for _, r := range recs {
		kept = append(kept, recommendationObjective(r))
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].Priority != kept[j].Priority {
			return kept[i].Priority > kept[j].Priority
		}
		return kept[i].ID < kept[j].ID
	})
	s.Objectives = kept
	s.Recommendations = recs
	s.ContextDigest = ContextDigest(ctx)
	s.Summary = objectiveCountPattern.ReplaceAllString(s.Summary, fmt.Sprintf("%d objective(s)", len(s.Objectives)))
	notes := make([]string, 0, len(recs))
	for _, r := range recs {
		notes = append(notes, r.ID+": "+r.Title)
	}
	return s, notes
}

func recommendationObjective(r ContextRecommendation) Objective {
	kind := ObjectiveInvestigate
	switch r.Kind {
	case RecommendVerification, RecommendRetest:
		kind = ObjectiveVerify
	case RecommendDetection:
		kind = ObjectiveAssess
	}
	return Objective{
		ID:               "obj-" + r.ID,
		Title:            r.Title,
		Kind:             kind,
		Area:             r.Area,
		Rationale:        r.Rationale,
		Priority:         r.Priority,
		ToolOps:          nil,
		ExpectedEvidence: []string{firstNonEmpty(r.ExpectedResult, "recorded evidence that answers the recommendation")},
		SuccessCriteria:  []string{"the recommendation's expected result is recorded or the gap is explicitly accepted"},
		StopConditions:   append([]string(nil), defaultStopConditions...),
		Status:           "planned",
		Source:           "context",
		Evidence:         append([]string(nil), r.Evidence...),
		MissingEvidence:  append([]string(nil), r.Missing...),
		Prerequisites:    append([]string(nil), r.Prerequisites...),
		Risk:             r.Risk,
		Authorization:    r.Authorization,
		ExpectedResult:   r.ExpectedResult,
		Alternatives:     append([]string(nil), r.Alternatives...),
	}
}

func firstNStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func idList(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("#%d", id))
	}
	return strings.Join(parts, ", ")
}

// OpArea maps one selected operation to a testing area. The mapping is coarse on
// purpose: refinement only needs to know which evidence area an operation feeds.
func OpArea(toolID, operation string) string {
	s := strings.ToLower(toolID + "/" + operation)
	switch {
	case containsAny(s, "subfinder", "amass", "assetfinder", "findomain", "dnsx", "httpx", "katana", "gau", "kiterunner", "gobuster", "ffuf", "dirsearch", "arjun", "wayback"):
		return "discovery"
	case containsAny(s, "testssl", "sslscan", "sslyze"):
		return "tls"
	case containsAny(s, "jwt", "token"):
		return "token"
	case containsAny(s, "dependency", "osv", "trivy", "grype", "syft"):
		return "dependencies"
	case containsAny(s, "masscan", "nmap", "naabu", "zmap"):
		return "network"
	case containsAny(s, "nuclei", "nikto", "wpscan"):
		return "scan"
	case containsAny(s, "sqlmap", "dalfox", "xsstrike", "commix", "ffuf"):
		return "web"
	case containsAny(s, "hydra", "medusa", "john", "hashcat"):
		return "credentials"
	}
	return "other"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// IntrusiveOp reports whether an operation can alter or time the target. The
// explanation uses it as the operational-risk statement.
func IntrusiveOp(toolID, operation string) bool {
	s := strings.ToLower(toolID + "/" + operation)
	return containsAny(s, "sqlmap", "commix", "hydra", "medusa", "john", "hashcat",
		"nuclei/", "dalfox", "xsstrike", "masscan", "nmap", "naabu")
}

// Refine reorders the already-selected operations using the Milestone D context.
// It never adds or removes a selection and never changes budget/constraints.
// The returned notes explain each reorder.
func Refine(s Strategy, ctx Context) (Strategy, []string) {
	if len(s.Plan.Selected) < 2 || ctx.Empty() {
		return s, nil
	}
	unverified := 0
	if ctx.Understanding != nil {
		for _, it := range ctx.Understanding.Items {
			if it.Kind == PropVulnerability && it.Class != IntelConfirmed && it.Class != IntelContradict {
				unverified++
			}
		}
	}
	missingByArea := map[string]float64{}
	validated := 0
	for _, p := range ctx.Paths {
		if p.State == "validated" {
			validated++
		}
		if p.State != "partially_validated" && p.State != "hypothesized" {
			continue
		}
		if len(p.Missing) == 0 {
			continue
		}
		area := "web"
		missingByArea[area] += p.Risk
		missingByArea["scan"] += p.Risk * 0.5
	}
	pendingRemediation := 0
	for _, r := range ctx.Remediations {
		switch r.State {
		case "applied", "verification_pending", "reopened":
			pendingRemediation++
		}
	}

	type item struct {
		sel   advtool.Selection
		score float64
		index int
		notes []string
	}
	items := make([]item, len(s.Plan.Selected))
	for i, sel := range s.Plan.Selected {
		it := item{sel: sel, index: i}
		area := OpArea(sel.ToolID, sel.Operation)
		switch area {
		case "web", "scan":
			if unverified > 0 {
				it.score += 2
				it.notes = append(it.notes, fmt.Sprintf("unverified weakness evidence makes %s validation the next useful step", area))
			}
			if w := missingByArea[area]; w > 0 {
				it.score += w / 10
				it.notes = append(it.notes, fmt.Sprintf("open attack paths are missing %s evidence (risk weight %.1f)", area, w))
			}
			if pendingRemediation > 0 && area == "web" {
				it.score += 1
				it.notes = append(it.notes, "remediation verification needs a fresh reproduction attempt")
			}
		case "discovery":
			if ctx.Understanding != nil && len(ctx.Understanding.Unknown) > 0 {
				it.score += 1.5
				it.notes = append(it.notes, "an explicit intelligence gap needs discovery")
			}
		case "tls", "token", "dependencies", "network":
			if ctx.Understanding != nil && unknownMentions(ctx.Understanding, area) {
				it.score += 2
				it.notes = append(it.notes, "this area is an explicit unknown in the intelligence profile")
			}
		}
		if validated > 0 && area == "scan" && len(s.Plan.Selected) > 2 {
			it.score -= 0.5
			it.notes = append(it.notes, "the highest-risk path is already validated; broadening the scan is lower priority")
		}
		items[i] = it
	}
	orig := make([]int, len(items))
	for i := range items {
		orig[i] = items[i].index
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		return items[i].index < items[j].index
	})
	same := true
	for i := range items {
		if items[i].index != orig[i] {
			same = false
			break
		}
	}
	notes := []string{}
	ns := s
	ns.Plan.Selected = make([]advtool.Selection, len(items))
	for i, it := range items {
		sel := it.sel
		if it.notes != nil {
			sel.Reasons = append(append([]string(nil), sel.Reasons...), it.notes...)
		}
		sel.Order = i + 1
		ns.Plan.Selected[i] = sel
	}
	if !same {
		for _, it := range items {
			notes = append(notes, fmt.Sprintf("%s/%s: %s", it.sel.ToolID, it.sel.Operation, strings.Join(it.notes, "; ")))
		}
		ns.VersionReason = strings.TrimSpace(ns.VersionReason +
			"\nMilestone D context reordered the selected operations: " + strings.Join(notes, " | "))
	}
	return ns, notes
}

func unknownMentions(u *Understanding, area string) bool {
	want := map[string][]string{
		"tls":          {"tls", "transport"},
		"token":        {"auth", "token", "jwt"},
		"dependencies": {"depend", "version", "component"},
		"network":      {"network", "service", "port"},
	}
	for _, un := range u.Unknown {
		low := strings.ToLower(un.Area + " " + un.Why)
		for _, w := range want[area] {
			if strings.Contains(low, w) {
				return true
			}
		}
	}
	return false
}

// Alternative is one option the planner considered but did not choose now.
type Alternative struct {
	ToolID    string `json:"tool_id"`
	Operation string `json:"operation"`
	Reason    string `json:"rejected_because"`
}

// Explanation is the stored "why" of one decision.
type Explanation struct {
	Action         string        `json:"action"`
	ToolID         string        `json:"tool_id,omitempty"`
	Operation      string        `json:"operation,omitempty"`
	Why            string        `json:"why"`
	Evidence       []string      `json:"evidence"`
	Alternatives   []Alternative `json:"alternatives,omitempty"`
	Prerequisites  []string      `json:"prerequisites,omitempty"`
	Risk           string        `json:"risk"`
	ExpectedResult string        `json:"expected_result"`
	ChangeTriggers []string      `json:"change_triggers"`
	ContextDigest  string        `json:"context_digest"`
	GeneratedAt    time.Time     `json:"generated_at"`
}

// ExplainDecision explains a decision from Decide without altering it.
func ExplainDecision(s Strategy, d Decision, ctx Context, now time.Time) Explanation {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ex := Explanation{Action: d.Action, ToolID: d.ToolID, Operation: d.Operation,
		Why: d.Reason, ContextDigest: ContextDigest(ctx), GeneratedAt: now.UTC()}
	if d.StopReason != "" {
		ex.Why = d.StopReason
	}
	var chosen *advtool.Selection
	for i := range s.Plan.Selected {
		sel := &s.Plan.Selected[i]
		if sel.ToolID == d.ToolID && sel.Operation == d.Operation {
			chosen = sel
			break
		}
	}
	if d.Action == "run" && chosen != nil {
		ex.Evidence = append([]string(nil), chosen.Reasons...)
		if len(ex.Evidence) == 0 {
			ex.Evidence = append(ex.Evidence, "the operation is the highest-scoring applicable action for the recorded profile")
		}
		ex.Prerequisites = []string{"the task target gate and scope must admit the operation",
			"the admission pipeline must accept the run"}
		if chosen.RequiresAuthorization {
			ex.Prerequisites = append(ex.Prerequisites, "operator authorization is required for this operation")
		}
		if chosen.RequiresPrivilege {
			ex.Prerequisites = append(ex.Prerequisites, "the tool needs elevated privileges")
		}
		ex.Risk = riskStatement(chosen.ToolID, chosen.Operation)
		ex.ExpectedResult = firstNonEmpty(chosen.Title, chosen.ToolID+"/"+chosen.Operation) +
			" produces the evidence this objective needs; a failed or rejected run triggers a re-decision, not a silent retry."
		for _, sel := range s.Plan.Selected {
			if sel.ToolID == chosen.ToolID && sel.Operation == chosen.Operation {
				continue
			}
			ex.Alternatives = append(ex.Alternatives, Alternative{ToolID: sel.ToolID, Operation: sel.Operation,
				Reason: "deferred: the chosen operation's evidence can justify or retire it"})
		}
		for _, sk := range s.Plan.Skipped {
			if len(ex.Alternatives) >= 10 {
				break
			}
			ex.Alternatives = append(ex.Alternatives, Alternative{ToolID: sk.ToolID, Operation: sk.Operation,
				Reason: firstNonEmpty(sk.SkipReason, "not selected by the planner")})
		}
	}
	ex.ChangeTriggers = changeTriggers(ctx)
	return ex
}

func riskStatement(toolID, operation string) string {
	if IntrusiveOp(toolID, operation) {
		return "medium-high: the operation can alter, time or accelerate requests against the target; it stays behind the target gate and authorization"
	}
	return "low: the operation is read-oriented and non-destructive"
}

func changeTriggers(ctx Context) []string {
	out := []string{"a new observation changes an intelligence item's evidence class",
		"an attack path becomes validated, rejected or blocked",
		"a verification outcome changes the confidence of a finding"}
	if ctx.Detection.TelemetryMissing > 0 {
		out = append(out, "missing telemetry is resolved by a connector")
	}
	if ctx.Detection.NotDetected > 0 {
		out = append(out, "a control repeatedly fails to detect the test activity")
	}
	for _, r := range ctx.Remediations {
		if r.State == "verification_pending" {
			out = append(out, "a remediation verification completes")
			break
		}
	}
	return out
}
