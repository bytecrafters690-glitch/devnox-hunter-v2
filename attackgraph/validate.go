// Milestone D: evidence-backed attack-path validation.
//
// Build produces candidate routes from recorded facts. This file answers the
// second question: which of those routes are actually supported by evidence, and
// how should an operator prioritise them? The rules are deterministic and every
// score factor is printed with its weight, so no opaque model score enters the
// record. A route is never upgraded to "validated" because several unverified
// findings exist on it: every weakness edge must be backed by a verified verdict.
package attackgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
)

// ValidationState is the closed set of attack-path states.
type ValidationState string

const (
	StateHypothesized       ValidationState = "hypothesized"
	StatePartiallyValidated ValidationState = "partially_validated"
	StateValidated          ValidationState = "validated"
	StateRejected           ValidationState = "rejected"
	StateBlocked            ValidationState = "blocked"
	StateUnknown            ValidationState = "unknown"
)

// ValidState reports whether s is stored by the persistence layer. "inferred"
// is a typed-graph state (Milestone D.1) used for derived topology that has no
// direct observation row.
func ValidState(s ValidationState) bool {
	switch s {
	case StateHypothesized, StatePartiallyValidated, StateValidated,
		StateRejected, StateBlocked, StateUnknown, StateInferred:
		return true
	}
	return false
}

// EvidenceState is what the verification record says about one finding.
//
// Verified means a completed verification or retest reproduced the weakness.
// Rejected means a completed verdict found it absent; Fixed means the latest
// retest reports it fixed. Blocked means the check could not run because a
// platform control or the operator refused it — that is not evidence of absence.
type EvidenceState struct {
	Verified   bool
	Reproduced bool
	Rejected   bool
	Fixed      bool
	Blocked    bool
	Intrusive  bool
	POE        int
	Severity   string
	Confidence float64
	Reason     string
}

// EvidenceFor builds the evidence map from recorded findings. Verification and
// the latest completed retest are the only sources that can confirm a weakness.
// An unverified finding keeps Confidence below the confirmation band.
func EvidenceFor(findings []Finding) map[int64]EvidenceState {
	out := make(map[int64]EvidenceState, len(findings))
	for _, f := range findings {
		out[f.ID] = EvidenceOf(f)
	}
	return out
}

// EvidenceOf reduces one finding to its evidence state.
func EvidenceOf(f Finding) EvidenceState {
	ver := strings.ToLower(strings.TrimSpace(f.Verification))
	retest := strings.ToLower(strings.TrimSpace(f.Retest))
	st := EvidenceState{POE: f.POE, Severity: f.Severity, Confidence: 0.35}
	switch {
	case retest == "reproduced":
		st.Verified, st.Reproduced, st.Confidence = true, true, 1.0
	case ver == "verified":
		st.Verified, st.Confidence = true, 0.95
	case retest == "fixed" || ver == "false_positive":
		st.Rejected, st.Confidence = true, 0.15
	case ver == "blocked":
		st.Blocked, st.Confidence = true, 0.2
	case ver == "not_assessed":
		st.Confidence = 0.3
	}
	if f.HasEvidence && st.Confidence < 0.5 {
		// Recorded evidence raises an unverified finding above chance but never
		// above the confirmation band.
		st.Confidence = 0.5
	}
	st.Reason = evidenceReason(ver, retest)
	return st
}

func evidenceReason(verification, retest string) string {
	switch {
	case retest == "reproduced":
		return "the latest completed retest reproduced the finding"
	case retest == "fixed":
		return "the latest completed retest reports the finding fixed"
	case verification == "verified":
		return "a completed verification reproduced the finding"
	case verification == "false_positive":
		return "verification marked the finding a false positive"
	case verification == "blocked":
		return "the verification could not run because a control refused it; absence is not proven"
	case verification == "" || verification == "unverified":
		return "no verification verdict exists; the finding is a hypothesis"
	default:
		return "verification state is " + verification
	}
}

// ScoreFactor is one contribution to the explainable path score.
type ScoreFactor struct {
	Name         string  `json:"name"`
	Weight       float64 `json:"weight"`
	Value        float64 `json:"value"`
	Contribution float64 `json:"contribution"`
	Why          string  `json:"why"`
}

// Assessment is the validated view of one path.
type Assessment struct {
	Rank             int             `json:"rank"`
	Signature        string          `json:"signature"`
	Entry            string          `json:"entry"`
	Target           string          `json:"target"`
	EntryLabel       string          `json:"entry_label"`
	TargetLabel      string          `json:"target_label"`
	State            ValidationState `json:"state"`
	Confidence       float64         `json:"confidence"`
	Risk             float64         `json:"risk"`
	Breakdown        []ScoreFactor   `json:"score_breakdown"`
	Findings         []int64         `json:"findings,omitempty"`
	VerifiedFindings []int64         `json:"verified_findings,omitempty"`
	RejectedFindings []int64         `json:"rejected_findings,omitempty"`
	BlockedFindings  []int64         `json:"blocked_findings,omitempty"`
	Steps            []Step          `json:"steps"`
	Prerequisites    []string        `json:"prerequisites,omitempty"`
	MissingEvidence  []string        `json:"missing_evidence,omitempty"`
	Evidence         []string        `json:"evidence,omitempty"`
	Why              string          `json:"why"`
}

// Signature is a stable identifier of a route's topology. Path rank and scores
// are excluded so the same route keeps its identity as evidence evolves.
func Signature(p Path) string {
	var b strings.Builder
	b.WriteString(p.Entry)
	b.WriteString("->")
	b.WriteString(p.Target)
	for _, s := range p.Steps {
		b.WriteString("|")
		b.WriteString(s.Key)
		b.WriteString(":")
		b.WriteString(s.Via)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:12])
}

// Assess turns the graph's candidate paths into evidence-backed assessments.
// Paths are returned in rank order; the caller may persist them as-is.
func Assess(res *Result, evidence map[int64]EvidenceState) []Assessment {
	if res == nil {
		return nil
	}
	out := make([]Assessment, 0, len(res.Paths))
	for _, p := range res.Paths {
		out = append(out, assessPath(p, evidence))
	}
	return out
}

func assessPath(p Path, evidence map[int64]EvidenceState) Assessment {
	a := Assessment{
		Rank: p.Rank, Signature: Signature(p), Entry: p.Entry, Target: p.Target,
		EntryLabel: p.EntryLabel, TargetLabel: p.TargetLabel, Steps: p.Steps,
	}
	var confSum, intrusiveCount, severityMax float64
	for _, id := range p.Findings {
		st, ok := evidence[id]
		if !ok {
			a.MissingEvidence = append(a.MissingEvidence,
				fmt.Sprintf("no verification record for finding #%d", id))
			continue
		}
		switch {
		case st.Verified:
			a.VerifiedFindings = append(a.VerifiedFindings, id)
			a.Evidence = append(a.Evidence,
				fmt.Sprintf("finding #%d is verified: %s", id, st.Reason))
		case st.Rejected || st.Fixed:
			a.RejectedFindings = append(a.RejectedFindings, id)
			a.Evidence = append(a.Evidence,
				fmt.Sprintf("finding #%d is rejected: %s", id, st.Reason))
		case st.Blocked:
			a.BlockedFindings = append(a.BlockedFindings, id)
			a.MissingEvidence = append(a.MissingEvidence,
				fmt.Sprintf("finding #%d was blocked by a control: %s", id, st.Reason))
		default:
			a.MissingEvidence = append(a.MissingEvidence,
				fmt.Sprintf("finding #%d is unverified: %s", id, st.Reason))
		}
		confSum += st.Confidence
		if st.Intrusive {
			intrusiveCount++
		}
		if r := severityValue(st.Severity); r > severityMax {
			severityMax = r
		}
	}
	a.Findings = append([]int64(nil), p.Findings...)
	sort.Slice(a.Findings, func(i, j int) bool { return a.Findings[i] < a.Findings[j] })

	// State: rejected evidence dominates a route that has no remaining verified
	// weakness; a blocked edge prevents a positive verdict; otherwise the route
	// is only validated when every weakness edge is verified. A route with a
	// verified edge plus an unverified one is partial, never validated.
	switch {
	case len(a.Findings) == 0:
		a.State = StateUnknown
	case len(a.RejectedFindings) == len(a.Findings):
		a.State = StateRejected
	case len(a.BlockedFindings) > 0 && len(a.VerifiedFindings) == 0:
		a.State = StateBlocked
	case len(a.VerifiedFindings) > 0 && len(a.VerifiedFindings) == len(a.Findings):
		a.State = StateValidated
	case len(a.VerifiedFindings) > 0:
		a.State = StatePartiallyValidated
	default:
		a.State = StateHypothesized
	}

	// Confidence is the average evidence confidence of the weaknesses the route
	// relies on. A blocked or rejected edge drags it down rather than deleting it.
	if n := len(a.Findings); n > 0 {
		a.Confidence = round2(confSum / float64(n))
	}
	if a.State == StateValidated && a.Confidence < 0.95 {
		// Validated requires every edge verified; the average cannot fall below
		// the verified band without a contradictory record.
		a.Confidence = 0.95
	}

	a.Risk, a.Breakdown = riskScore(p, a, confSum, intrusiveCount, severityMax)
	a.Prerequisites = prerequisitesFor(p)
	a.Why = assessmentWhy(a)
	return a
}

// riskScore computes the explainable 0..10 priority. Weights sum to 1.
func riskScore(p Path, a Assessment, confSum, intrusiveCount, severityMax float64) (float64, []ScoreFactor) {
	findings := float64(len(a.Findings))
	evidence := 0.0
	if findings > 0 {
		evidence = confSum / findings
	}
	criticality := math.Min(p.Impact/10.0, 1.0)
	exposure := 1.0 // entry points are, by construction, reachable from outside
	exploitability := severityMax
	if len(a.VerifiedFindings) > 0 && exploitability < 0.8 {
		exploitability = 0.8
	}
	prerequisites := 1.0
	if p.Hops > 0 {
		prerequisites = math.Max(0.2, 1.0-float64(p.Hops)/12.0)
	}
	validationCost := math.Max(0.1, 1.0-math.Min(p.Cost/4.0, 0.9))
	operationalRisk := 1.0
	if findings > 0 {
		operationalRisk = math.Max(0.1, 1.0-intrusiveCount/findings)
	}
	factors := []ScoreFactor{
		{"evidence_confidence", 0.30, round3(evidence), 0,
			"average recorded confidence of the weaknesses on the route"},
		{"asset_criticality", 0.20, round3(criticality), 0,
			fmt.Sprintf("target impact %.2f out of 10", p.Impact)},
		{"exposure", 0.15, exposure, 0, "the route starts at an exposed entry asset"},
		{"exploitability", 0.15, round3(exploitability), 0,
			"highest severity on the route" + verifiedSuffix(a)},
		{"fewer_prerequisites", 0.10, round3(prerequisites), 0,
			fmt.Sprintf("%d hop(s) from entry to target", p.Hops)},
		{"low_validation_cost", 0.05, round3(validationCost), 0,
			fmt.Sprintf("graph cost %.2f", p.Cost)},
		{"lower_operational_risk", 0.05, round3(operationalRisk), 0,
			intrusiveReason(intrusiveCount, findings)},
	}
	total := 0.0
	for i := range factors {
		factors[i].Contribution = round3(factors[i].Weight * factors[i].Value)
		total += factors[i].Contribution
	}
	return round2(total * 10), factors
}

func verifiedSuffix(a Assessment) string {
	if len(a.VerifiedFindings) > 0 {
		return " (verified)"
	}
	return " (unverified)"
}

func intrusiveReason(intrusive, findings float64) string {
	if findings == 0 {
		return "no weakness edge"
	}
	if intrusive == 0 {
		return "every weakness check is non-intrusive"
	}
	return fmt.Sprintf("%.0f of %.0f weakness checks are intrusive", intrusive, findings)
}

func prerequisitesFor(p Path) []string {
	var out []string
	for i, s := range p.Steps {
		switch {
		case s.Via == "entry":
			out = append(out, "reach the exposed entry "+labelOf(s.Label, s.Key))
		case s.Via == "compromised_by":
			out = append(out, "the finding on "+labelOf(s.Label, s.Key)+" must be reproducible")
		case s.Via == "stores_credential":
			out = append(out, "credential material on "+labelOf(s.Label, s.Key)+" must be usable")
		case strings.Contains(s.Via, "resolves"):
			out = append(out, "the host must resolve as recorded")
		case i > 0:
			out = append(out, "traverse "+labelOf(s.Label, s.Key)+" ("+s.Via+")")
		}
	}
	return out
}

func labelOf(label, key string) string {
	if strings.TrimSpace(label) != "" {
		return label
	}
	return key
}

func severityValue(s string) float64 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 1.0
	case "high":
		return 0.8
	case "medium", "moderate":
		return 0.5
	case "low":
		return 0.25
	case "info", "informational":
		return 0.05
	}
	return 0.4 // unknown severity is not zero: an unclassified weakness still matters
}

func assessmentWhy(a Assessment) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("path #%d %s -> %s is %s", a.Rank, a.EntryLabel, a.TargetLabel, a.State))
	if len(a.Findings) > 0 {
		b.WriteString(fmt.Sprintf("; %d of %d weakness edge(s) verified", len(a.VerifiedFindings), len(a.Findings)))
	}
	if len(a.RejectedFindings) > 0 {
		b.WriteString(fmt.Sprintf("; %d rejected edge(s) contradict the route", len(a.RejectedFindings)))
	}
	if len(a.MissingEvidence) > 0 {
		b.WriteString("; missing evidence: " + strings.Join(firstN(a.MissingEvidence, 3), ", "))
	}
	b.WriteString(fmt.Sprintf("; risk %.2f/10", a.Risk))
	if a.State == StateHypothesized {
		b.WriteString("; a hypothesis is never a confirmed compromise")
	}
	return b.String()
}

func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

// Summary counts assessments by state for the dashboard.
type AssessmentSummary struct {
	Total              int `json:"total"`
	Validated          int `json:"validated"`
	PartiallyValidated int `json:"partially_validated"`
	Hypothesized       int `json:"hypothesized"`
	Rejected           int `json:"rejected"`
	Blocked            int `json:"blocked"`
	Unknown            int `json:"unknown"`
}

// Summarize counts states without trusting any caller-supplied label.
func Summarize(list []Assessment) AssessmentSummary {
	var s AssessmentSummary
	s.Total = len(list)
	for _, a := range list {
		switch a.State {
		case StateValidated:
			s.Validated++
		case StatePartiallyValidated:
			s.PartiallyValidated++
		case StateHypothesized:
			s.Hypothesized++
		case StateRejected:
			s.Rejected++
		case StateBlocked:
			s.Blocked++
		default:
			s.Unknown++
		}
	}
	return s
}

// PathFact is the compact form other engines (strategy, remediation) consume.
type PathFact struct {
	ID         int64           `json:"id"`
	Signature  string          `json:"signature"`
	State      ValidationState `json:"state"`
	Risk       float64         `json:"risk"`
	Confidence float64         `json:"confidence"`
	Findings   []int64         `json:"findings,omitempty"`
	Missing    []string        `json:"missing_evidence,omitempty"`
	Target     string          `json:"target"`
}

// Facts reduces assessments to the fields planning needs.
func Facts(list []Assessment, idBySignature map[string]int64) []PathFact {
	out := make([]PathFact, 0, len(list))
	for _, a := range list {
		out = append(out, PathFact{
			ID: idBySignature[a.Signature], Signature: a.Signature, State: a.State,
			Risk: a.Risk, Confidence: a.Confidence, Findings: a.Findings,
			Missing: a.MissingEvidence, Target: a.TargetLabel,
		})
	}
	return out
}
