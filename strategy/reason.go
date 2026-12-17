package strategy

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/advtool"
)

// Reasoning is the structured result of reading the intelligence profile. It is
// deterministic: the same profile and plan produce the same reasoning. The
// optional LLM enrichment only adds narrative/rationale on top (see enrich.go).

// Recommendation is the next operation and why it was chosen.
type Recommendation struct {
	ToolID    string `json:"tool_id"`
	Operation string `json:"operation"`
	Phase     string `json:"phase,omitempty"`
	Priority  int    `json:"priority,omitempty"`
	Reason    string `json:"reason"`
}

// Skip is a considered operation that was not chosen, with the reason.
type Skip struct {
	ToolID    string `json:"tool_id"`
	Operation string `json:"operation"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

// Reasoning answers the questions the strategy engine must be able to explain.
type Reasoning struct {
	SystemSummary   string          `json:"system_summary"`
	Narrative       string          `json:"narrative,omitempty"`
	Exposed         []string        `json:"exposed"`
	Priorities      []Priority      `json:"priorities"`
	Untested        []Unknown       `json:"untested"`
	Techniques      []string        `json:"techniques"`
	MissingEvidence []string        `json:"missing_evidence"`
	Next            *Recommendation `json:"next,omitempty"`
	Skips           []Skip          `json:"skips"`
	ChangeTriggers  []string        `json:"change_triggers"`
	Deterministic   bool            `json:"deterministic"`
}

var techniqueByPhase = map[string]string{
	"discovery":    "content and route discovery",
	"scan":         "template-based vulnerability scanning",
	"tls":          "TLS and certificate configuration review",
	"token":        "token and JWT analysis",
	"dependencies": "dependency vulnerability analysis",
	"binary":       "binary reverse-engineering review",
	"network":      "network exposure confirmation",
}

// Reason builds the structured reasoning from the observed profile and the
// registry-backed plan. It never states a vulnerability or an attack path.
func Reason(in Input, intel Intelligence, plan advtool.ChainPlan) Reasoning {
	r := Reasoning{Deterministic: true}
	r.Priorities = Prioritize(in, intel)
	r.Untested = intel.Unknown

	var summary []string
	if values := propertyValues(intel.Kinds); len(values) > 0 {
		summary = append(summary, "Observed target type: "+strings.Join(capStrings(values, 4), ", "))
	}
	if values := propertyValues(intel.Technologies); len(values) > 0 {
		summary = append(summary, "Technologies: "+strings.Join(capStrings(values, 8), ", "))
	}
	if values := propertyValues(intel.Services); len(values) > 0 {
		summary = append(summary, "Services: "+strings.Join(capStrings(values, 6), ", "))
	}
	if len(intel.Endpoints) > 0 {
		summary = append(summary, fmt.Sprintf("%d endpoint(s) recorded", len(intel.Endpoints)))
	}
	if values := propertyValues(intel.Auth); len(values) > 0 {
		summary = append(summary, "Authentication: "+strings.Join(capStrings(values, 4), ", "))
	} else if len(intel.Endpoints) > 0 {
		summary = append(summary, "Authentication: not observed")
	}
	if len(summary) == 0 {
		r.SystemSummary = "Insufficient intelligence: no assets, signals or endpoints have been recorded yet."
	} else {
		r.SystemSummary = strings.Join(summary, "; ") + "."
	}

	for _, p := range intel.Endpoints {
		r.Exposed = append(r.Exposed, p.Value)
	}
	if len(r.Exposed) == 0 {
		for _, p := range intel.Hosts {
			r.Exposed = append(r.Exposed, p.Value)
		}
	}
	r.Exposed = capStrings(cleanStrings(r.Exposed), 20)

	var techniques []string
	for _, sel := range plan.Selected {
		if t, ok := techniqueByPhase[sel.Phase]; ok {
			techniques = append(techniques, t)
		}
	}
	areas := strings.ToLower(strings.Join(unknownAreasText(intel.Unknown), " "))
	if strings.Contains(areas, "authentication") {
		techniques = append(techniques, "authentication boundary testing")
	}
	if strings.Contains(areas, "api surface") {
		techniques = append(techniques, "API schema and route enumeration")
	}
	if strings.Contains(areas, "finding verification") {
		techniques = append(techniques, "evidence verification and retest")
	}
	r.Techniques = cleanStrings(techniques)

	var missing []string
	for _, u := range intel.Unknown {
		if strings.Contains(strings.ToLower(u.Area), "verification") ||
			strings.Contains(strings.ToLower(u.Area), "evidence") ||
			strings.Contains(strings.ToLower(u.Area), "tls") ||
			strings.Contains(strings.ToLower(u.Area), "version") {
			missing = append(missing, u.Area+": "+u.Why)
		}
	}
	for _, f := range intel.Findings {
		if !f.Confirmed && !f.Contradicted {
			missing = append(missing, fmt.Sprintf("finding %d (%s): no verification verdict", f.ID, firstNonEmpty(f.Name, f.VulnClass)))
		}
		if f.Confirmed && !f.HasEvidence {
			missing = append(missing, fmt.Sprintf("finding %d: marked verified without stored evidence", f.ID))
		}
	}
	r.MissingEvidence = capStrings(cleanStrings(missing), 12)

	if len(plan.Selected) > 0 {
		sel := plan.Selected[0]
		reason := strings.Join(sel.Reasons, "; ")
		if reason == "" {
			reason = "highest-scoring operation applicable to the observed surface"
		}
		r.Next = &Recommendation{ToolID: sel.ToolID, Operation: sel.Operation, Phase: sel.Phase,
			Priority: sel.Score, Reason: reason}
	}

	for _, sk := range plan.Skipped {
		r.Skips = append(r.Skips, Skip{ToolID: sk.ToolID, Operation: sk.Operation, Status: sk.Status, Reason: sk.SkipReason})
	}

	for _, f := range intel.Findings {
		if !f.Confirmed && !f.Contradicted {
			r.ChangeTriggers = append(r.ChangeTriggers,
				fmt.Sprintf("A verification verdict for finding %d changes its confidence and priority.", f.ID))
		}
	}
	for _, u := range capUnknowns(intel.Unknown, 3) {
		r.ChangeTriggers = append(r.ChangeTriggers, "New evidence about "+strings.ToLower(u.Area)+" triggers reassessment.")
	}
	r.ChangeTriggers = append(r.ChangeTriggers,
		"A completed run that adds endpoints, technologies or services produces a new strategy version.",
		"Budget or depth exhaustion, or a satisfied objective set, stops autonomous selection.",
		"An operator pause, cancel or rejection is recorded and honoured before the next selection.")
	r.ChangeTriggers = cleanStrings(r.ChangeTriggers)
	return r
}

func propertyValues(props []Property) []string {
	out := make([]string, 0, len(props))
	for _, p := range props {
		if p.Verification == ConfirmContradicted {
			continue
		}
		out = append(out, p.Value)
	}
	return out
}

func unknownAreasText(unknown []Unknown) []string {
	out := make([]string, 0, len(unknown))
	for _, u := range unknown {
		out = append(out, u.Area, u.Why, u.SuggestedAction)
	}
	return out
}

func capStrings(in []string, n int) []string {
	if n <= 0 || len(in) <= n {
		return in
	}
	return in[:n]
}

func capUnknowns(in []Unknown, n int) []Unknown {
	if n <= 0 || len(in) <= n {
		return in
	}
	return in[:n]
}
