package strategy

import (
	"fmt"
	"sort"
	"strings"
)

// Priority is a transparent risk score. Every point is attributable to a named
// factor with a reason, and the explanation states explicitly whether the risk is
// confirmed exploitability or only theoretical.
type Priority struct {
	Key         string   `json:"key"`
	Kind        string   `json:"kind"` // finding | area
	Label       string   `json:"label"`
	Score       int      `json:"score"`
	Tier        string   `json:"tier"` // critical|high|medium|low
	Factors     []Factor `json:"factors"`
	Explanation string   `json:"explanation"`
	Confirmed   bool     `json:"confirmed"`
}

// Factor is one contribution to a score.
type Factor struct {
	Name   string `json:"name"`
	Effect int    `json:"effect"`
	Why    string `json:"why"`
}

const (
	TierCritical = "critical"
	TierHigh     = "high"
	TierMedium   = "medium"
	TierLow      = "low"
)

func severityBase(sev string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 55, "Critical severity"
	case "high":
		return 42, "High severity"
	case "medium":
		return 26, "Medium severity"
	case "low":
		return 12, "Low severity"
	default:
		return 15, "Unrated severity"
	}
}

func impactHint(f FindingFact) (int, string) {
	v := strings.ToLower(f.Name + " " + f.VulnClass)
	switch {
	case strings.Contains(v, "rce"), strings.Contains(v, "remote code"),
		strings.Contains(v, "deserial"), strings.Contains(v, "command injection"):
		return 6, "High-impact vulnerability class (remote code execution family)"
	case strings.Contains(v, "sql injection"), strings.Contains(v, "sqli"),
		strings.Contains(v, "xxe"), strings.Contains(v, "ssrf"):
		return 5, "High-impact vulnerability class (data or network boundary)"
	case strings.Contains(v, "auth bypass"), strings.Contains(v, "idor"),
		strings.Contains(v, "privilege"), strings.Contains(v, "access control"):
		return 5, "High-impact vulnerability class (authorization boundary)"
	}
	return 0, ""
}

func tierFor(score int) string {
	switch {
	case score >= 60:
		return TierCritical
	case score >= 42:
		return TierHigh
	case score >= 25:
		return TierMedium
	default:
		return TierLow
	}
}

// ScoreFinding explains a finding's priority from its recorded state only.
func ScoreFinding(f FindingFact, publicAssets map[int64]bool) Priority {
	p := Priority{Key: fmt.Sprintf("finding:%d", f.ID), Kind: "finding", Label: firstNonEmpty(f.Name, f.VulnClass, fmt.Sprintf("finding %d", f.ID))}
	base, why := severityBase(f.Severity)
	p.Factors = append(p.Factors, Factor{Name: "severity", Effect: base, Why: why})
	add := func(name string, effect int, why string) {
		if effect == 0 {
			return
		}
		p.Factors = append(p.Factors, Factor{Name: name, Effect: effect, Why: why})
	}
	switch {
	case f.Contradicted:
		add("contradicted", -35, "Later evidence (retest fixed or false positive) contradicts the finding")
	case f.Confirmed:
		add("verified", 20, "Verification verdict confirms the finding")
		if f.Retest == "reproduced" {
			add("reproduced", 12, "The latest completed retest reproduced the issue")
		}
		p.Confirmed = true
	case f.Retest == "inconclusive":
		add("retest", 2, "The latest retest was inconclusive")
	}
	if f.HasEvidence {
		add("evidence", 6, "Stored evidence backs the observation")
	}
	if f.POE > 0 && !f.Contradicted {
		poe := f.POE * 3
		if poe > 12 {
			poe = 12
		}
		add("poe", poe, fmt.Sprintf("Proof-of-exploitation level %d", f.POE))
	}
	if eff, hint := impactHint(f); eff > 0 && !f.Contradicted {
		add("impact", eff, hint)
	}
	switch strings.ToLower(f.Status) {
	case "confirmed":
		add("disposition", 8, "Operator disposition is confirmed")
	case "ignored", "resolved", "fixed", "false_positive", "duplicate":
		add("disposition", -12, "Operator disposition de-prioritises the finding")
	}
	exposed := false
	for _, id := range f.AssetIDs {
		if publicAssets[id] {
			exposed = true
			break
		}
	}
	if exposed && !f.Contradicted {
		add("exposure", 6, "Linked to an internet-facing web/API asset")
	}

	score := 0
	for _, f := range p.Factors {
		score += f.Effect
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	p.Score = score
	p.Tier = tierFor(score)

	var parts []string
	for _, f := range p.Factors {
		parts = append(parts, f.Why)
	}
	if len(parts) == 0 {
		parts = append(parts, "Only the recorded severity applies")
	}
	p.Explanation = strings.Join(parts, "; ") + "."
	if p.Confirmed {
		p.Explanation += " Exploitability is backed by verification or retest evidence."
	} else if f.Contradicted {
		p.Explanation += " This is not treated as a live risk."
	} else {
		p.Explanation += " This is theoretical risk: no verified exploitability evidence yet."
	}
	return p
}

// Prioritize scores every finding and every open question. Findings come first,
// then unanswered areas; within each group the score orders the queue.
func Prioritize(in Input, intel Intelligence) []Priority {
	publicAssets := map[int64]bool{}
	for _, a := range in.Assets {
		switch strings.ToLower(strings.TrimSpace(a.Type)) {
		case "endpoint", "service", "subdomain", "root_domain":
			publicAssets[a.ID] = true
		}
	}
	var out []Priority
	for _, f := range intel.Findings {
		out = append(out, ScoreFinding(f, publicAssets))
	}
	for _, u := range intel.Unknown {
		score := 20
		if len(intel.Endpoints) > 0 {
			score += 5
		}
		if len(intel.Findings) > 0 {
			score += 3
		}
		out = append(out, Priority{
			Key: "area:" + slug(u.Area), Kind: "area", Label: u.Area, Score: score, Tier: tierFor(score),
			Factors:     []Factor{{Name: "unanswered", Effect: score, Why: u.Why}},
			Explanation: u.Why + " Suggested: " + u.SuggestedAction,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label)
	})
	return out
}
