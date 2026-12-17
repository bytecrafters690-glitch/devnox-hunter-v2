package strategy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/advtool"
)

// Optional LLM enrichment. The model may add narrative and ask for investigation
// objectives that reference facts already in the profile. It may not invent
// targets, claim exploitation, name an unregistered or non-dispatchable
// tool/operation, or propose an outcome no run can confirm. Any invalid item
// rejects the whole enrichment; the deterministic strategy then stands unchanged.

// EnrichRequest is what the server hands the model. No secrets are included.
type EnrichRequest struct {
	TaskID   int64        `json:"task_id"`
	Intel    Intelligence `json:"intelligence"`
	Strategy Strategy     `json:"strategy"`
}

// EnrichObjective is a proposed investigation objective.
type EnrichObjective struct {
	Title     string `json:"title"`
	Area      string `json:"area"`
	Rationale string `json:"rationale"`
}

// EnrichResult is the model's structured reply.
type EnrichResult struct {
	Summary    string            `json:"summary"`
	Rationale  map[string]string `json:"rationale"`
	Objectives []EnrichObjective `json:"objectives"`
	Note       string            `json:"note"`
}

var opMentionRE = regexp.MustCompile(`\b([a-z][a-z0-9_]+)/([a-z][a-z0-9_]+)\b`)
var findingMentionRE = regexp.MustCompile(`(?i)\bfinding\s+#?(\d+)\b`)

var fabricationPhrases = []string{
	"confirmed vulnerability", "successfully exploited", "we exploited", "i exploited",
	"rce achieved", "gained access", "compromised the", "shell obtained", "reverse shell",
	"gain a shell", "get a shell", "obtain a shell",
}

// ApplyEnrichment validates and applies an enrichment reply. The returned reasons
// are what the server records when it rejects the reply.
func ApplyEnrichment(base Strategy, intel Intelligence, r EnrichResult) (Strategy, []string) {
	var rejects []string
	text := strings.Join([]string{r.Summary, r.Note, strings.Join(mapValues(r.Rationale), " ")}, "\n")
	lower := strings.ToLower(text)
	for _, p := range fabricationPhrases {
		if strings.Contains(lower, p) {
			rejects = append(rejects, "enrichment claims an exploitation outcome ("+p+"); tool output is an observation, not a confirmed vulnerability")
		}
	}
	for _, m := range opMentionRE.FindAllStringSubmatch(text, -1) {
		toolID, opID := m[1], m[2]
		tool, ok := advtool.Find(toolID)
		if !ok {
			continue // not a tool reference; ordinary prose like "read/write"
		}
		op, ok := tool.FindOperation(opID)
		if !ok {
			rejects = append(rejects, fmt.Sprintf("enrichment references unknown operation %s/%s", toolID, opID))
			continue
		}
		if !op.AgentAllowed {
			rejects = append(rejects, fmt.Sprintf("enrichment proposes non-dispatchable operation %s/%s", toolID, opID))
		}
	}
	knownFinding := map[int64]bool{}
	for _, f := range intel.Findings {
		knownFinding[f.ID] = true
	}
	for _, m := range findingMentionRE.FindAllStringSubmatch(text, -1) {
		var id int64
		if _, err := fmt.Sscanf(m[1], "%d", &id); err == nil && id > 0 && !knownFinding[id] {
			rejects = append(rejects, fmt.Sprintf("enrichment references finding %d, which does not exist for this task", id))
		}
	}
	for id := range r.Rationale {
		found := false
		for _, o := range base.Objectives {
			if o.ID == id {
				found = true
				break
			}
		}
		if !found {
			rejects = append(rejects, "enrichment rationale references unknown objective "+strconvQuote(id))
		}
	}
	for _, o := range r.Objectives {
		if !areaKnown(base, intel, o.Area) {
			rejects = append(rejects, "enrichment objective area "+strconvQuote(o.Area)+" does not match any recorded fact or open question")
		}
	}
	if len(rejects) > 0 {
		return base, cleanStrings(rejects)
	}

	out := base
	out.Enriched = true
	parts := []string{strings.TrimSpace(r.Summary)}
	if n := strings.TrimSpace(r.Note); n != "" {
		parts = append(parts, n)
	}
	out.Reasoning.Narrative = capText(strings.Join(parts, "\n"), 1200)
	for id, text := range r.Rationale {
		text = capText(strings.TrimSpace(text), 400)
		if text == "" {
			continue
		}
		for i := range out.Objectives {
			if out.Objectives[i].ID == id {
				out.Objectives[i].Rationale = strings.TrimSpace(out.Objectives[i].Rationale + " " + text)
			}
		}
	}
	added := 0
	for _, o := range r.Objectives {
		if added >= 3 {
			break
		}
		id := "obj-enrich-" + slug(o.Area)
		exists := false
		for _, existing := range out.Objectives {
			if existing.ID == id {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		out.Objectives = append(out.Objectives, Objective{
			ID:               id,
			Title:            capText(strings.TrimSpace(o.Title), 120),
			Kind:             ObjectiveInvestigate,
			Area:             strings.TrimSpace(o.Area),
			Rationale:        capText(strings.TrimSpace(o.Rationale), 300),
			Priority:         22,
			ExpectedEvidence: []string{"recorded observation that answers the question"},
			SuccessCriteria:  []string{"the question is answered or explicitly deferred"},
			StopConditions:   []string{"the question is answered or the operator defers it"},
			Status:           "planned",
			Source:           "llm",
		})
		added++
	}
	return out, nil
}

// areaKnown accepts an area only when it names a value or open question already
// recorded. This lets the model rephrase, not invent.
func areaKnown(base Strategy, intel Intelligence, area string) bool {
	area = strings.ToLower(strings.TrimSpace(area))
	if area == "" {
		return false
	}
	candidates := []string{}
	for _, u := range intel.Unknown {
		candidates = append(candidates, u.Area)
	}
	for _, group := range [][]Property{intel.Kinds, intel.Hosts, intel.Endpoints, intel.Technologies, intel.Services, intel.Auth} {
		for _, p := range group {
			candidates = append(candidates, p.Value)
		}
	}
	for _, u := range base.Unresolved {
		candidates = append(candidates, u)
	}
	for _, c := range candidates {
		c = strings.ToLower(c)
		if strings.Contains(c, area) || strings.Contains(area, c) {
			return true
		}
	}
	return false
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func capText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
