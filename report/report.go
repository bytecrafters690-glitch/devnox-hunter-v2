// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	Coverage    *db.CoverageLedger // nil when the task's coverage feature is off

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality

	// FixPlan, when non-nil, adds the ordered remediation section derived from
	// the same recorded findings and attack paths. A nil plan leaves the report
	// unchanged (the analytics are optional and a planner failure must not block
	// the report).
	FixPlan *remediation.Result
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Q         Quality // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			v := parseFinding(n)
			v.Q = qualityFromRows(n.ID, in.Quality)
			fs = append(fs, v)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	if in.FixPlan != nil {
		renderFixPlan(&b, in.FixPlan)
	}

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	return b.String()
}

// renderFixPlan writes the ordered remediation section. It states the retest
// authority next to every action so no reader mistakes a recommendation for a
// verified fix.
func renderFixPlan(b *strings.Builder, fp *remediation.Result) {
	b.WriteString("## Remediation plan\n\n")
	fmt.Fprintf(b, "- Open attack paths: **%d** (%d compromised)\n", fp.Summary.Paths, fp.Summary.CompromisedPaths)
	fmt.Fprintf(b, "- Actions: **%d**; verified fixed: %d; regressed: %d; awaiting retest: %d\n\n",
		fp.Summary.Actions, fp.Summary.VerifiedActions, fp.Summary.RegressedActions, fp.Summary.PendingActions)
	if len(fp.Actions) == 0 {
		b.WriteString("_No recorded finding needs a fix action._\n\n")
	}
	for _, a := range fp.Actions {
		fmt.Fprintf(b, "### %d. %s\n\n", a.Order, nz(a.Title, a.RootCause))
		if a.Severity != "" {
			fmt.Fprintf(b, "- **Severity**: %s\n", strings.ToUpper(a.Severity))
		}
		fmt.Fprintf(b, "- **Status**: %s\n", fixStatusText(a.Status))
		if len(a.PathsClosed) > 0 {
			var ranks []string
			for _, r := range a.PathsClosed {
				ranks = append(ranks, fmt.Sprintf("#%d", r))
			}
			fmt.Fprintf(b, "- **Closes**: path %s (%d compromised, %d hypothesis)\n",
				strings.Join(ranks, ", "), a.CompromisedPathsClosed, a.HypothesisPathsClosed)
		} else {
			b.WriteString("- **Closes**: no open attack path\n")
		}
		if len(a.Findings) > 0 {
			var ids []string
			for _, id := range a.Findings {
				ids = append(ids, fmt.Sprintf("#%d", id))
			}
			fmt.Fprintf(b, "- **Findings**: %s\n", strings.Join(ids, ", "))
		}
		if len(a.AssetLabels) > 0 {
			fmt.Fprintf(b, "- **Assets**: %s\n", strings.Join(a.AssetLabels, ", "))
		}
		fmt.Fprintf(b, "- **Why**: %s\n\n", a.Why)
		for _, g := range a.Guidance {
			fmt.Fprintf(b, "- %s\n", g)
		}
		b.WriteString("\n")
	}
	if len(fp.Uncovered) > 0 {
		fmt.Fprintf(b, "**Paths no listed action closes:** %d\n\n", len(fp.Uncovered))
	}
	if len(fp.Notes) > 0 {
		for _, n := range fp.Notes {
			fmt.Fprintf(b, "_%s_\n\n", n)
		}
	}
}

func fixStatusText(s remediation.Status) string {
	switch s {
	case remediation.StatusVerified:
		return "verified fixed by a completed retest"
	case remediation.StatusRegressed:
		return "regressed — a completed retest reproduced it"
	case remediation.StatusInconclusive:
		return "retest inconclusive — retest again"
	default:
		return "awaiting retest"
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
