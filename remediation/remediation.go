// Package remediation turns the recorded findings and attack paths of a task
// into an ordered fix plan. It answers: what to fix first, why, which attack
// paths the fix closes, and whether a previously attempted fix was verified by
// a completed retest.
//
// The package is an analytics layer. It recommends fixes from a deterministic
// table keyed by vulnerability class; it never asserts that a fix works. A fix
// is reported as verified only when the finding's latest completed retest
// verdict is "fixed" (a verdict that is itself evidence-based and recorded by
// the verification engine). Model output cannot set that state.
package remediation

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/attackgraph"
)

// Status is the retest state of the findings behind one action.
type Status string

const (
	StatusPending      Status = "pending_retest"
	StatusVerified     Status = "verified_fixed" // every finding: completed retest verdict fixed
	StatusRegressed    Status = "regressed"      // a retest reproduced a finding after a fix attempt
	StatusInconclusive Status = "retest_inconclusive"
)

// Options bound the plan.
type Options struct {
	MaxItems int
}

// DefaultOptions are used when Options are zero.
func DefaultOptions() Options { return Options{MaxItems: 50} }

func (o Options) normalized() Options {
	if o.MaxItems <= 0 {
		o.MaxItems = DefaultOptions().MaxItems
	}
	return o
}

// Input is the recorded material one plan is built from. Graph may be nil; the
// plan then orders actions by severity without path coverage.
type Input struct {
	TaskID   int64
	Findings []attackgraph.Finding
	Assets   []attackgraph.Asset
	Graph    *attackgraph.Result
}

// Retest records the latest completed retest verdict behind an action.
type Retest struct {
	FindingID int64  `json:"finding_id"`
	Verdict   string `json:"verdict,omitempty"`
}

// Action is one recommended fix and the paths it closes.
type Action struct {
	ID                     string   `json:"id"`
	Order                  int      `json:"order"`
	Kind                   string   `json:"kind"`
	RootCause              string   `json:"root_cause"`
	VulnClass              string   `json:"vuln_class,omitempty"`
	Severity               string   `json:"severity,omitempty"` // raw band, not the contextual score
	Title                  string   `json:"title"`
	Guidance               []string `json:"guidance"`
	Status                 Status   `json:"status"`
	Findings               []int64  `json:"findings"`
	Assets                 []int64  `json:"assets,omitempty"`
	AssetLabels            []string `json:"asset_labels,omitempty"`
	Retests                []Retest `json:"retests,omitempty"`
	PathsClosed            []int    `json:"paths_closed,omitempty"` // 1-based ranks in Graph.Paths
	CompromisedPathsClosed int      `json:"compromised_paths_closed"`
	HypothesisPathsClosed  int      `json:"hypothesis_paths_closed"`
	ContextualRisk         float64  `json:"contextual_risk"`
	Why                    string   `json:"why"`
}

// Skipped is a finding that needs no fix action, with the reason.
type Skipped struct {
	FindingID int64  `json:"finding_id"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
}

// Uncovered is an attack path no retained action closes.
type Uncovered struct {
	Rank        int     `json:"rank"`
	Score       float64 `json:"score"`
	Compromised bool    `json:"compromised"`
	Hypothesis  bool    `json:"hypothesis"`
	Findings    []int64 `json:"findings,omitempty"`
}

// Summary is the top-line count block.
type Summary struct {
	TaskID           int64 `json:"task_id"`
	Findings         int   `json:"findings"`
	PlannedFindings  int   `json:"planned_findings"`
	SkippedFindings  int   `json:"skipped_findings"`
	Actions          int   `json:"actions"`
	VerifiedActions  int   `json:"verified_actions"`
	PendingActions   int   `json:"pending_actions"`
	RegressedActions int   `json:"regressed_actions"`
	ChokePoints      int   `json:"choke_points"`
	Paths            int   `json:"paths"`
	CompromisedPaths int   `json:"compromised_paths"`
	PathsCovered     int   `json:"paths_covered"`
	UncoveredPaths   int   `json:"uncovered_paths"`
}

// Result is a deterministic snapshot; it carries no timestamps.
type Result struct {
	Summary   Summary     `json:"summary"`
	Actions   []Action    `json:"actions"`
	Skipped   []Skipped   `json:"skipped,omitempty"`
	Uncovered []Uncovered `json:"uncovered_paths,omitempty"`
	Notes     []string    `json:"notes,omitempty"`
	Truncated bool        `json:"truncated"`
}

// ---------------------------------------------------------------------------
// deterministic classification and guidance
// ---------------------------------------------------------------------------

type rule struct {
	needle    []string
	kind      string
	rootCause string
	guidance  []string
}

// rules are matched in order against the lower-cased class and name. They are
// deliberately generic: no vendor version is invented and no exploit is
// included. The last step of each fix is always a retest.
var rules = []rule{
	{[]string{"sql"}, "code_fix", "SQL injection", []string{
		"Replace string-built queries with parameterized statements or an ORM binding layer.",
		"Validate input types and lengths against an allow-list; do not rely on escaping alone.",
		"Run the affected database account with the least privileges it needs.",
	}},
	{[]string{"xss", "cross-site scripting", "cross site scripting"}, "code_fix", "Cross-site scripting", []string{
		"Encode output for the exact HTML/attribute/URL/script context it is written to.",
		"Prefer safe DOM APIs over raw HTML sinks; add a restrictive Content-Security-Policy.",
		"Validate or reject markup where richtext is not a product requirement.",
	}},
	{[]string{"command injection", "os command", "command execution", "rce", "code execution"}, "code_fix", "Command/code execution", []string{
		"Remove shell interpolation: use argv-only APIs and an allow-list of binaries.",
		"Run the process as an unprivileged account with a minimal environment.",
		"Disable or gate the feature that accepts executable input.",
	}},
	{[]string{"ssrf", "server-side request"}, "config_fix", "Server-side request forgery", []string{
		"Restrict outbound requests to an allow-list of destinations and schemes.",
		"Block loopback, link-local and cloud metadata addresses at the application and network layer.",
		"Do not follow redirects to unapproved hosts.",
	}},
	{[]string{"xxe", "xml external"}, "code_fix", "XML external entity", []string{
		"Disable external entities and DTD processing in the XML parser.",
		"Reject oversized or malformed documents before parsing.",
	}},
	{[]string{"traversal", "lfi", "local file inclusion", "rfi", "file inclusion", "path "}, "code_fix", "Path traversal / file inclusion", []string{
		"Canonicalize the path and resolve it against an allow-listed root directory.",
		"Reject absolute paths, traversal segments and symlinks that escape the root.",
		"Store user files outside the web root and serve them through controlled handlers.",
	}},
	{[]string{"deserial", "unserialize"}, "code_fix", "Unsafe deserialization", []string{
		"Do not deserialize untrusted data into executable object graphs.",
		"Use a data-only format and an explicit schema; pin allowed classes if the framework requires them.",
	}},
	{[]string{"csrf", "cross-site request forgery"}, "code_fix", "Cross-site request forgery", []string{
		"Require an unpredictable per-session anti-CSRF token on state-changing requests.",
		"Keep the SameSite cookie attribute strict and verify Origin/Sec-Fetch-Site.",
	}},
	{[]string{"open redirect"}, "code_fix", "Open redirect", []string{
		"Resolve redirect targets against an allow-list of relative or approved URLs.",
		"Do not accept absolute destinations from user input.",
	}},
	{[]string{"idor", "access control", "authorization", "authz", "broken access", "privilege", "permission"}, "code_fix", "Broken access control", []string{
		"Enforce object-level authorization server-side on every request.",
		"Derive the subject from the authenticated session, never from client-supplied identifiers.",
		"Add a negative test for the cross-tenant/cross-user case.",
	}},
	{[]string{"auth", "session", "jwt", "login", "password policy", "default credential"}, "config_fix", "Authentication/session weakness", []string{
		"Enforce strong authentication and rotate session identifiers on privilege change.",
		"Invalidate sessions and tokens on logout and password change; shorten token lifetimes.",
		"Remove default and shared accounts; require MFA for administrative access.",
	}},
	{[]string{"secret", "credential", "api key", "apikey", "token", "password", "private key"}, "credential_rotation", "Exposed credential/secret", []string{
		"Rotate the exposed credential or key; assume it is compromised.",
		"Purge it from the repository/history and from build artifacts, then add detection to CI.",
		"Verify the old value is rejected after rotation.",
	}},
	{[]string{"dependency", "vulnerable component", "vulnerable package", "cve-", "library", "package"}, "dependency_update", "Vulnerable dependency", []string{
		"Upgrade the affected package to a vendor-fixed version and regenerate the lockfile.",
		"Rescan the manifest after the upgrade; a clean rescan is the retest evidence.",
		"If no fixed version exists, disable the vulnerable feature or apply the vendor mitigation.",
	}},
	{[]string{"tls", "ssl", "certificate", "cipher", "crypto"}, "config_fix", "Weak transport/crypto configuration", []string{
		"Disable obsolete protocol versions and cipher suites; prefer the platform defaults.",
		"Replace expired or weak certificates and rotate any exposed private key.",
		"Re-scan the endpoint after the change to confirm the weak configuration is gone.",
	}},
	{[]string{"misconfig", "misconfiguration", "exposed", "directory listing", "debug", "verbose error"}, "config_fix", "Security misconfiguration", []string{
		"Remove or gate the exposed feature; disable debug output and directory listings in production.",
		"Apply the vendor's hardening baseline and re-check the endpoint.",
	}},
}

// classify maps a finding to its fix kind, root cause and guidance. Unknown
// classes still get a plan entry with generic, non-destructive guidance.
func classify(f attackgraph.Finding) (kind, rootCause, title string, guidance []string) {
	hay := strings.ToLower(strings.TrimSpace(f.VulnClass + " " + f.Name))
	for _, r := range rules {
		for _, n := range r.needle {
			if strings.Contains(hay, n) {
				return r.kind, r.rootCause, "Fix " + strings.ToLower(r.rootCause), append([]string(nil), r.guidance...)
			}
		}
	}
	label := strings.TrimSpace(f.VulnClass)
	if label == "" {
		label = strings.TrimSpace(f.Name)
	}
	if label == "" {
		label = "unclassified finding"
	}
	return "verify_and_fix", label,
		"Fix " + strings.ToLower(label),
		[]string{
			"Apply the vendor's documented remediation for this issue class.",
			"Re-test with the same evidence path that reproduced the finding; only a completed retest can close it.",
		}
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium", "moderate":
		return 3
	case "low":
		return 2
	case "info", "informational":
		return 1
	}
	return 0
}

func skipReason(f attackgraph.Finding) (bool, string) {
	verification := strings.ToLower(strings.TrimSpace(f.Verification))
	status := strings.ToLower(strings.TrimSpace(f.Status))
	switch {
	case verification == "false_positive":
		return true, "verification marked this finding a false positive"
	case status == "false_positive":
		return true, "disposition is false_positive"
	case status == "duplicate":
		return true, "disposition is duplicate"
	case status == "ignored":
		return true, "disposition is ignored"
	}
	return false, ""
}

func actionStatus(findings []attackgraph.Finding) Status {
	allFixed := len(findings) > 0
	anyReproduced, anyInconclusive := false, false
	for _, f := range findings {
		switch strings.ToLower(strings.TrimSpace(f.Retest)) {
		case "fixed":
		case "reproduced":
			allFixed = false
			anyReproduced = true
		case "inconclusive":
			allFixed = false
			anyInconclusive = true
		default:
			allFixed = false
		}
	}
	switch {
	case anyReproduced:
		return StatusRegressed
	case allFixed:
		return StatusVerified
	case anyInconclusive:
		return StatusInconclusive
	default:
		return StatusPending
	}
}

func assetLabel(a attackgraph.Asset) string {
	for _, v := range []string{a.URL, a.Domain, a.AppName, a.IP} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return fmt.Sprintf("asset %d", a.ID)
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// ---------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------

type group struct {
	action   Action
	findings []attackgraph.Finding
}

// Plan builds the ordered fix plan.
func Plan(in Input, opts Options) *Result {
	opts = opts.normalized()
	res := &Result{}
	res.Summary.TaskID = in.TaskID
	res.Summary.Findings = len(in.Findings)

	assetByID := map[int64]attackgraph.Asset{}
	for _, a := range in.Assets {
		assetByID[a.ID] = a
	}

	findings := append([]attackgraph.Finding(nil), in.Findings...)
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })

	groups := map[string]*group{}
	usedIDs := map[string]bool{}
	var keys []string
	for _, f := range findings {
		if skip, reason := skipReason(f); skip {
			res.Skipped = append(res.Skipped, Skipped{FindingID: f.ID, Name: f.Name, Reason: reason})
			continue
		}
		kind, rootCause, title, guidance := classify(f)
		key := kind + "\x00" + rootCause
		g := groups[key]
		if g == nil {
			base := "fix:" + slug(rootCause)
			if slug(rootCause) == "" {
				base = "fix:finding-" + fmt.Sprint(f.ID)
			}
			id := base
			for n := 2; usedIDs[id]; n++ {
				id = fmt.Sprintf("%s-%d", base, n)
			}
			usedIDs[id] = true
			g = &group{action: Action{
				ID: id, Kind: kind, RootCause: rootCause, VulnClass: f.VulnClass,
				Title: title, Guidance: guidance,
			}}
			groups[key] = g
			keys = append(keys, key)
		}
		g.findings = append(g.findings, f)
		if severityRank(f.Severity) > severityRank(g.action.Severity) {
			g.action.Severity = f.Severity
		}
		if g.action.VulnClass == "" {
			g.action.VulnClass = f.VulnClass
		}
	}
	sort.Strings(keys)

	n := len(keys)
	actions := make([]Action, n)
	meta := make([]actionMeta, n)
	for i, key := range keys {
		g := groups[key]
		a := g.action
		for _, f := range g.findings {
			a.Findings = append(a.Findings, f.ID)
			a.Retests = append(a.Retests, Retest{FindingID: f.ID, Verdict: strings.TrimSpace(f.Retest)})
			for _, id := range f.AssetIDs {
				a.Assets = appendUniqueInt64(a.Assets, id)
			}
		}
		sort.Slice(a.Findings, func(x, y int) bool { return a.Findings[x] < a.Findings[y] })
		sort.Slice(a.Assets, func(x, y int) bool { return a.Assets[x] < a.Assets[y] })
		for _, id := range a.Assets {
			if asset, ok := assetByID[id]; ok {
				a.AssetLabels = append(a.AssetLabels, assetLabel(asset))
			}
		}
		a.Status = actionStatus(g.findings)
		actions[i] = a
		meta[i] = actionMeta{depth: math.MaxInt}
	}

	// Coverage: which attack paths use any finding of an action.
	actionByFinding := map[int64]int{}
	for i := range actions {
		for _, id := range actions[i].Findings {
			actionByFinding[id] = i
		}
	}
	pathMeta := map[int]pathInfo{}
	if in.Graph != nil {
		res.Summary.Paths = len(in.Graph.Paths)
		for pi, p := range in.Graph.Paths {
			rank := p.Rank
			if rank <= 0 {
				rank = pi + 1
			}
			if p.Compromised {
				res.Summary.CompromisedPaths++
			}
			pathMeta[rank] = pathInfo{score: p.Score, compromised: p.Compromised, hypothesis: p.Hypothesis, findings: p.Findings, steps: p.Steps}
			for _, fid := range p.Findings {
				ai, ok := actionByFinding[fid]
				if !ok {
					continue
				}
				if meta[ai].closes == nil {
					meta[ai].closes = map[int]bool{}
				}
				meta[ai].closes[rank] = true
				for si, st := range p.Steps {
					if st.AssetID > 0 && containsInt64(actions[ai].Assets, st.AssetID) && si < meta[ai].depth {
						meta[ai].depth = si
					}
				}
			}
		}
	}

	// Deterministic ordering: dependency (upstream asset first) + greedy path
	// coverage. An action whose asset sits earlier on a shared path is a
	// prerequisite of the one further down that path.
	prereqs := make([]map[int]bool, n)
	for i := range prereqs {
		prereqs[i] = map[int]bool{}
	}
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			if meta[i].depth == math.MaxInt || meta[j].depth == math.MaxInt || meta[i].depth >= meta[j].depth {
				continue
			}
			for rank := range meta[i].closes {
				if meta[j].closes[rank] {
					prereqs[j][i] = true
					break
				}
			}
		}
	}

	selected := make([]bool, n)
	covered := map[int]bool{}
	order := make([]int, 0, n)
	for len(order) < n {
		best := -1
		var bestW float64
		bestComp := -1
		for i := 0; i < n; i++ {
			if selected[i] {
				continue
			}
			ready := true
			for p := range prereqs[i] {
				if !selected[p] {
					ready = false
					break
				}
			}
			if !ready {
				continue
			}
			w, comp := incremental(meta[i], covered, pathMeta)
			if best == -1 || w > bestW+1e-9 || (math.Abs(w-bestW) <= 1e-9 && comp > bestComp) ||
				(math.Abs(w-bestW) <= 1e-9 && comp == bestComp && actions[i].ID < actions[best].ID) {
				best, bestW, bestComp = i, w, comp
			}
		}
		if best == -1 {
			// A prerequisite cycle (possible across overlapping paths): fall back
			// to the best remaining action so the plan is still complete.
			for i := 0; i < n; i++ {
				if selected[i] {
					continue
				}
				if best == -1 || actions[i].ID < actions[best].ID {
					best = i
				}
			}
		}
		selected[best] = true
		order = append(order, best)
		for rank := range meta[best].closes {
			covered[rank] = true
		}
	}

	// Fill the ordered action records.
	for pos, i := range order {
		a := &actions[i]
		a.Order = pos + 1
		for rank := range meta[i].closes {
			a.PathsClosed = append(a.PathsClosed, rank)
		}
		sort.Ints(a.PathsClosed)
		risk := 0.0
		for _, rank := range a.PathsClosed {
			pm := pathMeta[rank]
			risk += pm.score
			if pm.compromised {
				a.CompromisedPathsClosed++
			} else if pm.hypothesis {
				a.HypothesisPathsClosed++
			}
		}
		a.ContextualRisk = round2(risk)
		a.Why = why(a)
	}

	sort.SliceStable(actions, func(i, j int) bool { return actions[i].Order < actions[j].Order })
	if len(actions) > opts.MaxItems {
		actions = actions[:opts.MaxItems]
		res.Truncated = true
	}
	res.Actions = actions

	for i := range actions {
		switch actions[i].Status {
		case StatusVerified:
			res.Summary.VerifiedActions++
		case StatusRegressed:
			res.Summary.RegressedActions++
		case StatusPending, StatusInconclusive:
			res.Summary.PendingActions++
		}
		if len(actions[i].PathsClosed) > 1 {
			res.Summary.ChokePoints++
		}
		res.Summary.PlannedFindings += len(actions[i].Findings)
	}
	res.Summary.Actions = len(actions)
	res.Summary.SkippedFindings = len(res.Skipped)

	coveredRanks := map[int]bool{}
	for i := range actions {
		for _, rank := range actions[i].PathsClosed {
			coveredRanks[rank] = true
		}
	}
	res.Summary.PathsCovered = len(coveredRanks)
	var ranks []int
	for rank := range pathMeta {
		if !coveredRanks[rank] {
			ranks = append(ranks, rank)
		}
	}
	sort.Ints(ranks)
	for _, rank := range ranks {
		pm := pathMeta[rank]
		res.Uncovered = append(res.Uncovered, Uncovered{
			Rank: rank, Score: pm.score, Compromised: pm.compromised, Hypothesis: pm.hypothesis, Findings: pm.findings,
		})
	}
	res.Summary.UncoveredPaths = len(res.Uncovered)

	if res.Summary.Paths > 0 {
		res.Notes = append(res.Notes, "a fix is marked verified only by a completed retest verdict of fixed; no model output can set that state")
	}
	hypothesisPaths := false
	for i := 0; i < n; i++ {
		for rank := range meta[i].closes {
			if pathMeta[rank].hypothesis {
				hypothesisPaths = true
			}
		}
	}
	if hypothesisPaths {
		res.Notes = append(res.Notes, "acting on a path that relies on an unverified finding is a precaution, not a proven compromise")
	}
	if res.Summary.SkippedFindings > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d disposed finding(s) need no fix and are listed under skipped", res.Summary.SkippedFindings))
	}
	if res.Truncated {
		res.Notes = append(res.Notes, fmt.Sprintf("the plan was cut at max_items=%d; uncovered_paths lists what the returned actions do not close", opts.MaxItems))
	}
	if in.Graph == nil {
		res.Notes = append(res.Notes, "no attack graph was supplied; actions are ordered by severity only")
	}
	return res
}

type actionMeta struct {
	depth  int
	closes map[int]bool
}

type pathInfo struct {
	score       float64
	compromised bool
	hypothesis  bool
	findings    []int64
	steps       []attackgraph.Step
}

// incremental scores how much new path coverage an action adds. Compromised
// paths weigh twice a hypothesis path because closing them removes a proven
// route rather than a precaution.
func incremental(m actionMeta, covered map[int]bool, paths map[int]pathInfo) (float64, int) {
	var w float64
	comp := 0
	for rank := range m.closes {
		if covered[rank] {
			continue
		}
		p := paths[rank]
		if p.compromised {
			w += p.score * 2
			comp++
		} else {
			w += p.score
		}
	}
	return w, comp
}

func why(a *Action) string {
	var parts []string
	if n := len(a.PathsClosed); n > 0 {
		var compromised []string
		for _, rank := range a.PathsClosed {
			if rank > 0 {
				compromised = append(compromised, fmt.Sprintf("#%d", rank))
			}
		}
		parts = append(parts, fmt.Sprintf("closes %d attack path(s) %s (%d compromised, %d hypothesis) for contextual risk %.2f",
			n, strings.Join(compromised, ", "), a.CompromisedPathsClosed, a.HypothesisPathsClosed, a.ContextualRisk))
	} else {
		parts = append(parts, "no open attack path uses these findings")
	}
	if len(a.Findings) > 0 {
		parts = append(parts, fmt.Sprintf("covers %d finding(s)", len(a.Findings)))
	}
	if len(a.AssetLabels) > 0 {
		parts = append(parts, "on "+strings.Join(a.AssetLabels, ", "))
	}
	switch a.Status {
	case StatusVerified:
		parts = append(parts, "already verified fixed by a completed retest")
	case StatusRegressed:
		parts = append(parts, "a completed retest reproduced it: the previous fix did not hold")
	case StatusInconclusive:
		parts = append(parts, "the latest retest was inconclusive: retest again")
	default:
		parts = append(parts, "no completed retest yet: retest after the change")
	}
	return strings.Join(parts, "; ")
}

func containsInt64(list []int64, v int64) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func appendUniqueInt64(list []int64, v int64) []int64 {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
