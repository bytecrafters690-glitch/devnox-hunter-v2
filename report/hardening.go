package report

// Report hardening (Step 17): schema gate, CVSS v4 scoring, secret redaction,
// curl PoC generation, and HackerOne/Bugcrowd templates. The gate decides
// whether a finding is eligible for reporting; low-evidence findings are
// auto-rejected with a reason, never silently shipped.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// GateResult is the schema-gate verdict for one finding.
type GateResult struct {
	FindingID  int64    `json:"finding_id"`
	Eligible   bool     `json:"eligible"`
	Missing    []string `json:"missing,omitempty"`
	Flags      []string `json:"flags,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	CVSSVector string   `json:"cvss_vector"`
	CVSSScore  float64  `json:"cvss_score"`
	RewardUSD  *int     `json:"reward_usd,omitempty"`
}

// secretPatterns catch credentials that must never ship in a report.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]{20,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`ghp_[a-zA-Z0-9]{30,}`),
	regexp.MustCompile(`github_pat_[a-zA-Z0-9_]{20,}`),
	regexp.MustCompile(`sk-[a-zA-Z0-9]{20,}`),
	regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}`), // JWT
	regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['"]?[a-zA-Z0-9._\-/+]{12,}`),
}

// RedactText masks secret-looking substrings. Reports must never leak creds.
func RedactText(s string) string {
	out := s
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			return "[REDACTED]"
		})
	}
	return out
}

// hasSecrets reports whether s contains a secret pattern.
func hasSecrets(s string) bool {
	for _, re := range secretPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// cvssV4 maps severity + class to a deterministic CVSS v4 vector and score.
// Conservative base metrics; environmental/temporal left to the reporter.
func cvssV4(severity, class string) (vector string, score float64) {
	sev := strings.ToLower(severity)
	// Base: AV:N AC:L AT:N PR:N UI:N — remote, low complexity, no privs/UI.
	// Vulnerable system impacts vary by class.
	impacts := map[string][3]string{ // VC, VI, VA
		"sqli": {"H", "H", "N"}, "xss": {"N", "L", "N"}, "ssrf": {"L", "L", "N"},
		"rce": {"H", "H", "H"}, "cmdi": {"H", "H", "H"}, "xxe": {"H", "L", "N"},
		"lfi": {"H", "N", "N"}, "auth_bypass": {"H", "H", "N"}, "idor": {"H", "N", "N"},
		"jwt": {"H", "H", "N"}, "deserialization": {"H", "H", "H"}, "ssti": {"H", "H", "H"},
	}
	vc, vi, va := "L", "N", "N"
	if im, ok := impacts[strings.ToLower(class)]; ok {
		vc, vi, va = im[0], im[1], im[2]
	}
	// Score approximation aligned to CVSS v4 qualitative bands.
	switch sev {
	case "critical":
		score = 9.3
	case "high":
		score = 8.1
	case "medium":
		score = 5.3
	default:
		score = 2.7
	}
	// Class impact nudge: full CIA compromise pushes toward the top of band.
	if vc == "H" && vi == "H" && va == "H" && score < 9.0 {
		score += 0.4
	}
	vector = fmt.Sprintf("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:%s/VI:%s/VA:%s/SC:N/SI:N/SA:N", vc, vi, va)
	return vector, score
}

// rewardFor maps a finding to a USD reward via the policy reward_map
// (keys: severity or vuln class). nil when unmapped.
func rewardFor(rewardMap map[string]int, severity, class string) *int {
	for _, k := range []string{class, severity} {
		if k == "" {
			continue
		}
		if v, ok := rewardMap[k]; ok {
			vv := v
			return &vv
		}
	}
	return nil
}

// Gate runs the report schema gate on one finding. rewardMap may be nil.
func Gate(f *db.DBFinding, rewardMap map[string]int) GateResult {
	g := GateResult{FindingID: f.ID}
	g.CVSSVector, g.CVSSScore = cvssV4(f.Severity, f.VulnClass)
	g.RewardUSD = rewardFor(rewardMap, f.Severity, f.VulnClass)

	var missing []string
	hasBindings := len(f.TrafficBindings) > 0
	hasEvidence := strings.TrimSpace(f.Evidence) != "" || strings.TrimSpace(f.Report) != ""
	if !hasBindings && !hasEvidence {
		missing = append(missing, "request/response evidence")
	}
	summary := strings.TrimSpace(f.Summary)
	if summary == "" {
		missing = append(missing, "reproduction steps")
	}
	if !hasEvidence && summary == "" {
		missing = append(missing, "impact statement")
	}
	g.Missing = missing

	// Redaction flags — evidence text is scanned, never silently cleaned here
	// (the renderer applies RedactText; the flag tells the operator).
	blob := f.Evidence + "\n" + f.Summary + "\n" + f.Report
	if hasSecrets(blob) {
		g.Flags = append(g.Flags, "secrets detected in finding text — output is redacted")
	}

	// Auto-reject low evidence: no traffic bindings, no stored evidence, and
	// the machine never verified it.
	lowEvidence := !hasBindings && !hasEvidence &&
		f.VerificationStatus != "verified" && f.VerificationStatus != "unverified"
	if lowEvidence {
		g.Eligible = false
		g.Reason = "auto-rejected: insufficient evidence (no traffic binding, no stored evidence, not machine-verified)"
		return g
	}
	if len(missing) > 0 {
		g.Flags = append(g.Flags, "missing schema fields: "+strings.Join(missing, ", "))
	}
	g.Eligible = true
	return g
}

// GateFindings runs the gate over a batch.
func GateFindings(fs []*db.DBFinding, rewardMap map[string]int) []GateResult {
	out := make([]GateResult, 0, len(fs))
	for _, f := range fs {
		out = append(out, Gate(f, rewardMap))
	}
	return out
}

// CurlPoC builds a replayable curl command from the first traffic binding.
// Header lines come from the recorded request head; body is not stored in
// snapshots, so POST bodies are noted but not reproduced.
func CurlPoC(f *db.DBFinding) string {
	for _, b := range f.TrafficBindings {
		snap := b.Snapshot
		method := strings.ToUpper(nz(snap.Method, "GET"))
		var bld strings.Builder
		fmt.Fprintf(&bld, "curl -i -X %s '%s'", method, snap.URL)
		for _, line := range strings.Split(snap.ReqHead, "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" || strings.HasPrefix(strings.ToUpper(line), "GET ") ||
				strings.HasPrefix(strings.ToUpper(line), "POST ") ||
				strings.HasPrefix(strings.ToUpper(line), "PUT ") ||
				strings.HasPrefix(strings.ToUpper(line), "DELETE ") ||
				strings.HasPrefix(strings.ToUpper(line), "HEAD ") ||
				strings.HasPrefix(strings.ToUpper(line), "OPTIONS ") ||
				strings.HasPrefix(strings.ToUpper(line), "PATCH ") ||
				strings.HasPrefix(strings.ToUpper(line), "HTTP/") {
				continue // request/status line
			}
			if idx := strings.Index(line, ":"); idx > 0 {
				name := strings.TrimSpace(line[:idx])
				if strings.EqualFold(name, "Host") || strings.EqualFold(name, "Content-Length") {
					continue
				}
				fmt.Fprintf(&bld, " \\\n  -H '%s'", RedactText(line))
			}
		}
		if method != "GET" && method != "HEAD" {
			bld.WriteString(" \\\n  # NOTE: request body not stored in snapshot — add -d '<body>' manually")
		}
		return bld.String()
	}
	return "# no traffic evidence bound — curl PoC unavailable"
}

// HackerOneMarkdown renders a finding in HackerOne report shape.
func HackerOneMarkdown(f *db.DBFinding, g GateResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Summary\n\n%s\n\n", RedactText(nz(f.Summary, "(no summary)")))
	fmt.Fprintf(&b, "**Severity:** %s (CVSS %s %.1f)\n\n", strings.ToUpper(nz(f.Severity, "info")), g.CVSSVector, g.CVSSScore)
	if g.RewardUSD != nil {
		fmt.Fprintf(&b, "**Suggested reward:** $%d\n\n", *g.RewardUSD)
	}
	b.WriteString("## Steps To Reproduce\n\n")
	if curl := CurlPoC(f); !strings.HasPrefix(curl, "#") {
		fmt.Fprintf(&b, "```bash\n%s\n```\n\n", curl)
	} else {
		b.WriteString("(no bound traffic evidence — manual reproduction required)\n\n")
	}
	b.WriteString("## Impact\n\n")
	fmt.Fprintf(&b, "%s\n\n", RedactText(nz(f.Summary, "See evidence.")))
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n```\n%s\n```\n\n", RedactText(e))
	}
	b.WriteString("## Remediation\n\n")
	b.WriteString(remediationText(f.VulnClass))
	return b.String()
}

// BugcrowdMarkdown renders a finding in Bugcrowd submission shape.
func BugcrowdMarkdown(f *db.DBFinding, g GateResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", findingTitle(f))
	fmt.Fprintf(&b, "**VRT category:** %s\n", nz(f.VulnClass, "other"))
	fmt.Fprintf(&b, "**Severity:** %s — CVSS:4.0 %s (%.1f)\n\n", strings.ToUpper(nz(f.Severity, "info")), g.CVSSVector, g.CVSSScore)
	if g.RewardUSD != nil {
		fmt.Fprintf(&b, "**Reward estimate:** $%d\n\n", *g.RewardUSD)
	}
	b.WriteString("## Description\n\n")
	fmt.Fprintf(&b, "%s\n\n", RedactText(nz(f.Summary, "(no summary)")))
	b.WriteString("## Proof of Concept\n\n")
	if curl := CurlPoC(f); !strings.HasPrefix(curl, "#") {
		fmt.Fprintf(&b, "```bash\n%s\n```\n\n", curl)
	} else {
		b.WriteString("(no bound traffic evidence)\n\n")
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n```\n%s\n```\n\n", RedactText(e))
	}
	return b.String()
}

// remediationText gives class-appropriate remediation guidance.
func remediationText(class string) string {
	switch strings.ToLower(class) {
	case "sqli", "sqli_error":
		return "Use parameterized queries / prepared statements for all database access. Never concatenate user input into SQL. Add input validation and least-privilege DB accounts.\n"
	case "xss":
		return "Context-aware output encoding for all user-controlled data. Deploy a strict Content-Security-Policy. Avoid innerHTML/dangerouslySetInnerHTML.\n"
	case "ssrf":
		return "Allowlist outbound destinations; block RFC1918/link-local/metadata ranges at the egress layer. Require IMDSv2 for cloud metadata.\n"
	case "cmdi", "rce":
		return "Avoid shell execution with user input; use language APIs instead. If unavoidable, strict allowlist + argument arrays (no shell). Run services as unprivileged users.\n"
	case "xxe":
		return "Disable external entity processing in all XML parsers (XXE hardening flags). Prefer JSON where possible.\n"
	case "lfi", "path_traversal":
		return "Canonicalize and allowlist file paths; never pass user input to filesystem APIs unsanitized. Store uploads outside the webroot.\n"
	case "auth_bypass", "idor", "bola":
		return "Enforce object-level authorization on every request — verify the caller owns the referenced object. Never trust client-supplied IDs.\n"
	case "jwt":
		return "Validate JWT signature, algorithm (reject 'none'), expiry, and audience on every request. Rotate compromised secrets.\n"
	case "open_redirect", "crlf":
		return "Allowlist redirect targets; reject CR/LF in header values. Encode all user input placed into headers or URLs.\n"
	case "cors":
		return "Do not reflect arbitrary origins. Use an explicit origin allowlist; avoid Access-Control-Allow-Credentials with wildcard origins.\n"
	case "ssti":
		return "Never render user input as a template. Sandbox template engines; treat all user data as plain text.\n"
	case "deserialization":
		return "Avoid deserializing untrusted data. Use safe formats (JSON); if required, integrity-check signatures and use allowlisted classes only.\n"
	case "mass_assignment":
		return "Bind request bodies to explicit DTOs with allowed fields only. Never mass-assign client input to model objects.\n"
	default:
		return "Apply the principle of least privilege, validate and encode all input, and add regression tests for this vulnerability class.\n"
	}
}
