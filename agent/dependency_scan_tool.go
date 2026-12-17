package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/depscan"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// depScanMaxLockfiles bounds one call so a model cannot fan out unbounded
	// scanner processes.
	depScanMaxLockfiles = 50
	// depScanMaxFindings caps findings written by one scan.
	depScanMaxFindings = 200
	// depScanMaxListed caps the vulnerabilities echoed in the tool result.
	depScanMaxListed = 200
)

// SetDependencyScanner overrides the OSV-Scanner adapter. Tests inject a fake
// runner; nil resolves the scanner from the environment on each call.
func (t *ToolSet) SetDependencyScanner(s *depscan.Scanner) { t.depScanner = s }

func (t *ToolSet) dependencyScanner() *depscan.Scanner {
	if t.depScanner != nil {
		return t.depScanner
	}
	return depscan.NewScannerFromEnv()
}

// dependencyScan scans a checked-out project for known vulnerable dependencies
// through the official OSV-Scanner binary. It needs the run's working directory
// (the ToolContext writeExpTool drops), like ingest_bbot.
func (t *ToolSet) dependencyScan() actool.CoreTool {
	const name = "dependency_scan"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Scan a project's dependency lockfiles for known vulnerabilities with Google's OSV-Scanner, then record the scored results as DEVNOX HUNTER findings (vulnclass dependency).\n" +
			"path is a directory relative to your working directory (default \".\"), scanned recursively; or pass lockfiles (one or more paths relative to your working directory) to scan those files instead. Paths outside the working directory, and symlinks leading out of it, are refused. At most " + strconv.Itoa(depScanMaxLockfiles) + " lockfiles per call.\n" +
			"The scanner binary is never downloaded: it must be installed and on PATH or pointed at by ARTEX_OSV_SCANNER. Its version is verified before every scan; set ARTEX_OSV_SCANNER_SHA256 to pin the binary's SHA-256 and refuse a modified executable.\n" +
			"status is one of: no_vulnerabilities (scan completed, nothing found), vulnerabilities_found (scan completed, findings returned and recorded), failed (scanner ran but the invocation failed), scanner_unavailable (binary missing, modified or version unsupported), invalid_output (stdout was not the expected JSON), timeout (the scan exceeded its timeout), unsupported (the scanner completed but found nothing it can analyze), incomplete (some targets completed and others did not; results are partial and nothing is recorded). Only the two completed statuses are successes; on any other status nothing is recorded, and a partial result may still be returned for inspection.\n" +
			"Manifests discovered under the scanned directory are listed under manifests, so \"nothing to scan\" (unsupported) is distinguishable from \"scanned clean\".\n" +
			"Each recorded finding keeps the OSV/GHSA/CVE identifiers, package, installed and fixed versions, affected ranges, CVSS vector and computed CVSS v3 or v4 base score, summary, details and references. Vulnerabilities with no CVSS or advisory rating are returned under unscored and NOT recorded as findings (no severity is invented). Re-running the same scan in the same task does not duplicate findings.\n" +
			"Returns: {status, status_reason, scanner_version, packages_scanned, manifests, vulnerabilities_found, severity_counts, requests, vulnerabilities:[...], recorded_findings, existing_findings, unscored, truncated}",
		Schema: obj(map[string]any{
			"path":                       str("directory to scan recursively, relative to your working directory; default \".\""),
			"lockfiles":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "specific lockfiles relative to your working directory; when set, the directory is not scanned and each file is scanned in its own invocation"},
			"offline":                    map[string]any{"type": "boolean", "description": "use only the local vulnerability database (no online OSV update)"},
			"download_offline_databases": map[string]any{"type": "boolean", "description": "refresh the local offline database before scanning (needs network once)"},
			"record_findings":            map[string]any{"type": "boolean", "description": "record scored vulnerabilities as DEVNOX HUNTER findings; default true"},
			"intent_id":                  idp("optional: the current intent id, linked to the recorded findings"),
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runDependencyScan(ctx, in, tc)
			})(ctx, in)
		},
	})
}

// ingestSARIF imports SARIF findings (osv-scanner --format sarif, or any SARIF
// 2.x producer) into DEVNOX HUNTER findings and the exploration graph.
func (t *ToolSet) ingestSARIF() actool.CoreTool {
	const name = "ingest_sarif"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Import a SARIF 2.x log (for example osv-scanner --format sarif output) by path and record its findings in DEVNOX HUNTER.\n" +
			"path is relative to your working directory; a path outside it, a symlink or a hard-linked file is refused. Files over 256 MiB are refused.\n" +
			"Each SARIF result becomes a finding with vulnclass dependency; the rule id (OSV/GHSA/CVE), message, rule description, location and security-severity score are preserved. SARIF levels are mapped as error=high, warning=medium, note=low; a numeric security-severity property is preferred over the level. Results without an id are skipped and counted. A result with no severity information is returned under unscored and not recorded.\n" +
			"Re-importing the same file in the same task does not duplicate findings.\n" +
			"Returns: {status, runs, vulnerabilities_found, skipped, vulnerabilities:[...], recorded_findings, existing_findings, unscored}",
		Schema: obj(map[string]any{
			"path":            str("path of the SARIF file, relative to your working directory"),
			"record_findings": map[string]any{"type": "boolean", "description": "record scored results as DEVNOX HUNTER findings; default true"},
			"intent_id":       idp("optional: the current intent id, linked to the recorded findings"),
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runIngestSARIF(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runDependencyScan(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		Path               string          `json:"path"`
		Lockfiles          []string        `json:"lockfiles"`
		Offline            bool            `json:"offline"`
		DownloadOfflineDBs bool            `json:"download_offline_databases"`
		RecordFindings     *bool           `json:"record_findings"`
		IntentID           json.RawMessage `json:"intent_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if len(a.Lockfiles) > depScanMaxLockfiles {
		return actool.Errorf(fmt.Sprintf("at most %d lockfiles per call", depScanMaxLockfiles)), nil
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	w, err := openWorkRoot(t.workBase, dir)
	if err != nil {
		return actool.Errorf("dependency_scan: " + err.Error()), nil
	}

	req := depscan.ScanRequest{Offline: a.Offline, DownloadOfflineDatabases: a.DownloadOfflineDBs}
	if len(a.Lockfiles) > 0 {
		seen := map[string]bool{}
		for _, lf := range a.Lockfiles {
			if strings.TrimSpace(lf) == "" {
				return actool.Errorf("lockfiles must not contain an empty path"), nil
			}
			abs, err := resolveDepPath(w, lf, false)
			if err != nil {
				return actool.Errorf("lockfile " + lf + ": " + err.Error()), nil
			}
			if !seen[abs] {
				seen[abs] = true
				req.Lockfiles = append(req.Lockfiles, abs)
			}
		}
	} else {
		p := strings.TrimSpace(a.Path)
		if p == "" {
			p = "."
		}
		abs, err := resolveDepPath(w, p, true)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		req.Dir = abs
	}

	outcome := t.dependencyScanner().Scan(ctx, req)
	out := dependencyOutcomeJSON(outcome)

	record := a.RecordFindings == nil || *a.RecordFindings
	if record && scanCompleted(outcome.Status) && len(outcome.Vulnerabilities) > 0 {
		recorded, existing, unscored, errs := t.recordDependencyFindings(ctx, outcome.Vulnerabilities, pid(a.IntentID))
		out["recorded_findings"] = recorded
		out["existing_findings"] = existing
		if len(unscored) > 0 {
			out["unscored"] = unscored
			out["unscored_note"] = "these vulnerabilities carry no CVSS v3/v4 score or advisory severity; no finding was recorded because no severity may be invented. Review them and report manually if they matter."
		}
		if len(errs) > 0 {
			out["finding_errors"] = errs
		}
	} else if !scanCompleted(outcome.Status) {
		out["recorded_findings"] = 0
		out["record_note"] = "nothing was recorded because the scan did not complete (" + string(outcome.Status) + ")"
	}
	return jsonResult(out)
}

func (t *ToolSet) runIngestSARIF(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		Path           string          `json:"path"`
		RecordFindings *bool           `json:"record_findings"`
		IntentID       json.RawMessage `json:"intent_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if strings.TrimSpace(a.Path) == "" {
		return actool.Errorf("path is required"), nil
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	f, err := openBbotOutput(t.workBase, dir, a.Path)
	if err != nil {
		return actool.Errorf("open: " + err.Error()), nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, scanMaxFileBytes+1))
	if err != nil {
		return actool.Errorf("read: " + err.Error()), nil
	}
	if len(data) > scanMaxFileBytes {
		return actool.Errorf(fmt.Sprintf("file is over the %d byte cap", scanMaxFileBytes)), nil
	}
	parsed, err := depscan.ParseSARIF(data)
	if err != nil {
		return actool.Errorf("invalid SARIF: " + err.Error()), nil
	}

	out := map[string]any{
		"status":                "imported",
		"runs":                  parsed.Runs,
		"vulnerabilities_found": len(parsed.Vulnerabilities),
		"skipped":               parsed.Skipped,
		"vulnerabilities":       listDependencyVulns(parsed.Vulnerabilities),
	}
	out["truncated"] = len(parsed.Vulnerabilities) > depScanMaxListed
	record := a.RecordFindings == nil || *a.RecordFindings
	if record && len(parsed.Vulnerabilities) > 0 {
		recorded, existing, unscored, errs := t.recordDependencyFindings(ctx, parsed.Vulnerabilities, pid(a.IntentID))
		out["recorded_findings"] = recorded
		out["existing_findings"] = existing
		if len(unscored) > 0 {
			out["unscored"] = unscored
			out["unscored_note"] = "these results carry no severity; no finding was recorded because no severity may be invented."
		}
		if len(errs) > 0 {
			out["finding_errors"] = errs
		}
	}
	return jsonResult(out)
}

// resolveDepPath maps a model-supplied path into an absolute path inside the
// run's working directory, refusing symlinks that lead out of it and checking
// the final component is a directory or regular file as requested.
func resolveDepPath(w *workRoot, p string, wantDir bool) (string, error) {
	rel, err := w.rel(p)
	if err != nil {
		return "", fmt.Errorf("%s is outside the working directory %s", p, w.dir)
	}
	abs := filepath.Join(w.dir, rel)
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", errors.New("path not found under the working directory")
	}
	realRoot, err := filepath.EvalSymlinks(w.dir)
	if err != nil {
		return "", errors.New("working directory is not accessible")
	}
	relReal, err := filepath.Rel(realRoot, real)
	if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
		return "", errors.New("path resolves outside the working directory")
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", errors.New("path cannot be inspected")
	}
	if wantDir && !fi.IsDir() {
		return "", errors.New("path is not a directory")
	}
	if !wantDir && !fi.Mode().IsRegular() {
		return "", errors.New("path is not a regular file")
	}
	return real, nil
}

func dependencyOutcomeJSON(o depscan.Outcome) map[string]any {
	out := map[string]any{
		"status":                string(o.Status),
		"status_reason":         o.Reason,
		"scanner_version":       o.ScannerVersion,
		"duration_ms":           o.Duration.Milliseconds(),
		"packages_scanned":      o.PackagesScanned,
		"skipped_entries":       o.SkippedEntries,
		"vulnerabilities_found": len(o.Vulnerabilities),
		"severity_counts":       o.SeverityCounts(),
	}
	if o.Partial {
		out["partial"] = true
	}
	if len(o.Manifests) > 0 || o.ManifestsTruncated {
		listed := o.Manifests
		if len(listed) > 100 {
			listed = listed[:100]
			out["manifests_truncated"] = true
		}
		mans := make([]map[string]any, 0, len(listed))
		for _, m := range listed {
			mans = append(mans, map[string]any{
				"path":      m.Path,
				"ecosystem": m.Ecosystem,
				"lockfile":  m.Lockfile,
			})
		}
		out["manifests"] = mans
		out["manifests_found"] = len(o.Manifests)
		if o.ManifestsTruncated {
			out["manifests_truncated"] = true
		}
	}
	reqs := make([]map[string]any, 0, len(o.Requests))
	for _, r := range o.Requests {
		m := map[string]any{
			"target":          r.Target,
			"status":          string(r.Status),
			"exit_code":       r.ExitCode,
			"vulnerabilities": r.Vulnerabilities,
			"packages":        r.Packages,
			"duration_ms":     r.Duration.Milliseconds(),
		}
		if r.Reason != "" {
			m["reason"] = r.Reason
		}
		if r.Stderr != "" {
			m["stderr_tail"] = firstLine(r.Stderr, 2000)
		}
		reqs = append(reqs, m)
	}
	out["requests"] = reqs
	vulns := listDependencyVulns(o.Vulnerabilities)
	out["vulnerabilities"] = vulns
	out["truncated"] = len(o.Vulnerabilities) > depScanMaxListed
	return out
}

func listDependencyVulns(vulns []depscan.Vulnerability) []map[string]any {
	sorted := append([]depscan.Vulnerability(nil), vulns...)
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := rank[sorted[i].Severity.Rating], rank[sorted[j].Severity.Rating]
		if ri != rj {
			return ri < rj
		}
		return sorted[i].ID < sorted[j].ID
	})
	if len(sorted) > depScanMaxListed {
		sorted = sorted[:depScanMaxListed]
	}
	out := make([]map[string]any, 0, len(sorted))
	for _, v := range sorted {
		m := map[string]any{
			"id":      v.ID,
			"aliases": v.Aliases,
			"cves":    v.CVEs,
			"ghsas":   v.GHSAs,
			"summary": firstLine(v.Summary, 500),
			"severity": map[string]any{
				"rating":       v.Severity.Rating,
				"cvss_score":   v.Severity.Score,
				"score_known":  v.Severity.ScoreKnown,
				"cvss_vector":  v.Severity.Vector,
				"cvss_version": v.Severity.Version,
				"source":       v.Severity.Source,
			},
			"sources": v.Sources,
		}
		if d := strings.TrimSpace(v.Details); d != "" {
			m["details"] = firstLine(d, 2000)
		}
		refs := make([]map[string]string, 0, len(v.References))
		for i, r := range v.References {
			if i >= 10 {
				break
			}
			refs = append(refs, map[string]string{"type": r.Type, "url": r.URL})
		}
		m["references"] = refs
		pkgs := make([]map[string]any, 0, len(v.Packages))
		for _, p := range v.Packages {
			pm := map[string]any{
				"name":           p.Name,
				"version":        p.Version,
				"ecosystem":      p.Ecosystem,
				"source":         p.Source,
				"fixed_versions": p.FixedVersions,
			}
			if len(p.Ranges) > 0 {
				ranges := make([]string, 0, len(p.Ranges))
				for _, r := range p.Ranges {
					if t := r.Text(); t != "" {
						ranges = append(ranges, t)
					}
				}
				pm["affected_ranges"] = ranges
			}
			pkgs = append(pkgs, pm)
		}
		m["packages"] = pkgs
		out = append(out, m)
	}
	return out
}

// recordDependencyFindings writes one finding per scored vulnerability/package
// instance, skipping names that already exist in this exploration. Unscored
// vulnerabilities are returned for the caller instead of being given an
// invented severity.
func (t *ToolSet) recordDependencyFindings(ctx context.Context, vulns []depscan.Vulnerability, intentID int64) (recorded, existing int, unscored []string, errs []string) {
	names, err := t.findingNames()
	if err != nil {
		return 0, 0, nil, []string{"list existing findings: " + err.Error()}
	}
	for _, v := range vulns {
		pkgs := v.Packages
		if len(pkgs) == 0 {
			pkgs = []depscan.AffectedPackage{{Source: firstStringOf(v.Sources)}}
		}
		for _, p := range pkgs {
			if !v.Severity.Rated() {
				unscored = append(unscored, unscoredLabel(v, p))
				continue
			}
			name := depFindingName(v, p)
			if names[name] {
				existing++
				continue
			}
			if recorded >= depScanMaxFindings {
				errs = append(errs, fmt.Sprintf("finding cap of %d reached; remaining vulnerabilities were not recorded", depScanMaxFindings))
				return recorded, existing, unscored, errs
			}
			input := db.RecordFindingInput{
				TaskID:    t.taskID,
				IntentID:  intentID,
				VulnClass: "dependency",
				Name:      name,
				Severity:  v.Severity.Rating,
				Summary:   depFindingSummary(v, p),
				Evidence:  depFindingEvidence(v, p),
				Worker:    t.worker,
				Dedup:     true, // a repeated scan returns the existing finding
			}
			var rec *db.RecordedFinding
			if t.findingRecorder != nil {
				rec, err = t.findingRecorder.Record(ctx, input, nil)
			} else {
				rec, err = t.ts.RecordFinding(ctx, input)
			}
			if err != nil {
				errs = append(errs, name+": "+err.Error())
				continue
			}
			names[name] = true
			if rec != nil && rec.Deduplicated {
				existing++
				continue
			}
			recorded++
			t.writes.Findings++
			if t.notifyFinding != nil {
				iid := intentID
				if iid <= 0 {
					iid = t.ownerNode
				}
				t.notifyFinding(iid, input.Summary)
			} else if t.notify != nil {
				t.notify()
			}
		}
	}
	return recorded, existing, unscored, errs
}

// findingNames lists the finding names already in this exploration, paging the
// same way recordScanFacts does.
func (t *ToolSet) findingNames() (map[string]bool, error) {
	names := map[string]bool{}
	for before, more := int64(0), true; more; {
		nodes, hasMore, err := t.ts.ListByKindPage(db.KindFinding, before, 500)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			var p struct {
				Name    string `json:"name"`
				Summary string `json:"summary"`
			}
			if json.Unmarshal(n.Payload, &p) == nil {
				if p.Name != "" {
					names[p.Name] = true
				}
				if p.Summary != "" {
					names[p.Summary] = true
				}
			}
			before = n.ID
		}
		more = hasMore && len(nodes) > 0
	}
	return names, nil
}

func depFindingName(v depscan.Vulnerability, p depscan.AffectedPackage) string {
	subject := strings.TrimSpace(p.Name)
	if subject != "" && p.Version != "" {
		subject += "@" + p.Version
	} else if subject == "" {
		subject = strings.TrimSpace(p.Source)
	}
	if subject == "" {
		subject = "dependency"
	}
	id := strings.TrimSpace(v.ID)
	if len(v.CVEs) > 0 {
		id = v.CVEs[0]
	} else if len(v.GHSAs) > 0 {
		id = v.GHSAs[0]
	}
	if id == "" {
		id = "unknown-id"
	}
	name := fmt.Sprintf("Vulnerable dependency: %s (%s)", subject, id)
	return truncateRunes(name, 200)
}

func depFindingSummary(v depscan.Vulnerability, p depscan.AffectedPackage) string {
	text := strings.TrimSpace(v.Summary)
	if text == "" {
		text = firstLine(v.Details, 200)
	}
	if text == "" {
		text = "known vulnerability in a dependency"
	}
	subject := p.Name
	if subject == "" {
		subject = p.Source
	}
	sev := v.Severity.Rating
	if v.Severity.ScoreKnown {
		if v.Severity.Version != "" {
			sev = fmt.Sprintf("%s, CVSS %.1f (v%s)", sev, v.Severity.Score, v.Severity.Version)
		} else {
			sev = fmt.Sprintf("%s, CVSS %.1f", sev, v.Severity.Score)
		}
	}
	return truncateRunes(fmt.Sprintf("%s: %s (severity %s)", subject, text, sev), 1000)
}

func depFindingEvidence(v depscan.Vulnerability, p depscan.AffectedPackage) string {
	var b strings.Builder
	b.WriteString("OSV-Scanner dependency finding\n")
	fmt.Fprintf(&b, "Vulnerability: %s\n", v.ID)
	aliases := v.Aliases
	for _, id := range append(append([]string(nil), v.CVEs...), v.GHSAs...) {
		aliases = union(sourceList(aliases), []string{id})
	}
	if len(aliases) > 0 {
		fmt.Fprintf(&b, "Aliases: %s\n", strings.Join(aliases, ", "))
	}
	if p.Name != "" {
		fmt.Fprintf(&b, "Package: %s", p.Name)
		if p.Version != "" {
			fmt.Fprintf(&b, "@%s", p.Version)
		}
		if p.Ecosystem != "" {
			fmt.Fprintf(&b, " (%s)", p.Ecosystem)
		}
		b.WriteString("\n")
	}
	sources := v.Sources
	if p.Source != "" {
		sources = union(sourceList(sources), []string{p.Source})
	}
	if len(sources) > 0 {
		fmt.Fprintf(&b, "Source: %s\n", strings.Join(sources, ", "))
	}
	if len(p.FixedVersions) > 0 {
		fmt.Fprintf(&b, "Fixed versions: %s\n", strings.Join(p.FixedVersions, ", "))
	}
	var ranges []string
	for _, r := range p.Ranges {
		if text := r.Text(); text != "" {
			ranges = append(ranges, text)
		}
	}
	if len(ranges) > 0 {
		fmt.Fprintf(&b, "Affected ranges: %s\n", strings.Join(ranges, "; "))
	}
	switch {
	case v.Severity.ScoreKnown:
		ver := ""
		if v.Severity.Version != "" {
			ver = ", v" + v.Severity.Version
		}
		fmt.Fprintf(&b, "Severity: %s (CVSS %.1f%s)\nCVSS vector: %s\n", v.Severity.Rating, v.Severity.Score, ver, v.Severity.Vector)
	case v.Severity.Vector != "":
		fmt.Fprintf(&b, "Severity: %s (vector not scored: %s)\n", v.Severity.Rating, v.Severity.Vector)
	default:
		fmt.Fprintf(&b, "Severity: %s (source: %s)\n", v.Severity.Rating, v.Severity.Source)
	}
	if s := strings.TrimSpace(v.Summary); s != "" {
		fmt.Fprintf(&b, "Summary: %s\n", s)
	}
	if d := strings.TrimSpace(v.Details); d != "" {
		fmt.Fprintf(&b, "Details: %s\n", truncateRunes(d, 3000))
	}
	if len(v.References) > 0 {
		b.WriteString("References:\n")
		for i, r := range v.References {
			if i >= 10 {
				break
			}
			fmt.Fprintf(&b, "- %s %s\n", r.Type, r.URL)
		}
	}
	return b.String()
}

func unscoredLabel(v depscan.Vulnerability, p depscan.AffectedPackage) string {
	subject := p.Name
	if subject != "" && p.Version != "" {
		subject += "@" + p.Version
	}
	if subject == "" {
		subject = firstStringOf(v.Sources)
	}
	if subject == "" {
		subject = "dependency"
	}
	return fmt.Sprintf("%s %s (severity unknown)", v.ID, subject)
}

func scanCompleted(s depscan.Status) bool {
	return s == depscan.StatusNoVulnerabilities || s == depscan.StatusVulnerabilities
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func sourceList(list []string) []string {
	return append([]string(nil), list...)
}

func firstStringOf(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// union mirrors depscan's internal merge for evidence sources.
func union(dst, src []string) []string {
	seen := make(map[string]bool, len(dst))
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range src {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}
