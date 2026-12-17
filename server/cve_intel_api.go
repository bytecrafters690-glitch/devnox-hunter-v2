package server

// Automated CVE checks against a task's recorded evidence. Two deterministic
// sources are evaluated without operator input:
//   * NVD CPE data: the recorded product/version is compared with the advisory's
//     exact version or start/end range; the verdict is affected / review.
//   * recorded dependency findings that name a CVE are treated as affected
//     evidence (the scanner already made that determination).
// Each match carries KEV, EPSS, Exploit-DB counts and, when the curated corpus
// has one, the safe verify_finding template. No exploit code runs here.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cvekb"
)

var (
	intelVersionRe = regexp.MustCompile(`\b\d+(?:\.\d+){1,3}[a-z0-9]*\b`)
	intelWordRe    = regexp.MustCompile(`[a-z0-9]+`)
	intelCVERe     = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
)

var intelStopwords = map[string]bool{
	"the": true, "and": true, "with": true, "from": true, "server": true, "service": true,
	"web": true, "http": true, "https": true, "default": true, "page": true, "home": true,
	"index": true, "admin": true, "login": true, "app": true, "application": true,
	"system": true, "version": true, "unknown": true, "null": true, "none": true,
	"error": true, "portal": true, "dashboard": true, "console": true, "welcome": true,
	"window": true, "management": true, "manager": true, "client": true, "site": true,
	"powered": true, "using": true, "open": true, "source": true,
}

type intelMatch struct {
	CVE        string             `json:"cve"`
	Status     string             `json:"status"` // affected | review
	Confidence string             `json:"confidence"`
	Reason     string             `json:"reason"`
	MatchedOn  string             `json:"matched_on,omitempty"`
	Version    string             `json:"version,omitempty"`
	AssetID    int64              `json:"asset_id,omitempty"`
	AssetLabel string             `json:"asset_label,omitempty"`
	FindingIDs []int64            `json:"finding_ids,omitempty"`
	Title      string             `json:"title,omitempty"`
	Severity   string             `json:"severity,omitempty"`
	Curated    bool               `json:"curated,omitempty"`
	Check      *cvekb.CheckResult `json:"check,omitempty"`
	Intel      cveIntel           `json:"intel"`
}

type intelCPERow struct {
	cve, vendor, product, version          string
	startIncl, startExcl, endIncl, endExcl string
}

// intelSignals flattens the recorded asset signals with a readable source name.
func intelSignals(a cvekb.Asset) []struct{ source, value string } {
	var out []struct{ source, value string }
	add := func(source, v string) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, struct{ source, value string }{source, v})
		}
	}
	add("service", a.ServiceName)
	add("app", a.AppName)
	add("page title", a.PageTitle)
	for _, t := range a.Technologies {
		add("technology", t)
	}
	return out
}

// intelTokens produces product-name candidates: adjacent word pairs (NVD product
// names are snake_case, e.g. http_server) plus distinctive single words.
func intelTokens(label string) []string {
	words := intelWordRe.FindAllString(strings.ToLower(label), -1)
	if len(words) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(words)*2)
	add := func(t string) {
		if len(t) < 3 || seen[t] || intelStopwords[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for i := 0; i+1 < len(words); i++ {
		if words[i] == "" || words[i+1] == "" {
			continue
		}
		add(words[i] + "_" + words[i+1])
	}
	for _, w := range words {
		if len(w) >= 5 && !intelStopwords[w] {
			add(w)
		}
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func intelVersion(label string) string {
	for _, v := range intelVersionRe.FindAllString(strings.ToLower(label), -1) {
		if strings.Count(v, ".") >= 1 {
			return v
		}
	}
	return ""
}

func intelVersionSegments(v string) []string {
	return intelWordRe.FindAllString(strings.ToLower(strings.TrimSpace(v)), -1)
}

// compareVersions compares numeric/alpha segments without guessing vendor rules.
func compareVersions(a, b string) int {
	as, bs := intelVersionSegments(a), intelVersionSegments(b)
	for i := 0; i < len(as) && i < len(bs); i++ {
		ai, aerr := strconv.Atoi(as[i])
		bi, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil:
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
		default:
			if as[i] != bs[i] {
				if as[i] < bs[i] {
					return -1
				}
				return 1
			}
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// intelCPEVerdict evaluates one CPE row against an asset version.
// ok=false means the row does not apply (version outside the range).
func intelCPEVerdict(row intelCPERow, version string) (status, reason string, ok bool) {
	hasRange := row.startIncl != "" || row.startExcl != "" || row.endIncl != "" || row.endExcl != ""
	if row.version == "" && !hasRange {
		if version == "" {
			return "review", "the product matches an NVD CPE with no version constraint; the asset version was not recorded", true
		}
		return "affected", "the NVD CPE places this product in the affected set for all versions", true
	}
	if version == "" {
		return "review", "the product matches an NVD CPE but the asset version was not recorded", true
	}
	if row.version != "" && !strings.Contains(row.version, "*") {
		if compareVersions(version, row.version) == 0 {
			return "affected", "version " + version + " equals the affected CPE version " + row.version, true
		}
		if !hasRange {
			return "", "", false
		}
	}
	inside := true
	if row.startIncl != "" {
		inside = inside && compareVersions(version, row.startIncl) >= 0
	}
	if row.startExcl != "" {
		inside = inside && compareVersions(version, row.startExcl) > 0
	}
	if row.endIncl != "" {
		inside = inside && compareVersions(version, row.endIncl) <= 0
	}
	if row.endExcl != "" {
		inside = inside && compareVersions(version, row.endExcl) < 0
	}
	if !inside {
		return "", "", false
	}
	var parts []string
	if row.startIncl != "" {
		parts = append(parts, ">="+row.startIncl)
	}
	if row.startExcl != "" {
		parts = append(parts, ">"+row.startExcl)
	}
	if row.endIncl != "" {
		parts = append(parts, "<="+row.endIncl)
	}
	if row.endExcl != "" {
		parts = append(parts, "<"+row.endExcl)
	}
	return "affected", "version " + version + " is inside the NVD affected range (" + strings.Join(parts, " ") + ")", true
}

func intelSeverityRank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

func intelCuratedIndex() map[string]cvekb.Entry {
	corpus, err := cvekb.Load()
	if err != nil {
		return nil
	}
	out := make(map[string]cvekb.Entry, len(corpus.Entries))
	for _, e := range corpus.Entries {
		out[e.CVE] = e
	}
	return out
}

// nvdMatchesForAssets reads NVD CPE rows for the asset product tokens.
func (s *Server) nvdMatchesForAssets(ctx context.Context, assets []cvekb.Asset, perAsset int) ([]intelMatch, bool) {
	type candidate struct {
		asset   cvekb.Asset
		signal  string
		version string
	}
	var cands []candidate
	tokenSet := map[string]bool{}
	for _, a := range assets {
		for _, sig := range intelSignals(a) {
			v := intelVersion(sig.value)
			cands = append(cands, candidate{asset: a, signal: sig.value, version: v})
			for _, t := range intelTokens(sig.value) {
				tokenSet[t] = true
			}
		}
	}
	if len(cands) == 0 || len(tokenSet) == 0 {
		return nil, false
	}
	tokens := make([]string, 0, len(tokenSet))
	for t := range tokenSet {
		tokens = append(tokens, t)
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT c.cve, c.vendor, c.product, c.version,
       c.version_start_incl, c.version_start_excl, c.version_end_incl, c.version_end_excl,
       n.cvss_score, n.cvss_severity, n.description
FROM nvd_cve_cpes c
JOIN nvd_cves n ON n.cve = c.cve
LEFT JOIN kev_vulnerabilities k ON k.cve = c.cve
LEFT JOIN epss_scores e ON e.cve = c.cve
WHERE c.product = ANY($1::text[])
  AND c.vulnerable
  AND (c.version <> '' OR c.version_start_incl <> '' OR c.version_start_excl <> ''
       OR c.version_end_incl <> '' OR c.version_end_excl <> '' OR k.cve IS NOT NULL)
  AND (k.cve IS NOT NULL OR coalesce(n.cvss_score,0) >= 6.0 OR coalesce(e.score,0) >= 0.05)
ORDER BY (k.cve IS NOT NULL) DESC, coalesce(n.cvss_score,0) DESC, c.cve DESC
LIMIT 6000`, tokens)
	if err != nil {
		log.Printf("[intel] nvd asset match: %v", err)
		return nil, false
	}
	defer rows.Close()
	type cveRow struct {
		row   intelCPERow
		score sql.NullFloat64
		sev   string
		desc  string
	}
	var all []cveRow
	for rows.Next() {
		var r cveRow
		if err := rows.Scan(&r.row.cve, &r.row.vendor, &r.row.product, &r.row.version,
			&r.row.startIncl, &r.row.startExcl, &r.row.endIncl, &r.row.endExcl,
			&r.score, &r.sev, &r.desc); err != nil {
			log.Printf("[intel] nvd asset scan: %v", err)
			return nil, false
		}
		all = append(all, r)
	}
	if len(all) == 0 {
		return nil, false
	}

	byCVE := map[string][]cveRow{}
	for _, r := range all {
		byCVE[r.row.cve] = append(byCVE[r.row.cve], r)
	}
	type key struct {
		cve     string
		assetID int64
		signal  string
	}
	seen := map[key]intelMatch{}
	order := make([]key, 0)
	for _, c := range cands {
		// Restrict rows to the products this signal names, then evaluate ranges.
		signalTokens := map[string]bool{}
		for _, t := range intelTokens(c.signal) {
			signalTokens[t] = true
		}
		added := 0
		for cve, rs := range byCVE {
			if added >= perAsset*3 {
				break
			}
			for _, r := range rs {
				if !signalTokens[r.row.product] {
					continue
				}
				status, reason, ok := intelCPEVerdict(r.row, c.version)
				if !ok {
					continue
				}
				k := key{cve, c.asset.ID, c.signal}
				m, dup := seen[k]
				rank := intelSeverityRank(r.sev)
				if dup && intelSeverityRank(m.Severity) >= rank {
					continue
				}
				m = intelMatch{
					CVE: cve, Status: status, Confidence: "high", Reason: reason,
					MatchedOn: r.row.product, Version: c.version,
					AssetID: c.asset.ID, AssetLabel: cvekb.AssetLabel(c.asset),
					Severity: strings.ToUpper(r.sev), Title: truncateRunes(r.desc, 220),
				}
				if status == "review" {
					m.Confidence = "low"
				}
				if !dup {
					order = append(order, k)
				}
				seen[k] = m
				added++
				break
			}
		}
	}
	out := make([]intelMatch, 0, len(order))
	for _, k := range order {
		out = append(out, seen[k])
	}
	return out, len(all) >= 6000
}

// recordedFindingMatches turns dependency findings that name a CVE into
// affected evidence, independent of NVD coverage.
func recordedFindingMatches(findings []cvekb.Finding) []intelMatch {
	out := []intelMatch{}
	for _, f := range findings {
		ids := intelCVERe.FindAllString(f.Name+" "+f.VulnClass, -1)
		if len(ids) == 0 {
			continue
		}
		seen := map[string]bool{}
		for _, raw := range ids {
			cve := strings.ToUpper(raw)
			if seen[cve] {
				continue
			}
			seen[cve] = true
			m := intelMatch{
				CVE: cve, Status: "affected", Confidence: "high",
				Reason:     "a recorded dependency finding names this CVE",
				FindingIDs: []int64{f.ID},
			}
			if len(f.AssetIDs) > 0 {
				m.AssetID = f.AssetIDs[0]
			}
			out = append(out, m)
		}
	}
	return out
}

func (s *Server) mergeIntelMatches(ctx context.Context, matches []intelMatch, byID map[int64]cvekb.Asset) []intelMatch {
	if len(matches) == 0 {
		return matches
	}
	cves := make([]string, 0, len(matches))
	for _, m := range matches {
		cves = append(cves, m.CVE)
	}
	intel := s.loadCVIntel(ctx, cves)
	curated := intelCuratedIndex()
	for i := range matches {
		m := &matches[i]
		if in, ok := intel[m.CVE]; ok {
			m.Intel = in
			if m.Title == "" {
				m.Title = truncateRunes(in.Description, 220)
			}
			if m.Severity == "" {
				m.Severity = in.Severity
			}
		}
		if e, ok := curated[m.CVE]; ok {
			m.Curated = true
			// A curated title is more precise than a truncated NVD description.
			m.Title = e.Title
			if m.Severity == "" {
				m.Severity = strings.ToUpper(e.Severity)
			}
			if a, ok := byID[m.AssetID]; ok {
				m.Check = cvekb.CheckForAsset(e, a)
			}
		}
	}
	return matches
}

var errIntelNoAssetStore = errors.New("asset store not enabled")

// computeTaskIntel evaluates both deterministic checks for one task and returns
// the API payload. It is read-only and shared by the HTTP handler, the
// post-finding auto-trigger and the agent's cve_lookup tool.
func (s *Server) computeTaskIntel(ctx context.Context, taskID int64, limit int) (map[string]any, error) {
	assets := s.m.Assets()
	if assets == nil {
		return nil, errIntelNoAssetStore
	}
	if limit <= 0 {
		limit = 60
	}
	if limit > 200 {
		limit = 200
	}
	cveAssets, cveFindings, err := assets.CVEMatchInput(taskID)
	if err != nil {
		return nil, fmt.Errorf("load task %d input: %w", taskID, err)
	}

	nvdMatches, truncated := s.nvdMatchesForAssets(ctx, cveAssets, 12)
	matches := append(recordedFindingMatches(cveFindings), nvdMatches...)

	// Dedupe by (cve, asset); a recorded finding outranks a fingerprint lead.
	type key struct {
		cve     string
		assetID int64
	}
	merged := map[key]intelMatch{}
	order := make([]key, 0)
	for _, m := range matches {
		k := key{m.CVE, m.AssetID}
		prev, dup := merged[k]
		if dup {
			if prev.Status == "affected" && m.Status != "affected" {
				prev.FindingIDs = append(prev.FindingIDs, m.FindingIDs...)
				prev.Reason = prev.Reason + "; " + m.Reason
				merged[k] = prev
			} else if m.Status == "affected" && prev.Status != "affected" {
				m.FindingIDs = append(m.FindingIDs, prev.FindingIDs...)
				merged[k] = m
			}
			continue
		}
		merged[k] = m
		order = append(order, k)
	}

	byID := make(map[int64]cvekb.Asset, len(cveAssets))
	for _, a := range cveAssets {
		byID[a.ID] = a
	}
	out := make([]intelMatch, 0, len(order))
	for _, k := range order {
		m := merged[k]
		if m.AssetLabel == "" && m.AssetID != 0 {
			if a, ok := byID[m.AssetID]; ok {
				m.AssetLabel = cvekb.AssetLabel(a)
			}
		}
		out = append(out, m)
	}
	out = s.mergeIntelMatches(ctx, out, byID)

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		akev, bkev := a.Intel.KEV != nil, b.Intel.KEV != nil
		if akev != bkev {
			return akev
		}
		ap, bp := 0.0, 0.0
		if a.Intel.EPSS != nil {
			ap = a.Intel.EPSS.Score
		}
		if b.Intel.EPSS != nil {
			bp = b.Intel.EPSS.Score
		}
		if ap != bp {
			return ap > bp
		}
		if ar, br := intelSeverityRank(a.Severity), intelSeverityRank(b.Severity); ar != br {
			return ar > br
		}
		return a.CVE < b.CVE
	})
	if len(out) > limit {
		out = out[:limit]
		truncated = true
	}

	var findingsRecorded int
	_ = s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&findingsRecorded)

	return map[string]any{
		"local_vulnerability_leads": s.knowledge.MatchAssets(cveAssets, limit),
		"assets_seen":               len(cveAssets), "findings_seen": len(cveFindings),
		"findings_recorded": findingsRecorded,
		"count":             len(out), "matches": out, "truncated": truncated,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"note":         "Automated checks: NVD CPE version ranges are evaluated against the recorded asset version; a recorded finding that names a CVE counts as affected evidence. status=affected is a lead, not a verified finding. check (when present) is the curated safe verify_finding template.",
	}, nil
}

// taskCVEIntel serves the automatic checks for one task. A fresh background
// snapshot is served when available; ?refresh=1 forces a live recompute.
func (s *Server) taskCVEIntel(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), intelSnapshotLimit)
	if limit <= 0 {
		limit = intelSnapshotLimit
	}
	if limit > 200 {
		limit = 200
	}
	refresh := q.Get("refresh") == "1"

	if !refresh && limit == intelSnapshotLimit {
		if payload, at, ok := s.loadIntelSnapshot(r.Context(), taskID); ok && time.Since(at) < intelSnapshotTTL {
			payload["generated_at"] = at.UTC().Format(time.RFC3339)
			payload["cached"] = true
			writeJSON(w, 200, payload)
			return
		}
	}

	payload, err := s.computeTaskIntel(r.Context(), taskID, limit)
	if err != nil {
		if errors.Is(err, errIntelNoAssetStore) {
			writeErr(w, 503, "asset store not enabled")
			return
		}
		log.Printf("[intel] task %d: %v", taskID, err)
		writeErr(w, 500, "CVE intel unavailable")
		return
	}
	if limit == intelSnapshotLimit {
		if err := s.storeIntelSnapshot(r.Context(), taskID, payload); err != nil {
			log.Printf("[intel] task %d snapshot: %v", taskID, err)
		}
	}
	writeJSON(w, 200, payload)
}
