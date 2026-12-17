// Package depscan is ARTEX's native adapter for Google's OSV-Scanner.
//
// It wraps the official binary, never a shell: every invocation goes through
// exec.CommandContext with an explicit argv, a timeout, stdout and stderr kept
// apart, and a scan of the working tree confined by the caller. It parses the
// scanner's JSON and SARIF output into one model, computes CVSS v3.0/v3.1 and
// v4.0 base scores from the vector (no hardcoded scores), discovers the
// dependency manifests present in the tree, and reports a Status that
// separates "no vulnerabilities", "vulnerabilities found", "failed",
// "scanner unavailable", "invalid output", "timeout", "unsupported" and
// "incomplete".
//
// The package does not download or install the scanner. The operator installs
// OSV-Scanner from an official release and points ARTEX_OSV_SCANNER at it (or
// leaves it on PATH).
package depscan

import (
	"fmt"
	"strings"
	"time"
)

// Status is the outcome of one scan request or of a whole Scan call. The
// values are stable strings: they appear in tool output the model reads.
type Status string

const (
	// StatusNoVulnerabilities: the scanner ran to completion and listed none.
	StatusNoVulnerabilities Status = "no_vulnerabilities"
	// StatusVulnerabilities: the scanner ran to completion and listed at least
	// one vulnerability instance.
	StatusVulnerabilities Status = "vulnerabilities_found"
	// StatusFailed: the scanner ran but the invocation failed (unexpected exit
	// code, or exit code 1 with no vulnerabilities in the output). Never merged
	// into a successful scan.
	StatusFailed Status = "failed"
	// StatusScannerUnavailable: the binary could not be resolved or its version
	// could not be verified.
	StatusScannerUnavailable Status = "scanner_unavailable"
	// StatusInvalidOutput: the scanner exited 0 or 1 but stdout was not the
	// expected complete JSON/SARIF document.
	StatusInvalidOutput Status = "invalid_output"
	// StatusTimeout: the scan exceeded its timeout and was terminated.
	StatusTimeout Status = "timeout"
	// StatusUnsupported: the scanner completed but found nothing it could
	// scan (no recognized manifest), or an explicitly named file is not a
	// manifest the scanner understands. This is not a clean result.
	StatusUnsupported Status = "unsupported"
	// StatusIncomplete: some scan targets completed and others failed or were
	// unsupported. Findings from the completed targets are included and
	// Partial is true, but the scan as a whole is not a success.
	StatusIncomplete Status = "incomplete"
)

// DefaultTimeout bounds one scanner invocation. ARTEX_OSV_SCANNER_TIMEOUT
// overrides it.
const DefaultTimeout = 5 * time.Minute

// MaxOutputBytes caps one scanner stdout read, matching the 256 MiB cap the
// other ARTEX ingest tools apply to scanner output.
const MaxOutputBytes = 256 << 20

// MaxScannerStderr keeps a bounded tail of stderr for failure reasons.
const MaxScannerStderr = 8 << 10

// Severity is a vulnerability's severity. ScoreKnown is false when no CVSS
// vector could be parsed (a malformed vector, for example); the vector is
// still preserved. Rating is "unknown" in that case unless an advisory label
// supplied one.
type Severity struct {
	Rating     string  // critical | high | medium | low | none | unknown
	Score      float64 // 0.0-10.0; meaningful only when ScoreKnown
	ScoreKnown bool
	Vector     string
	Version    string // "3.0", "3.1", "4.0" ...
	Source     string // cvss | database_specific | sarif | cvss_v4_unscored | cvss_v3_unscored | unknown
}

// Rated reports whether the severity carries one of the four ratings the
// findings table stores.
func (s Severity) Rated() bool {
	switch s.Rating {
	case "critical", "high", "medium", "low":
		return true
	}
	return false
}

// Reference is one advisory reference from an OSV record or SARIF rule.
type Reference struct {
	Type string
	URL  string
}

// Range is one affected interval. OSV ranges are a list of events such as
// introduced and fixed; adjacent events are combined into one interval per
// introduced → fixed/last_affected/limit pair.
type Range struct {
	Type         string
	Introduced   string
	Fixed        string
	LastAffected string
	Limit        string
}

// AffectedPackage is one package/version instance a vulnerability applies to,
// tied to the lockfile or SARIF location that produced it.
type AffectedPackage struct {
	Name          string
	Version       string
	Ecosystem     string
	Source        string // lockfile path, or SARIF artifact URI
	FixedVersions []string
	Ranges        []Range
}

// Vulnerability is the normalized record both the OSV JSON and the SARIF
// readers produce. Instances of the same advisory ID from several sources are
// merged: Packages keeps one entry per source/package/version.
type Vulnerability struct {
	ID         string
	Aliases    []string
	CVEs       []string
	GHSAs      []string
	Summary    string
	Details    string
	Severity   Severity
	References []Reference
	Packages   []AffectedPackage
	Sources    []string
	Published  string
	Modified   string
}

// IDList returns the identifiers to show a reader, most specific first: the
// OSV ID, then aliases.
func (v Vulnerability) IDList() []string {
	out := make([]string, 0, 1+len(v.Aliases))
	if v.ID != "" {
		out = append(out, v.ID)
	}
	for _, a := range v.Aliases {
		out = append(out, a)
	}
	return out
}

// RequestOutcome is what happened to one scanner invocation.
type RequestOutcome struct {
	Target          string
	Status          Status
	Reason          string
	ExitCode        int
	Vulnerabilities int
	Packages        int
	Duration        time.Duration
	Stderr          string // bounded tail, for failure diagnosis only
}

// Outcome is the result of Scan. When any request failed, Status is the most
// severe failure or StatusIncomplete when other targets still completed, and
// Partial is true if vulnerabilities from successful requests are still
// included for the caller to show, but not record as a completed scan.
type Outcome struct {
	Status          Status
	Reason          string
	ScannerVersion  string
	Requests        []RequestOutcome
	Vulnerabilities []Vulnerability
	PackagesScanned int
	SkippedEntries  int
	// Manifests lists the manifests discovered under the scanned directory
	// (directory scans only, bounded). It separates "nothing to scan" from
	// "scanned clean".
	Manifests          []Manifest
	ManifestsTruncated bool
	Partial            bool
	Duration           time.Duration
}

// HasVulnerabilities reports whether any vulnerability instance was parsed.
func (o Outcome) HasVulnerabilities() bool { return len(o.Vulnerabilities) > 0 }

// SeverityCounts counts vulnerability instances by rating, including "none"
// and "unknown".
func (o Outcome) SeverityCounts() map[string]int {
	c := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "unknown": 0}
	for _, v := range o.Vulnerabilities {
		r := v.Severity.Rating
		if _, ok := c[r]; !ok {
			r = "unknown"
		}
		c[r]++
	}
	return c
}

// mergeInto folds src into dst. Identifiers, references and packages are
// unioned; prose fields keep the first non-empty value.
func mergeInto(dst *Vulnerability, src Vulnerability) {
	dst.Aliases = unionStrings(dst.Aliases, src.Aliases)
	dst.CVEs = unionStrings(dst.CVEs, src.CVEs)
	dst.GHSAs = unionStrings(dst.GHSAs, src.GHSAs)
	dst.Sources = unionStrings(dst.Sources, src.Sources)
	if dst.Summary == "" {
		dst.Summary = src.Summary
	}
	if dst.Details == "" {
		dst.Details = src.Details
	}
	if dst.Published == "" {
		dst.Published = src.Published
	}
	if dst.Modified == "" {
		dst.Modified = src.Modified
	}
	if !dst.Severity.ScoreKnown && src.Severity.ScoreKnown {
		dst.Severity = src.Severity
	} else if dst.Severity.Rating == "unknown" && src.Severity.Rating != "unknown" {
		dst.Severity.Rating = src.Severity.Rating
		dst.Severity.Source = src.Severity.Source
		if dst.Severity.Vector == "" {
			dst.Severity.Vector = src.Severity.Vector
			dst.Severity.Version = src.Severity.Version
		}
	}
	for _, r := range src.References {
		exists := false
		for _, have := range dst.References {
			if have.URL == r.URL && have.Type == r.Type {
				exists = true
				break
			}
		}
		if !exists {
			dst.References = append(dst.References, r)
		}
	}
	for _, p := range src.Packages {
		key := p.Source + "\x00" + p.Name + "\x00" + p.Version
		exists := false
		for i := range dst.Packages {
			have := &dst.Packages[i]
			if have.Source+"\x00"+have.Name+"\x00"+have.Version == key {
				have.FixedVersions = unionStrings(have.FixedVersions, p.FixedVersions)
				have.Ranges = append(have.Ranges, p.Ranges...)
				exists = true
				break
			}
		}
		if !exists {
			dst.Packages = append(dst.Packages, p)
		}
	}
}

// MergeVulnerabilities merges lists by advisory ID, preserving first-seen
// order. Used to combine several scanner invocations into one outcome.
func MergeVulnerabilities(lists ...[]Vulnerability) []Vulnerability {
	idx := map[string]int{}
	var out []Vulnerability
	for _, list := range lists {
		for _, v := range list {
			if i, ok := idx[v.ID]; ok {
				mergeInto(&out[i], v)
				continue
			}
			idx[v.ID] = len(out)
			out = append(out, v)
		}
	}
	return out
}

// unionStrings appends values not already present, preserving order.
func unionStrings(dst, src []string) []string {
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

// splitIdentifiers pulls CVE and GHSA identifiers out of a rule/OSV id and
// alias list.
func splitIdentifiers(id string, aliases []string) (cves, ghsas []string) {
	for _, v := range append([]string{id}, aliases...) {
		up := strings.ToUpper(strings.TrimSpace(v))
		switch {
		case strings.HasPrefix(up, "CVE-"):
			cves = unionStrings(cves, []string{strings.TrimSpace(v)})
		case strings.HasPrefix(up, "GHSA-"):
			ghsas = unionStrings(ghsas, []string{strings.TrimSpace(v)})
		}
	}
	return cves, ghsas
}

// Text renders one range event pair compactly for evidence text.
func (r Range) Text() string {
	kind := r.Type
	if kind == "" {
		kind = "range"
	}
	switch {
	case r.Introduced != "" && r.Fixed != "":
		return fmt.Sprintf("%s >= %s, < %s", strings.ToLower(kind), r.Introduced, r.Fixed)
	case r.Introduced != "" && r.LastAffected != "":
		return fmt.Sprintf("%s >= %s, <= %s", strings.ToLower(kind), r.Introduced, r.LastAffected)
	case r.Fixed != "":
		return fmt.Sprintf("%s < %s", strings.ToLower(kind), r.Fixed)
	case r.Introduced != "":
		return fmt.Sprintf("%s >= %s", strings.ToLower(kind), r.Introduced)
	}
	return ""
}
