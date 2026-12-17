package depscan

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ParsedOSV is the result of reading one osv-scanner JSON document.
type ParsedOSV struct {
	Vulnerabilities []Vulnerability
	Packages        int
	Sources         int
	Skipped         int
}

// osv-scanner JSON schema (only the fields ARTEX keeps). The real scanner emits
// more keys; unknown keys are ignored by encoding/json.
type osvDocument struct {
	Results json.RawMessage `json:"results"`
}

type osvResult struct {
	Source   osvSource    `json:"source"`
	Packages []osvPackage `json:"packages"`
}

type osvSource struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type osvPackage struct {
	Package         osvPackageRef `json:"package"`
	Vulnerabilities []osvVuln     `json:"vulnerabilities"`
}

type osvPackageRef struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

type osvVuln struct {
	ID               string                     `json:"id"`
	Aliases          []string                   `json:"aliases"`
	Summary          string                     `json:"summary"`
	Details          string                     `json:"details"`
	Published        string                     `json:"published"`
	Modified         string                     `json:"modified"`
	Severity         []osvSeverity              `json:"severity"`
	References       []osvReference             `json:"references"`
	Affected         []osvAffected              `json:"affected"`
	DatabaseSpecific map[string]json.RawMessage `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvAffected struct {
	Package          osvPackageRef              `json:"package"`
	Ranges           []osvRange                 `json:"ranges"`
	Versions         []string                   `json:"versions"`
	DatabaseSpecific map[string]json.RawMessage `json:"database_specific"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

// ParseOSVJSON parses osv-scanner --format json output. The document must be a
// JSON object with a "results" array; anything else is an invalid_output
// condition the caller reports instead of treating the scan as empty.
func ParseOSVJSON(data []byte) (ParsedOSV, error) {
	var out ParsedOSV
	if len(strings.TrimSpace(string(data))) == 0 {
		return out, fmt.Errorf("empty scanner output")
	}
	var top osvDocument
	if err := json.Unmarshal(data, &top); err != nil {
		return out, fmt.Errorf("scanner output is not valid JSON: %w", err)
	}
	if len(top.Results) == 0 || string(top.Results) == "null" {
		return out, fmt.Errorf("scanner JSON has no results array")
	}
	var results []osvResult
	if err := json.Unmarshal(top.Results, &results); err != nil {
		return out, fmt.Errorf("scanner results is not an array: %w", err)
	}

	idx := map[string]int{}
	for _, res := range results {
		out.Sources++
		source := res.Source.Path
		for _, pkg := range res.Packages {
			if strings.TrimSpace(pkg.Package.Name) == "" {
				out.Skipped++
				continue
			}
			out.Packages++
			for _, raw := range pkg.Vulnerabilities {
				if strings.TrimSpace(raw.ID) == "" {
					out.Skipped++
					continue
				}
				v := normalizeOSV(raw, pkg.Package, source)
				if i, ok := idx[v.ID]; ok {
					mergeInto(&out.Vulnerabilities[i], v)
					continue
				}
				idx[v.ID] = len(out.Vulnerabilities)
				out.Vulnerabilities = append(out.Vulnerabilities, v)
			}
		}
	}
	return out, nil
}

func normalizeOSV(raw osvVuln, ref osvPackageRef, source string) Vulnerability {
	cves, ghsas := splitIdentifiers(raw.ID, raw.Aliases)
	v := Vulnerability{
		ID:         strings.TrimSpace(raw.ID),
		Aliases:    append([]string(nil), raw.Aliases...),
		CVEs:       cves,
		GHSAs:      ghsas,
		Summary:    strings.TrimSpace(raw.Summary),
		Details:    strings.TrimSpace(raw.Details),
		Published:  raw.Published,
		Modified:   raw.Modified,
		Severity:   severityFromOSV(raw),
		References: make([]Reference, 0, len(raw.References)),
	}
	for _, r := range raw.References {
		if r.URL == "" {
			continue
		}
		v.References = append(v.References, Reference{Type: r.Type, URL: r.URL})
	}
	if source != "" {
		v.Sources = []string{source}
	}
	fixed, ranges := affectedFor(raw.Affected, ref)
	v.Packages = []AffectedPackage{{
		Name:          ref.Name,
		Version:       ref.Version,
		Ecosystem:     ref.Ecosystem,
		Source:        source,
		FixedVersions: fixed,
		Ranges:        ranges,
	}}
	return v
}

// affectedFor returns the versions and range events that apply to ref. When no
// affected entry names the package, every entry is used: the OSV record is
// still about the scanned package, and dropping the ranges would be worse than
// an over-broad match.
func affectedFor(affected []osvAffected, ref osvPackageRef) ([]string, []Range) {
	var fixed []string
	var ranges []Range
	matched := false
	for _, aff := range affected {
		if !samePackage(aff.Package, ref) {
			continue
		}
		matched = true
		collectAffected(aff, &fixed, &ranges)
	}
	if !matched {
		for _, aff := range affected {
			collectAffected(aff, &fixed, &ranges)
		}
	}
	return fixed, ranges
}

// collectAffected turns each OSV range into the interval(s) its event list
// describes: events are ordered introduced → fixed/last_affected/limit, and a new
// introduced opens the next interval within the same range.
func collectAffected(aff osvAffected, fixed *[]string, ranges *[]Range) {
	for _, r := range aff.Ranges {
		var introduced string
		for _, ev := range r.Events {
			if ev.Introduced != "" {
				if introduced != "" {
					*ranges = append(*ranges, Range{Type: r.Type, Introduced: introduced})
				}
				introduced = ev.Introduced
				continue
			}
			if ev.Fixed == "" && ev.LastAffected == "" && ev.Limit == "" {
				continue
			}
			*fixed = unionStrings(*fixed, []string{ev.Fixed})
			*ranges = append(*ranges, Range{
				Type:         r.Type,
				Introduced:   introduced,
				Fixed:        ev.Fixed,
				LastAffected: ev.LastAffected,
				Limit:        ev.Limit,
			})
			introduced = ""
		}
		if introduced != "" {
			*ranges = append(*ranges, Range{Type: r.Type, Introduced: introduced})
		}
	}
}

func samePackage(a, b osvPackageRef) bool {
	if a.Name == "" {
		return true // range without a package qualifier applies to the record
	}
	if !strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(b.Name)) {
		return false
	}
	if a.Ecosystem != "" && b.Ecosystem != "" && !strings.EqualFold(a.Ecosystem, b.Ecosystem) {
		return false
	}
	return true
}

// severityFromOSV prefers a scored CVSS vector, then a numeric score, then a
// GHSA advisory label. A CVSS v4 vector is preferred over v3 when an advisory
// carries both, because it is the current standard; the chosen vector and its
// version are always preserved on the severity. An unparseable vector is kept
// verbatim as unscored rather than dropped.
func severityFromOSV(raw osvVuln) Severity {
	var v3Vector, v4Vector string
	for _, s := range raw.Severity {
		switch strings.ToUpper(strings.TrimSpace(s.Type)) {
		case "CVSS_V4":
			if v4Vector == "" {
				v4Vector = s.Score
			}
		case "CVSS_V3":
			if v3Vector == "" {
				v3Vector = s.Score
			}
		}
	}
	if v4Vector != "" {
		if cv, err := ParseCVSSV4Base(v4Vector); err == nil {
			return Severity{
				Rating:     Rating(cv.Score),
				Score:      cv.Score,
				ScoreKnown: true,
				Vector:     v4Vector,
				Version:    "4.0",
				Source:     "cvss",
			}
		}
	}
	if v3Vector != "" {
		if cv, err := ParseCVSSV3Base(v3Vector); err == nil {
			return Severity{
				Rating:     Rating(cv.Score),
				Score:      cv.Score,
				ScoreKnown: true,
				Vector:     v3Vector,
				Version:    cv.Version,
				Source:     "cvss",
			}
		}
	}
	for _, s := range raw.Severity {
		if f, ok := parseScore(s.Score); ok {
			return Severity{
				Rating:     Rating(f),
				Score:      f,
				ScoreKnown: true,
				Vector:     s.Score,
				Source:     "cvss",
			}
		}
	}

	sev := Severity{Rating: "unknown", Source: "unknown"}
	if label := advisorySeverity(raw.DatabaseSpecific); label != "" {
		sev.Rating = label
		sev.Source = "database_specific"
	}
	switch {
	case v4Vector != "":
		sev.Vector = v4Vector
		sev.Version = "4.0"
		if sev.Source == "unknown" {
			sev.Source = "cvss_v4_unscored"
		}
	case v3Vector != "":
		sev.Vector = v3Vector
		sev.Version = "3.1"
		if sev.Source == "unknown" {
			sev.Source = "cvss_v3_unscored"
		}
	}
	return sev
}

// advisorySeverity reads the GHSA-style database_specific.severity label.
func advisorySeverity(dbSpecific map[string]json.RawMessage) string {
	raw, ok := dbSpecific["severity"]
	if !ok || len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	case "none":
		return "none"
	}
	return ""
}
