package depscan

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SARIFImport is the result of reading a SARIF 2.x log.
type SARIFImport struct {
	Vulnerabilities []Vulnerability
	Runs            int
	Skipped         int
}

type sarifLog struct {
	Version string          `json:"version"`
	Runs    json.RawMessage `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                     `json:"id"`
	Name                 string                     `json:"name"`
	ShortDescription     sarifText                  `json:"shortDescription"`
	FullDescription      sarifText                  `json:"fullDescription"`
	Help                 sarifText                  `json:"help"`
	Properties           map[string]json.RawMessage `json:"properties"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifResult struct {
	RuleID     string                     `json:"ruleId"`
	RuleIndex  *int                       `json:"ruleIndex"`
	Level      string                     `json:"level"`
	Message    sarifText                  `json:"message"`
	Locations  []sarifLocation            `json:"locations"`
	Properties map[string]json.RawMessage `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

// ParseSARIF parses a SARIF 2.x log (osv-scanner --format sarif, or any SARIF
// producer) into the same vulnerability model the OSV reader fills. SARIF does
// not carry fixed versions reliably; they come from a package property when the
// producer writes one and stay empty otherwise.
func ParseSARIF(data []byte) (SARIFImport, error) {
	var out SARIFImport
	if len(strings.TrimSpace(string(data))) == 0 {
		return out, fmt.Errorf("empty SARIF input")
	}
	var top sarifLog
	if err := json.Unmarshal(data, &top); err != nil {
		return out, fmt.Errorf("SARIF is not valid JSON: %w", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(top.Version), "2.") {
		return out, fmt.Errorf("unsupported SARIF version %q (expected 2.x)", top.Version)
	}
	if len(top.Runs) == 0 || string(top.Runs) == "null" {
		return out, fmt.Errorf("SARIF has no runs array")
	}
	var runs []sarifRun
	if err := json.Unmarshal(top.Runs, &runs); err != nil {
		return out, fmt.Errorf("SARIF runs is not an array: %w", err)
	}

	idx := map[string]int{}
	for _, run := range runs {
		out.Runs++
		rules := run.Tool.Driver.Rules
		for _, res := range run.Results {
			v, ok := normalizeSARIF(res, rules)
			if !ok {
				out.Skipped++
				continue
			}
			if i, ok := idx[v.ID]; ok {
				mergeInto(&out.Vulnerabilities[i], v)
				continue
			}
			idx[v.ID] = len(out.Vulnerabilities)
			out.Vulnerabilities = append(out.Vulnerabilities, v)
		}
	}
	return out, nil
}

func normalizeSARIF(res sarifResult, rules []sarifRule) (Vulnerability, bool) {
	var rule *sarifRule
	if res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(rules) {
		rule = &rules[*res.RuleIndex]
	}
	var ruleByID *sarifRule
	if rule == nil {
		for i := range rules {
			if res.RuleID != "" && strings.EqualFold(rules[i].ID, res.RuleID) {
				ruleByID = &rules[i]
				break
			}
		}
		rule = ruleByID
	}

	id := strings.TrimSpace(res.RuleID)
	if id == "" && rule != nil {
		id = strings.TrimSpace(rule.ID)
	}
	if id == "" && rule != nil {
		id = strings.TrimSpace(rule.Name)
	}
	if id == "" {
		return Vulnerability{}, false
	}
	if res.RuleID == "" && rule != nil && rule.Name != "" {
		id = strings.TrimSpace(rule.Name)
	}

	var ruleProps map[string]json.RawMessage
	var aliases []string
	if rule != nil {
		ruleProps = rule.Properties
		aliases = append(aliases, stringList(ruleProps["tags"])...)
	}
	aliases = append(aliases, stringList(res.Properties["tags"])...)
	var aliasIDs []string
	for _, a := range aliases {
		up := strings.ToUpper(a)
		if strings.HasPrefix(up, "CVE-") || strings.HasPrefix(up, "GHSA-") {
			aliasIDs = unionStrings(aliasIDs, []string{a})
		}
	}
	cves, ghsas := splitIdentifiers(id, aliasIDs)

	v := Vulnerability{
		ID:       id,
		Aliases:  aliasIDs,
		CVEs:     cves,
		GHSAs:    ghsas,
		Severity: severityFromSARIF(res.Level, res.Properties, ruleProps),
	}
	if v.Severity.Rating == "unknown" && rule != nil {
		v.Severity = severityFromSARIF(strings.ToLower(rule.DefaultConfiguration.Level), nil, ruleProps)
	}

	if msg := strings.TrimSpace(res.Message.Text); msg != "" {
		v.Summary = firstLine(msg)
		v.Details = msg
	}
	if rule != nil {
		if v.Summary == "" {
			v.Summary = strings.TrimSpace(rule.ShortDescription.Text)
		}
		if d := strings.TrimSpace(rule.FullDescription.Text); d != "" {
			if v.Details == "" {
				v.Details = d
			}
		} else if h := strings.TrimSpace(rule.Help.Text); h != "" && v.Details == "" {
			v.Details = h
		}
	}

	for _, loc := range res.Locations {
		uri := strings.TrimSpace(loc.PhysicalLocation.ArtifactLocation.URI)
		if uri != "" {
			v.Sources = unionStrings(v.Sources, []string{uri})
		}
	}

	pkg := AffectedPackage{Source: firstString(v.Sources)}
	props := mergeProps(ruleProps, res.Properties)
	pkg.Name = propString(props, "package", "package_name", "packageName")
	pkg.Version = propString(props, "version", "package_version", "packageVersion", "installed_version")
	pkg.Ecosystem = propString(props, "ecosystem")
	pkg.FixedVersions = stringList(firstProp(props, "fixed_versions", "fixedVersions", "fixed_version", "fixedVersion"))
	if pkg.Name != "" || pkg.Version != "" {
		v.Packages = []AffectedPackage{pkg}
	}
	return v, true
}

// severityFromSARIF prefers the GitHub code-scanning "security-severity" CVSS
// score; otherwise it maps the SARIF level. It never invents a score.
func severityFromSARIF(level string, props ...map[string]json.RawMessage) Severity {
	for _, p := range props {
		if p == nil {
			continue
		}
		if f, ok := rawScore(p["security-severity"]); ok {
			return Severity{
				Rating:     Rating(f),
				Score:      f,
				ScoreKnown: true,
				Source:     "sarif",
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return Severity{Rating: "high", Source: "sarif"}
	case "warning":
		return Severity{Rating: "medium", Source: "sarif"}
	case "note":
		return Severity{Rating: "low", Source: "sarif"}
	case "none":
		return Severity{Rating: "none", Source: "sarif"}
	}
	return Severity{Rating: "unknown", Source: "unknown"}
}

func mergeProps(maps ...map[string]json.RawMessage) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, m := range maps {
		for k, v := range m {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

func firstProp(props map[string]json.RawMessage, keys ...string) json.RawMessage {
	for _, k := range keys {
		if raw, ok := props[k]; ok && len(raw) > 0 && string(raw) != "null" {
			return raw
		}
	}
	return nil
}

func propString(props map[string]json.RawMessage, keys ...string) string {
	raw := firstProp(props, keys...)
	if raw == nil {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

// stringList accepts a JSON string or array of strings.
func stringList(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		return []string{strings.TrimSpace(s)}
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		out := make([]string, 0, len(list))
		for _, v := range list {
			if strings.TrimSpace(v) != "" {
				out = append(out, strings.TrimSpace(v))
			}
		}
		return out
	}
	return nil
}

// rawScore accepts a JSON number or a numeric string.
func rawScore(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil {
		return f, f >= 0 && f <= 10
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if v, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && v >= 0 && v <= 10 {
			return v, true
		}
	}
	return 0, false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func firstString(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}
