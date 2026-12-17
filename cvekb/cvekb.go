// Package cvekb is ARTEX's curated vulnerability knowledge layer.
//
// The corpus is compiled into the binary from a single reviewed JSON file; it
// contains no exploit code, downloads nothing and has no update channel. An
// entry says which product and versions it concerns, what a safe, non-destructive
// check looks like (when one exists), what a human should review otherwise, and
// how to remediate. The check is expressed as inputs to the Phase 1 verification
// engine — probe kind, control request, test path, proof marker — never as a
// script ARTEX would execute.
//
// Matching is deterministic and evidence-driven: a recorded asset's technology
// string, service name, application name or page title names a product and, when
// present, a version; a recorded dependency finding may name a CVE directly.
// The model receives matches; it does not decide them.
package cvekb

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed corpus.json
var corpusBytes []byte

type Product struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
}

type Range struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// Check is the safe verification procedure of an entry, as inputs to the
// verification engine. No field is code; every request is a single baseline and
// a single test (or an out-of-band callback), sent through the platform's gates.
type Check struct {
	Probe         string `json:"probe"` // differential | reflection | open_redirect | error_differential | oob
	Method        string `json:"method,omitempty"`
	Path          string `json:"path,omitempty"` // appended to the asset base URL
	Parameter     string `json:"parameter,omitempty"`
	ParameterIn   string `json:"parameter_in,omitempty"`
	Header        string `json:"header,omitempty"`
	Payload       string `json:"payload,omitempty"`
	ProofContains string `json:"proof_contains,omitempty"`
	Intrusive     bool   `json:"intrusive,omitempty"`
	OOB           bool   `json:"oob,omitempty"`
	Expected      string `json:"expected"`
}

type Entry struct {
	CVE          string   `json:"cve"`
	Title        string   `json:"title"`
	Severity     string   `json:"severity"`
	Product      Product  `json:"product"`
	Affected     []Range  `json:"affected,omitempty"`
	AffectedNote string   `json:"affected_note,omitempty"`
	Related      []string `json:"related,omitempty"`
	Check        *Check   `json:"check,omitempty"`
	ManualReview string   `json:"manual_review,omitempty"`
	Remediation  string   `json:"remediation"`
	References   []string `json:"references"`
}

type Corpus struct {
	Version string  `json:"version"`
	Source  string  `json:"source"`
	Entries []Entry `json:"entries"`
}

var loadOnce struct {
	sync.Once
	c   *Corpus
	err error
}

// Load returns the embedded corpus, parsed and validated once.
func Load() (*Corpus, error) {
	loadOnce.Do(func() {
		loadOnce.c, loadOnce.err = parse(corpusBytes)
	})
	return loadOnce.c, loadOnce.err
}

// SHA256 is the digest of the embedded corpus bytes, reported with every lookup
// so a result can be tied to the exact knowledge revision that produced it.
func SHA256() string {
	sum := sha256.Sum256(corpusBytes)
	return hex.EncodeToString(sum[:])
}

func parse(raw []byte) (*Corpus, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var c Corpus
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("cve corpus: %w", err)
	}
	if len(c.Entries) == 0 {
		return nil, errors.New("cve corpus: no entries")
	}
	if strings.TrimSpace(c.Version) == "" {
		return nil, errors.New("cve corpus: missing version")
	}
	seen := map[string]bool{}
	for i := range c.Entries {
		e := &c.Entries[i]
		if err := validateEntry(e); err != nil {
			return nil, fmt.Errorf("cve corpus entry %d (%s): %w", i, e.CVE, err)
		}
		if seen[e.CVE] {
			return nil, fmt.Errorf("cve corpus: duplicate entry %s", e.CVE)
		}
		seen[e.CVE] = true
	}
	return &c, nil
}

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

var validProbes = map[string]bool{
	"differential": true, "reflection": true, "open_redirect": true,
	"error_differential": true, "oob": true,
}

func validateEntry(e *Entry) error {
	if !cveRe.MatchString(e.CVE) {
		return fmt.Errorf("invalid CVE id %q", e.CVE)
	}
	if strings.TrimSpace(e.Title) == "" || strings.TrimSpace(e.Remediation) == "" {
		return errors.New("title and remediation are required")
	}
	switch e.Severity {
	case "critical", "high", "medium", "low":
	default:
		return fmt.Errorf("invalid severity %q", e.Severity)
	}
	if strings.TrimSpace(e.Product.Key) == "" || len(e.Product.Aliases) == 0 {
		return errors.New("product key and aliases are required")
	}
	for _, a := range e.Product.Aliases {
		if strings.TrimSpace(a) == "" || a != strings.ToLower(a) {
			return fmt.Errorf("product alias %q must be non-empty lowercase", a)
		}
	}
	for _, r := range e.Affected {
		if r.Introduced == "" && r.Fixed == "" {
			return errors.New("affected range needs introduced or fixed")
		}
		if r.Introduced != "" && r.Fixed != "" && Compare(r.Introduced, r.Fixed) >= 0 {
			return fmt.Errorf("affected range %q..%q is empty", r.Introduced, r.Fixed)
		}
	}
	if e.Check == nil && strings.TrimSpace(e.ManualReview) == "" {
		return errors.New("an entry without a check needs manual review guidance")
	}
	if e.Check != nil {
		c := e.Check
		if !validProbes[c.Probe] {
			return fmt.Errorf("invalid probe %q", c.Probe)
		}
		if strings.TrimSpace(c.Expected) == "" {
			return errors.New("check needs an expected outcome")
		}
		if c.Path != "" && !strings.HasPrefix(c.Path, "/") {
			return fmt.Errorf("check path %q must start with /", c.Path)
		}
		if c.Probe == "oob" && !c.OOB {
			return errors.New("oob check must carry the oob flag")
		}
		if c.Method != "" && !validMethod(strings.ToUpper(c.Method)) {
			return fmt.Errorf("invalid check method %q", c.Method)
		}
	}
	if len(e.References) == 0 {
		return errors.New("at least one reference is required")
	}
	for _, ref := range e.References {
		if !strings.HasPrefix(ref, "https://") || len(strings.TrimPrefix(ref, "https://")) == 0 {
			return fmt.Errorf("reference %q must be an https URL", ref)
		}
	}
	return nil
}

func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// Asset is the recorded material a match runs over. It mirrors one assets row:
// technologies are the fingerprint list, the rest are secondary signals.
type Asset struct {
	ID           int64    `json:"id"`
	Type         string   `json:"type,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	URL          string   `json:"url,omitempty"`
	ServiceName  string   `json:"service_name,omitempty"`
	AppName      string   `json:"app_name,omitempty"`
	PageTitle    string   `json:"page_title,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
}

// Finding is the subset of a recorded finding a match needs: its identifiers
// (for dependency CVEs) and the assets it is bound to.
type Finding struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	VulnClass string  `json:"vuln_class,omitempty"`
	AssetIDs  []int64 `json:"asset_ids,omitempty"`
}

// Filters narrow and bound one lookup.
type Filters struct {
	CVE                string `json:"cve,omitempty"`
	Product            string `json:"product,omitempty"`
	Limit              int    `json:"limit,omitempty"`
	IncludeNotAffected bool   `json:"include_not_affected,omitempty"`
}

// CheckResult is the entry's safe check made concrete: the template fields, and
// a verify_finding input when the asset names a usable base URL.
type CheckResult struct {
	Probe            string         `json:"probe"`
	Method           string         `json:"method"`
	Path             string         `json:"path,omitempty"`
	ProofContains    string         `json:"proof_contains,omitempty"`
	Header           string         `json:"header,omitempty"`
	Payload          string         `json:"payload,omitempty"`
	Intrusive        bool           `json:"intrusive,omitempty"`
	OOB              bool           `json:"oob,omitempty"`
	RequiresApproval bool           `json:"requires_approval"`
	Expected         string         `json:"expected"`
	TargetURL        string         `json:"target_url,omitempty"`
	VerifyInput      map[string]any `json:"verify_finding,omitempty"`
}

// Match is one entry applied to one asset (or to a finding alone when the
// finding names no asset).
type Match struct {
	CVE          string       `json:"cve"`
	Title        string       `json:"title"`
	Severity     string       `json:"severity"`
	Status       string       `json:"status"`     // affected | review | not_affected
	Confidence   string       `json:"confidence"` // high | medium | low
	Reason       string       `json:"reason"`
	AssetID      int64        `json:"asset_id,omitempty"`
	AssetLabel   string       `json:"asset_label,omitempty"`
	MatchedOn    string       `json:"matched_on,omitempty"`
	Version      string       `json:"version,omitempty"`
	FindingIDs   []int64      `json:"finding_ids,omitempty"`
	AffectedNote string       `json:"affected_note,omitempty"`
	Related      []string     `json:"related,omitempty"`
	References   []string     `json:"references"`
	Remediation  string       `json:"remediation"`
	Check        *CheckResult `json:"check,omitempty"`
	ManualReview string       `json:"manual_review,omitempty"`
}

// Result is a bounded lookup.
type Result struct {
	Matches   []Match `json:"matches"`
	Truncated bool    `json:"truncated,omitempty"`
}

const (
	defaultLimit = 20
	maxLimit     = 50
)

// Lookup applies the corpus to recorded assets and findings under the filters.
// Pure and deterministic: same inputs, same matches in the same order.
func Lookup(c *Corpus, assets []Asset, findings []Finding, f Filters) Result {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	byID := make(map[int64]Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	productFilter := strings.ToLower(strings.TrimSpace(f.Product))

	type key struct {
		cve     string
		assetID int64
	}
	out := map[key]*Match{}
	get := func(cve string, assetID int64) *Match {
		k := key{cve, assetID}
		if m, ok := out[k]; ok {
			return m
		}
		m := &Match{CVE: cve, AssetID: assetID}
		out[k] = m
		return m
	}
	cveFindings := cveIDsByFinding(findings)

	for i := range c.Entries {
		e := &c.Entries[i]
		if f.CVE != "" && !strings.EqualFold(strings.TrimSpace(f.CVE), e.CVE) {
			continue
		}
		if productFilter != "" && !entryMatchesProduct(e, productFilter) {
			continue
		}
		entryUsed := false

		for _, fd := range findings {
			ids := cveFindings[fd.ID]
			if !containsFold(ids, e.CVE) {
				continue
			}
			targets := fd.AssetIDs
			if len(targets) == 0 {
				targets = []int64{0}
			}
			for _, aid := range targets {
				m := get(e.CVE, aid)
				m.FindingIDs = appendUnique(m.FindingIDs, fd.ID)
				entryUsed = true
			}
		}

		for _, a := range assets {
			sig, version, ok := productSignal(e, a)
			if !ok {
				continue
			}
			m := get(e.CVE, a.ID)
			m.MatchedOn = sig
			m.Version = version
			if af, known := InRange(version, e.Affected); known {
				if af {
					m.Status, m.Confidence = "affected", "high"
					m.Reason = versionRangeReason(version, e.Affected)
				} else {
					m.Status, m.Confidence = "not_affected", "high"
					m.Reason = "version " + version + " is outside the recorded affected ranges"
				}
			} else if len(e.Affected) == 0 {
				m.Status, m.Confidence = "review", "medium"
				m.Reason = "the product is present; the advisory lists fixed builds rather than a numeric range, so the version needs review"
			} else {
				m.Status, m.Confidence = "review", "low"
				m.Reason = "the product is present but no version could be read from the recorded signals"
			}
			entryUsed = true
		}
		if !entryUsed {
			continue
		}

		for k, m := range out {
			if k.cve != e.CVE || m.Title != "" {
				continue
			}
			m.Title, m.Severity = e.Title, e.Severity
			m.AffectedNote = e.AffectedNote
			m.Related = append([]string(nil), e.Related...)
			m.References = append([]string(nil), e.References...)
			m.Remediation = e.Remediation
			m.ManualReview = e.ManualReview
			var a Asset
			if k.assetID != 0 {
				a = byID[k.assetID]
				m.AssetLabel = assetLabel(a)
			}
			if e.Check != nil {
				m.Check = checkResult(e.Check, baseURL(a))
			}
			switch {
			case len(m.FindingIDs) > 0 && m.Status == "not_affected":
				// A deterministic scanner already flagged this CVE on the
				// task; the fingerprint disagreement is worth stating rather
				// than silently trusting one source.
				m.Status, m.Confidence = "affected", "medium"
				m.Reason = "a recorded finding names this CVE; the asset fingerprint (" + m.Version + ") is outside the entry's range, which usually means a different component or a stale version string"
			case len(m.FindingIDs) > 0 && m.Status == "":
				m.Status, m.Confidence = "affected", "high"
				m.Reason = "a recorded finding names this CVE"
			}
		}
	}

	res := Result{}
	for _, m := range out {
		if m.Status == "not_affected" && !f.IncludeNotAffected {
			continue
		}
		res.Matches = append(res.Matches, *m)
	}
	sort.Slice(res.Matches, func(i, j int) bool {
		a, b := res.Matches[i], res.Matches[j]
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		if a.AssetID != b.AssetID {
			return a.AssetID < b.AssetID
		}
		return a.AssetLabel < b.AssetLabel
	})
	if len(res.Matches) > limit {
		res.Matches = res.Matches[:limit]
		res.Truncated = true
	}
	for i := range res.Matches {
		sort.Slice(res.Matches[i].FindingIDs, func(a, b int) bool {
			return res.Matches[i].FindingIDs[a] < res.Matches[i].FindingIDs[b]
		})
	}
	return res
}

// entryMatchesProduct is true when the filter names the product key, its name,
// or one of its aliases.
func entryMatchesProduct(e *Entry, filter string) bool {
	if strings.Contains(strings.ToLower(e.Product.Key), filter) ||
		strings.Contains(strings.ToLower(e.Product.Name), filter) {
		return true
	}
	for _, a := range e.Product.Aliases {
		if strings.Contains(a, filter) || strings.Contains(filter, a) {
			return true
		}
	}
	return false
}

var aliasVersionRe = regexp.MustCompile(`^[vV]?([0-9][0-9A-Za-z.\-_]*)`)

// productSignal finds the strongest recorded signal naming the entry's product
// on one asset, with the version adjacent to the product name when present.
// Technologies are checked before service/app/page signals, because a
// fingerprint line is the most specific statement the platform records.
func productSignal(e *Entry, a Asset) (signal, version string, ok bool) {
	for _, tech := range a.Technologies {
		if v, hit := matchAlias(strings.ToLower(tech), tech, e.Product.Aliases); hit {
			return "technology:" + tech, v, true
		}
	}
	for _, pair := range [][2]string{
		{"service_name:", a.ServiceName},
		{"app_name:", a.AppName},
		{"page_title:", a.PageTitle},
	} {
		if strings.TrimSpace(pair[1]) == "" {
			continue
		}
		if v, hit := matchAlias(strings.ToLower(pair[1]), pair[1], e.Product.Aliases); hit {
			return pair[0] + pair[1], v, true
		}
	}
	return "", "", false
}

// matchAlias reports whether signal (already lower-cased) contains an alias and
// returns the version that follows the alias, if one can be read.
func matchAlias(lower, original string, aliases []string) (string, bool) {
	best, bestLen := -1, 0
	for _, alias := range aliases {
		if i := strings.Index(lower, alias); i >= 0 && len(alias) > bestLen {
			best, bestLen = i, len(alias)
		}
	}
	if best < 0 {
		return "", false
	}
	rest := original[best+bestLen:]
	rest = strings.TrimLeft(rest, " \t/:_-()[]{}")
	if m := aliasVersionRe.FindStringSubmatch(rest); m != nil {
		return m[1], true
	}
	return "", true
}

func versionRangeReason(version string, ranges []Range) string {
	var parts []string
	for _, r := range ranges {
		switch {
		case r.Introduced != "" && r.Fixed != "":
			parts = append(parts, ">="+r.Introduced+" <"+r.Fixed)
		case r.Introduced != "":
			parts = append(parts, ">="+r.Introduced)
		case r.Fixed != "":
			parts = append(parts, "<"+r.Fixed)
		}
	}
	return "version " + version + " is inside the recorded affected range (" + strings.Join(parts, " or ") + ")"
}

// checkResult materializes the entry's check for one target. The verify_finding
// input is emitted only when a usable base URL exists; approval flags are never
// pre-set, so the verification engine still refuses until a human approves an
// intrusive or out-of-band probe.
func checkResult(c *Check, base string) *CheckResult {
	method := strings.ToUpper(strings.TrimSpace(c.Method))
	if method == "" {
		method = "GET"
	}
	cr := &CheckResult{
		Probe:            c.Probe,
		Method:           method,
		Path:             c.Path,
		ProofContains:    c.ProofContains,
		Header:           c.Header,
		Payload:          c.Payload,
		Intrusive:        c.Intrusive,
		OOB:              c.OOB,
		RequiresApproval: c.Intrusive || c.OOB,
		Expected:         c.Expected,
		TargetURL:        base,
	}
	if base == "" {
		return cr
	}
	testURL := base
	if c.Path != "" {
		testURL = strings.TrimRight(base, "/") + c.Path
	}
	in := map[string]any{
		"probe":    c.Probe,
		"baseline": map[string]any{"method": "GET", "url": base},
	}
	test := map[string]any{"method": method, "url": testURL}
	if c.Header != "" && c.Payload != "" {
		test["headers"] = map[string]string{c.Header: c.Payload}
	}
	in["test"] = test
	if c.Parameter != "" {
		in["parameter"] = c.Parameter
	}
	if c.ParameterIn != "" {
		in["parameter_in"] = c.ParameterIn
	}
	if c.ProofContains != "" {
		in["proof_contains"] = c.ProofContains
	}
	cr.VerifyInput = in
	return cr
}

// baseURL picks the URL a check runs against: the asset's own URL when it is
// http(s), else an https URL for the asset's domain.
func baseURL(a Asset) string {
	u := strings.TrimSpace(a.URL)
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return u
	}
	if d := strings.TrimSpace(a.Domain); d != "" {
		return "https://" + d
	}
	return ""
}

func assetLabel(a Asset) string {
	if a.URL != "" {
		return a.URL
	}
	if a.Domain != "" {
		return a.Domain
	}
	if a.AppName != "" {
		return a.AppName
	}
	if a.ServiceName != "" {
		return a.ServiceName
	}
	if a.ID != 0 {
		return fmt.Sprintf("asset %d", a.ID)
	}
	return ""
}

var findingCVERe = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}`)

func cveIDsByFinding(findings []Finding) map[int64][]string {
	out := make(map[int64][]string, len(findings))
	for _, f := range findings {
		for _, id := range findingCVERe.FindAllString(f.Name, -1) {
			out[f.ID] = append(out[f.ID], strings.ToUpper(id))
		}
	}
	return out
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

func appendUnique(list []int64, id int64) []int64 {
	for _, v := range list {
		if v == id {
			return list
		}
	}
	return append(list, id)
}

// CheckForAsset materializes an entry's safe check against one recorded asset.
// It is exported for the threat-intelligence matcher, which reports the same
// verify_finding template the curated corpus view uses.
func CheckForAsset(e Entry, a Asset) *CheckResult {
	if e.Check == nil {
		return nil
	}
	return checkResult(e.Check, baseURL(a))
}

// AssetLabel is the human-readable label used in match rows.
func AssetLabel(a Asset) string { return assetLabel(a) }
