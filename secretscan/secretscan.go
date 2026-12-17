// Package secretscan detects credentials in local files with a vendored,
// reviewed rule corpus and reports them in redacted form.
//
// The package never returns, logs or persists a raw secret: every finding
// carries a redacted rendering (a short prefix and suffix), a SHA-256 of the
// value for de-duplication, the location, the rule that matched and the
// entropy that let it through. A caller that records findings must use only
// these fields.
//
// The rule corpus is a curated subset of Ghost Security's Poltergeist rules
// (Apache-2.0); see RULES_NOTICE.md for attribution and what was imported.
package secretscan

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed rules.json
var rulesJSON []byte

// Rule is one detection rule.
type Rule struct {
	Name        string   `json:"name"`
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	Pattern     string   `json:"pattern"`
	// Redact holds the number of leading and trailing characters kept in the
	// redacted rendering.
	Redact  []int    `json:"redact"`
	Entropy float64  `json:"entropy"`
	Refs    []string `json:"refs,omitempty"`
	Source  string   `json:"source"`

	re *regexp.Regexp
}

// Upstream records where the corpus came from.
type Upstream struct {
	Name      string `json:"name"`
	Repo      string `json:"repo"`
	Commit    string `json:"commit"`
	License   string `json:"license"`
	Copyright string `json:"copyright"`
	Imported  string `json:"imported"`
}

type corpusFile struct {
	Upstream   Upstream `json:"upstream"`
	Conversion string   `json:"conversion"`
	Rules      []Rule   `json:"rules"`
}

// RuleCount is the number of compiled rules in the vendored corpus.
const RuleCount = 49

// Load compiles the embedded corpus. It fails if any pattern does not compile
// under Go's regexp engine, so a bad corpus is a startup error, not a silent
// miss.
func Load() (*Corpus, error) {
	var cf corpusFile
	if err := json.Unmarshal(rulesJSON, &cf); err != nil {
		return nil, fmt.Errorf("secretscan: rules: %w", err)
	}
	if len(cf.Rules) == 0 {
		return nil, errors.New("secretscan: empty rule corpus")
	}
	out := &Corpus{Upstream: cf.Upstream, Conversion: cf.Conversion}
	for _, r := range cf.Rules {
		if strings.TrimSpace(r.Pattern) == "" || r.ID == "" {
			return nil, fmt.Errorf("secretscan: rule %q has no pattern or id", r.Name)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("secretscan: rule %s: %w", r.ID, err)
		}
		r.re = re
		out.Rules = append(out.Rules, r)
	}
	sort.Slice(out.Rules, func(i, j int) bool { return out.Rules[i].ID < out.Rules[j].ID })
	return out, nil
}

// Corpus is the compiled rule set.
type Corpus struct {
	Upstream   Upstream
	Conversion string
	Rules      []Rule
}

// Finding is one detected credential, always in redacted form.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags,omitempty"`
	// File is the path as scanned (relative when the caller scanned a directory).
	File       string  `json:"file"`
	Line       int     `json:"line"`
	Column     int     `json:"column"`
	Redacted   string  `json:"redacted"`
	SecretHash string  `json:"secret_hash"`
	Entropy    float64 `json:"entropy"`
	Confidence float64 `json:"confidence"`
	Severity   string  `json:"severity"`
	// Evidence is the matching line with the secret replaced by Redacted.
	Evidence string `json:"evidence"`
	// Source records the upstream file the rule came from.
	Source string `json:"source,omitempty"`
}

// Options bounds one scan.
type Options struct {
	// MaxFileBytes skips a file larger than this (default 2 MiB).
	MaxFileBytes int64
	// MaxFiles stops the walk after this many candidate files (default 20000).
	MaxFiles int
	// MaxFindings stops the scan after this many findings (default 500).
	MaxFindings int
	// SkipDirs adds directory names to the built-in skip list.
	SkipDirs []string
}

func (o Options) withDefaults() Options {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 2 << 20
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 20000
	}
	if o.MaxFindings <= 0 {
		o.MaxFindings = 500
	}
	return o
}

// Report is the outcome of a scan.
type Report struct {
	Findings     []Finding      `json:"findings"`
	FilesScanned int            `json:"files_scanned"`
	FilesSkipped int            `json:"files_skipped"`
	Skipped      map[string]int `json:"skipped,omitempty"`
	Truncated    bool           `json:"truncated"`
	Errors       []string       `json:"errors,omitempty"`
}

var defaultSkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".next": true, ".nuxt": true, ".cache": true, ".gradle": true, ".m2": true,
}

var binaryExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".pdf": true, ".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true,
	".7z": true, ".rar": true, ".exe": true, ".dll": true, ".so": true, ".dylib": true,
	".class": true, ".jar": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".wav": true, ".o": true, ".a": true,
	".pcap": true, ".pcapng": true,
}

// ScanDir scans dir recursively and returns redacted findings. Paths are
// reported relative to dir.
func (c *Corpus) ScanDir(ctx context.Context, dir string, opts Options) (*Report, error) {
	opts = opts.withDefaults()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	skipDirs := map[string]bool{}
	for k, v := range defaultSkipDirs {
		skipDirs[k] = v
	}
	for _, d := range opts.SkipDirs {
		skipDirs[d] = true
	}
	rep := &Report{Skipped: map[string]int{}}
	defer func() {
		if len(rep.Skipped) == 0 {
			rep.Skipped = nil
		}
	}()
	candidates := 0
	walkErr := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			rep.Errors = append(rep.Errors, path+": "+err.Error())
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if path != dir && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			rep.FilesSkipped++
			rep.Skipped["not_regular"]++
			return nil
		}
		if binaryExts[strings.ToLower(filepath.Ext(d.Name()))] {
			rep.FilesSkipped++
			rep.Skipped["binary_extension"]++
			return nil
		}
		if candidates >= opts.MaxFiles {
			rep.Truncated = true
			rep.Skipped["file_cap"]++
			return filepath.SkipAll
		}
		candidates++
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			rel = path
		}
		found, read, ferr := c.scanFile(path, rel, opts, rep)
		if read {
			rep.FilesScanned++
		}
		if ferr != nil {
			rep.Errors = append(rep.Errors, rel+": "+ferr.Error())
			return nil
		}
		rep.Findings = append(rep.Findings, found...)
		if len(rep.Findings) >= opts.MaxFindings {
			rep.Truncated = true
			rep.Findings = rep.Findings[:opts.MaxFindings]
			return filepath.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
		return rep, walkErr
	}
	sortFindings(rep.Findings)
	return rep, walkErr
}

// ScanFile scans one file; name is reported in the findings.
func (c *Corpus) ScanFile(path, name string, opts Options) ([]Finding, error) {
	opts = opts.withDefaults()
	rep := &Report{Skipped: map[string]int{}}
	fs, _, err := c.scanFile(path, name, opts, rep)
	return fs, err
}

// scanFile reports whether the file was read, so the caller can count scanned
// files separately from the ones a cap or a filter skipped.
func (c *Corpus) scanFile(path, name string, opts Options, rep *Report) ([]Finding, bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, errors.New("not a regular file")
	}
	if st.Size() > opts.MaxFileBytes {
		rep.FilesSkipped++
		rep.Skipped["file_too_large"]++
		return nil, false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data := make([]byte, st.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		// A short read is not a reason to scan a partial file.
		return nil, false, err
	}
	if isBinary(data) {
		rep.FilesSkipped++
		rep.Skipped["binary_content"]++
		return nil, false, nil
	}
	return c.ScanBytes(name, data), true, nil
}

// ScanBytes scans data under the given file name. It does not bound its input;
// callers scanning untrusted-size input should cap it first.
func (c *Corpus) ScanBytes(name string, data []byte) []Finding {
	lineStarts := lineStarts(data)
	seen := map[string]bool{}
	var out []Finding
	var spans [][2]int
	var generic []bool
	for _, r := range c.Rules {
		locs := r.re.FindAllSubmatchIndex(data, 200)
		for _, loc := range locs {
			s, e := loc[0], loc[1]
			// Poltergeist rules capture the secret as group 1; fall back to the
			// whole match for a rule without a capture group.
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] > loc[2] {
				s, e = loc[2], loc[3]
			}
			if s < 0 || e <= s || e > len(data) {
				continue
			}
			secret := string(data[s:e])
			ent := shannon(secret)
			if r.Entropy > 0 && ent < r.Entropy {
				continue
			}
			hash := secretHash(secret)
			key := r.ID + "\x00" + hash
			if seen[key] {
				continue
			}
			seen[key] = true
			line, col := position(lineStarts, s)
			out = append(out, Finding{
				RuleID:      r.ID,
				RuleName:    r.Name,
				Description: r.Description,
				Tags:        r.Tags,
				File:        name,
				Line:        line,
				Column:      col,
				Redacted:    redact(secret, r.Redact),
				SecretHash:  hash,
				Entropy:     round2(ent),
				Confidence:  confidence(r),
				Severity:    RuleSeverity(r),
				Source:      r.Source,
			})
			spans = append(spans, [2]int{s, e})
			generic = append(generic, hasTag(r.Tags, "generic"))
		}
	}
	if len(out) > 1 {
		out, spans = suppressGeneric(out, spans, generic)
	}
	// Evidence is rendered last: a line can hold more than one credential, and
	// every one of them must be masked in every finding's excerpt.
	for i := range out {
		out[i].Evidence = maskedEvidence(data, lineStarts, spans[i], out[i].Redacted, spans)
	}
	return out
}

// suppressGeneric drops a generic-rule match that overlaps a specific rule's
// match: one credential is reported once, by the rule that names it. A generic
// rule captures the whole assignment, so the two spans overlap rather than nest.
func suppressGeneric(fs []Finding, spans [][2]int, generic []bool) ([]Finding, [][2]int) {
	keep := make([]bool, len(fs))
	for i := range fs {
		keep[i] = true
	}
	for i := range fs {
		if !generic[i] {
			continue
		}
		for j := range fs {
			if generic[j] {
				continue
			}
			if spans[j][0] < spans[i][1] && spans[i][0] < spans[j][1] {
				keep[i] = false
				break
			}
		}
	}
	outF := fs[:0]
	outS := spans[:0]
	for i := range fs {
		if keep[i] {
			outF = append(outF, fs[i])
			outS = append(outS, spans[i])
		}
	}
	return outF, outS
}

// RuleSeverity maps a rule to a reporting severity. It is a fixed table, so a
// scan cannot invent a severity: private keys are critical, provider
// credentials high (critical for admin/private ones), generic variable
// matches low.
func RuleSeverity(r Rule) string {
	if strings.HasPrefix(r.ID, "ghost.cert.") || strings.HasPrefix(r.ID, "ghost.ssh.") {
		return "critical"
	}
	if hasTag(r.Tags, "generic") {
		return "low"
	}
	low := strings.ToLower(r.Name + " " + r.Description)
	switch {
	case strings.Contains(low, "admin"), strings.Contains(low, "private"):
		return "critical"
	case strings.Contains(low, "webhook"):
		return "medium"
	}
	return "high"
}

func confidence(r Rule) float64 {
	if hasTag(r.Tags, "generic") {
		return 0.5
	}
	return 0.9
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// redact keeps a short prefix and suffix and drops the middle. The rendering
// never reveals more than what the rule itself declared as safe.
func redact(secret string, rule []int) string {
	head, tail := 4, 4
	if len(rule) == 2 && rule[0] >= 0 && rule[1] >= 0 {
		head, tail = rule[0], rule[1]
	}
	runes := []rune(secret)
	if len(runes) <= head+tail+1 {
		if len(runes) <= 2 {
			return "…"
		}
		return string(runes[:2]) + "…"
	}
	return string(runes[:head]) + "…" + string(runes[len(runes)-tail:])
}

func secretHash(secret string) string {
	sum := sha256.Sum256([]byte("artex-secret:" + secret))
	return hex.EncodeToString(sum[:])
}

// shannon is the Shannon entropy of s in bits per character.
func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func lineStarts(data []byte) []int {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// position returns the 1-based line and column of byte offset off.
func position(starts []int, off int) (line, col int) {
	i := sort.Search(len(starts), func(i int) bool { return starts[i] > off }) - 1
	if i < 0 {
		i = 0
	}
	return i + 1, off - starts[i] + 1
}

// maskedEvidence renders the line containing span, replacing the span with the
// finding's redacted rendering and every other reported span on the same line
// with "…". A line that holds two credentials must not leak one of them through
// the other's excerpt.
func maskedEvidence(data []byte, starts []int, span [2]int, replacement string, all [][2]int) string {
	line, _ := position(starts, span[0])
	start := starts[line-1]
	end := len(data)
	if line < len(starts) {
		end = starts[line] - 1
	}
	if end > start+4096 {
		end = start + 4096
	}
	if end < start {
		return ""
	}
	n := end - start
	relS, relE := span[0]-start, span[1]-start
	if relS < 0 || relS >= n {
		return capRunes(strings.TrimRight(string(data[start:end]), "\r"), 300)
	}
	if relE > n {
		relE = n
	}
	other := make([]bool, n)
	for _, sp := range all {
		if sp == span {
			continue
		}
		a, b := sp[0]-start, sp[1]-start
		if a < 0 {
			a = 0
		}
		if b > n {
			b = n
		}
		for i := a; i < b; i++ {
			other[i] = true
		}
	}
	var b strings.Builder
	for i := 0; i < n; {
		if i == relS {
			b.WriteString(replacement)
			i = relE
			continue
		}
		if other[i] {
			b.WriteString("…")
			for i < n && other[i] && i != relS {
				i++
			}
			continue
		}
		b.WriteByte(data[start+i])
		i++
	}
	return capRunes(strings.TrimRight(b.String(), "\r"), 300)
}

func capRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}
