// Package strategy is the deterministic understanding and reasoning layer above
// the advanced-tool planner. It never executes anything, never sends traffic and
// never validates a vulnerability: every value it reports is derived from rows the
// rest of the platform already recorded (assets, findings, retests, tool runs).
//
// The package is pure so every rule (confidence, prioritisation, stop conditions,
// versioning, LLM-output validation) can be tested without a database or a model.
// Persistence, LLM calls and HTTP live in the server adapter.
package strategy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Verification is where a property stands: directly observed, inferred from a
// weaker source, contradicted by later evidence, or not established at all.
type Verification string

const (
	ConfirmConfirmed    Verification = "confirmed"
	ConfirmInferred     Verification = "inferred"
	ConfirmContradicted Verification = "contradicted"
	ConfirmUnknown      Verification = "unknown"
)

// Property kinds.
const (
	PropKind       = "kind"
	PropHost       = "host"
	PropEndpoint   = "endpoint"
	PropTechnology = "technology"
	PropService    = "service"
	PropAuth       = "auth"
)

// Property is one inferred or observed fact about the target, with provenance.
// Confidence is 0..1; it is computed from the source class, never guessed.
type Property struct {
	Kind         string       `json:"kind"`
	Value        string       `json:"value"`
	Sources      []string     `json:"sources"`
	Confidence   float64      `json:"confidence"`
	FirstSeen    time.Time    `json:"first_seen"`
	LastSeen     time.Time    `json:"last_seen"`
	Verification Verification `json:"verification"`
	Notes        []string     `json:"notes,omitempty"`
}

// Unknown is an area the recorded material does not answer. It is an explicit
// gap, not an assumption: the reasoning layer turns it into an investigation
// objective.
type Unknown struct {
	Area            string `json:"area"`
	Why             string `json:"why"`
	SuggestedAction string `json:"suggested_action"`
}

// Signal is an optional agent-supplied observation merged into the profile. It
// is weaker than a stored row: inferred by default, and it can never remove a
// value an asset already recorded.
type Signal struct {
	Kind         string `json:"kind"` // kind|host|endpoint|technology|service|auth
	Value        string `json:"value"`
	Source       string `json:"source,omitempty"`
	Verification string `json:"verification,omitempty"` // inferred (default)|confirmed|contradicted
}

// AssetInput is the subset of a stored asset the profile needs.
type AssetInput struct {
	ID           int64
	Type         string
	Domain       string
	RootDomain   string
	IP           string
	Port         int
	URL          string
	ServiceType  string
	ServiceName  string
	Technologies []string
	Auth         []string
	Method       string
	LastSeen     time.Time
}

// FindingInput is the subset of a stored finding (plus its latest completed
// retest verdict) the profile and priorities need.
type FindingInput struct {
	ID           int64
	Name         string
	VulnClass    string
	Severity     string
	Status       string
	Verification string
	POE          int
	AssetIDs     []int64
	HasEvidence  bool
	Retest       string // latest completed verdict: reproduced|fixed|inconclusive|""
	CreatedAt    time.Time
}

// RunInput is one persisted tool run (observation history).
type RunInput struct {
	ID        int64
	ToolID    string
	Operation string
	Target    string
	Status    string
	CreatedAt time.Time
}

// Input is the recorded material one intelligence profile is built from.
type Input struct {
	TaskID   int64
	Target   string
	Assets   []AssetInput
	Findings []FindingInput
	Runs     []RunInput
	Signals  []Signal
	Now      time.Time
}

// FindingFact is a finding reduced to what the strategy layer reasons about.
type FindingFact struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	VulnClass    string    `json:"vuln_class,omitempty"`
	Severity     string    `json:"severity"`
	Status       string    `json:"status"`
	Verification string    `json:"verification"`
	POE          int       `json:"poe"`
	HasEvidence  bool      `json:"has_evidence"`
	Retest       string    `json:"retest,omitempty"`
	AssetIDs     []int64   `json:"asset_ids,omitempty"`
	CreatedAt    time.Time `json:"created_at,omitempty"`
	Confidence   float64   `json:"confidence"`
	Confirmed    bool      `json:"confirmed"`
	Contradicted bool      `json:"contradicted"`
}

// Intelligence is the structured understanding of one target.
type Intelligence struct {
	TaskID       int64         `json:"task_id"`
	Target       string        `json:"target,omitempty"`
	GeneratedAt  time.Time     `json:"generated_at"`
	Kinds        []Property    `json:"kinds"`
	Hosts        []Property    `json:"hosts"`
	Endpoints    []Property    `json:"endpoints"`
	Technologies []Property    `json:"technologies"`
	Services     []Property    `json:"services"`
	Auth         []Property    `json:"auth"`
	Findings     []FindingFact `json:"findings"`
	Unknown      []Unknown     `json:"unknown"`
	Assets       int           `json:"assets"`
	Runs         int           `json:"runs"`
	Digest       string        `json:"digest"`
}

// Confidence by verification class. Confirmed observations start high, agent
// signals start at chance, contradictions are pushed down rather than deleted.
func defaultConfidence(v Verification) float64 {
	switch v {
	case ConfirmConfirmed:
		return 0.9
	case ConfirmContradicted:
		return 0.15
	case ConfirmUnknown:
		return 0.3
	default:
		return 0.5
	}
}

type merger struct {
	byKey map[string]*Property
}

func newMerger() *merger { return &merger{byKey: map[string]*Property{}} }

func propKey(kind, value string) string {
	return kind + "\x00" + strings.ToLower(strings.TrimSpace(value))
}

// add merges p into the accumulator. Repeated independent observations raise
// confidence a little; a contradiction wins over any amount of weak agreement
// but does not erase the record or its history.
func (m *merger) add(p Property) {
	p.Value = strings.TrimSpace(p.Value)
	if p.Value == "" {
		return
	}
	if p.Confidence <= 0 {
		p.Confidence = defaultConfidence(p.Verification)
	}
	if p.Verification == "" {
		p.Verification = ConfirmInferred
	}
	k := propKey(p.Kind, p.Value)
	cur, ok := m.byKey[k]
	if !ok {
		p.Sources = cleanStrings(p.Sources)
		m.byKey[k] = &p
		return
	}
	cur.Sources = cleanStrings(append(cur.Sources, p.Sources...))
	if cur.Verification != ConfirmContradicted && p.Verification == ConfirmContradicted {
		cur.Verification = ConfirmContradicted
		cur.Confidence = minFloat(cur.Confidence, p.Confidence)
	} else if cur.Verification == ConfirmInferred && p.Verification == ConfirmConfirmed {
		cur.Verification = ConfirmConfirmed
		cur.Confidence = p.Confidence
	}
	if p.Confidence > cur.Confidence && cur.Verification != ConfirmContradicted {
		cur.Confidence = p.Confidence
	}
	cur.Confidence = minFloat(cur.Confidence+0.03, 0.99)
	if !p.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || p.FirstSeen.Before(cur.FirstSeen)) {
		cur.FirstSeen = p.FirstSeen
	}
	if p.LastSeen.After(cur.LastSeen) {
		cur.LastSeen = p.LastSeen
	}
	cur.Notes = cleanStrings(append(cur.Notes, p.Notes...))
}

func (m *merger) list(kind string) []Property {
	var out []Property
	for _, p := range m.byKey {
		if p.Kind == kind {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value) })
	return out
}

func cleanStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func minFloat(a, b float64) float64 {
	if b < a {
		return b
	}
	return a
}

// findingFact reduces a stored finding to a fact. Verification and the latest
// completed retest are the only things that can confirm or contradict it.
func findingFact(f FindingInput) FindingFact {
	ver := strings.ToLower(strings.TrimSpace(f.Verification))
	retest := strings.ToLower(strings.TrimSpace(f.Retest))
	fact := FindingFact{
		ID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
		Status: f.Status, Verification: ver, POE: f.POE, HasEvidence: f.HasEvidence,
		Retest: retest, AssetIDs: append([]int64(nil), f.AssetIDs...), CreatedAt: f.CreatedAt,
	}
	switch {
	case retest == "fixed" || ver == "false_positive":
		fact.Contradicted = true
		fact.Confidence = 0.15
	case ver == "verified" || retest == "reproduced":
		fact.Confirmed = true
		fact.Confidence = 0.9
	case ver == "unverified" || ver == "":
		fact.Confidence = 0.4
	default: // blocked, not_assessed
		fact.Confidence = 0.3
	}
	return fact
}

// BuildIntelligence derives the profile from recorded rows plus optional agent
// signals. It never invents a technology, service or vulnerability: every value
// comes from an input.
func BuildIntelligence(in Input) Intelligence {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	m := newMerger()

	addAsset := func(a AssetInput) {
		src := fmt.Sprintf("asset:%d", a.ID)
		seen := a.LastSeen.UTC()
		if seen.IsZero() {
			seen = now
		}
		add := func(kind, value string) {
			m.add(Property{Kind: kind, Value: value, Sources: []string{src}, Confidence: 0.9,
				Verification: ConfirmConfirmed, FirstSeen: seen, LastSeen: seen})
		}
		add(PropKind, a.Type)
		add(PropHost, a.Domain)
		add(PropHost, a.RootDomain)
		add(PropHost, a.IP)
		add(PropEndpoint, a.URL)
		add(PropService, a.ServiceType)
		add(PropService, a.ServiceName)
		if a.ServiceType != "" && a.Port > 0 {
			m.add(Property{Kind: PropService, Value: fmt.Sprintf("%s/%d", a.ServiceType, a.Port),
				Sources: []string{src}, Confidence: 0.8, Verification: ConfirmConfirmed,
				FirstSeen: seen, LastSeen: seen})
		}
		for _, t := range a.Technologies {
			add(PropTechnology, t)
		}
		for _, x := range a.Auth {
			add(PropAuth, x)
		}
	}
	for _, a := range in.Assets {
		addAsset(a)
	}

	for _, sig := range in.Signals {
		v := ConfirmInferred
		switch strings.ToLower(strings.TrimSpace(sig.Verification)) {
		case string(ConfirmConfirmed):
			v = ConfirmConfirmed
		case string(ConfirmContradicted):
			v = ConfirmContradicted
		}
		src := strings.TrimSpace(sig.Source)
		if src == "" {
			src = "agent"
		}
		m.add(Property{Kind: strings.TrimSpace(sig.Kind), Value: sig.Value, Sources: []string{src},
			Confidence: defaultConfidence(v), Verification: v, FirstSeen: now, LastSeen: now})
	}

	facts := make([]FindingFact, 0, len(in.Findings))
	for _, f := range in.Findings {
		facts = append(facts, findingFact(f))
	}
	sort.Slice(facts, func(i, j int) bool { return facts[i].ID < facts[j].ID })

	intel := Intelligence{
		TaskID:       in.TaskID,
		Target:       strings.TrimSpace(in.Target),
		GeneratedAt:  now,
		Kinds:        m.list(PropKind),
		Hosts:        m.list(PropHost),
		Endpoints:    m.list(PropEndpoint),
		Technologies: m.list(PropTechnology),
		Services:     m.list(PropService),
		Auth:         m.list(PropAuth),
		Findings:     facts,
		Assets:       len(in.Assets),
		Runs:         len(in.Runs),
	}
	intel.Unknown = unknownAreas(intel, in)
	intel.Digest = digestIntel(intel, in.Runs)
	return intel
}

// unknownAreas names what the record does not answer. Each entry becomes an
// investigation objective, so a fresh target produces honest questions instead
// of a static workflow.
func unknownAreas(intel Intelligence, in Input) []Unknown {
	var out []Unknown
	add := func(area, why, action string) {
		out = append(out, Unknown{Area: area, Why: why, SuggestedAction: action})
	}
	hasEndpoint := len(intel.Endpoints) > 0
	hasHost := len(intel.Hosts) > 0
	if !hasEndpoint && !hasHost && intel.Assets == 0 {
		add("Target surface", "No assets, hosts or endpoints have been recorded for this task.", "Collect the in-scope target surface (discovery) before selecting intrusive tests.")
	}
	if hasHost && !hasEndpoint {
		add("Application surface", "Hosts are known but no web application or endpoint has been observed.", "Enumerate web services on the known hosts.")
	}
	if hasEndpoint && len(intel.Auth) == 0 {
		add("Authentication mechanism", "Endpoints are known but no authentication mechanism has been observed.", "Review login and token handling to establish the authentication boundary.")
	}
	if hasEndpoint && !tlsObserved(intel) {
		add("TLS configuration", "No HTTPS endpoint or TLS assessment result has been recorded.", "Run a TLS configuration check once an HTTPS endpoint is confirmed.")
	}
	if len(intel.Technologies) > 0 && !anyVersioned(intel.Technologies) {
		add("Technology versions", "Technologies are known by name but no component version has been recorded.", "Fingerprint component versions so dependency risk can be assessed.")
	}
	if hasAPI(intel) && !runSucceeded(in.Runs, "kiterunner") {
		add("API surface mapping", "API-like endpoints or technologies are present but no API discovery result has been recorded.", "Enumerate routes and schema for the observed API.")
	}
	if hasEndpoint && !runSucceeded(in.Runs, "browser") {
		add("Rendered browser surface", "No completed browser assessment exists for the observed web endpoints.", "Run bounded headless browser discovery and review its control, interaction and reflection evidence.")
	}
	if hasEndpoint && !runSucceeded(in.Runs, "nuclei_templates") {
		add("Known-vulnerability scan", "No completed template-based scan exists for the observed web surface.", "Run the relevant Nuclei template classes against confirmed endpoints.")
	}
	if len(intel.Services) > 0 && !runSucceeded(in.Runs, "masscan") {
		add("Network service inventory", "Services are recorded but no active port scan confirms the exposure.", "Confirm exposed services with a scan, reporting the privilege requirement.")
	}
	var unverified int
	for _, f := range intel.Findings {
		if !f.Confirmed && !f.Contradicted {
			unverified++
		}
	}
	if unverified > 0 {
		add("Finding verification", fmt.Sprintf("%d finding(s) are not backed by a verification verdict.", unverified), "Verify the highest-risk findings before reporting them as exploitable.")
	}
	if len(in.Runs) == 0 {
		add("Testing history", "No tool execution has been recorded for this task.", "Start with non-intrusive discovery before deeper testing.")
	}
	seen := map[string]bool{}
	dedup := out[:0]
	for _, u := range out {
		if seen[strings.ToLower(u.Area)] {
			continue
		}
		seen[strings.ToLower(u.Area)] = true
		dedup = append(dedup, u)
	}
	return dedup
}

func tlsObserved(intel Intelligence) bool {
	for _, p := range intel.Endpoints {
		if strings.HasPrefix(strings.ToLower(p.Value), "https://") {
			return true
		}
	}
	for _, s := range intel.Services {
		v := strings.ToLower(s.Value)
		if strings.Contains(v, "https") || strings.Contains(v, "tls") || strings.Contains(v, "ssl") {
			return true
		}
	}
	return false
}

func anyVersioned(props []Property) bool {
	for _, p := range props {
		if extractVersion(p.Value) != "" {
			return true
		}
	}
	return false
}

func hasAPI(intel Intelligence) bool {
	for _, t := range intel.Technologies {
		switch strings.ToLower(strings.TrimSpace(t.Value)) {
		case "api", "rest", "graphql", "grpc", "soap", "openapi", "swagger":
			return true
		}
	}
	for _, e := range intel.Endpoints {
		if strings.Contains(strings.ToLower(e.Value), "/api") {
			return true
		}
	}
	return false
}

func runSucceeded(runs []RunInput, toolID string) bool {
	for _, r := range runs {
		if r.ToolID == toolID && r.Status == "completed" {
			return true
		}
	}
	return false
}

func digestIntel(intel Intelligence, runs []RunInput) string {
	var b strings.Builder
	for _, group := range [][]Property{intel.Kinds, intel.Hosts, intel.Endpoints, intel.Technologies, intel.Services, intel.Auth} {
		for _, p := range group {
			fmt.Fprintf(&b, "%s=%s|%s|%.2f;", p.Kind, strings.ToLower(p.Value), p.Verification, p.Confidence)
		}
	}
	for _, f := range intel.Findings {
		fmt.Fprintf(&b, "f%d|%s|%s|%s;", f.ID, f.Verification, f.Retest, f.Severity)
	}
	for _, u := range intel.Unknown {
		fmt.Fprintf(&b, "u=%s;", strings.ToLower(u.Area))
	}
	for _, r := range runs {
		fmt.Fprintf(&b, "r%d|%s/%s|%s;", r.ID, r.ToolID, r.Operation, r.Status)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}
