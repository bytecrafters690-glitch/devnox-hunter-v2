// Milestone D: extensible exploit-verification adapters.
//
// An adapter describes how a weakness class may be checked: the verification
// method, risk, prerequisites, authorization and target requirements, timeout,
// input/evidence schema and cleanup. The engine in verification.go still decides
// the verdict; this file adds the vocabulary that lets an operator see what a
// check can and cannot prove, and maps the engine's internal state to the
// explicit outcome set stored with a run.
//
// Nothing here can confirm a finding on its own, and no adapter sends a payload
// without the engine's existing approvals.
package verification

import (
	"errors"
	"sort"
	"strings"
)

// Method is the safety class of an adapter.
type Method string

const (
	// MethodPassive reads recorded evidence only and sends no traffic.
	MethodPassive Method = "passive"
	// MethodNonInvasive sends harmless requests that cannot modify the target.
	MethodNonInvasive Method = "non_invasive"
	// MethodIsolatedProof runs against an authorized test fixture only.
	MethodIsolatedProof Method = "isolated_proof"
)

// Risk is the operational risk band shown to the operator.
type Risk string

const (
	RiskNone   Risk = "none"
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

// Adapter is the public description of one verification method.
//
// The description is the contract an operator and the planner read: what the
// check proves, what it costs, what it needs, what it can never prove, and what
// it leaves behind. Every shipped adapter fills every field; Validate enforces
// it so an incomplete adapter cannot be presented as functional.
type Adapter struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name"`
	// Description states the observation the adapter can make and its limit.
	Description string `json:"description"`
	Method      Method `json:"method"`
	Risk        Risk   `json:"risk"`
	// Class is the primary vulnerability class the adapter understands.
	Class string `json:"class"`
	// Classes lists every class the adapter may be selected for. Class is always
	// a member of Classes.
	Classes []string `json:"classes"`
	// Probe is the engine probe used by an active adapter. Empty for passive.
	Probe Kind `json:"probe,omitempty"`
	// Intrusive reports whether a confirmed run may alter or time the target.
	Intrusive bool `json:"intrusive"`
	// RequiresAuthorization and RequiresFixture gate execution.
	RequiresAuthorization bool `json:"requires_authorization"`
	RequiresFixture       bool `json:"requires_fixture"`
	// AllowedForAgent is false when an agent may not run the adapter unattended.
	AllowedForAgent bool `json:"allowed_for_agent"`
	// SafeProfile is the bounded shape of a run: what is sent and what is not.
	SafeProfile string `json:"safe_profile"`
	// Prerequisites and TargetRequirements are preconditions.
	Prerequisites      []string `json:"prerequisites"`
	TargetRequirements []string `json:"target_requirements"`
	// Resources bounds what one run may consume.
	Resources AdapterResources `json:"resources"`
	// TimeoutSeconds is the adapter's own bound (the engine may be stricter).
	TimeoutSeconds int `json:"timeout_seconds"`
	// InputSchema and EvidenceSchema are short human-readable field lists.
	InputSchema    []string `json:"input_schema"`
	EvidenceSchema []string `json:"evidence_schema"`
	// EvidenceRule states what makes the stored evidence sufficient and how it
	// is normalized.
	EvidenceRule string `json:"evidence_rule"`
	// Cleanup describes what the adapter leaves behind (normally nothing).
	Cleanup string `json:"cleanup"`
	// Supported is false only when the engine cannot execute the check. An
	// unsupported adapter is listed with UnsupportedReason and is never selected.
	Supported         bool   `json:"supported"`
	UnsupportedReason string `json:"unsupported_reason,omitempty"`
	// Uncertainty lists what an inconclusive or negative run may still hide.
	Uncertainty []string `json:"uncertainty"`
	// Confidence is the highest confidence a confirmed run of this adapter can
	// justify. Structural evidence is lower than interaction or data evidence.
	Confidence float64 `json:"confidence"`
}

// AdapterResources bounds one run.
type AdapterResources struct {
	MaxRequests    int `json:"max_requests"`
	TimeoutSeconds int `json:"timeout_seconds"`
	MaxResponseKB  int `json:"max_response_kb"`
}

// Outcome is the explicit result vocabulary stored with a verification run.
// The first seven are the Milestone D.1 set; likely and not_applicable are kept
// because earlier runs carry them and they are honest readings of weak or
// inapplicable observations.
type Outcome string

const (
	OutcomeConfirmed     Outcome = "confirmed"
	OutcomeLikely        Outcome = "likely"
	OutcomeNotReproduced Outcome = "not_reproduced"
	OutcomeInconclusive  Outcome = "inconclusive"
	OutcomeBlocked       Outcome = "blocked"
	// OutcomeRequiresApproval: the check exists and could run, but the operator
	// has not approved its payload. Nothing was sent.
	OutcomeRequiresApproval Outcome = "requires_approval"
	// OutcomeUnsupported: the check cannot be executed in this deployment (no
	// collection endpoint, no fixture, adapter not implemented).
	OutcomeUnsupported   Outcome = "unsupported"
	OutcomeFailed        Outcome = "failed"
	OutcomeNotApplicable Outcome = "not_applicable"
)

// ValidOutcome reports whether o is stored by the persistence layer.
func ValidOutcome(o string) bool {
	switch Outcome(o) {
	case OutcomeConfirmed, OutcomeLikely, OutcomeNotReproduced, OutcomeInconclusive,
		OutcomeNotApplicable, OutcomeBlocked, OutcomeRequiresApproval,
		OutcomeUnsupported, OutcomeFailed:
		return true
	}
	return false
}

// OutcomeOf maps an engine result to the explicit outcome. A refusal is never a
// rejection: an unapproved payload is requires_approval, an unavailable check is
// unsupported, a control refusal or cancellation is blocked, and a timeout is
// failed.
func OutcomeOf(res *Result, err error) Outcome {
	if err != nil || res == nil {
		return OutcomeFailed
	}
	switch res.State {
	case Confirmed:
		return OutcomeConfirmed
	case Likely, Suspected:
		return OutcomeLikely
	case Rejected:
		return OutcomeNotReproduced
	case Inconclusive:
		return OutcomeInconclusive
	case NotTested:
		switch res.Refusal {
		case RefusalApproval:
			return OutcomeRequiresApproval
		case RefusalUnsupported:
			return OutcomeUnsupported
		}
		return OutcomeBlocked
	case VerificationFailed:
		return OutcomeFailed
	}
	return OutcomeInconclusive
}

// ContractVersion is the adapter contract revision every shipped adapter states.
const ContractVersion = "1"

var passiveAdapters = []Adapter{
	{
		ID: "passive_headers", Version: ContractVersion, Name: "Security header review",
		Method: MethodPassive, Risk: RiskNone, Class: "security headers",
		Classes:            []string{"security headers", "misconfiguration", "headers"},
		Description:        "Reads responses already recorded for missing or weak security headers; sends no traffic.",
		SafeProfile:        "analysis of recorded responses only; no request is sent",
		Prerequisites:      []string{"a recorded response (traffic or finding evidence) exists"},
		TargetRequirements: []string{"none for analysis"},
		Resources:          AdapterResources{MaxRequests: 0},
		InputSchema:        []string{"headers", "status"},
		EvidenceSchema:     []string{"observed headers", "missing headers"},
		EvidenceRule:       "the recorded headers are stored unchanged with their source exchange hash",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a header added by an intermediary may differ from the origin's configuration"},
		Confidence:  0.6,
	},
	{
		ID: "passive_version", Version: ContractVersion, Name: "Component version match",
		Method: MethodPassive, Risk: RiskNone, Class: "vulnerable component",
		Classes:            []string{"vulnerable component", "outdated component", "cve"},
		Description:        "Matches an already recorded component version against an advisory range; sends no traffic and never guesses a version.",
		SafeProfile:        "analysis of recorded versions only; no request is sent",
		Prerequisites:      []string{"a component name and version are recorded", "an advisory range is available"},
		TargetRequirements: []string{"none for analysis"},
		Resources:          AdapterResources{MaxRequests: 0},
		InputSchema:        []string{"component", "version", "fixed_version"},
		EvidenceSchema:     []string{"component", "version", "advisory", "range"},
		EvidenceRule:       "the recorded version and the advisory range are stored together; a missing version is never inferred",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a backported fix can make the version string misleading", "build flags may disable the vulnerable feature"},
		Confidence:  0.7,
	},
	{
		ID: "passive_evidence", Version: ContractVersion, Name: "Scanner-evidence correlation",
		Method: MethodPassive, Risk: RiskNone, Class: "any",
		Classes:            []string{"any", "unknown"},
		Description:        "Correlates the finding with existing traffic evidence; a scanner claim alone never becomes confirmed.",
		SafeProfile:        "analysis of recorded evidence only; no request is sent",
		Prerequisites:      []string{"the finding has linked evidence"},
		TargetRequirements: []string{"none for analysis"},
		Resources:          AdapterResources{MaxRequests: 0},
		InputSchema:        []string{"finding_id", "evidence"},
		EvidenceSchema:     []string{"evidence reference", "scanner name"},
		EvidenceRule:       "only evidence references whose exchange hash resolves are counted",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a scanner report without a replayable exchange proves nothing about the live target"},
		Confidence:  0.45,
	},
}

var activeAdapters = []Adapter{
	{
		ID: "http_reflection", Version: ContractVersion, Name: "Reflection check",
		Method: MethodNonInvasive, Risk: RiskLow, Class: "xss",
		Classes:            []string{"xss", "cross site scripting", "cross-site scripting", "reflected"},
		Probe:              KindReflection,
		Description:        "Sends a unique marker and checks whether it is reflected unescaped; harmless and non-destructive.",
		SafeProfile:        "two GET/POST requests carrying a unique marker; no payload executes server-side",
		Prerequisites:      []string{"a baseline request with a parameter is known", "the target is in scope"},
		TargetRequirements: []string{"HTTP endpoint"},
		AllowedForAgent:    true,
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 15, MaxResponseKB: 1024},
		TimeoutSeconds:     15,
		InputSchema:        []string{"baseline request", "parameter", "parameter_in"},
		EvidenceSchema:     []string{"baseline exchange", "test exchange", "marker counts"},
		EvidenceRule:       "both exchanges are stored with request/response hashes; credential headers are redacted",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a client-side sink that encodes the marker is not tested", "a WAF can hide a real reflection"},
		Confidence:  0.8,
	},
	{
		ID: "http_open_redirect", Version: ContractVersion, Name: "Open redirect check",
		Method: MethodNonInvasive, Risk: RiskLow, Class: "open redirect",
		Classes:            []string{"open redirect", "unvalidated redirect"},
		Probe:              KindOpenRedirect,
		Description:        "Checks whether a redirect target is accepted from user input without following it.",
		SafeProfile:        "one request with redirect following disabled; the Location header alone is inspected",
		Prerequisites:      []string{"a baseline request with a redirect parameter is known", "the target is in scope"},
		TargetRequirements: []string{"HTTP endpoint returning 3xx"},
		AllowedForAgent:    true,
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 15, MaxResponseKB: 1024},
		TimeoutSeconds:     15,
		InputSchema:        []string{"baseline request", "parameter", "redirect_host"},
		EvidenceSchema:     []string{"baseline exchange", "test exchange", "Location header"},
		EvidenceRule:       "the unfollowed 3xx response and its Location header are stored; the destination is never fetched",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a redirect assembled client-side by script is not observed", "an allowlist checked after the redirect is not tested"},
		Confidence:  0.75,
	},
	{
		ID: "http_differential", Version: ContractVersion, Name: "Access-control differential",
		Method: MethodNonInvasive, Risk: RiskLow, Class: "idor",
		Classes:            []string{"idor", "bola", "access control", "authorization", "authorisation", "authz", "broken access"},
		Probe:              KindDifferential,
		Description:        "Compares two identities' responses with a protected marker; sends harmless requests only.",
		SafeProfile:        "two read requests compared byte-for-byte; no data is modified or exfiltrated",
		Prerequisites:      []string{"two request variants exist", "a protected marker is known for data evidence"},
		TargetRequirements: []string{"HTTP endpoint"},
		AllowedForAgent:    true,
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 20, MaxResponseKB: 1024},
		TimeoutSeconds:     20,
		InputSchema:        []string{"baseline request", "test request", "proof_contains"},
		EvidenceSchema:     []string{"baseline exchange", "test exchange", "marker presence"},
		EvidenceRule:       "both exchanges are stored; the protected marker is recorded as present/absent, not as extracted data",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a difference without a protected marker may be personalization, not broken access control"},
		Confidence:  0.9,
	},
	{
		ID: "http_error_differential", Version: ContractVersion, Name: "Error differential (intrusive)",
		Method: MethodNonInvasive, Risk: RiskMedium, Class: "sql injection",
		Classes: []string{"sql injection", "sqli", "injection"},
		Probe:   KindError, Intrusive: true, RequiresAuthorization: true,
		Description:        "Sends an injection quote and compares database error signatures; intrusive, requires explicit approval.",
		SafeProfile:        "a single quote character in one parameter; no query stacking, no data extraction",
		Prerequisites:      []string{"operator approved the intrusive probe", "a baseline request is known"},
		TargetRequirements: []string{"HTTP endpoint"},
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 15, MaxResponseKB: 1024},
		TimeoutSeconds:     15,
		InputSchema:        []string{"baseline request", "parameter", "payload"},
		EvidenceSchema:     []string{"baseline exchange", "test exchange", "error signatures"},
		EvidenceRule:       "signatures are matched case-insensitively against a fixed corpus and stored with both exchanges",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"custom error handling can suppress the signature", "a parameterized query that still errors may mislead"},
		Confidence:  0.65,
	},
	{
		ID: "http_timing", Version: ContractVersion, Name: "Timing differential (intrusive)",
		Method: MethodNonInvasive, Risk: RiskMedium, Class: "blind sql injection",
		Classes: []string{"blind sql injection", "blind sqli", "timing", "race"},
		Probe:   KindTiming, Intrusive: true, RequiresAuthorization: true,
		Description:        "Measures a controlled delay across alternating samples; intrusive, requires explicit approval.",
		SafeProfile:        "a bounded sleep payload in one parameter, three alternating sample pairs",
		Prerequisites:      []string{"operator approved the intrusive probe", "a delay payload is known"},
		TargetRequirements: []string{"HTTP endpoint with stable latency"},
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 30, MaxResponseKB: 1024},
		TimeoutSeconds:     30,
		InputSchema:        []string{"baseline request", "parameter", "payload", "min_delay_ms"},
		EvidenceSchema:     []string{"sample timings", "median gap"},
		EvidenceRule:       "each sample's measured duration is stored; the median gap is computed by the engine, not the sender",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"network jitter and load can imitate or mask a delay"},
		Confidence:  0.6,
	},
	{
		ID: "http_oob", Version: ContractVersion, Name: "Out-of-band interaction (intrusive)",
		Method: MethodNonInvasive, Risk: RiskMedium, Class: "ssrf",
		Classes: []string{"ssrf", "xxe", "command injection", "os command", "rce", "remote code execution", "deserialization", "ssti", "template injection", "blind xss"},
		Probe:   KindOOB, Intrusive: true, RequiresAuthorization: true,
		Description:        "Sends an attribution token and checks an operator-provided collection endpoint; intrusive and requires a callback source.",
		SafeProfile:        "a random attribution token in one payload; the callback endpoint is queried, the target is never revisited",
		Prerequisites:      []string{"operator approved the OOB probe", "a collection endpoint is configured"},
		TargetRequirements: []string{"HTTP endpoint that can make outbound requests"},
		Resources:          AdapterResources{MaxRequests: 8, TimeoutSeconds: 30, MaxResponseKB: 1024},
		TimeoutSeconds:     30,
		InputSchema:        []string{"baseline request", "payload with {{token}}", "callback"},
		EvidenceSchema:     []string{"test exchange", "callback observation"},
		EvidenceRule:       "a confirmation requires the callback observation; a missing callback is stored as inconclusive, never as a rejection",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"egress filtering or DNS restrictions can block a real interaction"},
		Confidence:  0.9,
	},
	{
		ID: "fixture_reflection", Version: ContractVersion, Name: "Isolated reflection proof",
		Method: MethodIsolatedProof, Risk: RiskLow, Class: "xss",
		Classes: []string{"xss", "fixture"},
		Probe:   KindReflection, RequiresFixture: true,
		Description:        "Runs the reflection probe against an authorized local fixture to prove the engine's detection, never against production.",
		SafeProfile:        "two requests to a loopback fixture; the target must be 127.0.0.0/8, ::1 or localhost",
		Prerequisites:      []string{"an isolated fixture is running", "the target is the fixture host"},
		TargetRequirements: []string{"local authorized fixture"},
		Resources:          AdapterResources{MaxRequests: 4, TimeoutSeconds: 10, MaxResponseKB: 256},
		TimeoutSeconds:     10,
		InputSchema:        []string{"fixture URL", "parameter"},
		EvidenceSchema:     []string{"fixture exchange pair"},
		EvidenceRule:       "both fixture exchanges are stored with hashes; the fixture URL must resolve to a loopback address",
		Cleanup:            "none", Supported: true,
		Uncertainty: []string{"a pass proves the engine's detection path, not the production target"},
		Confidence:  0.95,
	},
}

// Adapters returns every adapter sorted by method then id.
func Adapters() []Adapter {
	out := append(append([]Adapter{}, passiveAdapters...), activeAdapters...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// AdapterByID looks one adapter up.
func AdapterByID(id string) (Adapter, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, a := range Adapters() {
		if strings.ToLower(a.ID) == id {
			return a, true
		}
	}
	return Adapter{}, false
}

// ValidateCatalogue checks the shipped set: unique ids and a complete contract
// for every adapter. A failure here is a build-time defect, not a runtime state.
func ValidateCatalogue() error {
	seen := map[string]bool{}
	for _, a := range Adapters() {
		if seen[a.ID] {
			return errors.New("duplicate adapter id " + a.ID)
		}
		seen[a.ID] = true
		if err := Validate(a); err != nil {
			return err
		}
	}
	return nil
}

// AdapterForClass selects the least intrusive adapter able to check a class.
// The order is fixed: passive correlation, then a non-invasive probe, and never
// an intrusive probe unless the caller allows it. An unsupported adapter is
// never selected.
func AdapterForClass(class string, allowIntrusive bool) (Adapter, bool) {
	p := PolicyFor(class)
	for _, a := range activeAdapters {
		if a.Supported && a.Probe == p.Kind && (!a.Intrusive || allowIntrusive) {
			return a, true
		}
	}
	return Adapter{ID: "passive_evidence", Class: "any", Method: MethodPassive, Supported: true}, true
}

// Validate reports why an adapter cannot be presented as a functional part of
// the contract. Every shipped adapter must pass; the check is exported so a
// future adapter cannot be added half-described.
func Validate(a Adapter) error {
	req := func(cond bool, msg string) error {
		if !cond {
			return errors.New("adapter " + a.ID + ": " + msg)
		}
		return nil
	}
	if err := req(strings.TrimSpace(a.ID) != "", "id is required"); err != nil {
		return err
	}
	if err := req(a.Version != "", "version is required"); err != nil {
		return err
	}
	if err := req(a.Name != "" && a.Description != "", "name and description are required"); err != nil {
		return err
	}
	switch a.Method {
	case MethodPassive, MethodNonInvasive, MethodIsolatedProof:
	default:
		return errors.New("adapter " + a.ID + ": unknown method " + string(a.Method))
	}
	switch a.Risk {
	case RiskNone, RiskLow, RiskMedium, RiskHigh:
	default:
		return errors.New("adapter " + a.ID + ": unknown risk " + string(a.Risk))
	}
	if err := req(a.Class != "" && len(a.Classes) > 0, "class and classes are required"); err != nil {
		return err
	}
	found := false
	for _, c := range a.Classes {
		if strings.EqualFold(strings.TrimSpace(c), a.Class) {
			found = true
			break
		}
	}
	if err := req(found, "classes must include the primary class"); err != nil {
		return err
	}
	if err := req(len(a.Prerequisites) > 0 && len(a.TargetRequirements) > 0, "prerequisites and target requirements are required"); err != nil {
		return err
	}
	if err := req(len(a.InputSchema) > 0 && len(a.EvidenceSchema) > 0, "input and evidence schemas are required"); err != nil {
		return err
	}
	if err := req(a.EvidenceRule != "", "an evidence rule is required"); err != nil {
		return err
	}
	if err := req(a.Cleanup != "" && len(a.Uncertainty) > 0, "cleanup and uncertainty are required"); err != nil {
		return err
	}
	if err := req(a.SafeProfile != "", "a safe profile is required"); err != nil {
		return err
	}
	if err := req(a.Confidence > 0 && a.Confidence <= 1, "confidence must be in 0..1"); err != nil {
		return err
	}
	if !a.Supported && strings.TrimSpace(a.UnsupportedReason) == "" {
		return errors.New("adapter " + a.ID + ": an unsupported adapter must state why")
	}
	if a.Intrusive && !a.RequiresAuthorization {
		return errors.New("adapter " + a.ID + ": an intrusive adapter must require authorization")
	}
	if a.Method == MethodPassive {
		if a.Probe != "" {
			return errors.New("adapter " + a.ID + ": a passive adapter cannot carry a probe")
		}
		return nil
	}
	if a.Probe == "" {
		return errors.New("adapter " + a.ID + ": an active adapter needs a probe")
	}
	if a.TimeoutSeconds <= 0 {
		return errors.New("adapter " + a.ID + ": an active adapter needs a timeout")
	}
	if a.Resources.MaxRequests <= 0 || a.Resources.TimeoutSeconds <= 0 {
		return errors.New("adapter " + a.ID + ": an active adapter needs request and time bounds")
	}
	return nil
}

// OutcomeConfidence is the highest confidence one outcome from this adapter
// justifies. A blocked or failed check carries none: the check did not happen.
func OutcomeConfidence(a Adapter, o Outcome) float64 {
	base := a.Confidence
	if base <= 0 {
		base = 0.5
	}
	switch o {
	case OutcomeConfirmed:
		return base
	case OutcomeLikely:
		return roundConfidence(base * 0.7)
	case OutcomeNotReproduced:
		return 0.6
	case OutcomeInconclusive:
		return 0.2
	}
	return 0
}

func roundConfidence(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
