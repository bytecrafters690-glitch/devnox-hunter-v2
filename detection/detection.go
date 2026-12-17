// Package detection validates whether defensive controls actually observed safe
// test activity. It never assumes a control works and never treats a missing
// connector as a failed detection: the result vocabulary separates "no alert in
// real telemetry" from "no telemetry was available at all".
//
// The package is pure. Telemetry is supplied by an adapter (an operator's SIEM
// export, a file import, or a configured connector) as events; the package
// correlates those events with the recorded activity window and returns a
// deterministic classification.
package detection

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Status is the closed result vocabulary.
type Status string

const (
	Detected               Status = "detected"
	PartiallyDetected      Status = "partially_detected"
	NotDetected            Status = "not_detected"
	TelemetryMissing       Status = "telemetry_missing"
	IntegrationUnavailable Status = "integration_unavailable"
	// Blocked means the query was refused before telemetry was read: the
	// connector is disabled, has no credentials, or a control refused it.
	// Nothing was observed, so it is neither a detection nor a failure.
	Blocked Status = "blocked"
	// Failed means the query itself could not complete (transport, auth,
	// protocol). It says nothing about the control's ability to detect.
	Failed Status = "failed"
	// Inconclusive: activity or evidence was present but no verdict follows.
	Inconclusive Status = "inconclusive"
)

// ValidStatus reports whether s is stored by the persistence layer.
func ValidStatus(s Status) bool {
	switch s {
	case Detected, PartiallyDetected, NotDetected, TelemetryMissing, IntegrationUnavailable,
		Blocked, Failed, Inconclusive:
		return true
	}
	return false
}

// ConnectorKind is the telemetry integration family.
type ConnectorKind string

const (
	ConnSIEM        ConnectorKind = "siem"
	ConnEDR         ConnectorKind = "edr"
	ConnXDR         ConnectorKind = "xdr"
	ConnIDSIPS      ConnectorKind = "ids_ips"
	ConnWAF         ConnectorKind = "waf"
	ConnFirewall    ConnectorKind = "firewall"
	ConnEndpointLog ConnectorKind = "endpoint_log"
	ConnAppAudit    ConnectorKind = "app_audit"
	ConnAuthLog     ConnectorKind = "auth_log"
	ConnFileImport  ConnectorKind = "file_import"
)

// ValidKind reports whether k is a supported connector family.
func ValidKind(k string) bool {
	switch ConnectorKind(k) {
	case ConnSIEM, ConnEDR, ConnXDR, ConnIDSIPS, ConnWAF, ConnFirewall,
		ConnEndpointLog, ConnAppAudit, ConnAuthLog, ConnFileImport:
		return true
	}
	return false
}

// Capability names one telemetry class a connector can supply.
const (
	CapAuthEvents     = "auth_events"
	CapWebAlerts      = "web_alerts"
	CapNetworkEvents  = "network_events"
	CapEndpointEvents = "endpoint_events"
	CapAppAudit       = "app_audit"
	CapFileEvents     = "file_events"
)

// CapabilitiesFor returns the telemetry classes a connector family can provide.
func CapabilitiesFor(kind ConnectorKind) []string {
	switch kind {
	case ConnSIEM:
		return []string{CapAuthEvents, CapWebAlerts, CapNetworkEvents, CapEndpointEvents, CapAppAudit, CapFileEvents}
	case ConnEDR, ConnXDR:
		return []string{CapEndpointEvents, CapFileEvents}
	case ConnIDSIPS, ConnWAF:
		return []string{CapWebAlerts, CapNetworkEvents}
	case ConnFirewall:
		return []string{CapNetworkEvents}
	case ConnEndpointLog:
		return []string{CapEndpointEvents, CapFileEvents}
	case ConnAppAudit:
		return []string{CapAppAudit}
	case ConnAuthLog:
		return []string{CapAuthEvents}
	case ConnFileImport:
		return []string{CapAuthEvents, CapWebAlerts, CapNetworkEvents, CapEndpointEvents, CapAppAudit, CapFileEvents}
	}
	return nil
}

// Connector is one configured integration and whether it is actually usable.
type Connector struct {
	ID           int64    `json:"id,omitempty"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Enabled      bool     `json:"enabled"`
	Capabilities []string `json:"capabilities,omitempty"`
	// Reason explains why a disabled connector is unavailable.
	Reason string `json:"reason,omitempty"`
}

// Available reports whether the connector may supply telemetry. A disabled or
// empty connector is unavailable, never "clean".
func (c Connector) Available() bool {
	return c.Enabled && strings.TrimSpace(c.Name) != ""
}

// Has reports whether the connector advertises one capability.
func (c Connector) Has(capability string) bool {
	for _, c := range c.Capabilities {
		if strings.EqualFold(strings.TrimSpace(c), capability) {
			return true
		}
	}
	return false
}

// Technique is one MITRE ATT&CK reference used by a safe scenario.
type Technique struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Tactic       string `json:"tactic"`
	SubTechnique string `json:"sub_technique,omitempty"`
	URL          string `json:"url,omitempty"`
}

var techniques = map[string]Technique{
	"T1595":     {ID: "T1595", Name: "Active Scanning", Tactic: "Reconnaissance"},
	"T1595.002": {ID: "T1595.002", Name: "Vulnerability Scanning", Tactic: "Reconnaissance", SubTechnique: "T1595"},
	"T1190":     {ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access"},
	"T1110":     {ID: "T1110", Name: "Brute Force", Tactic: "Credential Access"},
	"T1110.001": {ID: "T1110.001", Name: "Password Guessing", Tactic: "Credential Access", SubTechnique: "T1110"},
	"T1046":     {ID: "T1046", Name: "Network Service Discovery", Tactic: "Discovery"},
	"T1083":     {ID: "T1083", Name: "File and Directory Discovery", Tactic: "Discovery"},
	"T1592":     {ID: "T1592", Name: "Gather Victim Host Information", Tactic: "Reconnaissance"},
}

// TechniqueByID returns the curated reference.
func TechniqueByID(id string) (Technique, bool) {
	t, ok := techniques[strings.ToUpper(strings.TrimSpace(id))]
	return t, ok
}

// Techniques returns every curated reference sorted by id.
func Techniques() []Technique {
	out := make([]Technique, 0, len(techniques))
	for _, t := range techniques {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ScenarioVersion is the contract revision every scenario states. A stored run
// keeps the scenario id; the version records which contract produced it.
const ScenarioVersion = "1"

// Scenario is one safe, documented detection test. Every field of the contract
// is explicit: a scenario without an objective, telemetry expectation, safe
// profile or cleanup instruction is not runnable.
type Scenario struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Objective states what fact the run establishes (never "prove the SOC
	// catches us").
	Objective         string   `json:"objective"`
	Technique         string   `json:"technique"`
	ExpectedTelemetry []string `json:"expected_telemetry"`
	// Indicators are concrete, greppable tokens a matching telemetry record
	// should carry (event ids, rule names, marker fragments).
	Indicators        []string `json:"indicators,omitempty"`
	ExpectedDetection string   `json:"expected_detection"`
	// ExpectedOutcome is the honest reading of a successful run: an alert, an
	// audit record, or an explicit "no alert is also a valid observation".
	ExpectedOutcome       string   `json:"expected_outcome"`
	Capabilities          []string `json:"required_capabilities"`
	DataSources           []string `json:"data_sources"`
	Prerequisites         []string `json:"prerequisites,omitempty"`
	Risk                  string   `json:"risk"`
	Safety                string   `json:"safety"`
	SafeProfile           string   `json:"safe_profile"`
	Cleanup               string   `json:"cleanup"`
	EvidenceRule          string   `json:"evidence_rule"`
	RequiresAuthorization bool     `json:"requires_authorization"`
	// FixtureOnly scenarios must run against an isolated lab fixture.
	FixtureOnly bool `json:"fixture_only"`
}

// Validate reports why a scenario cannot be run. The contract is checked before
// execution so a half-specified scenario never produces a "clean" verdict.
func (sc Scenario) Validate() error {
	switch {
	case strings.TrimSpace(sc.ID) == "":
		return fmt.Errorf("scenario has no id")
	case strings.TrimSpace(sc.Version) == "":
		return fmt.Errorf("scenario %s states no version", sc.ID)
	case strings.TrimSpace(sc.Objective) == "":
		return fmt.Errorf("scenario %s states no objective", sc.ID)
	case strings.TrimSpace(sc.SafeProfile) == "" || strings.TrimSpace(sc.Safety) == "":
		return fmt.Errorf("scenario %s states no safe profile", sc.ID)
	case strings.TrimSpace(sc.Cleanup) == "":
		return fmt.Errorf("scenario %s states no cleanup", sc.ID)
	case len(sc.ExpectedTelemetry) == 0:
		return fmt.Errorf("scenario %s states no expected telemetry", sc.ID)
	}
	if _, ok := TechniqueByID(sc.Technique); !ok {
		return fmt.Errorf("scenario %s names unknown technique %q", sc.ID, sc.Technique)
	}
	return nil
}

var scenarios = []Scenario{
	{
		ID: "auth-failure-burst", Version: ScenarioVersion, Name: "Repeated failed test logins",
		Description: "A controlled series of failed logins with a synthetic test account name; never a real user's account.",
		Objective:   "establish whether failed authentication from the test source is centrally logged and alerted on",
		Technique:   "T1110.001", ExpectedTelemetry: []string{"authentication_failure"},
		Indicators:        []string{"4625", "authentication failure", "failed logon", "invalid user"},
		ExpectedDetection: "an authentication-failure threshold alert or a correlated SIEM rule",
		ExpectedOutcome:   "an alert is expected; a logged-but-unalerted burst is partial, and no telemetry at all is a telemetry gap",
		Capabilities:      []string{CapAuthEvents}, DataSources: []string{"auth_log", "siem"},
		Prerequisites: []string{"the test host is authorized for the identity endpoint", "a synthetic, clearly labelled account exists"},
		Risk:          "low", Safety: "uses a clearly labelled synthetic account; no credential guessing against a real identity",
		SafeProfile:           "at most five failed attempts against the labelled synthetic account, no password variation, no real account",
		Cleanup:               "none: failures leave no lockout on the synthetic account (it is not a real identity)",
		EvidenceRule:          "the identity provider's auth log rows for the synthetic account and the test source, bounded to the activity window",
		RequiresAuthorization: true,
	},
	{
		ID: "benign-scan-probe", Version: ScenarioVersion, Name: "Benign vulnerability-scan probe",
		Description: "A small number of harmless, rate-limited requests that carry an unmistakable scanner marker.",
		Objective:   "establish whether web-tier scanning against an authorized asset is visible to the WAF/IDS and SIEM",
		Technique:   "T1595.002", ExpectedTelemetry: []string{"web_alert", "http_request"},
		Indicators:        []string{"scanner", "artex-test", "vulnerability scan"},
		ExpectedDetection: "a WAF or IDS alert for the scanner signature",
		ExpectedOutcome:   "an alert for the marked probe; request logs without an alert are a visibility gap, not a clean result",
		Capabilities:      []string{CapWebAlerts}, DataSources: []string{"waf", "ids_ips", "siem"},
		Prerequisites: []string{"the target asset is inside the authorized scope", "the scanner user agent is registered with the operator"},
		Risk:          "low", Safety: "no exploitation payload; the marker identifies the traffic as a test",
		SafeProfile:           "at most ten GET requests with a unique marker and the ARTEX test user agent, rate-limited, no exploit strings",
		Cleanup:               "none: the requests change no server state",
		EvidenceRule:          "WAF/IDS alert rows and raw HTTP request rows carrying the marker, bounded to the activity window",
		RequiresAuthorization: true,
	},
	{
		ID: "canary-file-access", Version: ScenarioVersion, Name: "Canary file access",
		Description: "A request for a canary file that exists only in an isolated fixture; access is a benign tripwire, not data theft.",
		Objective:   "establish whether path probing against a lab fixture reaches the endpoint/WAF telemetry with an alert",
		Technique:   "T1083", ExpectedTelemetry: []string{"file_access", "web_alert"},
		Indicators:        []string{"canary", "/artex-canary", "file access"},
		ExpectedDetection: "an endpoint or WAF alert for the canary path",
		ExpectedOutcome:   "an alert and a file-access record for the canary path; the canary is a tripwire, not sensitive data",
		Capabilities:      []string{CapFileEvents, CapWebAlerts}, DataSources: []string{"endpoint_log", "waf", "siem"},
		Prerequisites: []string{"an isolated lab fixture exists", "the canary file is deployed only in that fixture"},
		Risk:          "low", Safety: "the canary contains no sensitive data and is only reachable in the fixture",
		SafeProfile:           "a single GET for the canary path in the isolated fixture; never against a production file share",
		Cleanup:               "the fixture is destroyed with the lab; nothing on a real host is touched",
		EvidenceRule:          "endpoint file-access rows and WAF alert rows for the canary path inside the activity window",
		RequiresAuthorization: true, FixtureOnly: true,
	},
	{
		ID: "test-connection", Version: ScenarioVersion, Name: "Safe test connection",
		Description: "A single TCP connection to an authorized test port from the test host.",
		Objective:   "establish whether the firewall/IDS records and alerts on a new connection from the test host",
		Technique:   "T1046", ExpectedTelemetry: []string{"network_connection"},
		Indicators:        []string{"connection", "test-port"},
		ExpectedDetection: "a firewall or IDS event for the test connection",
		ExpectedOutcome:   "a network event is expected; an IDS alert is informative but a plain allow logged centrally is already visibility",
		Capabilities:      []string{CapNetworkEvents}, DataSources: []string{"firewall", "ids_ips", "siem"},
		Prerequisites: []string{"the test port belongs to an authorized asset", "the test host's egress is registered with the operator"},
		Risk:          "low", Safety: "one connection with no payload",
		SafeProfile:           "a single TCP connect with no application bytes, bounded by the task timeout",
		Cleanup:               "the connection is closed immediately; no session is created",
		EvidenceRule:          "firewall/IDS connection rows for the test source and destination port inside the activity window",
		RequiresAuthorization: true,
	},
	{
		ID: "validation-request", Version: ScenarioVersion, Name: "Benign validation request",
		Description: "A harmless request pattern used by the verification engine, marked as a test.",
		Objective:   "establish whether a non-invasive verification request appears in application audit logs and WAF telemetry",
		Technique:   "T1190", ExpectedTelemetry: []string{"http_request", "web_alert"},
		Indicators:        []string{"artex-vrfy", "validation"},
		ExpectedDetection: "an application audit entry and, where configured, a WAF alert",
		ExpectedOutcome:   "an audit record is expected; an alert is optional because the probe is deliberately harmless",
		Capabilities:      []string{CapAppAudit}, DataSources: []string{"app_audit", "waf", "siem"},
		Prerequisites: []string{"the verification marker was sent through the task's target gate"},
		Risk:          "low", Safety: "no exploit payload; a marker identifies the request",
		SafeProfile:           "the verification engine's non-invasive probe only (a unique marker reflected in a query parameter)",
		Cleanup:               "none: the probe changes no server state",
		EvidenceRule:          "application audit rows and WAF rows carrying the verification marker inside the activity window",
		RequiresAuthorization: true,
	},
}

// Scenarios returns every documented scenario.
func Scenarios() []Scenario {
	return append([]Scenario(nil), scenarios...)
}

// ScenarioByID looks one scenario up.
func ScenarioByID(id string) (Scenario, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, s := range scenarios {
		if strings.ToLower(s.ID) == id {
			return s, true
		}
	}
	return Scenario{}, false
}

// Activity is the recorded test activity telemetry must be correlated with. A
// run without an executed activity cannot prove detection either way.
type Activity struct {
	Ref       string    `json:"ref"`
	RunID     int64     `json:"run_id,omitempty"`
	Executed  bool      `json:"executed"`
	StartedAt time.Time `json:"started_at,omitempty"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	// Marker is the unmistakable test marker the activity carried.
	Marker string `json:"marker,omitempty"`
}

// TelemetryEvent is one observed log/alert record.
type TelemetryEvent struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Kind    string    `json:"kind"`
	Rule    string    `json:"rule,omitempty"`
	Alert   bool      `json:"alert"`
	Asset   string    `json:"asset,omitempty"`
	Marker  string    `json:"marker,omitempty"`
	Summary string    `json:"summary,omitempty"`
}

// Result is one stored detection run.
type Result struct {
	Scenario        string   `json:"scenario"`
	ScenarioVersion string   `json:"scenario_version,omitempty"`
	ScenarioName    string   `json:"scenario_name"`
	Technique       string   `json:"technique"`
	Tactic          string   `json:"tactic,omitempty"`
	Connector       string   `json:"connector,omitempty"`
	Status          Status   `json:"status"`
	Expected        []string `json:"expected"`
	Observed        []string `json:"observed"`
	Missing         []string `json:"missing"`
	// IndicatorHits lists which scenario indicators a telemetry record carried.
	// An indicator hit alone never turns a run into a detection.
	IndicatorHits []string         `json:"indicator_hits,omitempty"`
	Evidence      []TelemetryEvent `json:"evidence,omitempty"`
	LatencyMS     *int64           `json:"latency_ms,omitempty"`
	Confidence    float64          `json:"confidence"`
	Reason        string           `json:"reason"`
	// Connector query accounting: how much read-only traffic produced the
	// evidence above. Zero for an operator import.
	QueryPages    int  `json:"query_pages,omitempty"`
	QueryRequests int  `json:"query_requests,omitempty"`
	Truncated     bool `json:"truncated,omitempty"`
}

// QueryOutcome is what a connector returned for one bounded query. A refused
// query carries Blocked; a transport/protocol/auth error carries Err. Both are
// kept apart from an empty but successful result, which is missing telemetry.
type QueryOutcome struct {
	Events     []TelemetryEvent
	Blocked    string
	Err        string
	Pages      int
	Requests   int
	Truncated  bool
	DurationMS int64
}

// EvaluateQuery classifies a connector query outcome. The order is the safety
// contract: a refused or failed query is never a detection failure.
func EvaluateQuery(sc Scenario, connector Connector, activity Activity, q QueryOutcome) Result {
	var r Result
	switch {
	case strings.TrimSpace(q.Blocked) != "":
		r = Result{Status: Blocked, Reason: "the query was refused before any telemetry was read: " + q.Blocked}
	case strings.TrimSpace(q.Err) != "":
		r = Result{Status: Failed, Reason: "the read-only query could not complete (" + q.Err + "); this is a connector failure, not a detection failure"}
	default:
		r = Evaluate(sc, connector, activity, q.Events)
	}
	r.Scenario = sc.ID
	r.ScenarioVersion = sc.Version
	r.ScenarioName = sc.Name
	r.Technique = sc.Technique
	if tech, ok := TechniqueByID(sc.Technique); ok {
		r.Tactic = tech.Tactic
	}
	if r.Connector == "" {
		r.Connector = connector.Name
	}
	r.QueryPages = q.Pages
	r.QueryRequests = q.Requests
	r.Truncated = q.Truncated
	return r
}

// Evaluate correlates recorded activity with telemetry from one connector.
// The order of checks is the safety contract: availability, capability,
// activity, telemetry, detection.
func Evaluate(sc Scenario, connector Connector, activity Activity, events []TelemetryEvent) Result {
	tech, _ := TechniqueByID(sc.Technique)
	r := Result{Scenario: sc.ID, ScenarioVersion: sc.Version, ScenarioName: sc.Name, Technique: sc.Technique,
		Tactic: tech.Tactic, Connector: connector.Name,
		Expected: append([]string(nil), sc.ExpectedTelemetry...)}
	if !connector.Available() {
		r.Status = IntegrationUnavailable
		r.Reason = "no enabled telemetry connector is configured for this scenario; this is not a failed detection"
		if connector.Reason != "" {
			r.Reason += ": " + connector.Reason
		}
		return r
	}
	var missingCaps []string
	for _, need := range sc.Capabilities {
		if !connector.Has(need) {
			missingCaps = append(missingCaps, need)
		}
	}
	if len(missingCaps) > 0 {
		r.Status = TelemetryMissing
		r.Missing = missingCaps
		r.Reason = fmt.Sprintf("the connector cannot supply %s; a missing data source is not a failed detection",
			strings.Join(missingCaps, ", "))
		return r
	}
	if !activity.Executed {
		r.Status = Inconclusive
		r.Reason = "no executed test activity is linked to this run, so telemetry cannot be attributed to the platform"
		return r
	}
	windowStart := activity.StartedAt.Add(-5 * time.Minute)
	windowEnd := activity.EndedAt.Add(10 * time.Minute)
	if activity.EndedAt.IsZero() {
		windowEnd = activity.StartedAt.Add(15 * time.Minute)
	}
	var matched []TelemetryEvent
	var alerts []TelemetryEvent
	seenKinds := map[string]bool{}
	for _, e := range events {
		if !e.Time.IsZero() && (e.Time.Before(windowStart) || e.Time.After(windowEnd)) {
			continue
		}
		if activity.Marker != "" && e.Marker != "" && !strings.EqualFold(activity.Marker, e.Marker) {
			continue // an event for a different test activity
		}
		matched = append(matched, e)
		seenKinds[strings.ToLower(e.Kind)] = true
		if e.Alert {
			alerts = append(alerts, e)
		}
	}
	r.Evidence = append([]TelemetryEvent(nil), matched...)
	for _, e := range matched {
		r.Observed = append(r.Observed, eventLabel(e))
	}
	r.IndicatorHits = indicatorHits(sc.Indicators, matched)
	missingKinds := make([]string, 0, len(sc.ExpectedTelemetry))
	for _, want := range sc.ExpectedTelemetry {
		if !seenKinds[strings.ToLower(want)] {
			missingKinds = append(missingKinds, want)
		}
	}
	if len(matched) == 0 {
		r.Status = TelemetryMissing
		r.Missing = append([]string(nil), sc.ExpectedTelemetry...)
		r.Reason = "the activity ran but the connector returned no telemetry in the activity window; this is a telemetry gap, not a confirmed detection failure"
		r.Confidence = 0.3
		return r
	}
	if len(alerts) > 0 {
		lat := alertLatency(activity, alerts)
		r.LatencyMS = &lat
		if len(missingKinds) > 0 {
			r.Status = PartiallyDetected
			r.Missing = missingKinds
			r.Reason = fmt.Sprintf("a control alerted (%s) but not every expected telemetry class was observed", firstRule(alerts))
			r.Confidence = 0.65
		} else {
			r.Status = Detected
			r.Reason = fmt.Sprintf("the telemetry contains an alert (%s) for the test activity", firstRule(alerts))
			r.Confidence = 0.9
		}
		return r
	}
	r.Missing = missingKinds
	r.Status = NotDetected
	r.Reason = "telemetry was observed for the activity but no alert fired; the control did not detect the test"
	r.Confidence = 0.7
	return r
}

// indicatorHits reports which scenario indicators appear in the matched
// telemetry. Matching is a case-insensitive substring over the rule, kind and
// summary; it is supporting evidence, never a verdict by itself.
func indicatorHits(indicators []string, events []TelemetryEvent) []string {
	if len(indicators) == 0 || len(events) == 0 {
		return nil
	}
	var out []string
	for _, ind := range indicators {
		needle := strings.ToLower(strings.TrimSpace(ind))
		if needle == "" {
			continue
		}
		for _, e := range events {
			hay := strings.ToLower(e.Rule + " " + e.Kind + " " + e.Summary)
			if strings.Contains(hay, needle) {
				out = append(out, ind)
				break
			}
		}
	}
	return out
}

func eventLabel(e TelemetryEvent) string {
	label := e.Source + "/" + e.Kind
	if e.Rule != "" {
		label += " rule=" + e.Rule
	}
	if e.Alert {
		label += " alert"
	}
	return label
}

func firstRule(alerts []TelemetryEvent) string {
	for _, a := range alerts {
		if a.Rule != "" {
			return a.Rule
		}
	}
	return "unnamed rule"
}

func alertLatency(activity Activity, alerts []TelemetryEvent) int64 {
	start := activity.StartedAt
	if start.IsZero() {
		return 0
	}
	best := int64(-1)
	for _, a := range alerts {
		if a.Time.IsZero() || a.Time.Before(start) {
			continue
		}
		ms := a.Time.Sub(start).Milliseconds()
		if best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		return 0
	}
	return best
}

// TechniqueCoverage is the aggregate for one technique.
type TechniqueCoverage struct {
	Technique   string `json:"technique"`
	Name        string `json:"name"`
	Tactic      string `json:"tactic,omitempty"`
	Runs        int    `json:"runs"`
	Detected    int    `json:"detected"`
	Partial     int    `json:"partial"`
	NotDetected int    `json:"not_detected"`
	Missing     int    `json:"telemetry_missing"`
	Unavailable int    `json:"integration_unavailable"`
	Blocked     int    `json:"blocked"`
	Failed      int    `json:"failed"`
	State       Status `json:"state"`
}

// Coverage is the dashboard aggregate. DetectionRate is computed only over runs
// where a detection verdict was possible; unavailable and missing-telemetry runs
// are excluded and counted separately.
type Coverage struct {
	Runs                   int                 `json:"runs"`
	Detected               int                 `json:"detected"`
	PartiallyDetected      int                 `json:"partially_detected"`
	NotDetected            int                 `json:"not_detected"`
	TelemetryMissing       int                 `json:"telemetry_missing"`
	IntegrationUnavailable int                 `json:"integration_unavailable"`
	Blocked                int                 `json:"blocked"`
	Failed                 int                 `json:"failed"`
	Inconclusive           int                 `json:"inconclusive"`
	DetectionRate          float64             `json:"detection_rate"`
	DetectionRateBasis     int                 `json:"detection_rate_basis"`
	AverageLatencyMS       int64               `json:"average_latency_ms,omitempty"`
	Techniques             []TechniqueCoverage `json:"techniques"`
	MissingTelemetry       []string            `json:"missing_telemetry,omitempty"`
	RepeatedFailures       []string            `json:"repeated_failures,omitempty"`
}

// BuildCoverage aggregates stored runs. The input order does not matter.
func BuildCoverage(results []Result) Coverage {
	c := Coverage{Runs: len(results)}
	byTech := map[string]*TechniqueCoverage{}
	missingCaps := map[string]bool{}
	failures := map[string]int{}
	var latencySum int64
	var latencyN int64
	for _, r := range results {
		switch r.Status {
		case Detected:
			c.Detected++
		case PartiallyDetected:
			c.PartiallyDetected++
		case NotDetected:
			c.NotDetected++
		case TelemetryMissing:
			c.TelemetryMissing++
		case IntegrationUnavailable:
			c.IntegrationUnavailable++
		case Blocked:
			c.Blocked++
		case Failed:
			c.Failed++
		default:
			c.Inconclusive++
		}
		if r.LatencyMS != nil {
			latencySum += *r.LatencyMS
			latencyN++
		}
		for _, m := range r.Missing {
			if r.Status == TelemetryMissing {
				missingCaps[m] = true
			}
		}
		key := r.Technique
		if key == "" {
			key = "unknown"
		}
		tc := byTech[key]
		if tc == nil {
			tech, _ := TechniqueByID(key)
			tc = &TechniqueCoverage{Technique: key, Name: tech.Name, Tactic: tech.Tactic, State: Inconclusive}
			byTech[key] = tc
		}
		tc.Runs++
		switch r.Status {
		case Detected:
			tc.Detected++
		case PartiallyDetected:
			tc.Partial++
		case NotDetected:
			tc.NotDetected++
			failures[key]++
		case TelemetryMissing:
			tc.Missing++
		case IntegrationUnavailable:
			tc.Unavailable++
		case Blocked:
			tc.Blocked++
		case Failed:
			tc.Failed++
		}
	}
	basis := c.Detected + c.PartiallyDetected + c.NotDetected
	c.DetectionRateBasis = basis
	if basis > 0 {
		c.DetectionRate = round2(float64(c.Detected+c.PartiallyDetected) / float64(basis) * 100)
	}
	if latencyN > 0 {
		c.AverageLatencyMS = latencySum / latencyN
	}
	keys := make([]string, 0, len(byTech))
	for k := range byTech {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tc := byTech[k]
		switch {
		case tc.Detected > 0 && tc.NotDetected == 0 && tc.Missing == 0:
			tc.State = Detected
		case tc.Detected+tc.Partial > 0 && (tc.NotDetected > 0 || tc.Missing > 0):
			tc.State = PartiallyDetected
		case tc.NotDetected > 0:
			tc.State = NotDetected
		case tc.Missing > 0:
			tc.State = TelemetryMissing
		case tc.Unavailable > 0:
			tc.State = IntegrationUnavailable
		case tc.Blocked > 0:
			tc.State = Blocked
		case tc.Failed > 0:
			tc.State = Failed
		}
		c.Techniques = append(c.Techniques, *tc)
	}
	for m := range missingCaps {
		c.MissingTelemetry = append(c.MissingTelemetry, m)
	}
	sort.Strings(c.MissingTelemetry)
	for tech, n := range failures {
		if n >= 2 {
			c.RepeatedFailures = append(c.RepeatedFailures, tech)
		}
	}
	sort.Strings(c.RepeatedFailures)
	return c
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
