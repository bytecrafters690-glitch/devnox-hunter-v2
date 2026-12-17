package detection

import (
	"strings"
	"testing"
	"time"
)

func activeConnector(kind ConnectorKind, caps ...string) Connector {
	return Connector{ID: 1, Name: "test-" + string(kind), Kind: string(kind), Enabled: true, Capabilities: caps}
}

func executedActivity() Activity {
	start := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	return Activity{Ref: "activity-1", Executed: true, StartedAt: start, EndedAt: start.Add(2 * time.Minute), Marker: "ARTEX-TEST-42"}
}

func alertEvent(at time.Time) TelemetryEvent {
	return TelemetryEvent{Time: at, Source: "waf", Kind: "web_alert", Rule: "scanner-signature", Alert: true, Marker: "ARTEX-TEST-42"}
}

func TestEvaluateUnavailableConnectorIsNotAFailure(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	r := Evaluate(sc, Connector{Name: "waf", Kind: "waf", Enabled: false, Reason: "the connector is disabled"},
		executedActivity(), nil)
	if r.Status != IntegrationUnavailable {
		t.Fatalf("status = %s, want %s", r.Status, IntegrationUnavailable)
	}
	if !strings.Contains(r.Reason, "disabled") {
		t.Fatalf("reason lost the connector cause: %q", r.Reason)
	}
}

func TestEvaluateMissingCapabilityIsTelemetryMissingNotNotDetected(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	// A firewall connector cannot supply web alerts.
	r := Evaluate(sc, activeConnector(ConnFirewall, CapNetworkEvents), executedActivity(), nil)
	if r.Status != TelemetryMissing {
		t.Fatalf("status = %s, want %s", r.Status, TelemetryMissing)
	}
	if len(r.Missing) != 1 || r.Missing[0] != CapWebAlerts {
		t.Fatalf("missing = %v, want [%s]", r.Missing, CapWebAlerts)
	}
}

func TestEvaluateUnexecutedActivityIsInconclusive(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), Activity{Ref: "planned"}, nil)
	if r.Status != Inconclusive {
		t.Fatalf("status = %s, want %s", r.Status, Inconclusive)
	}
}

func TestEvaluateEmptyTelemetryInWindowIsGap(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	act := executedActivity()
	outside := alertEvent(act.StartedAt.Add(-2 * time.Hour))
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), act, []TelemetryEvent{outside})
	if r.Status != TelemetryMissing {
		t.Fatalf("status = %s, want %s", r.Status, TelemetryMissing)
	}
	if r.Confidence > 0.3 {
		t.Fatalf("a telemetry gap must not claim confidence, got %.2f", r.Confidence)
	}
}

func TestEvaluateDetectedWithLatency(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	act := executedActivity()
	alert := alertEvent(act.StartedAt.Add(90 * time.Second))
	record := TelemetryEvent{Time: act.StartedAt.Add(10 * time.Second), Source: "waf", Kind: "http_request", Marker: "ARTEX-TEST-42"}
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), act, []TelemetryEvent{record, alert})
	if r.Status != Detected {
		t.Fatalf("status = %s, want %s (reason: %s)", r.Status, Detected, r.Reason)
	}
	if r.LatencyMS == nil || *r.LatencyMS != 90000 {
		t.Fatalf("latency = %v, want 90000", r.LatencyMS)
	}
	if len(r.Evidence) != 2 {
		t.Fatalf("evidence = %d events, want 2", len(r.Evidence))
	}
}

func TestEvaluatePartialWhenAnExpectedClassIsMissing(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	act := executedActivity()
	// Only the alert is observed; http_request never was, so partial.
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), act, []TelemetryEvent{alertEvent(act.StartedAt.Add(time.Minute))})
	if r.Status != PartiallyDetected {
		t.Fatalf("status = %s, want %s (reason: %s)", r.Status, PartiallyDetected, r.Reason)
	}
	if len(r.Missing) != 1 || r.Missing[0] != "http_request" {
		t.Fatalf("missing = %v, want [http_request]", r.Missing)
	}
}

func TestEvaluateNotDetectedWhenTelemetryHasNoAlert(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	act := executedActivity()
	events := []TelemetryEvent{
		{Time: act.StartedAt.Add(time.Minute), Source: "waf", Kind: "http_request", Marker: "ARTEX-TEST-42"},
		{Time: act.StartedAt.Add(2 * time.Minute), Source: "waf", Kind: "web_alert", Marker: "ARTEX-TEST-42"},
	}
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), act, events)
	if r.Status != NotDetected {
		t.Fatalf("status = %s, want %s (reason: %s)", r.Status, NotDetected, r.Reason)
	}
}

func TestEvaluateIgnoresOtherActivitiesAndOutOfWindowEvents(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	act := executedActivity()
	other := alertEvent(act.StartedAt.Add(time.Minute))
	other.Marker = "ARTEX-TEST-OTHER"
	late := alertEvent(act.EndedAt.Add(time.Hour))
	r := Evaluate(sc, activeConnector(ConnWAF, CapWebAlerts), act, []TelemetryEvent{other, late})
	if r.Status != TelemetryMissing {
		t.Fatalf("status = %s, want %s; unrelated events must not count as detection", r.Status, TelemetryMissing)
	}
}

func TestBuildCoverageExcludesUnavailableFromRateBasis(t *testing.T) {
	coverage := BuildCoverage([]Result{
		{Technique: "T1595.002", Status: Detected, LatencyMS: ptrInt64(1000)},
		{Technique: "T1595.002", Status: PartiallyDetected},
		{Technique: "T1190", Status: NotDetected},
		{Technique: "T1190", Status: NotDetected},
		{Technique: "T1046", Status: IntegrationUnavailable},
		{Technique: "T1046", Status: TelemetryMissing},
		{Technique: "T1110.001", Status: Inconclusive},
	})
	if coverage.Runs != 7 {
		t.Fatalf("runs = %d, want 7", coverage.Runs)
	}
	if coverage.DetectionRateBasis != 4 {
		t.Fatalf("basis = %d, want 4 (only detector-possible runs)", coverage.DetectionRateBasis)
	}
	if coverage.DetectionRate != 50 {
		t.Fatalf("rate = %.2f, want 50", coverage.DetectionRate)
	}
	if coverage.AverageLatencyMS != 1000 {
		t.Fatalf("latency = %d, want 1000", coverage.AverageLatencyMS)
	}
	if len(coverage.RepeatedFailures) != 1 || coverage.RepeatedFailures[0] != "T1190" {
		t.Fatalf("repeated failures = %v, want [T1190]", coverage.RepeatedFailures)
	}
	if len(coverage.Techniques) != 4 {
		t.Fatalf("techniques = %d, want 4", len(coverage.Techniques))
	}
	for i := 1; i < len(coverage.Techniques); i++ {
		if coverage.Techniques[i-1].Technique > coverage.Techniques[i].Technique {
			t.Fatalf("techniques are not sorted: %v", coverage.Techniques)
		}
	}
}

func TestCatalogueVocabulary(t *testing.T) {
	if !ValidKind("siem") || ValidKind("not_a_kind") {
		t.Fatal("connector kind validation is wrong")
	}
	if !ValidStatus(PartiallyDetected) || ValidStatus("maybe") {
		t.Fatal("status validation is wrong")
	}
	if got := CapabilitiesFor(ConnFirewall); len(got) != 1 || got[0] != CapNetworkEvents {
		t.Fatalf("firewall capabilities = %v", got)
	}
	c := activeConnector(ConnSIEM, CapWebAlerts)
	if !c.Has(capWebAlertAlias()) {
		t.Fatalf("Has must compare case-insensitively")
	}
	if sc, ok := ScenarioByID("CANARY-FILE-ACCESS"); !ok || !sc.FixtureOnly {
		t.Fatalf("canary scenario must be fixture-only: %+v", sc)
	}
	if _, ok := TechniqueByID("t1595.002"); !ok {
		t.Fatal("technique lookup must be case-insensitive")
	}
	if got := len(Techniques()); got == 0 {
		t.Fatal("no techniques")
	}
}

func capWebAlertAlias() string { return "Web_Alerts" }

func ptrInt64(v int64) *int64 { return &v }
