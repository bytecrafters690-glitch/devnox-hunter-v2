package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Milestone D HTTP-level tests. They exercise the handlers through the routed
// server so path values, method routing and JSON envelopes are covered, not
// only the packages underneath. Each task is created per test and removed
// afterwards; the fixtures skip when no test database is configured.

func milestoneAPITask(t *testing.T, s *Server, label string) *Task {
	t.Helper()
	task, err := s.m.CreateTask(fmt.Sprintf("milestone-d-api-%s-%d", label, time.Now().UnixNano()), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	return task
}

func TestMilestoneDIntelligenceAndAttackPathAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task := milestoneAPITask(t, s, "intel")

	read := request("GET", "/api/tasks/"+task.ID+"/intelligence", "")
	if read.Code != 200 {
		t.Fatalf("intelligence read: HTTP %d %s", read.Code, read.Body.String())
	}

	first := request("POST", "/api/tasks/"+task.ID+"/intelligence/refresh", "")
	if first.Code != 200 {
		t.Fatalf("intelligence refresh: HTTP %d %s", first.Code, first.Body.String())
	}
	var firstPayload struct {
		Created           bool   `json:"created"`
		Digest            string `json:"digest"`
		StrategyWarranted bool   `json:"strategy_warranted"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstPayload); err != nil {
		t.Fatal(err)
	}
	if !firstPayload.Created || firstPayload.Digest == "" {
		t.Fatalf("first refresh must create a snapshot: %+v", firstPayload)
	}

	// Re-observing the same facts must not create a new snapshot and must not
	// claim a strategy change is warranted.
	second := request("POST", "/api/tasks/"+task.ID+"/intelligence/refresh", "")
	if second.Code != 200 {
		t.Fatalf("second refresh: HTTP %d %s", second.Code, second.Body.String())
	}
	var secondPayload struct {
		Created           bool   `json:"created"`
		Digest            string `json:"digest"`
		StrategyWarranted bool   `json:"strategy_warranted"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondPayload); err != nil {
		t.Fatal(err)
	}
	if secondPayload.Created {
		t.Fatal("an unchanged re-observation must not append a snapshot")
	}
	if secondPayload.Digest != firstPayload.Digest {
		t.Fatalf("digest changed without new evidence: %s -> %s", firstPayload.Digest, secondPayload.Digest)
	}
	if secondPayload.StrategyWarranted {
		t.Fatal("an unchanged understanding must not warrant a new strategy")
	}

	if paths := request("GET", "/api/tasks/"+task.ID+"/attack-paths", ""); paths.Code != 200 {
		t.Fatalf("attack paths read: HTTP %d %s", paths.Code, paths.Body.String())
	}
	refresh := request("POST", "/api/tasks/"+task.ID+"/attack-paths/refresh", "")
	if refresh.Code != 200 {
		t.Fatalf("attack paths refresh: HTTP %d %s", refresh.Code, refresh.Body.String())
	}
	var refreshed struct {
		Paths   []any `json:"paths"`
		Events  int   `json:"events"`
		Summary any   `json:"summary"`
	}
	if err := json.Unmarshal(refresh.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	if refreshed.Summary == nil {
		t.Fatalf("attack path refresh returned no summary: %s", refresh.Body.String())
	}
	if events := request("GET", "/api/tasks/"+task.ID+"/attack-paths/events", ""); events.Code != 200 {
		t.Fatalf("attack path events: HTTP %d %s", events.Code, events.Body.String())
	}
	if unknown := request("GET", "/api/tasks/999999999/attack-paths", ""); unknown.Code != 404 {
		t.Fatalf("unknown task attack paths: HTTP %d, want 404", unknown.Code)
	}
}

func TestMilestoneDVerificationAdaptersAPI(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)

	list := request("GET", "/api/verification/adapters", "")
	if list.Code != 200 {
		t.Fatalf("adapters: HTTP %d %s", list.Code, list.Body.String())
	}
	var payload struct {
		Adapters []struct {
			ID                    string   `json:"id"`
			Version               string   `json:"version"`
			Method                string   `json:"method"`
			Risk                  string   `json:"risk"`
			Classes               []string `json:"classes"`
			Intrusive             bool     `json:"intrusive"`
			RequiresAuthorization bool     `json:"requires_authorization"`
			SafeProfile           string   `json:"safe_profile"`
			EvidenceRule          string   `json:"evidence_rule"`
			Cleanup               string   `json:"cleanup"`
			Supported             bool     `json:"supported"`
			Uncertainty           []string `json:"uncertainty"`
			Resources             struct {
				MaxRequests    int `json:"max_requests"`
				TimeoutSeconds int `json:"timeout_seconds"`
			} `json:"resources"`
		} `json:"adapters"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Count < 3 || payload.Count != len(payload.Adapters) {
		t.Fatalf("adapter catalogue count=%d len=%d", payload.Count, len(payload.Adapters))
	}

	// Every intrusive adapter must demand authorization; the passive ones must not.
	for _, a := range payload.Adapters {
		if (a.Intrusive || a.Risk == "medium" || a.Risk == "high") && !a.RequiresAuthorization {
			t.Fatalf("adapter %s (%s/%s) is intrusive but does not require authorization", a.ID, a.Method, a.Risk)
		}
		if a.Version == "" || len(a.Classes) == 0 || a.SafeProfile == "" || a.EvidenceRule == "" ||
			a.Cleanup == "" || len(a.Uncertainty) == 0 {
			t.Fatalf("adapter %s exposes an incomplete contract: %+v", a.ID, a)
		}
		if a.Method != "passive" && (a.Resources.MaxRequests <= 0 || a.Resources.TimeoutSeconds <= 0) {
			t.Fatalf("active adapter %s exposes no request/time bounds", a.ID)
		}
	}

	selected := request("GET", "/api/verification/adapters?class=sql%20injection&allow_intrusive=false", "")
	if selected.Code != 200 {
		t.Fatalf("adapter selection: HTTP %d %s", selected.Code, selected.Body.String())
	}
	var sel struct {
		Selected struct {
			ID string `json:"id"`
		} `json:"selected"`
		Found bool `json:"found"`
	}
	if err := json.Unmarshal(selected.Body.Bytes(), &sel); err != nil {
		t.Fatal(err)
	}
	if !sel.Found || sel.Selected.ID == "" {
		t.Fatalf("class-based selection returned nothing: %s", selected.Body.String())
	}
}

func TestMilestoneDDetectionAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task := milestoneAPITask(t, s, "detection")

	name := fmt.Sprintf("api-siem-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM detection_connectors WHERE name=$1`, name) })

	if bad := request("PUT", "/api/detection/connectors/"+name, `{"kind":"oracle","enabled":true}`); bad.Code != 422 {
		t.Fatalf("unknown connector kind: HTTP %d, want 422 (%s)", bad.Code, bad.Body.String())
	}
	if bad := request("PUT", "/api/detection/connectors/"+name, `{"kind":"auth_log","enabled":true,"capabilities":["web_alerts"]}`); bad.Code != 422 {
		t.Fatalf("capability the kind cannot supply: HTTP %d, want 422 (%s)", bad.Code, bad.Body.String())
	}
	saved := request("PUT", "/api/detection/connectors/"+name, `{"kind":"siem","enabled":true,"capabilities":["web_alerts"]}`)
	if saved.Code != 200 {
		t.Fatalf("save connector: HTTP %d %s", saved.Code, saved.Body.String())
	}
	inventory := request("GET", "/api/detection/connectors", "")
	if inventory.Code != 200 {
		t.Fatalf("list connectors: HTTP %d %s", inventory.Code, inventory.Body.String())
	}
	var inv struct {
		Connectors []db.DetectionConnector `json:"connectors"`
		Scenarios  []struct {
			ID string `json:"id"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(inventory.Body.Bytes(), &inv); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range inv.Connectors {
		if c.Name == name {
			found = true
			if !c.Enabled || len(c.Capabilities) != 1 || c.Capabilities[0] != "web_alerts" {
				t.Fatalf("stored connector mismatch: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("saved connector missing from the inventory")
	}
	if len(inv.Scenarios) == 0 {
		t.Fatal("connector inventory must expose the scenario catalogue")
	}

	start := time.Now().UTC().Add(-time.Minute)
	end := start.Add(30 * time.Second)
	activity := fmt.Sprintf(`"activity":{"ref":"benign-probe","executed":true,"started_at":%q,"ended_at":%q}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339))

	noConnector := request("POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		`{"scenario_id":"benign-scan-probe",`+activity+`,"events":[]}`)
	if noConnector.Code != 201 {
		t.Fatalf("evaluate without connector: HTTP %d %s", noConnector.Code, noConnector.Body.String())
	}
	if status := detectionStatus(t, noConnector.Body.Bytes()); status != "integration_unavailable" {
		t.Fatalf("no connector must be integration_unavailable, got %q", status)
	}

	missing := request("POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		fmt.Sprintf(`{"scenario_id":"benign-scan-probe","connector_name":%q,%s,"events":[]}`, name, activity))
	if missing.Code != 201 {
		t.Fatalf("evaluate with empty telemetry: HTTP %d %s", missing.Code, missing.Body.String())
	}
	if status := detectionStatus(t, missing.Body.Bytes()); status != "telemetry_missing" {
		t.Fatalf("executed activity without telemetry must be telemetry_missing, got %q", status)
	}

	alertAt := start.Add(10 * time.Second).Format(time.RFC3339)
	requestAt := start.Add(12 * time.Second).Format(time.RFC3339)
	detected := request("POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		fmt.Sprintf(`{"scenario_id":"benign-scan-probe","connector_name":%q,%s,"events":[`+
			`{"time":%q,"source":"siem","kind":"web_alert","rule":"scanner-signature","alert":true,"summary":"scanner marker"},`+
			`{"time":%q,"source":"siem","kind":"http_request","alert":false,"summary":"request log"}]}`,
			name, activity, alertAt, requestAt))
	if detected.Code != 201 {
		t.Fatalf("evaluate with telemetry: HTTP %d %s", detected.Code, detected.Body.String())
	}
	if status := detectionStatus(t, detected.Body.Bytes()); status != "detected" {
		t.Fatalf("alert plus expected telemetry must be detected, got %q", status)
	}

	if unknown := request("POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		`{"scenario_id":"not-a-scenario",`+activity+`}`); unknown.Code != 404 {
		t.Fatalf("unknown scenario: HTTP %d, want 404", unknown.Code)
	}

	coverage := request("GET", "/api/tasks/"+task.ID+"/detections/coverage", "")
	if coverage.Code != 200 {
		t.Fatalf("coverage: HTTP %d %s", coverage.Code, coverage.Body.String())
	}
	var cov struct {
		Coverage struct {
			Runs                   int     `json:"runs"`
			Detected               int     `json:"detected"`
			TelemetryMissing       int     `json:"telemetry_missing"`
			IntegrationUnavailable int     `json:"integration_unavailable"`
			DetectionRateBasis     int     `json:"detection_rate_basis"`
			DetectionRate          float64 `json:"detection_rate"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(coverage.Body.Bytes(), &cov); err != nil {
		t.Fatal(err)
	}
	if cov.Coverage.Runs != 3 || cov.Coverage.Detected != 1 ||
		cov.Coverage.TelemetryMissing != 1 || cov.Coverage.IntegrationUnavailable != 1 {
		t.Fatalf("coverage counts: %+v", cov.Coverage)
	}
	if cov.Coverage.DetectionRateBasis != 1 || cov.Coverage.DetectionRate != 100 {
		t.Fatalf("unavailable and missing runs must be excluded from the basis: %+v", cov.Coverage)
	}
}

func detectionStatus(t *testing.T, body []byte) string {
	t.Helper()
	var payload struct {
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode detection result: %v (%s)", err, body)
	}
	return payload.Result.Status
}

func TestMilestoneDRemediationLifecycleAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task := milestoneAPITask(t, s, "remediation")
	tid := mustTaskID(t, task.ID)

	fid, err := s.m.pg.AddFinding(tid, 0, "sqli", "SQL injection in login", db.SeverityHigh,
		"summary", "proof", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	fidStr := strconv.FormatInt(fid, 10)
	base := "/api/tasks/" + task.ID + "/findings/" + fidStr + "/remediation"

	if resp := request("GET", base, ""); resp.Code != 200 {
		t.Fatalf("read remediation: HTTP %d %s", resp.Code, resp.Body.String())
	}
	recommend := request("POST", base, `{"action":"recommend","reason":"operator triage"}`)
	if recommend.Code != 200 {
		t.Fatalf("recommend: HTTP %d %s", recommend.Code, recommend.Body.String())
	}
	var rec struct {
		Changed bool   `json:"changed"`
		State   string `json:"state"`
		Record  *struct {
			ID    int64  `json:"id"`
			State string `json:"state"`
		} `json:"record"`
	}
	if err := json.Unmarshal(recommend.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.Changed || rec.State != "recommended" || rec.Record == nil {
		t.Fatalf("recommend did not advance the record: %+v", rec)
	}

	if bad := request("POST", base, `{"action":"resolve"}`); bad.Code != 422 {
		t.Fatalf("an action outside the lifecycle must be refused: HTTP %d (%s)", bad.Code, bad.Body.String())
	}

	for _, step := range []struct{ action, want string }{
		{"approve", "approved"},
		{"start", "in_progress"},
		{"apply", "applied"},
		{"schedule_verification", "verification_pending"},
	} {
		resp := request("POST", base, `{"action":"`+step.action+`"}`)
		if resp.Code != 200 {
			t.Fatalf("%s: HTTP %d %s", step.action, resp.Code, resp.Body.String())
		}
		var out struct {
			State                string `json:"state"`
			RequiresVerification bool   `json:"requires_verification"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.State != step.want {
			t.Fatalf("%s state=%q, want %q", step.action, out.State, step.want)
		}
		if step.action == "apply" && !out.RequiresVerification {
			t.Fatal("marking a fix applied must require an independent verification")
		}
	}

	// A state-dependent action that is invalid for the reached state is refused.
	if bad := request("POST", base, `{"action":"approve"}`); bad.Code != 422 {
		t.Fatalf("approve from verification_pending must be refused: HTTP %d (%s)", bad.Code, bad.Body.String())
	}

	// Applied is an operator statement, not proof: verification without two stored
	// runs must refuse rather than resolve.
	verify := request("POST", base+"/verify", `{"reason":"retest"}`)
	if verify.Code != 422 {
		t.Fatalf("verify without two runs: HTTP %d, want 422 (%s)", verify.Code, verify.Body.String())
	}

	detail := request("GET", base, "")
	if detail.Code != 200 {
		t.Fatalf("read record detail: HTTP %d %s", detail.Code, detail.Body.String())
	}
	var detailPayload struct {
		Record *db.RemediationRecord `json:"record"`
		Events []db.RemediationEvent `json:"events"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &detailPayload); err != nil {
		t.Fatal(err)
	}
	if detailPayload.Record == nil || detailPayload.Record.State != "verification_pending" {
		t.Fatalf("stored record: %+v", detailPayload.Record)
	}
	if len(detailPayload.Events) < 5 {
		t.Fatalf("lifecycle history has %d events, want at least 5", len(detailPayload.Events))
	}

	if timeline := request("GET", "/api/tasks/"+task.ID+"/remediation/timeline", ""); timeline.Code != 200 {
		t.Fatalf("timeline: HTTP %d %s", timeline.Code, timeline.Body.String())
	}
	overview := request("GET", "/api/tasks/"+task.ID+"/remediation", "")
	if overview.Code != 200 {
		t.Fatalf("task remediation: HTTP %d %s", overview.Code, overview.Body.String())
	}
	var ov struct {
		Items  []map[string]any `json:"items"`
		Counts map[string]int   `json:"counts"`
	}
	if err := json.Unmarshal(overview.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Items) != 1 || ov.Counts["verification_pending"] != 1 {
		t.Fatalf("task remediation overview: items=%d counts=%v", len(ov.Items), ov.Counts)
	}
}
