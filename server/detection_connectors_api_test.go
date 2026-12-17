package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Live-connector HTTP tests: sealed credential storage, health probes and
// bounded read-only queries. The adapter traffic goes to an httptest server, so
// the full routed handler path is exercised without a real SIEM tenant.

func detectionAPIConnector(t *testing.T, s *Server, request func(string, string, string) *httptest.ResponseRecorder, label, config string) string {
	t.Helper()
	name := fmt.Sprintf("api-%s-%d", label, time.Now().UnixNano())
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM detection_connectors WHERE name=$1`, name) })
	saved := request("PUT", "/api/detection/connectors/"+name,
		`{"kind":"siem","enabled":true,"capabilities":["web_alerts"],"config":`+config+`}`)
	if saved.Code != 200 {
		t.Fatalf("create connector: HTTP %d %s", saved.Code, saved.Body.String())
	}
	return name
}

func TestDetectionConnectorCredentialsAreSealedAndWriteOnly(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	name := detectionAPIConnector(t, s, request, "sealed", `{"product":"elastic","base_url":"https://elastic.example.invalid","index":"logs-test"}`)
	const secret = "super-secret-api-key-value"

	set := request("PUT", "/api/detection/connectors/"+name+"/credentials", `{"api_key":"`+secret+`"}`)
	if set.Code != 200 {
		t.Fatalf("set credentials: HTTP %d %s", set.Code, set.Body.String())
	}
	if strings.Contains(set.Body.String(), secret) {
		t.Fatal("the credential response echoed the secret")
	}
	var setPayload struct {
		HasCredentials bool     `json:"has_credentials"`
		FieldsUpdated  []string `json:"fields_updated"`
	}
	if err := json.Unmarshal(set.Body.Bytes(), &setPayload); err != nil {
		t.Fatal(err)
	}
	if !setPayload.HasCredentials {
		t.Fatal("storing a credential must report has_credentials=true")
	}
	if len(setPayload.FieldsUpdated) != 1 || setPayload.FieldsUpdated[0] != "api_key" {
		t.Fatalf("fields_updated = %v", setPayload.FieldsUpdated)
	}

	var raw string
	if err := s.m.pg.QueryRow(`SELECT credentials::text FROM detection_connectors WHERE name=$1`, name).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, secret) {
		t.Fatalf("the credential column stored the secret in plaintext: %s", raw)
	}
	if !strings.Contains(raw, "enc:v1:") {
		t.Fatalf("the credential column is not sealed: %s", raw)
	}

	inventory := request("GET", "/api/detection/connectors", "")
	if inventory.Code != 200 {
		t.Fatalf("list connectors: HTTP %d %s", inventory.Code, inventory.Body.String())
	}
	if strings.Contains(inventory.Body.String(), secret) {
		t.Fatal("the connector inventory leaked the secret")
	}
	var inv struct {
		Connectors []struct {
			Name           string `json:"name"`
			HasCredentials bool   `json:"has_credentials"`
		} `json:"connectors"`
		Adapters []struct {
			Product      string `json:"product"`
			LiveVerified bool   `json:"live_verified"`
		} `json:"adapters"`
		LiveNote string `json:"live_note"`
	}
	if err := json.Unmarshal(inventory.Body.Bytes(), &inv); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range inv.Connectors {
		if c.Name == name {
			found = true
			if !c.HasCredentials {
				t.Fatal("the inventory did not report the stored credential")
			}
		}
	}
	if !found {
		t.Fatal("connector missing from the inventory")
	}
	if len(inv.Adapters) == 0 {
		t.Fatal("the inventory must expose the adapter catalogue")
	}
	for _, a := range inv.Adapters {
		if a.LiveVerified {
			t.Fatalf("adapter %s must not claim live verification", a.Product)
		}
	}
	if !strings.Contains(inv.LiveNote, "unverified") {
		t.Fatalf("the inventory must state that live integration is unverified, got %q", inv.LiveNote)
	}

	if bad := request("PUT", "/api/detection/connectors/"+name+"/credentials", `{"cookie":"session=1"}`); bad.Code != 422 {
		t.Fatalf("unknown credential field: HTTP %d, want 422 (%s)", bad.Code, bad.Body.String())
	}
	if empty := request("PUT", "/api/detection/connectors/"+name+"/credentials", `{}`); empty.Code != 422 {
		t.Fatalf("empty credential body: HTTP %d, want 422 (%s)", empty.Code, empty.Body.String())
	}
	cleared := request("PUT", "/api/detection/connectors/"+name+"/credentials", `{"api_key":""}`)
	if cleared.Code != 200 {
		t.Fatalf("clear credentials: HTTP %d %s", cleared.Code, cleared.Body.String())
	}
	var clearedPayload struct {
		HasCredentials bool `json:"has_credentials"`
	}
	if err := json.Unmarshal(cleared.Body.Bytes(), &clearedPayload); err != nil {
		t.Fatal(err)
	}
	if clearedPayload.HasCredentials {
		t.Fatal("clearing the only field must report has_credentials=false")
	}
}

func TestDetectionConnectorHealthAndQueryAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	task := milestoneAPITask(t, s, "detection-live")

	start := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	end := start.Add(time.Minute)
	const marker = "ARTEX-API-MARKER"
	const secret = "fixture-api-key"

	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":{"number":"8.13.0"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/logs-test/_search":
			if got := r.Header.Get("Authorization"); got != "ApiKey "+secret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"search_after"`) {
				_, _ = w.Write([]byte(`{"hits":{"hits":[]}}`))
				return
			}
			alert := fmt.Sprintf(`{"@timestamp":%q,"event":{"category":"web_alert","kind":"alert"},"rule":{"name":"scanner-signature"},"host":{"name":"web-01"},"message":%q}`,
				start.Add(10*time.Second).Format(time.RFC3339), marker+" scanner probe")
			logRow := fmt.Sprintf(`{"@timestamp":%q,"event":{"category":"http_request","kind":"event"},"rule":{"name":"access"},"host":{"name":"web-01"},"message":%q}`,
				start.Add(20*time.Second).Format(time.RFC3339), marker+" GET /")
			_, _ = w.Write([]byte(`{"hits":{"hits":[{"_source":` + alert + `,"sort":[1]},{"_source":` + logRow + `,"sort":[2]}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fixture.Close)

	cfg := fmt.Sprintf(`{"product":"elastic","base_url":%q,"index":"logs-test","allow_insecure_http":true,"min_interval_ms":-1}`, fixture.URL)
	name := detectionAPIConnector(t, s, request, "live", cfg)

	// No credentials yet: the probe reports unavailable, it does not invent a
	// healthy connector.
	noCreds := request("POST", "/api/detection/connectors/"+name+"/health", "")
	if noCreds.Code != 200 {
		t.Fatalf("health without credentials: HTTP %d %s", noCreds.Code, noCreds.Body.String())
	}
	var noCredsHealth struct {
		Health struct {
			OK     bool   `json:"ok"`
			Detail string `json:"detail"`
		} `json:"health"`
	}
	if err := json.Unmarshal(noCreds.Body.Bytes(), &noCredsHealth); err != nil {
		t.Fatal(err)
	}
	if noCredsHealth.Health.OK {
		t.Fatal("a connector without credentials must not probe healthy")
	}
	if !strings.Contains(noCredsHealth.Health.Detail, "credentials") {
		t.Fatalf("the unavailable cause was lost: %q", noCredsHealth.Health.Detail)
	}

	if set := request("PUT", "/api/detection/connectors/"+name+"/credentials", `{"api_key":"`+secret+`"}`); set.Code != 200 {
		t.Fatalf("set credentials: HTTP %d %s", set.Code, set.Body.String())
	}
	healthy := request("POST", "/api/detection/connectors/"+name+"/health", "")
	if healthy.Code != 200 {
		t.Fatalf("health probe: HTTP %d %s", healthy.Code, healthy.Body.String())
	}
	if strings.Contains(healthy.Body.String(), secret) {
		t.Fatal("the health response leaked the credential")
	}
	var healthPayload struct {
		Health struct {
			OK bool `json:"ok"`
		} `json:"health"`
	}
	if err := json.Unmarshal(healthy.Body.Bytes(), &healthPayload); err != nil {
		t.Fatal(err)
	}
	if !healthPayload.Health.OK {
		t.Fatalf("health probe should pass: %s", healthy.Body.String())
	}

	activity := fmt.Sprintf(`"activity":{"ref":"benign-probe","executed":true,"started_at":%q,"ended_at":%q,"marker":%q}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339), marker)
	query := request("POST", "/api/tasks/"+task.ID+"/detections/query",
		`{"scenario_id":"benign-scan-probe","connector_name":"`+name+`",`+activity+`,"limit":10}`)
	if query.Code != 201 {
		t.Fatalf("live query: HTTP %d %s", query.Code, query.Body.String())
	}
	if strings.Contains(query.Body.String(), secret) {
		t.Fatal("the query response leaked the credential")
	}
	var queryPayload struct {
		Result struct {
			Status        string `json:"status"`
			QueryPages    int    `json:"query_pages"`
			QueryRequests int    `json:"query_requests"`
		} `json:"result"`
		Query struct {
			State   string `json:"state"`
			Pages   int    `json:"pages"`
			Events  int    `json:"events"`
			ErrNote string `json:"error"`
		} `json:"query"`
	}
	if err := json.Unmarshal(query.Body.Bytes(), &queryPayload); err != nil {
		t.Fatal(err)
	}
	if queryPayload.Result.Status != "detected" {
		t.Fatalf("fixture telemetry must be detected, got %q (%s)", queryPayload.Result.Status, query.Body.String())
	}
	if queryPayload.Query.State != "completed" || queryPayload.Query.Events != 2 || queryPayload.Query.Pages < 1 {
		t.Fatalf("query audit mismatch: %+v", queryPayload.Query)
	}
	if queryPayload.Result.QueryRequests < 1 || queryPayload.Result.QueryPages < 1 {
		t.Fatalf("the run must record its read-only traffic: %+v", queryPayload.Result)
	}

	history := request("GET", "/api/tasks/"+task.ID+"/detections/queries", "")
	if history.Code != 200 {
		t.Fatalf("query history: HTTP %d %s", history.Code, history.Body.String())
	}
	if strings.Contains(history.Body.String(), secret) {
		t.Fatal("the query history leaked the credential")
	}
	var historyPayload struct {
		Queries []struct {
			State string `json:"state"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(history.Body.Bytes(), &historyPayload); err != nil {
		t.Fatal(err)
	}
	if len(historyPayload.Queries) != 1 || historyPayload.Queries[0].State != "completed" {
		t.Fatalf("query history = %+v", historyPayload.Queries)
	}

	// A disabled connector is refused before any request: blocked, not failed.
	if off := request("PUT", "/api/detection/connectors/"+name,
		`{"kind":"siem","enabled":false,"capabilities":["web_alerts"],"config":`+cfg+`}`); off.Code != 200 {
		t.Fatalf("disable connector: HTTP %d %s", off.Code, off.Body.String())
	}
	blocked := request("POST", "/api/tasks/"+task.ID+"/detections/query",
		`{"scenario_id":"benign-scan-probe","connector_name":"`+name+`",`+activity+`}`)
	if blocked.Code != 201 {
		t.Fatalf("query on a disabled connector: HTTP %d %s", blocked.Code, blocked.Body.String())
	}
	if status := detectionStatus(t, blocked.Body.Bytes()); status != "blocked" {
		t.Fatalf("disabled connector must be blocked, got %q", status)
	}

	// A rejected read is a failed query, never a detection failure.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(failing.Close)
	failCfg := fmt.Sprintf(`{"product":"elastic","base_url":%q,"index":"logs-test","allow_insecure_http":true,"min_interval_ms":-1}`, failing.URL)
	failName := detectionAPIConnector(t, s, request, "fail", failCfg)
	if set := request("PUT", "/api/detection/connectors/"+failName+"/credentials", `{"api_key":"`+secret+`"}`); set.Code != 200 {
		t.Fatalf("set credentials: HTTP %d %s", set.Code, set.Body.String())
	}
	failed := request("POST", "/api/tasks/"+task.ID+"/detections/query",
		`{"scenario_id":"benign-scan-probe","connector_name":"`+failName+`",`+activity+`}`)
	if failed.Code != 201 {
		t.Fatalf("query against a rejecting connector: HTTP %d %s", failed.Code, failed.Body.String())
	}
	if status := detectionStatus(t, failed.Body.Bytes()); status != "failed" {
		t.Fatalf("a rejected read must be failed, got %q", status)
	}
	var failedPayload struct {
		Query struct {
			State string `json:"state"`
		} `json:"query"`
	}
	if err := json.Unmarshal(failed.Body.Bytes(), &failedPayload); err != nil {
		t.Fatal(err)
	}
	if failedPayload.Query.State != "failed" {
		t.Fatalf("failed-query audit state = %q", failedPayload.Query.State)
	}
}
