package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testSettings(product, base string) ConnectorSettings {
	s := DefaultSettings(product)
	s.BaseURL = base
	s.AllowInsecureHTTP = true
	s.MinIntervalMS = -1
	s.TimeoutMS = 5000
	return s
}

func testCreds() Credentials { return Credentials{Token: "secret-token"} }

func TestScenarioContractIsComplete(t *testing.T) {
	list := Scenarios()
	if len(list) < 5 {
		t.Fatalf("scenarios = %d, want at least the five shipped", len(list))
	}
	for _, sc := range list {
		if err := sc.Validate(); err != nil {
			t.Errorf("scenario %s is incomplete: %v", sc.ID, err)
		}
		if sc.Version != ScenarioVersion {
			t.Errorf("scenario %s version = %q, want %q", sc.ID, sc.Version, ScenarioVersion)
		}
		if !sc.RequiresAuthorization {
			t.Errorf("scenario %s must require authorization", sc.ID)
		}
	}
	for _, a := range Adapters() {
		if !a.Implemented {
			t.Errorf("adapter %s is listed but not implemented", a.Product)
		}
		if a.LiveVerified {
			t.Errorf("adapter %s claims live verification, which this repository cannot evidence", a.Product)
		}
	}
}

func TestEvaluateQueryKeepsRefusedAndFailedApart(t *testing.T) {
	sc, _ := ScenarioByID("benign-scan-probe")
	conn := activeConnector(ConnWAF, CapWebAlerts)
	act := executedActivity()

	blocked := EvaluateQuery(sc, conn, act, QueryOutcome{Blocked: "connector is disabled"})
	if blocked.Status != Blocked {
		t.Fatalf("blocked status = %s", blocked.Status)
	}
	failed := EvaluateQuery(sc, conn, act, QueryOutcome{Err: "dial tcp: refused"})
	if failed.Status != Failed {
		t.Fatalf("failed status = %s", failed.Status)
	}
	empty := EvaluateQuery(sc, conn, act, QueryOutcome{})
	if empty.Status != TelemetryMissing {
		t.Fatalf("an empty successful query is a telemetry gap, got %s", empty.Status)
	}
	if empty.ScenarioVersion != sc.Version {
		t.Fatalf("query result lost the scenario version: %q", empty.ScenarioVersion)
	}
}

func TestIndicatorHitsSupportWithoutDeciding(t *testing.T) {
	sc, _ := ScenarioByID("auth-failure-burst")
	act := executedActivity()
	ev := TelemetryEvent{Time: act.StartedAt.Add(time.Minute), Source: "siem", Kind: "authentication_failure",
		Rule: "EventID 4625 failed logon", Alert: true, Marker: "ARTEX-TEST-42"}
	r := Evaluate(sc, activeConnector(ConnSIEM, CapAuthEvents), act, []TelemetryEvent{ev})
	if len(r.IndicatorHits) == 0 || r.IndicatorHits[0] != "4625" {
		t.Fatalf("indicator hits = %v, want 4625 among them", r.IndicatorHits)
	}
	if r.Status != Detected {
		t.Fatalf("status = %s, want detected", r.Status)
	}
}

func TestCoverageCountsBlockedAndFailedOutsideTheBasis(t *testing.T) {
	c := BuildCoverage([]Result{
		{Technique: "T1595.002", Status: Detected},
		{Technique: "T1595.002", Status: Blocked},
		{Technique: "T1046", Status: Failed},
	})
	if c.Blocked != 1 || c.Failed != 1 {
		t.Fatalf("blocked=%d failed=%d, want 1/1", c.Blocked, c.Failed)
	}
	if c.DetectionRateBasis != 1 || c.DetectionRate != 100 {
		t.Fatalf("basis=%d rate=%.1f, want 1/100", c.DetectionRateBasis, c.DetectionRate)
	}
}

func TestNewQuerierRefusesUnsafeSettings(t *testing.T) {
	creds := testCreds()
	if _, err := NewQuerier(ConnSIEM, ConnectorSettings{Product: "splunk", BaseURL: "http://siem.example.com"}, creds); err == nil {
		t.Fatal("plain http must be refused without allow_insecure_http")
	}
	if _, err := NewQuerier(ConnSIEM, ConnectorSettings{Product: "splunk", BaseURL: "https://user:pass@siem.example.com", AllowInsecureHTTP: true}, creds); err == nil {
		t.Fatal("a base URL carrying credentials must be refused")
	}
	if _, err := NewQuerier(ConnSIEM, ConnectorSettings{Product: "splunk", BaseURL: "https://siem.example.com"}, Credentials{}); !errors.Is(err, ErrCredentials) {
		t.Fatalf("missing credentials error = %v", err)
	}
	if _, err := NewQuerier(ConnSIEM, ConnectorSettings{Product: "qradar", BaseURL: "https://siem.example.com"}, creds); err == nil {
		t.Fatal("an unimplemented product must fail")
	}
	if _, err := NewQuerier(ConnSIEM, ConnectorSettings{Product: "elastic", BaseURL: "https://es.example.com", Index: "a b"}, creds); err == nil {
		t.Fatal("an index with spaces must be refused")
	}
}

func TestSplunkQueryIsBoundedAndAuthenticated(t *testing.T) {
	var sawAuth, sawSearch atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/services/search/jobs/export" {
			http.NotFound(w, r)
			return
		}
		sawAuth.Store(r.Header.Get("Authorization"))
		_ = r.ParseForm()
		sawSearch.Store(r.Form.Get("search"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"preview":false,"result":{"_time":"2026-11-20T10:00:30Z","sourcetype":"WinEventLog:Security","search_name":"Failed logons","host":"dc01","alert":"true","message":"EventID 4625 for ARTEX-TEST-42"}}`)
	}))
	defer srv.Close()

	q, err := NewQuerier(ConnSIEM, testSettings("splunk", srv.URL), testCreds())
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	events, meta, err := q.Query(context.Background(), Query{Scenario: "auth-failure-burst",
		Marker: act.Marker, Start: act.StartedAt, End: act.EndedAt, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if got := sawAuth.Load(); got != "Bearer secret-token" {
		t.Fatalf("authorization = %v", got)
	}
	search, _ := sawSearch.Load().(string)
	for _, want := range []string{`index="main"`, "head 10", act.Marker} {
		if !strings.Contains(search, want) {
			t.Fatalf("search %q lacks %q", search, want)
		}
	}
	if len(events) != 1 || !events[0].Alert || events[0].Marker != act.Marker {
		t.Fatalf("events = %+v", events)
	}
	if meta.Requests != 1 || meta.Pages != 1 {
		t.Fatalf("meta = %+v", meta)
	}
}

func TestElasticPagesAndTruncates(t *testing.T) {
	var calls atomic.Int64
	var secondAfter atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiKey key-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n := calls.Add(1)
		if n == 1 {
			fmt.Fprint(w, `{"hits":{"hits":[
			 {"_source":{"@timestamp":"2026-11-20T10:00:10Z","event":{"category":"web","kind":"event"},"rule":{"name":"probe"},"host":{"name":"web1"},"url":"ARTEX-TEST-42"},"sort":[1]},
			 {"_source":{"@timestamp":"2026-11-20T10:00:20Z","event":{"category":"web","kind":"alert"},"rule":{"name":"scanner"},"host":{"name":"web1"},"url":"ARTEX-TEST-42"},"sort":[2]}]}}`)
			return
		}
		var body struct {
			SearchAfter []any `json:"search_after"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		secondAfter.Store(fmt.Sprint(body.SearchAfter))
		fmt.Fprint(w, `{"hits":{"hits":[
		 {"_source":{"@timestamp":"2026-11-20T10:00:30Z","event":{"category":"web","kind":"alert"},"rule":{"name":"scanner"},"host":{"name":"web1"},"url":"ARTEX-TEST-42"},"sort":[3]}]}}`)
	}))
	defer srv.Close()

	s := testSettings("elastic", srv.URL)
	s.Index = "logs-*"
	s.MaxEvents = 3
	s.MaxPages = 5
	q, err := NewQuerier(ConnSIEM, s, Credentials{APIKey: "key-123"})
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	events, meta, err := q.Query(context.Background(), Query{Marker: act.Marker, Start: act.StartedAt, End: act.EndedAt, Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || meta.Pages != 2 {
		t.Fatalf("events=%d pages=%d, want 3/2", len(events), meta.Pages)
	}
	if !meta.Truncated {
		t.Fatal("reaching the limit must be reported as truncated")
	}
	if got, _ := secondAfter.Load().(string); !strings.Contains(got, "2") {
		t.Fatalf("second page did not use search_after: %v", got)
	}
	if !events[1].Alert || events[1].Kind != "web" || events[1].Rule != "scanner" {
		t.Fatalf("alert mapping lost: %+v", events[1])
	}
}

func TestElasticRetriesTransientServerErrors(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"hits":{"hits":[]}}`)
	}))
	defer srv.Close()
	s := testSettings("elastic", srv.URL)
	s.Index = "logs-*"
	q, err := NewQuerier(ConnSIEM, s, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	events, meta, err := q.Query(context.Background(), Query{Start: act.StartedAt, End: act.EndedAt})
	if err != nil {
		t.Fatalf("a transient 503 must be retried, got %v", err)
	}
	if len(events) != 0 || meta.Requests != 2 {
		t.Fatalf("events=%d requests=%d, want 0/2", len(events), meta.Requests)
	}
}

func TestElasticAuthFailureIsTyped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	s := testSettings("elastic", srv.URL)
	s.Index = "logs-*"
	q, err := NewQuerier(ConnSIEM, s, Credentials{APIKey: "bad"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := q.Health(context.Background())
	if err == nil || !errors.Is(err, ErrCredentials) {
		t.Fatalf("auth error = %v, want ErrCredentials", err)
	}
	if h.OK || !strings.Contains(h.Detail, "401") {
		t.Fatalf("health = %+v", h)
	}
}

func TestSentinelQueryShapeAndRows(t *testing.T) {
	var query atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/workspaces/ws-1/query" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		query.Store(body.Query)
		fmt.Fprint(w, `{"tables":[{"columns":[{"name":"TimeGenerated"},{"name":"Type"},{"name":"AlertName"},{"name":"Computer"},{"name":"AlertSeverity"}],
		 "rows":[["2026-11-20T10:01:00Z","SecurityAlert","Suspicious sign-in","srv1","High"]]}]}`)
	}))
	defer srv.Close()

	s := testSettings("sentinel", srv.URL)
	s.WorkspaceID = "ws-1"
	s.Table = "SecurityAlert"
	q, err := NewQuerier(ConnSIEM, s, testCreds())
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	events, _, err := q.Query(context.Background(), Query{Marker: act.Marker, Start: act.StartedAt, End: act.EndedAt, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := query.Load().(string)
	for _, want := range []string{"SecurityAlert", "take 10", "datetime(2026-11-20T10:00:00Z)"} {
		if !strings.Contains(got, want) {
			t.Fatalf("query %q lacks %q", got, want)
		}
	}
	if len(events) != 1 || !events[0].Alert || events[0].Rule != "Suspicious sign-in" || events[0].Asset != "srv1" {
		t.Fatalf("events = %+v", events)
	}
}

func TestDefenderFollowsOnlySameOriginPages(t *testing.T) {
	var srv *httptest.Server
	var pages atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer graph-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch pages.Add(1) {
		case 1:
			fmt.Fprintf(w, `{"value":[{"category":"Malware","detectionSource":"Defender","hostStates":[{"fqdn":"pc1"}],"lastUpdateDateTime":"2026-11-20T10:00:30Z","title":"EICAR"}],"@odata.nextLink":%q}`,
				srv.URL+"/v1.0/security/alerts_v2?$top=1&$skiptoken=abc")
		case 2:
			fmt.Fprint(w, `{"value":[{"category":"CredentialAccess","detectionSource":"Defender","hostStates":[{"fqdn":"pc2"}],"lastUpdateDateTime":"2026-11-20T10:01:00Z"}]}`)
		default:
			t.Errorf("an unexpected extra request was made")
			fmt.Fprint(w, `{"value":[]}`)
		}
	})
	srv = httptest.NewServer(handler)
	defer srv.Close()

	s := testSettings("defender", srv.URL)
	q, err := NewQuerier(ConnEDR, s, Credentials{Token: "graph-token"})
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	events, meta, err := q.Query(context.Background(), Query{Start: act.StartedAt, End: act.EndedAt, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || meta.Pages != 2 {
		t.Fatalf("events=%d pages=%d, want 2/2", len(events), meta.Pages)
	}
	if events[0].Asset != "pc1" || !events[0].Alert {
		t.Fatalf("first alert = %+v", events[0])
	}
}

func TestDefenderRefusesForeignNextLink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":[{"category":"x","lastUpdateDateTime":"2026-11-20T10:00:30Z"}],"@odata.nextLink":"https://evil.example.com/steal"}`)
	}))
	defer srv.Close()
	s := testSettings("defender", srv.URL)
	q, err := NewQuerier(ConnEDR, s, testCreds())
	if err != nil {
		t.Fatal(err)
	}
	act := executedActivity()
	_, meta, err := q.Query(context.Background(), Query{Start: act.StartedAt, End: act.EndedAt})
	if err != nil {
		t.Fatal(err)
	}
	if !meta.Truncated || meta.Pages != 1 {
		t.Fatalf("meta = %+v; a foreign next link must not be followed", meta)
	}
}

func TestWithDefaultsFillsMappings(t *testing.T) {
	s := WithDefaults(ConnectorSettings{Product: "sentinel"})
	if s.TimeField != "TimeGenerated" || s.KindField != "Type" || s.AlertField != "AlertSeverity" {
		t.Fatalf("defaults = %+v", s)
	}
}
