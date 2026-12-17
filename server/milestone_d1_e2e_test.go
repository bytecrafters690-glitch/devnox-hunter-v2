package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
)

// Milestone D.1 end-to-end demo over the real routed server, the real engine
// and PostgreSQL. It walks the fifteen steps of the reproducible lab sequence:
// facts are recorded, a path is derived but stays hypothesized, an independent
// verification validates it, a durable retest scheduled through the API is
// executed by a freshly constructed worker (restart proof), the stored path is
// reconciled to rejected after the verified fix, a Splunk-protocol connector
// evaluates recorded activity, and the strategy evolves with every evidence
// class without ever being handed a tool operation by the evidence layer.
//
// The lab target is an in-process httptest server. Nothing outside loopback is
// contacted: the retest plan points at the fixture, and the SIEM fixture speaks
// just enough of the Splunk REST/export protocol to exercise the adapter.

const (
	e2eRetestToken = "Bearer e2e-retest-secret"
	e2eSplunkToken = "e2e-splunk-secret"
	e2eMarker      = "artex-test"
)

type e2eLab struct {
	srv        *httptest.Server
	vulnerable atomic.Bool
	hits       atomic.Int64
	authMissed atomic.Int64
}

func newE2ELab(t *testing.T) *e2eLab {
	t.Helper()
	lab := &e2eLab{}
	lab.vulnerable.Store(true)
	lab.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lab.hits.Add(1)
		if r.Header.Get("Authorization") != e2eRetestToken {
			lab.authMissed.Add(1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query().Get("q")
		if lab.vulnerable.Load() {
			_, _ = fmt.Fprintf(w, "<html><body>results for %s</body></html>", q)
			return
		}
		_, _ = fmt.Fprintf(w, "<html><body>results for %s</body></html>", html.EscapeString(q))
	}))
	t.Cleanup(lab.srv.Close)
	return lab
}

// e2eRowsCleanup removes every Milestone D.1 fixture row for the task. It is
// registered after the task so it runs before the manager's own task delete.
func e2eRowsCleanup(t *testing.T, pg *db.DB, taskID int64, assetIDs ...int64) {
	t.Helper()
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM detection_queries WHERE task_id=$1`,
			`DELETE FROM detection_runs WHERE task_id=$1`,
			`DELETE FROM remediation_retests WHERE task_id=$1`,
			`DELETE FROM remediation_events WHERE task_id=$1`,
			`DELETE FROM remediation_verifications WHERE task_id=$1`,
			`DELETE FROM remediation_records WHERE task_id=$1`,
			`DELETE FROM finding_retests WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`,
			`DELETE FROM finding_verifications WHERE task_id=$1`,
			`DELETE FROM graph_events WHERE task_id=$1`,
			`DELETE FROM graph_relationships WHERE task_id=$1`,
			`DELETE FROM graph_entities WHERE task_id=$1`,
			`DELETE FROM attack_path_events WHERE task_id=$1`,
			`DELETE FROM attack_paths WHERE task_id=$1`,
			`DELETE FROM strategy_decisions WHERE task_id=$1`,
			`DELETE FROM strategy_versions WHERE task_id=$1`,
			`DELETE FROM intel_snapshots WHERE task_id=$1`,
			`DELETE FROM findings WHERE task_id=$1`,
		} {
			_, _ = pg.Exec(q, taskID)
		}
		if len(assetIDs) > 0 {
			_, _ = pg.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, assetIDs)
		}
	})
}

func e2eInsertID(t *testing.T, pg *db.DB, q string, args ...any) int64 {
	t.Helper()
	var id int64
	if err := pg.QueryRow(q, args...).Scan(&id); err != nil {
		t.Fatalf("fixture insert: %v", err)
	}
	return id
}

func e2eInts(v any) []int64 {
	list, _ := v.([]any)
	out := make([]int64, 0, len(list))
	for _, x := range list {
		if f, ok := x.(float64); ok {
			out = append(out, int64(f))
		}
	}
	return out
}

func e2eContains(list []int64, want int64) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// e2ePathFor returns the refresh/GEP path entry whose findings include the id.
func e2ePathFor(body map[string]any, findingID int64) map[string]any {
	for _, p := range strategyList(body["paths"]) {
		m := strategyObj(p)
		if e2eContains(e2eInts(m["findings"]), findingID) {
			return m
		}
	}
	return nil
}

func TestMilestoneD1EndToEndDemo(t *testing.T) {
	g := newGateServer(t)
	pg := g.m.pg
	ctx := context.Background()
	lab := newE2ELab(t)

	// ---- Step 1: authorized lab task with a live HTTP asset pair and finding.
	task := g.newTask(t, db.TaskCreateOptions{})
	tid := taskIDInt(task)
	host := fmt.Sprintf("e2e-%d-%d.example.test", tid, time.Now().UnixNano())
	svcID := e2eInsertID(t, pg, `INSERT INTO assets(type,domain,url,service_name,port,auth,task_ids,last_seen)
		VALUES ('service',$1,$2,'http',80,ARRAY['{"type":"cookie"}'::jsonb],ARRAY[$3]::bigint[],now()) RETURNING id`,
		host, "http://"+host+"/", tid)
	epID := e2eInsertID(t, pg, `INSERT INTO assets(type,url,method,params,task_ids,last_seen)
		VALUES ('endpoint',$1,'GET',ARRAY['{"location":"query","name":"q"}'::jsonb],ARRAY[$2]::bigint[],now()) RETURNING id`,
		"http://"+host+"/search", tid)
	e2eRowsCleanup(t, pg, tid, svcID, epID)
	fid, err := pg.AddFinding(tid, 0, "xss", "Reflected XSS in search", "medium",
		"the q parameter is reflected without encoding", "marker reflected raw in the response body", "worker", []int64{epID})
	if err != nil {
		t.Fatal(err)
	}
	if resp := g.doRaw(t, "GET", lab.srv.URL+"/", ""); resp.Code != 200 {
		t.Fatalf("lab target unreachable through the router: HTTP %d", resp.Code)
	}
	if live, err := http.Get(lab.srv.URL + "/"); err != nil || live.StatusCode != 200 {
		t.Fatalf("lab target unreachable over HTTP: %v status=%v", err, live)
	} else {
		live.Body.Close()
	}
	hitsBaseline := lab.hits.Load()
	authMissBaseline := lab.authMissed.Load()

	// ---- Step 2: intelligence snapshot from the recorded facts.
	code, intel := g.do(t, "POST", "/api/tasks/"+task.ID+"/intelligence/refresh", "")
	if code != 200 || intel["created"] != true {
		t.Fatalf("intelligence refresh: %d %v", code, intel)
	}

	// ---- Step 3: initial strategy, no Milestone D.1 evidence yet.
	code, gen := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", `{"enrich":false}`)
	if code != 200 || strategyNum(gen["version"]) != 1 {
		t.Fatalf("strategy generate: %d %v", code, gen)
	}
	v1 := strategyObj(gen["strategy"])
	if recs := strategyList(v1["recommendations"]); len(recs) != 0 {
		t.Fatalf("a verification gap must not exist before any path is derived: %v", recs)
	}

	// ---- Step 4: derive the path. A scanner finding alone never validates it.
	code, pathsRefresh := g.do(t, "POST", "/api/tasks/"+task.ID+"/attack-paths/refresh", "")
	if code != 200 {
		t.Fatalf("attack paths refresh: %d %v", code, pathsRefresh)
	}
	path := e2ePathFor(pathsRefresh, fid)
	if path == nil {
		t.Fatalf("no derived path carries the finding: %v", pathsRefresh)
	}
	sig, _ := path["signature"].(string)
	if sig == "" {
		t.Fatal("derived path has no stable signature")
	}
	if path["state"] != "hypothesized" {
		t.Fatalf("an unverified weakness edge must stay hypothesized, got %v", path["state"])
	}
	if missing, _ := path["missing_evidence"].([]any); len(missing) == 0 {
		t.Fatal("a hypothesized path must say what evidence it lacks")
	}

	// ---- Step 5: strategy carries the gap as a recommendation, plan untouched.
	code, ref2 := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 || strategyNum(ref2["version"]) != 2 {
		t.Fatalf("strategy refresh v2: %d %v", code, ref2)
	}
	v2 := strategyObj(ref2["strategy"])
	if reason, _ := v2["version_reason"].(string); !strings.Contains(reason, "Milestone D.1") {
		t.Fatalf("context-only version reason = %q, want the evidence class named", reason)
	}
	if strategyObj(ref2["validation"])["ok"] != true {
		t.Fatalf("strategy v2 failed validation: %v", ref2["validation"])
	}
	// A context recommendation may refine why an existing step is worth doing,
	// but it never adds, removes, reorders or auto-executes a step.
	double := func(plan any) [][]string {
		out := make([][]string, 0, len(strategyList(strategyObj(plan)["selected"])))
		for _, s := range strategyList(strategyObj(plan)["selected"]) {
			step := strategyObj(s)
			out = append(out, []string{strconv.Itoa(int(strategyNum(step["order"]))),
				fmt.Sprint(step["tool_id"]), fmt.Sprint(step["status"])})
		}
		return out
	}
	stepsV1, stepsV2 := double(v1["plan"]), double(v2["plan"])
	if !reflect.DeepEqual(stepsV1, stepsV2) {
		t.Fatalf("a context recommendation altered the plan steps:\n%v\n%v", stepsV1, stepsV2)
	}
	planV2, _ := json.Marshal(strategyObj(v2["plan"])["selected"])
	if !strings.Contains(string(planV2), "attack paths are missing") {
		t.Fatalf("the evidence-gap reason was not carried into the plan: %s", planV2)
	}
	pathRec := false
	for _, r := range strategyList(v2["recommendations"]) {
		rec := strategyObj(r)
		if rec["id"] == "rec-path-"+sig {
			pathRec = true
			if rec["kind"] != "verification" || rec["expected_result"] == nil || rec["authorization"] == nil || rec["risk"] == nil {
				t.Fatalf("path recommendation is incomplete: %v", rec)
			}
		}
	}
	if !pathRec {
		t.Fatalf("expected rec-path-%s, got %v", sig, v2["recommendations"])
	}

	// ---- Step 6: adapter catalogue and a non-intrusive selection for the class.
	code, adapters := g.do(t, "GET", "/api/verification/adapters?class=xss&allow_intrusive=false", "")
	if code != 200 || adapters["found"] != true {
		t.Fatalf("adapter selection: %d %v", code, adapters)
	}
	if id, _ := strategyObj(adapters["selected"])["id"].(string); id != "http_reflection" {
		t.Fatalf("selected adapter = %q, want http_reflection", id)
	}

	// ---- Step 7: an independent verification run validates the path.
	beforeRun, err := pg.RecordFindingVerification(ctx, db.FindingVerificationInput{
		FindingID: fid, TaskID: tid, State: db.VerificationRunConfirmed,
		VulnClass: "xss", Probe: "reflection", POE: 3, Outcome: "confirmed",
		Comparison: json.RawMessage(`{"rule":"reflection"}`),
		Evidence:   json.RawMessage(`{"side":"before","observation":"marker reflected raw"}`),
		Reasoning:  "the marker was reflected unescaped in the response", Requests: 2,
		Adapter: "http_reflection", Method: "non_invasive", Risk: "low", Confidence: 0.95,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, refresh3 := g.do(t, "POST", "/api/tasks/"+task.ID+"/attack-paths/refresh", "")
	if code != 200 {
		t.Fatalf("attack paths refresh after verification: %d %v", code, refresh3)
	}
	validated := e2ePathFor(refresh3, fid)
	if validated == nil || validated["state"] != "validated" {
		t.Fatalf("a verified weakness edge must validate the path: %v", refresh3["paths"])
	}

	// ---- Step 8: remediation lifecycle up to verification_pending via the API.
	remediationBase := fmt.Sprintf("/api/tasks/%d/findings/%d/remediation", tid, fid)
	for _, step := range []struct{ action, want string }{
		{"recommend", "recommended"}, {"approve", "approved"}, {"start", "in_progress"},
		{"apply", "applied"}, {"schedule_verification", "verification_pending"},
	} {
		code, out := g.do(t, "POST", remediationBase, `{"action":"`+step.action+`"}`)
		if code != 200 || out["state"] != step.want {
			t.Fatalf("remediation %s: %d %v, want state %s", step.action, code, out, step.want)
		}
	}

	// ---- Step 9: durable retest scheduled through the API; the plan is redacted.
	retestBase := fmt.Sprintf("/api/tasks/%d/findings/%d/retests", tid, fid)
	planJSON := fmt.Sprintf(`{"schedule_kind":%q,"dedupe_key":%q,"max_attempts":3,"delay_seconds":%d,
		"plan":{"adapter":"http_reflection","probe":"reflection","vuln_class":"xss",
		"baseline":{"method":"GET","url":%q,"headers":{"Authorization":%q}},
		"parameter":"q","parameter_in":"query","marker":"<e2e-marker>","max_requests":4,"timeout_ms":5000}}`,
		"immediate", "e2e-fix-retest", 0, lab.srv.URL+"/search?q=hello", e2eRetestToken)
	code, created := g.do(t, "POST", retestBase, planJSON)
	if code != http.StatusCreated || created["created"] != true {
		t.Fatalf("schedule retest: %d %v", code, created)
	}
	jobView := strategyObj(created["retest"])
	if jobView["plan_redacted"] != true {
		t.Fatalf("retest view must redact the stored plan: %v", jobView)
	}
	if rendered := fmt.Sprint(created); strings.Contains(rendered, "e2e-retest-secret") {
		t.Fatalf("the create response leaked the plan credential: %s", rendered)
	}
	immediateID := int64(jobView["id"].(float64))

	code, dupe := g.do(t, "POST", retestBase, planJSON)
	if code != http.StatusOK || dupe["created"] != false {
		t.Fatalf("dedupe create: %d %v", code, dupe)
	}
	if got := int64(strategyObj(dupe["retest"])["id"].(float64)); got != immediateID {
		t.Fatalf("dedupe returned job %d, want %d", got, immediateID)
	}

	restartPlan := strings.Replace(planJSON, `"schedule_kind":"immediate"`, `"schedule_kind":"delayed"`, 1)
	restartPlan = strings.Replace(restartPlan, `"dedupe_key":"e2e-fix-retest"`, `"dedupe_key":"e2e-restart"`, 1)
	restartPlan = strings.Replace(restartPlan, `"delay_seconds":0`, `"delay_seconds":7200`, 1)
	code, restartCreated := g.do(t, "POST", retestBase, restartPlan)
	if code != http.StatusCreated {
		t.Fatalf("schedule restart-proof retest: %d %v", code, restartCreated)
	}
	restartID := int64(strategyObj(restartCreated["retest"])["id"].(float64))

	// ---- Step 10: the fix is deployed; a fresh worker instance executes the job.
	lab.vulnerable.Store(false)
	worker := &retestWorker{s: g.s, pg: pg, owner: "e2e-worker-after-restart"}
	claimed, err := pg.ClaimRetests(ctx, worker.owner, 200, retestLease, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var due *db.RemediationRetest
	for _, job := range claimed {
		if job.ID == immediateID {
			due = job
		}
	}
	if due == nil {
		t.Fatalf("the scheduled retest %d was not claimed by the fresh worker", immediateID)
	}
	worker.execute(ctx, due)

	jobs, err := pg.ListRetestsForFinding(ctx, fid, 10)
	if err != nil {
		t.Fatal(err)
	}
	var executed *db.RemediationRetest
	for _, j := range jobs {
		if j.ID == immediateID {
			executed = j
		}
	}
	if executed == nil || executed.State != string(remediation.RetestStateCompleted) ||
		executed.LastOutcome != string(remediation.RetestFixed) {
		t.Fatalf("executed job = %+v, want completed/fixed", executed)
	}
	record, err := pg.GetRemediationRecord(ctx, fid)
	if err != nil || record == nil || record.State != string(remediation.LifeResolved) || record.ResolvedAt == nil {
		t.Fatalf("remediation record = %+v err=%v, want resolved", record, err)
	}
	runs, err := pg.ListFindingVerifications(ctx, fid, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].Outcome != "not_reproduced" || runs[1].ID != beforeRun.ID {
		t.Fatalf("verification runs = %+v, want the independent before and the fresh after", runs)
	}
	if executed.LastVerificationID == nil || *executed.LastVerificationID != runs[0].ID {
		t.Fatalf("the job must point at the after run it stored: %+v", executed)
	}
	if got := lab.hits.Load() - hitsBaseline; got != 2 {
		t.Fatalf("target hits from the retest = %d, want one baseline and one test request", got)
	}
	if got := lab.authMissed.Load() - authMissBaseline; got != 0 {
		t.Fatalf("the sealed plan credential did not reach the target %d time(s)", got)
	}
	var auditEvents int
	if err := pg.QueryRow(`SELECT count(*) FROM remediation_events WHERE finding_id=$1 AND action='retest'`, fid).Scan(&auditEvents); err != nil {
		t.Fatal(err)
	}
	if auditEvents != 1 {
		t.Fatalf("retest audit events = %d, want 1", auditEvents)
	}

	// ---- Step 11: the stored path is reconciled. The route is gone from the
	// fresh derivation, so the retained row must stop advertising its old risk.
	code, storedPaths := g.do(t, "GET", "/api/tasks/"+task.ID+"/attack-paths", "")
	if code != 200 {
		t.Fatalf("read attack paths: %d %v", code, storedPaths)
	}
	if e2ePathFor(storedPaths, fid) != nil {
		t.Fatalf("the live derivation still carries the fixed route: %v", storedPaths["paths"])
	}
	row := strategyObj(strategyObj(storedPaths["stored"])[sig])
	if row["state"] != "rejected" {
		t.Fatalf("stored path %s state = %v, want rejected after the verified fix", sig, row["state"])
	}
	code, pathEvents := g.do(t, "GET", "/api/tasks/"+task.ID+"/attack-paths/events?limit=100", "")
	if code != 200 {
		t.Fatalf("attack path events: %d %v", code, pathEvents)
	}
	rejectionEvent := false
	for _, e := range strategyList(pathEvents["events"]) {
		ev := strategyObj(e)
		if ev["signature"] == sig && ev["state"] == "rejected" && ev["kind"] == "state_change" {
			rejectionEvent = true
		}
	}
	if !rejectionEvent {
		t.Fatalf("the rejection was not recorded as a history event: %v", pathEvents["events"])
	}

	// ---- Step 12: strategy v3 – the recalculation and the audit trail.
	code, ref3 := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 || strategyNum(ref3["version"]) != 3 {
		t.Fatalf("strategy refresh v3: %d %v", code, ref3)
	}
	v3 := strategyObj(ref3["strategy"])
	if v3["context_digest"] == v2["context_digest"] {
		t.Fatal("resolved remediation and a rejected route must change the context digest")
	}
	for _, r := range strategyList(v3["recommendations"]) {
		if strategyObj(r)["id"] == "rec-path-"+sig {
			t.Fatalf("a rejected route must not keep recommending verification: %v", v3["recommendations"])
		}
	}

	// ---- Step 13: Splunk-protocol connector, sealed credential and health.
	start := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	end := start.Add(time.Minute)
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/services/server/info":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"entry":[{"content":{"version":"9.2.1"}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/services/search/jobs/export":
			if got := r.Header.Get("Authorization"); got != "Bearer "+e2eSplunkToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body := make([]byte, 4096)
			n, _ := r.Body.Read(body)
			if !strings.Contains(string(body[:n]), e2eMarker) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, "{\"result\":{\"_time\":%q,\"sourcetype\":\"web_alert\",\"search_name\":\"scanner-signature\",\"host\":\"web-01\",\"alert\":\"true\",\"message\":%q}}\n",
				strconv.FormatInt(start.Add(10*time.Second).Unix(), 10), e2eMarker+" scanner probe")
			fmt.Fprintf(w, "{\"result\":{\"_time\":%q,\"sourcetype\":\"http_request\",\"search_name\":\"access\",\"host\":\"web-01\",\"alert\":\"false\",\"message\":%q}}\n",
				strconv.FormatInt(start.Add(20*time.Second).Unix(), 10), e2eMarker+" GET /")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(siem.Close)
	connectorName := fmt.Sprintf("e2e-siem-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM detection_queries WHERE connector_name=$1`, connectorName)
		_, _ = pg.Exec(`DELETE FROM detection_runs WHERE connector_id=(SELECT id FROM detection_connectors WHERE name=$1)`, connectorName)
		_, _ = pg.Exec(`DELETE FROM detection_connectors WHERE name=$1`, connectorName)
	})
	cfg := fmt.Sprintf(`{"product":"splunk","base_url":%q,"index":"main","allow_insecure_http":true,"min_interval_ms":-1}`, siem.URL)
	if code, out := g.do(t, "PUT", "/api/detection/connectors/"+connectorName,
		`{"kind":"siem","enabled":true,"capabilities":["web_alerts"],"config":`+cfg+`}`); code != 200 {
		t.Fatalf("save connector: %d %v", code, out)
	}
	if code, out := g.do(t, "PUT", "/api/detection/connectors/"+connectorName+"/credentials",
		`{"token":"`+e2eSplunkToken+`"}`); code != 200 || strings.Contains(fmt.Sprint(out), e2eSplunkToken) {
		t.Fatalf("store credential: %d %v (a secret must never be echoed)", code, out)
	}
	code, health := g.do(t, "POST", "/api/detection/connectors/"+connectorName+"/health", "")
	if code != 200 || strategyObj(health["health"])["ok"] != true {
		t.Fatalf("connector health: %d %v", code, health)
	}
	if strings.Contains(fmt.Sprint(health), e2eSplunkToken) {
		t.Fatal("the health response leaked the credential")
	}

	// ---- Step 14: three statuses, live query and coverage that excludes gaps.
	activity := fmt.Sprintf(`"activity":{"ref":"e2e-benign-probe","executed":true,"started_at":%q,"ended_at":%q,"marker":%q}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339), e2eMarker)
	code, noConn := g.do(t, "POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		`{"scenario_id":"benign-scan-probe",`+activity+`,"events":[]}`)
	if code != 201 || detectionStatus(t, marshalBody(t, noConn)) != "integration_unavailable" {
		t.Fatalf("evaluate without connector: %d %v", code, noConn)
	}
	code, noTelemetry := g.do(t, "POST", "/api/tasks/"+task.ID+"/detections/evaluate",
		`{"scenario_id":"benign-scan-probe","connector_name":`+strconv.Quote(connectorName)+`,`+activity+`,"events":[]}`)
	if code != 201 || detectionStatus(t, marshalBody(t, noTelemetry)) != "telemetry_missing" {
		t.Fatalf("evaluate with empty telemetry: %d %v", code, noTelemetry)
	}
	code, queried := g.do(t, "POST", "/api/tasks/"+task.ID+"/detections/query",
		`{"scenario_id":"benign-scan-probe","connector_name":`+strconv.Quote(connectorName)+`,`+activity+`,"limit":10}`)
	if code != 201 {
		t.Fatalf("live query: %d %v", code, queried)
	}
	if strings.Contains(fmt.Sprint(queried), e2eSplunkToken) {
		t.Fatal("the query response leaked the credential")
	}
	result := strategyObj(queried["result"])
	audit := strategyObj(queried["query"])
	if result["status"] != "detected" || audit["state"] != "completed" || strategyNum(audit["events"]) != 2 {
		t.Fatalf("live query result = %v / audit %v, want detected with two stored events", result, audit)
	}
	code, coverage := g.do(t, "GET", "/api/tasks/"+task.ID+"/detections/coverage", "")
	if code != 200 {
		t.Fatalf("coverage: %d %v", code, coverage)
	}
	cov := strategyObj(coverage["coverage"])
	if strategyNum(cov["runs"]) != 3 || strategyNum(cov["detected"]) != 1 ||
		strategyNum(cov["telemetry_missing"]) != 1 || strategyNum(cov["integration_unavailable"]) != 1 {
		t.Fatalf("coverage counts = %v", cov)
	}
	if strategyNum(cov["detection_rate_basis"]) != 1 || cov["detection_rate"] != float64(100) {
		t.Fatalf("unavailable and missing runs must be excluded from the basis: %v", cov)
	}
	code, queryHistory := g.do(t, "GET", "/api/tasks/"+task.ID+"/detections/queries", "")
	if code != 200 || len(strategyList(queryHistory["queries"])) != 1 {
		t.Fatalf("query history: %d %v", code, queryHistory)
	}

	// ---- Step 15a: strategy v4 carries the detection gap as a recommendation.
	code, ref4 := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 || strategyNum(ref4["version"]) != 4 {
		t.Fatalf("strategy refresh v4: %d %v", code, ref4)
	}
	detectionRec := false
	for _, r := range strategyList(strategyObj(ref4["strategy"])["recommendations"]) {
		if strategyObj(r)["id"] == "rec-detection-connector" {
			detectionRec = true
		}
	}
	if !detectionRec {
		t.Fatalf("an unavailable integration must produce a detection recommendation: %v",
			strategyObj(ref4["strategy"])["recommendations"])
	}
	code, history := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/history", "")
	if code != 200 || len(strategyList(history["versions"])) < 4 {
		t.Fatalf("strategy history: %d %v", code, history)
	}

	// ---- Step 15b: auditable final report, then restart-persisted job execution.
	exportJSON := g.doRaw(t, "GET", "/api/tasks/"+task.ID+"/graph/export?format=json", "")
	exportGraphML := g.doRaw(t, "GET", "/api/tasks/"+task.ID+"/graph/export?format=graphml", "")
	exportDOT := g.doRaw(t, "GET", "/api/tasks/"+task.ID+"/graph/export?format=dot", "")
	for name, resp := range map[string]*httptest.ResponseRecorder{
		"json": exportJSON, "graphml": exportGraphML, "dot": exportDOT,
	} {
		if resp.Code != 200 || !strings.Contains(resp.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("export %s: HTTP %d disposition %q", name, resp.Code, resp.Header().Get("Content-Disposition"))
		}
	}
	var exported struct {
		TaskID      int64  `json:"task_id"`
		Note        string `json:"note"`
		Assessments []any  `json:"assessments"`
	}
	if err := json.Unmarshal(exportJSON.Body.Bytes(), &exported); err != nil {
		t.Fatalf("export json: %v", err)
	}
	if exported.TaskID != tid || !strings.Contains(exported.Note, "reachability alone is never a compromise") {
		t.Fatalf("export payload = %+v", exported)
	}
	code, timeline := g.do(t, "GET", "/api/tasks/"+task.ID+"/remediation/timeline", "")
	if code != 200 || len(strategyList(timeline["verifications"])) != 1 {
		t.Fatalf("remediation timeline: %d %v", code, timeline)
	}
	if strat := strategyObj(timeline["verifications"].([]any)[0]); strat["outcome"] != "fully_fixed" {
		t.Fatalf("stored comparison outcome = %v, want fully_fixed", strat["outcome"])
	}
	code, detections := g.do(t, "GET", "/api/tasks/"+task.ID+"/detections", "")
	if code != 200 || len(strategyList(detections["runs"])) != 3 {
		t.Fatalf("detection runs: %d %v", code, detections)
	}
	code, decisions := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/decisions", "")
	if code != 200 || len(strategyList(decisions["decisions"])) < 4 {
		t.Fatalf("strategy decisions: %d %v", code, decisions)
	}
	report := strings.Join([]string{
		exportJSON.Body.String(), exportGraphML.Body.String(), exportDOT.Body.String(),
		fmt.Sprint(pathsRefresh), fmt.Sprint(pathEvents), fmt.Sprint(timeline),
		fmt.Sprint(detections), fmt.Sprint(queryHistory), fmt.Sprint(decisions),
	}, "\n")
	for _, secret := range []string{"e2e-retest-secret", e2eSplunkToken} {
		if strings.Contains(report, secret) {
			t.Fatalf("the final report leaked %q", secret)
		}
	}

	// A different worker instance finds the job that survived as a database row.
	// The job was scheduled two hours out so no earlier claim could take it; a
	// test cannot wait that long, so the persisted due time is rewound. Nothing
	// else about the row changes: the same durable job is picked up cold.
	if _, err := pg.ExecContext(ctx, `UPDATE remediation_retests SET next_run_at = now() - interval '1 minute' WHERE id=$1`, restartID); err != nil {
		t.Fatalf("rewind the delayed job's due time: %v", err)
	}
	restarted := &retestWorker{s: g.s, pg: pg, owner: "e2e-second-process"}
	retried, err := pg.ClaimRetests(ctx, restarted.owner, 200, retestLease, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var survivor *db.RemediationRetest
	for _, job := range retried {
		if job.ID == restartID {
			survivor = job
		}
	}
	if survivor == nil {
		t.Fatalf("the restart-proof job %d did not survive and was not claimable after restart", restartID)
	}
	hitsBefore := lab.hits.Load()
	restarted.execute(ctx, survivor)
	after, err := pg.ListRetestsForFinding(ctx, fid, 10)
	if err != nil {
		t.Fatal(err)
	}
	var survivorDone *db.RemediationRetest
	for _, j := range after {
		if j.ID == restartID {
			survivorDone = j
		}
	}
	if survivorDone == nil || survivorDone.State != string(remediation.RetestStateCompleted) ||
		survivorDone.LastOutcome != string(remediation.RetestInconclusive) {
		t.Fatalf("restart job = %+v, want completed/inconclusive (the record is already resolved)", survivorDone)
	}
	if hits := lab.hits.Load(); hits != hitsBefore {
		t.Fatalf("the restart job sent %d request(s) to a resolved target", hits-hitsBefore)
	}
	if rec, err := pg.GetRemediationRecord(ctx, fid); err != nil || rec == nil || rec.State != string(remediation.LifeResolved) {
		t.Fatalf("record after restart execution = %+v err=%v, want still resolved", rec, err)
	}
	if runs, err := pg.ListFindingVerifications(ctx, fid, 10); err != nil || len(runs) != 2 {
		t.Fatalf("restart job appended runs: %d err=%v, want the original two", len(runs), err)
	}
}

// doRaw sends an authenticated request and returns the recorder, for payloads
// that are not JSON (exports) and for the plain-http lab target.
func (g *gateServer) doRaw(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+g.token)
	rec := httptest.NewRecorder()
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		http.DefaultClient.Do(req) //nolint:errcheck
		return rec
	}
	g.s.Handler().ServeHTTP(rec, req)
	return rec
}

func marshalBody(t *testing.T, body map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
