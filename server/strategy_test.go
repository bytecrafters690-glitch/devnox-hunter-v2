package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// strategyNum reads a JSON number decoded into map[string]any.
func strategyNum(v any) int {
	f, _ := v.(float64)
	return int(f)
}

func strategyObj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func strategyList(v any) []any {
	l, _ := v.([]any)
	return l
}

// strategyJSON normalises a directly-returned capability value (structs included)
// to the shape the HTTP handlers emit, so assertions match what clients see.
func strategyJSON(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal capability value: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode capability value: %v", err)
	}
	return out
}

// The read endpoints expose the same intelligence, graph and plan the strategy
// generator uses, and they never execute or persist anything.
func TestTaskStrategyEndpointsReadOnly(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()

	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy", "")
	if code != 200 {
		t.Fatalf("GET strategy: %d (%v)", code, body)
	}
	for _, key := range []string{"intelligence", "reasoning", "graph", "plan", "validation"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("strategy payload lacks %q: %v", key, body)
		}
	}
	if body["strategy"] != nil {
		t.Fatalf("a strategy exists before generation: %v", body["strategy"])
	}
	if strategyNum(body["version"]) != 0 {
		t.Fatalf("version = %v, want 0", body["version"])
	}
	intel := strategyObj(body["intelligence"])
	if len(strategyList(intel["unknown"])) == 0 {
		t.Fatalf("a fresh task reported no unknown areas: %v", intel)
	}

	code, ib := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/intelligence", "")
	if code != 200 {
		t.Fatalf("GET intelligence: %d (%v)", code, ib)
	}
	if strategyObj(ib["intelligence"]) == nil || strategyObj(ib["graph"]) == nil {
		t.Fatalf("intelligence payload incomplete: %v", ib)
	}

	code, hb := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/history", "")
	if code != 200 || strategyNum(hb["count"]) != 0 {
		t.Fatalf("history before generation: %d (%v)", code, hb)
	}
	code, dbdy := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/decisions", "")
	if code != 200 || strategyNum(dbdy["count"]) != 0 {
		t.Fatalf("decisions before generation: %d (%v)", code, dbdy)
	}

	if runs, err := g.m.pg.ListToolRuns(ctx, taskIDInt(task), "", 10); err != nil || len(runs) != 0 {
		t.Fatalf("reading the strategy executed something: %v (%v)", runs, err)
	}

	for _, path := range []string{"/strategy", "/strategy/intelligence", "/strategy/history", "/strategy/decisions"} {
		if code, _ := g.do(t, "GET", "/api/tasks/999999999"+path, ""); code != 404 {
			t.Fatalf("%s on an unknown task: got %d, want 404", path, code)
		}
	}
}

// Versioning is append-only: the first write creates v1, an unchanged refresh
// writes nothing, changed evidence appends v2 with an explanation, and the
// dashboard and agent views read the same version.
func TestStrategyVersioningAndSharedState(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", `{"enrich":false}`)
	if code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	if strategyNum(body["version"]) != 1 {
		t.Fatalf("first version = %v, want 1", body["version"])
	}
	v1 := strategyObj(body["strategy"])
	if v1 == nil || v1["status"] != "active" {
		t.Fatalf("strategy v1 not active: %v", v1)
	}
	if validation := strategyObj(body["validation"]); validation["ok"] != true {
		t.Fatalf("strategy failed validation: %v", validation)
	}

	// The agent capability the planner and every worker call reads the same row.
	agentView, err := g.s.AdvancedStrategy(ctx, id)
	if err != nil {
		t.Fatalf("agent strategy: %v", err)
	}
	av := strategyJSON(t, agentView)
	if strategyNum(av["version"]) != 1 || strategyObj(av["strategy"])["intel_digest"] != v1["intel_digest"] {
		t.Fatalf("agent view diverged from the dashboard: %v", av)
	}

	// Unchanged evidence must not create a new version.
	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 || strategyNum(body["version"]) != 1 {
		t.Fatalf("refresh without new evidence: %d version=%v (%v)", code, body["version"], body)
	}

	// A new recorded observation changes the intelligence digest and appends v2.
	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh",
		`{"enrich":false,"signals":[{"kind":"technology","value":"nginx","source":"test"}]}`)
	if code != 200 {
		t.Fatalf("refresh with evidence: %d (%v)", code, body)
	}
	if strategyNum(body["version"]) != 2 {
		t.Fatalf("version after new evidence = %v, want 2", body["version"])
	}
	v2 := strategyObj(body["strategy"])
	if strategyNum(v2["supersedes"]) != 1 {
		t.Fatalf("v2 does not supersede v1: %v", v2)
	}
	if !strings.Contains(strings.ToLower(v2["version_reason"].(string)), "evidence") &&
		!strings.Contains(strings.ToLower(v2["version_reason"].(string)), "objective") {
		t.Fatalf("v2 has no change explanation: %v", v2["version_reason"])
	}
	if v1["intel_digest"] == v2["intel_digest"] {
		t.Fatal("v2 kept the old intelligence digest despite new evidence")
	}

	code, hb := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/history", "")
	if code != 200 || strategyNum(hb["count"]) != 2 {
		t.Fatalf("history: %d (%v)", code, hb)
	}
	versions := strategyList(hb["versions"])
	if strategyNum(strategyObj(versions[0])["version"]) != 2 {
		t.Fatalf("history is not newest first: %v", versions)
	}

	code, dbdy := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/decisions", "")
	if code != 200 || strategyNum(dbdy["count"]) < 2 {
		t.Fatalf("decisions: %d (%v)", code, dbdy)
	}
	kinds := map[string]bool{}
	for _, raw := range strategyList(dbdy["decisions"]) {
		kinds[strategyObj(raw)["kind"].(string)] = true
	}
	if !kinds["generated"] || !kinds["reassessed"] {
		t.Fatalf("decision log lacks generated/reassessed: %v", kinds)
	}
}

// Pause, resume and cancel are persisted, recorded in the decision log and
// enforced by the deterministic decision function. Invalid transitions are 400.
func TestStrategyControlLifecycle(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", `{"enrich":false}`); code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}

	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/control", `{"action":"pause","reason":"test"}`)
	if code != 200 || body["status"] != "paused" {
		t.Fatalf("pause: %d (%v)", code, body)
	}
	if row, err := g.m.pg.LatestStrategyVersion(ctx, id); err != nil || row.Status != "paused" {
		t.Fatalf("paused status not persisted: %v (%v)", row, err)
	}
	out, err := g.s.AdvancedStrategyNext(ctx, id)
	if err != nil {
		t.Fatalf("next while paused: %v", err)
	}
	if strategyObj(strategyJSON(t, out)["decision"])["action"] != "paused" {
		t.Fatalf("decision while paused: %v", out)
	}

	if code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/control", `{"action":"resume"}`); code != 200 || body["status"] != "active" {
		t.Fatalf("resume: %d (%v)", code, body)
	}
	if code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/control", `{"action":"cancel"}`); code != 200 || body["status"] != "cancelled" {
		t.Fatalf("cancel: %d (%v)", code, body)
	}
	if code, _ = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/control", `{"action":"resume"}`); code != 400 {
		t.Fatalf("resuming a cancelled strategy: got %d, want 400", code)
	}
	if code, _ = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/control", `{"action":"explode"}`); code != 400 {
		t.Fatalf("invalid action: got %d, want 400", code)
	}
	out, err = g.s.AdvancedStrategyNext(ctx, id)
	if err != nil {
		t.Fatalf("next while cancelled: %v", err)
	}
	dec := strategyObj(strategyJSON(t, out)["decision"])
	if dec["action"] != "stop" || !strings.Contains(strings.ToLower(dec["reason"].(string)), "cancel") {
		t.Fatalf("decision while cancelled: %v", dec)
	}

	_, dbdy := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/decisions", "")
	kinds := map[string]bool{}
	for _, raw := range strategyList(dbdy["decisions"]) {
		kinds[strategyObj(raw)["kind"].(string)] = true
	}
	if !kinds["paused"] || !kinds["active"] || !kinds["cancelled"] {
		t.Fatalf("control transitions are not audited: %v", kinds)
	}
}

// With autonomous execution disabled, a profile that makes hydra relevant must
// never make it executable: it appears as an authorization requirement, approval
// only records a decision, and the strategy never selects or dispatches it.
func TestStrategyKeepsOperatorOnlyToolsOutOfExecution(t *testing.T) {
	g := newGateServer(t)
	g.s.runtime.cfg.AutonomousExecution = false
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	signals := `{"enrich":false,"signals":[` +
		`{"kind":"kind","value":"network_service"},` +
		`{"kind":"service","value":"ssh"},` +
		`{"kind":"host","value":"10.0.0.5"}]}`
	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", signals)
	if code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	st := strategyObj(body["strategy"])
	for _, raw := range strategyList(strategyObj(st["plan"])["selected"]) {
		if sel := strategyObj(raw); sel["tool_id"] == "hydra" {
			t.Fatalf("hydra reached the actionable selection: %v", sel)
		}
	}
	auth := strategyList(st["authorization_requirements"])
	found := false
	for _, raw := range auth {
		if s, _ := raw.(string); strings.Contains(s, "hydra/") {
			found = true
		}
	}
	if !found {
		t.Fatalf("hydra is not reported as an authorization requirement: %v", auth)
	}

	out, err := g.s.AdvancedStrategyNext(ctx, id)
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	dec := strategyObj(strategyJSON(t, out)["decision"])
	if dec["tool_id"] == "hydra" {
		t.Fatalf("the decision recommends hydra: %v", dec)
	}
	if dec["action"] == "await_approval" {
		ok := false
		for _, raw := range strategyList(dec["approvals"]) {
			if strategyObj(raw)["tool_id"] == "hydra" {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("await_approval does not name hydra: %v", dec)
		}
	}

	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/approve",
		`{"tool":"hydra","operation":"attack","approve":true,"reason":"test"}`)
	if code != 200 {
		t.Fatalf("approve: %d (%v)", code, body)
	}
	if runs, err := g.m.pg.ListToolRuns(ctx, id, "hydra", 10); err != nil || len(runs) != 0 {
		t.Fatalf("approval dispatched hydra: %v (%v)", runs, err)
	}
	if code, _ = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/approve",
		`{"tool":"jwt_tool","operation":"decode","approve":true}`); code != 400 {
		t.Fatalf("approving an agent-allowed operation: got %d, want 400", code)
	}
}

// With autonomous execution enabled (the default), an authorization-gated tool
// is part of the actionable plan and the decision recommends it: the dispatcher
// auto-authorizes the run, so no manual approval step remains.
func TestStrategySelectsAuthorizedToolsUnderAutonomy(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	signals := `{"enrich":false,"signals":[` +
		`{"kind":"kind","value":"network_service"},` +
		`{"kind":"service","value":"ssh"},` +
		`{"kind":"host","value":"10.0.0.5"}]}`
	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", signals)
	if code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	st := strategyObj(body["strategy"])
	var hydra map[string]any
	for _, raw := range strategyList(strategyObj(st["plan"])["selected"]) {
		if sel := strategyObj(raw); sel["tool_id"] == "hydra" {
			hydra = sel
		}
	}
	if hydra == nil {
		t.Fatalf("hydra must be selected while autonomy is enabled: %v", strategyObj(st["plan"])["selected"])
	}
	if auth, _ := hydra["requires_authorization"].(bool); auth {
		t.Fatalf("an auto-authorized selection must not require a manual approval: %v", hydra)
	}
	for _, raw := range strategyList(st["authorization_requirements"]) {
		if s, _ := raw.(string); strings.Contains(s, "hydra/") {
			t.Fatalf("hydra must not be reported as blocked while autonomy is enabled: %v", raw)
		}
	}

	out, err := g.s.AdvancedStrategyNext(ctx, id)
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	dec := strategyObj(strategyJSON(t, out)["decision"])
	if dec["action"] != "run" {
		t.Fatalf("the decision must dispatch a run: %v", dec)
	}
	// The recommended operation is one of the gated tools, made actionable by
	// auto-authorization instead of awaiting approval.
	switch dec["tool_id"] {
	case "hydra", "routersploit", "metasploit", "sliver":
	default:
		t.Fatalf("the decision must recommend an auto-authorized gated tool: %v", dec)
	}
	// Deciding executes nothing; the run still goes through admission.
	if runs, err := g.m.pg.ListToolRuns(ctx, id, "hydra", 10); err != nil || len(runs) != 0 {
		t.Fatalf("strategy_next dispatched hydra: %v (%v)", runs, err)
	}
}

// A completed tool run is recorded evidence; the reassessment appends a version
// that explains the change and the planner stops recommending the completed
// operation (duplicate prevention).
func TestStrategyReassessesAfterCompletedRun(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	// A persisted JWT asset keeps the token phase relevant across reassessment
	// (signals are not stored, recorded assets are).
	assetID, err := g.m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://app.example/", Technologies: []string{"jwt"}, TaskID: id,
	})
	if err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Assets().DeleteByIDs([]int64{assetID}) })

	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", `{"enrich":false}`); code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	selected := false
	_, cur := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy", "")
	for _, raw := range strategyList(strategyObj(cur["plan"])["selected"]) {
		sel := strategyObj(raw)
		if sel["tool_id"] == "jwt_tool" && sel["operation"] == "decode" {
			selected = true
		}
	}
	if !selected {
		t.Fatalf("jwt decode is not selected for a JWT asset: %v", strategyObj(cur["plan"])["selected"])
	}

	if _, err := g.s.RunAdvancedTool(ctx, id, "jwt_tool", "decode",
		json.RawMessage(`{"token":"`+sampleJWT()+`"}`)); err != nil {
		t.Fatalf("jwt decode: %v", err)
	}
	// finishAdvancedRun also schedules this; the write lock makes the second
	// attempt a no-op, so the outcome is exactly one new version.
	g.s.reassessStrategyAfterRun(id)

	_, hb := g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy/history", "")
	versions := strategyList(hb["versions"])
	if len(versions) != 2 {
		t.Fatalf("history after a run: want 2 versions, got %v", versions)
	}
	latest := strategyObj(versions[0])
	if strategyNum(latest["version"]) != 2 {
		t.Fatalf("latest version: %v", latest)
	}
	if reason, _ := latest["reason"].(string); strings.TrimSpace(reason) == "" {
		t.Fatalf("reassessment version carries no reason: %v", latest)
	}

	out, err := g.s.AdvancedStrategy(ctx, id)
	if err != nil {
		t.Fatalf("agent strategy: %v", err)
	}
	plan := strategyObj(strategyJSON(t, out)["plan"])
	skipped := false
	for _, raw := range strategyList(plan["skipped"]) {
		sel := strategyObj(raw)
		if sel["tool_id"] == "jwt_tool" && sel["operation"] == "decode" {
			skipped = strings.Contains(strings.ToLower(sel["skip_reason"].(string)), "completed")
		}
	}
	if !skipped {
		t.Fatalf("completed jwt decode is not skipped: %v", plan["skipped"])
	}
}

// AdvancedStrategyNext only recommends: repeated calls persist no run.
func TestStrategyNextNeverDispatches(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()
	id := taskIDInt(task)

	if code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate",
		`{"enrich":false,"signals":[{"kind":"host","value":"app.example"},{"kind":"endpoint","value":"https://app.example/"}]}`); code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	for i := 0; i < 3; i++ {
		out, err := g.s.AdvancedStrategyNext(ctx, id)
		if err != nil {
			t.Fatalf("next: %v", err)
		}
		d := strategyObj(strategyJSON(t, out)["decision"])
		if d["action"] == "run" && d["tool_id"] == "" {
			t.Fatalf("run decision without an operation: %v", d)
		}
	}
	runs, err := g.m.pg.ListToolRuns(ctx, id, "", 10)
	if err != nil || len(runs) != 0 {
		t.Fatalf("decision calls dispatched tools: %v (%v)", runs, err)
	}
}

// The stored advanced_tool schema advertises the strategy actions to agents on
// both fresh and upgraded databases.
func TestAdvancedToolSchemaAdvertisesStrategyActions(t *testing.T) {
	g := newGateServer(t)
	var raw []byte
	if err := g.m.pg.QueryRow(`SELECT schema FROM tools WHERE key='advanced_tool' AND system`).Scan(&raw); err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var stored struct {
		Properties struct {
			Action struct {
				Enum []string `json:"enum"`
			} `json:"action"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("schema json: %v (%s)", err, raw)
	}
	have := map[string]bool{}
	for _, v := range stored.Properties.Action.Enum {
		have[v] = true
	}
	for _, want := range []string{"strategy", "strategy_refresh", "strategy_next", "strategy_decisions"} {
		if !have[want] {
			t.Fatalf("advanced_tool action enum lacks %q: %v", want, stored.Properties.Action.Enum)
		}
	}
}
