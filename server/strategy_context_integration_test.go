package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Milestone D.1: a recorded attack-path gap becomes a recommendation objective,
// a context-only evidence change versions the strategy, and the plan is never
// altered by an evidence-driven recommendation.
func TestStrategyCarriesContextRecommendationsWithoutTouchingThePlan(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	ctx := context.Background()

	code, body := g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/generate", `{"enrich":false}`)
	if code != 200 {
		t.Fatalf("generate: %d (%v)", code, body)
	}
	if strategyNum(body["version"]) != 1 {
		t.Fatalf("first version = %v, want 1", body["version"])
	}
	v1 := strategyObj(body["strategy"])
	planV1, _ := json.Marshal(strategyObj(v1["plan"])["selected"])
	if recs := strategyList(v1["recommendations"]); len(recs) != 0 {
		t.Fatalf("a task with no Milestone D.1 evidence must not carry recommendations: %v", recs)
	}

	missing := json.RawMessage(`["no verification record for finding #5"]`)
	if _, _, _, err := g.m.pg.UpsertAttackPath(ctx, db.AttackPath{
		TaskID: taskIDInt(task), Signature: "itest-path-signature", State: "hypothesized",
		Confidence: 0.4, Risk: 7.2, Entry: "entry.test", Target: "target.test", Hops: 2,
		Findings: []int64{5}, MissingEvidence: missing,
	}); err != nil {
		t.Fatalf("seed attack path: %v", err)
	}

	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 {
		t.Fatalf("refresh: %d (%v)", code, body)
	}
	if strategyNum(body["version"]) != 2 {
		t.Fatalf("a context-only evidence change must version the strategy: %v", body)
	}
	v2 := strategyObj(body["strategy"])
	if reason, _ := v2["version_reason"].(string); !strings.Contains(reason, "Milestone D.1") {
		t.Fatalf("version reason must name the evidence class: %q", reason)
	}
	if digest, _ := v2["context_digest"].(string); strings.TrimSpace(digest) == "" {
		t.Fatal("the persisted strategy must carry the context digest")
	}
	if strategyObj(body["validation"])["ok"] != true {
		t.Fatalf("strategy with recommendations failed validation: %v", body["validation"])
	}
	planV2, _ := json.Marshal(strategyObj(v2["plan"])["selected"])
	if string(planV1) != string(planV2) {
		t.Fatalf("recommendations must not alter the planned operations:\n%s\n%s", planV1, planV2)
	}

	found := false
	for _, r := range strategyList(v2["recommendations"]) {
		rec := strategyObj(r)
		if rec["id"] == "rec-path-itest-path-signature" && rec["kind"] == "verification" {
			found = true
			if rec["expected_result"] == nil || rec["authorization"] == nil || rec["risk"] == nil {
				t.Fatalf("recommendation does not explain itself: %v", rec)
			}
		}
	}
	if !found {
		t.Fatalf("expected a verification recommendation for the path gap: %v", v2["recommendations"])
	}
	contextObjective := false
	for _, o := range strategyList(v2["objectives"]) {
		obj := strategyObj(o)
		if obj["id"] == "obj-rec-path-itest-path-signature" {
			contextObjective = true
			if ops := strategyList(obj["tool_ops"]); len(ops) != 0 {
				t.Fatalf("a context objective must not carry tool operations: %v", ops)
			}
		}
	}
	if !contextObjective {
		t.Fatalf("expected a context objective in the strategy: %v", v2["objectives"])
	}

	// Unchanged evidence must not churn versions.
	code, body = g.do(t, "POST", "/api/tasks/"+task.ID+"/strategy/refresh", `{"enrich":false}`)
	if code != 200 || strategyNum(body["version"]) != 2 {
		t.Fatalf("unchanged evidence churned the version: %d (%v)", code, body)
	}

	// The read endpoint serves the same version and context digest.
	code, body = g.do(t, "GET", "/api/tasks/"+task.ID+"/strategy", "")
	if code != 200 {
		t.Fatalf("GET strategy: %d (%v)", code, body)
	}
	if strategyNum(body["version"]) != 2 {
		t.Fatalf("read version = %v, want 2", body["version"])
	}
	read := strategyObj(body["strategy"])
	if len(strategyList(read["recommendations"])) == 0 || read["context_digest"] != v2["context_digest"] {
		t.Fatalf("read view diverged from the persisted version: %v", read)
	}
}
