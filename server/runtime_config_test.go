package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func runtimeServer(t *testing.T, mutate func(*config.Runtime)) *Server {
	t.Helper()
	rt := config.DefaultRuntime()
	if mutate != nil {
		mutate(&rt)
	}
	s := &Server{}
	WithRuntime(config.RuntimeReport{
		Effective: rt, Sources: map[string]string{},
		Mandatory: config.MandatoryControls(),
	})(s)
	return s
}

func TestEffectiveRuntimeEndpoint(t *testing.T) {
	s := runtimeServer(t, func(rt *config.Runtime) {
		rt.ToolExecution = false
		rt.CampaignBudget = 3
	})
	rec := httptest.NewRecorder()
	s.getEffectiveRuntime(rec, httptest.NewRequest("GET", "/api/config/effective", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Effective config.Runtime    `json:"effective"`
		Sources   map[string]string `json:"sources"`
		Issues    []config.Issue    `json:"issues"`
		Mandatory []string          `json:"mandatory_controls"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Effective.ToolExecution {
		t.Fatal("tool_execution=false was not served")
	}
	if body.Effective.CampaignBudget != 3 {
		t.Fatalf("campaign_budget = %d, want 3", body.Effective.CampaignBudget)
	}
	if len(body.Mandatory) == 0 {
		t.Fatal("mandatory controls must be served")
	}
	if body.Sources == nil {
		t.Fatal("sources must be an object, not null")
	}
}

func TestBareServerUsesRuntimeDefaults(t *testing.T) {
	s := &Server{}
	if !s.rt().ToolExecution || !s.rt().AutonomousExecution {
		t.Fatal("a server literal must behave as a default-configured server")
	}
	if s.runtime.gate != nil {
		t.Fatal("a literal has no gate; acquisition must be a no-op")
	}
}

func TestToolExecutionDisabledRefusesAdmission(t *testing.T) {
	s := runtimeServer(t, func(rt *config.Runtime) { rt.ToolExecution = false })
	_, _, _, err := s.admitAdvancedRun(context.Background(), nil, "jwt_tool", advancedRunInput{Operation: "decode"},
		"dashboard", "test")
	if err == nil {
		t.Fatal("admission must be refused while tool execution is disabled")
	}
}

func TestVerificationAllowedGates(t *testing.T) {
	s := runtimeServer(t, func(rt *config.Runtime) {
		rt.IntrusiveVerification = false
		rt.IsolatedProof = false
	})
	if !s.verificationAllowed("fixture") {
		t.Fatal("fixture verification must always be available")
	}
	if s.verificationAllowed("isolated") || s.verificationAllowed("intrusive") {
		t.Fatal("isolated and intrusive must be refused when disabled")
	}
	s2 := runtimeServer(t, func(rt *config.Runtime) { rt.VerificationLevel = "fixture" })
	if s2.verificationAllowed("isolated") || s2.verificationAllowed("intrusive") {
		t.Fatal("the verification level must cap the strength")
	}
}

func TestPlanOptionsRuntimeDefaults(t *testing.T) {
	s := runtimeServer(t, func(rt *config.Runtime) {
		rt.CampaignBudget = 12
		rt.ExecutionDepth = 20
	})
	got := s.planOptions(0, 0)
	if got.Budget != 12 || got.MaxDepth != 20 {
		t.Fatalf("plan options = %+v, want runtime 12/20", got)
	}
	if explicit := s.planOptions(3, 4); explicit.Budget != 3 || explicit.MaxDepth != 4 {
		t.Fatalf("explicit plan options must win, got %+v", explicit)
	}
	if def := (&Server{}).planOptions(0, 0); def.Budget != 50 || def.MaxDepth != 30 {
		t.Fatalf("bare server plan options = %+v, want defaults 50/30", def)
	}
}

func TestRunGateConcurrencyAndInterval(t *testing.T) {
	g := newRunGate(config.Runtime{ToolConcurrency: 1, ToolRateLimitMS: 60})
	start := time.Now()
	release, err := g.acquire(context.Background())
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := g.acquire(ctx); err == nil {
		t.Fatal("a second acquisition must block while the slot is held")
	}
	release()
	release2, err := g.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	release2()
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("rate interval not enforced: %v", elapsed)
	}
}

func TestRetryableToolAllowlist(t *testing.T) {
	for _, id := range []string{"nuclei_templates", "testssl", "kiterunner", "masscan", "osv_scanner"} {
		if !retryableTool(id) {
			t.Fatalf("%s must be retryable", id)
		}
	}
	for _, id := range []string{"hydra", "ghidra", "jwt_tool", "metasploit", "empire"} {
		if retryableTool(id) {
			t.Fatalf("%s must not be retried automatically", id)
		}
	}
}
