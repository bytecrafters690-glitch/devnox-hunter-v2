package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVerificationSelfTestProvesTheEngineOnLoopback(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)

	w := request("POST", "/api/verification/selftest", "")
	if w.Code != 200 {
		t.Fatalf("selftest: HTTP %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK         bool   `json:"ok"`
		FixtureURL string `json:"fixture_url"`
		Adapters   int    `json:"adapters"`
		Checks     []struct {
			Name            string `json:"name"`
			Adapter         string `json:"adapter"`
			ExpectedOutcome string `json:"expected_outcome"`
			Outcome         string `json:"outcome"`
			Passed          bool   `json:"passed"`
			Requests        int    `json:"requests"`
			EvidenceDigest  string `json:"evidence_digest"`
			Reasoning       string `json:"reasoning"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.FixtureURL, "http://127.0.0.1:") {
		t.Fatalf("fixture URL = %q, want a loopback address", out.FixtureURL)
	}
	if out.Adapters < len(out.Checks) {
		t.Fatalf("adapter count = %d", out.Adapters)
	}
	if len(out.Checks) < 4 {
		t.Fatalf("selftest ran %d checks, want at least 4", len(out.Checks))
	}
	for _, c := range out.Checks {
		if !c.Passed {
			t.Fatalf("check %q: outcome=%s expected=%s (%s)", c.Name, c.Outcome, c.ExpectedOutcome, c.Reasoning)
		}
		if c.Outcome != c.ExpectedOutcome {
			t.Fatalf("check %q: outcome=%s want %s", c.Name, c.Outcome, c.ExpectedOutcome)
		}
		if c.EvidenceDigest == "" || c.Requests == 0 {
			t.Fatalf("check %q stored no evidence: %+v", c.Name, c)
		}
	}
	if !out.OK {
		t.Fatal("all checks passed but ok=false")
	}
}
