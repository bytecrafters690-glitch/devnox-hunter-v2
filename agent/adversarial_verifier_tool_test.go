package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/verification"
)

func TestAdversarialVerifierVariation(t *testing.T) {
	ts := NewToolSet(nil, "test")
	spec := verification.Spec{
		Baseline: &verification.Request{Method: "GET", URL: "http://test.com/"},
		Test:     &verification.Request{Method: "POST", URL: "http://test.com/", Body: []byte("payload")},
	}
	// payload_format
	spec = ts.applyVariation(spec, "payload_format")
	if string(spec.Test.Body) != "adv:payload" {
		t.Errorf("payload_format variation failed: got %s", spec.Test.Body)
	}
	// user_agent
	spec.Test.Header = map[string][]string{}
	spec = ts.applyVariation(spec, "user_agent")
	if spec.Test.Header.Get("User-Agent") != "Adversarial-Verifier/1.0" {
		t.Errorf("user_agent variation failed")
	}
}

func TestAdversarialVerifierStub(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ctx := context.Background()
	in := json.RawMessage(`{"finding_id": 1, "variation": "payload_format"}`)
	// This will fail finding fetch (no store), but validates schema parse
	result, err := ts.adversarialVerifier().Call(ctx, in, nil)
	if err != nil {
		t.Fatalf("call failed: %v", err)
	}
	// Should return guidance error about exploration store
	if !result.IsError {
		t.Error("expected error without exploration store")
	}
}
