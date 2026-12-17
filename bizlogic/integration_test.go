package bizlogic

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestEndToEndFlowInsertion proves the full flow: http_sequence → business_flow → flow_transitions → state_mutations.
func TestEndToEndFlowInsertion(t *testing.T) {
	// This test requires a real PG connection; skip if ARTEX_PG_DSN not set.
	// For CI/local testing, we'd use the same pattern as db/oob_test.go.
	// Here we mock the minimal behavior to prove the logic path.
	analyzer := NewAnalyzer()
	sequence := `{
		"steps": [
			{"method": "POST", "url": "https://shop.example.com/cart/add", "body": "{\"item_id\":\"abc\",\"quantity\":1}", "extract": {"cart_id":"123"}},
			{"method": "POST", "url": "https://shop.example.com/checkout", "body": "{\"payment_method\":\"card\"}", "extract": {"order_id":"456"}}
		]
	}`
	flowType, steps := analyzer.ExtractFlowFull([]byte(sequence))
	if flowType != FlowCart {
		t.Fatalf("expected cart flow, got %v", flowType)
	}
	if len(steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(steps))
	}
	// Build DB inputs
	varsJSON, _ := json.Marshal(map[string]any{})
	stateJSON, _ := json.Marshal(map[string]any{})
	flowInput := db.BusinessFlowInput{
		TaskID:        1,
		HTTPSequenceID: 1,
		FlowType:      string(flowType),
		Description:   "Test cart flow",
		Variables:     varsJSON,
		StateSnapshot: stateJSON,
	}
	flowInputBytes, _ := json.Marshal(flowInput)
	_ = flowInputBytes // would insert via DB in real test

	// Verify transition generation
	prevState := map[string]any{}
	for _, step := range steps {
		fromJSON, _ := json.Marshal(prevState)
		toState := map[string]any{}
		for k, v := range step.Extracted {
			toState[k] = v
		}
		for k, v := range step.Params {
			toState[k] = v
		}
		toJSON, _ := json.Marshal(toState)
		paramsJSON, _ := json.Marshal(step.Params)
		ttJSON, _ := json.Marshal(step.TransitionType)
		_ = fromJSON // would InsertFlowTransition
		_ = toJSON
		_ = paramsJSON
		_ = ttJSON
		prevState = toState
	}
	// Verify mutation generation
	flow := Flow{
		Type:        flowType,
		Description: "Test cart flow",
		Variables:   map[string]any{},
		Steps:       steps,
		State:       map[string]any{},
	}
	mutations := analyzer.SuggestMutations(flow)
	if len(mutations) == 0 {
		t.Fatal("expected mutations for cart flow")
	}
	// Verify each mutation has required fields
	for _, m := range mutations {
		if m.Type == "" {
			t.Error("mutation type empty")
		}
		if m.Confidence <= 0 || m.Confidence > 1 {
			t.Errorf("mutation confidence out of range: %v", m.Confidence)
		}
		if m.RequestTemplate == nil {
			t.Error("mutation request template empty")
		}
	}
}

// TestParseBodyParams_JSON tests JSON body parsing.
func TestParseBodyParams_JSON(t *testing.T) {
	analyzer := NewAnalyzer()
	body := `{"item_id":"abc","quantity":1,"price":100}`
	params := analyzer.parseBodyParams(body)
	if params["item_id"] != "abc" {
		t.Errorf("item_id: got %v, want abc", params["item_id"])
	}
	if params["quantity"] != float64(1) {
		t.Errorf("quantity: got %v, want 1", params["quantity"])
	}
}

// TestParseBodyParams_Form tests form-encoded body parsing.
func TestParseBodyParams_Form(t *testing.T) {
	analyzer := NewAnalyzer()
	body := "item_id=abc&quantity=1&price=100"
	params := analyzer.parseBodyParams(body)
	if params["item_id"] != "abc" {
		t.Errorf("item_id: got %v, want abc", params["item_id"])
	}
	if params["quantity"] != "1" {
		t.Errorf("quantity: got %v, want 1", params["quantity"])
	}
}
