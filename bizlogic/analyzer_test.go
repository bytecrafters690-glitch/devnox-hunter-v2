package bizlogic

import (
	"encoding/json"
	"testing"
)

func TestClassifyFlow(t *testing.T) {
	analyzer := NewAnalyzer()
	tests := []struct {
		name     string
		sequence string
		want     FlowType
	}{
		{"cart", `{"steps":[{"url":"https://shop.example.com/cart/add"}]}`, FlowCart},
		{"checkout", `{"steps":[{"url":"https://shop.example.com/checkout"}]}`, FlowCheckout},
		{"coupon", `{"steps":[{"url":"https://shop.example.com/coupon/apply"}]}`, FlowCoupon},
		{"invite", `{"steps":[{"url":"https://app.example.com/invite/create"}]}`, FlowInvite},
		{"generic", `{"steps":[{"url":"https://example.com/api/data"}]}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyzer.ClassifyFlow([]byte(tt.sequence))
			if got != tt.want {
				t.Errorf("ClassifyFlow() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSuggestMutations(t *testing.T) {
	analyzer := NewAnalyzer()
	flow := Flow{
		Type:        FlowCart,
		Description: "Add item to cart",
		Variables:   map[string]any{},
		Steps: []FlowStep{
			{
				Index:  0,
				URL:    "https://shop.example.com/cart/add",
				Method: "POST",
				Params: map[string]any{"quantity": 1.0, "price": 100.0},
			},
		},
		State: map[string]any{},
	}
	mutations := analyzer.SuggestMutations(flow)
	if len(mutations) == 0 {
		t.Fatal("expected mutations for cart flow")
	}
	hasNegativeQty := false
	hasPriceTamper := false
	for _, m := range mutations {
		if m.Type == MutationNegativeQuantity {
			hasNegativeQty = true
		}
		if m.Type == MutationPriceTamper {
			hasPriceTamper = true
		}
	}
	if !hasNegativeQty {
		t.Error("expected negative_quantity mutation")
	}
	if !hasPriceTamper {
		t.Error("expected price_tamper mutation")
	}
}

func TestTamperJSONBody(t *testing.T) {
	params := map[string]any{"quantity": 1, "price": 100, "item_id": "abc"}
	tampered := tamperJSONBody(params, "quantity", -1)
	if tampered["quantity"] != -1 {
		t.Errorf("quantity not tampered: got %v", tampered["quantity"])
	}
	if tampered["price"] != 100 {
		t.Errorf("price changed unexpectedly: got %v", tampered["price"])
	}
}

func TestMutationJSONRoundTrip(t *testing.T) {
	m := Mutation{
		Type:            MutationNegativeQuantity,
		TargetState:     map[string]any{"cart_quantity": -1},
		RequestTemplate: map[string]any{"method": "POST", "url": "/cart/add", "body": map[string]any{"quantity": -1}},
		Confidence:      0.6,
		Why:             "test",
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var m2 Mutation
	if err := json.Unmarshal(data, &m2); err != nil {
		t.Fatal(err)
	}
	if m2.Type != m.Type {
		t.Errorf("Type mismatch: got %v, want %v", m2.Type, m.Type)
	}
}

func TestExtractFlowFull(t *testing.T) {
	analyzer := NewAnalyzer()
	sequence := `{
		"steps": [
			{"method": "POST", "url": "https://shop.example.com/cart/add", "body": "{\"item_id\":\"abc\",\"quantity\":1}", "extract": {"cart_id":"123"}},
			{"method": "POST", "url": "https://shop.example.com/checkout", "body": "{\"payment_method\":\"card\"}", "extract": {"order_id":"456"}}
		]
	}`
	flowType, steps := analyzer.ExtractFlowFull([]byte(sequence))
	if flowType != FlowCart {
		t.Errorf("expected cart flow, got %v", flowType)
	}
	if len(steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(steps))
	}
	if steps[0].TransitionType != "add_item" {
		t.Errorf("step 0 transition: got %v, want add_item", steps[0].TransitionType)
	}
	if steps[1].TransitionType != "checkout" {
		t.Errorf("step 1 transition: got %v, want checkout", steps[1].TransitionType)
	}
	if steps[0].Params["item_id"] != "abc" {
		t.Errorf("step 0 params: got %v, want item_id=abc", steps[0].Params)
	}
	if steps[0].Extracted["cart_id"] != "123" {
		t.Errorf("step 0 extracted: got %v, want cart_id=123", steps[0].Extracted)
	}
}
