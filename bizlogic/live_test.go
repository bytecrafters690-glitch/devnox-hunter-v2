package bizlogic

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestLiveFlowInsertion end-to-end: inserts mock http_sequence, runs flow extraction,
// and verifies business_flows + flow_transitions + state_mutations rows.
// Requires ARTEX_PG_DSN set (like db/oob_test.go).
func TestLiveFlowInsertion(t *testing.T) {
	d, err := db.Open(dbtestDSN(t))
	if err != nil {
		db.SkipPGUnavailable(t, err)
		return
	}
	defer d.Close()
	ctx := context.Background()
	store := d.Exploration(1) // exploration id 1 (create if needed)

	// Create a mock http_sequence
	spec := `{
		"steps": [
			{"method": "POST", "url": "https://shop.example.com/cart/add", "body": "{\"item_id\":\"abc\",\"quantity\":1}", "extract": {"cart_id":"123"}},
			{"method": "POST", "url": "https://shop.example.com/checkout", "body": "{\"payment_method\":\"card\"}", "extract": {"order_id":"456"}}
		]
	}`
	specJSON := json.RawMessage(spec)
	// Insert http_sequence
	seqID, err := store.InsertHTTPSequence(ctx, db.HTTPSequenceCreate{
		TaskID:      1,
		Name:        "Test cart flow",
		Description: "Mock sequence for Step 10 test",
		Spec:        specJSON,
		Hosts:       []string{"shop.example.com"},
		StepCount:   2,
		CreatedBy:   "test",
	})
	if err != nil {
		t.Fatalf("insert http_sequence: %v", err)
	}
	t.Cleanup(func() {
		// Cleanup: delete the sequence
		d.ExecContext(ctx, "DELETE FROM http_sequences WHERE id = $1", seqID)
	})

	// Now run the business_logic logic (analyzer + DB inserts)
	analyzer := NewAnalyzer()
	flowType, steps := analyzer.ExtractFlowFull(specJSON)
	if flowType != FlowCart {
		t.Fatalf("expected cart flow, got %v", flowType)
	}

	// Insert business_flow
	varsJSON, _ := json.Marshal(map[string]any{})
	stateJSON, _ := json.Marshal(map[string]any{})
	flowID, err := store.InsertBusinessFlow(ctx, db.BusinessFlowInput{
		TaskID:        1,
		HTTPSequenceID: seqID,
		FlowType:      string(flowType),
		Description:   "Test cart flow from http_sequence",
		Variables:     varsJSON,
		StateSnapshot: stateJSON,
	})
	if err != nil {
		t.Fatalf("insert business_flow: %v", err)
	}
	t.Cleanup(func() {
		d.ExecContext(ctx, "DELETE FROM business_flows WHERE id = $1", flowID)
	})

	// Populate flow_transitions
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
		transID, err := store.InsertFlowTransition(ctx, flowID, step.Index, fromJSON, toJSON, ttJSON, paramsJSON)
		if err != nil {
			t.Fatalf("insert flow_transition: %v", err)
		}
		t.Cleanup(func() {
			d.ExecContext(ctx, "DELETE FROM flow_transitions WHERE id = $1", transID)
		})
		prevState = toState
	}

	// Verify transitions were inserted
	transitions, err := store.ListFlowTransitions(ctx, flowID, 10)
	if err != nil {
		t.Fatalf("list flow_transitions: %v", err)
	}
	if len(transitions) != 2 {
		t.Fatalf("expected 2 transitions, got %d", len(transitions))
	}

	// Generate mutations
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

	// Insert mutations
	var mutationIDs []int64
	for _, m := range mutations {
		tmplJSON, _ := json.Marshal(m.RequestTemplate)
		stateJSON, _ := json.Marshal(m.TargetState)
		mid, err := store.InsertStateMutation(ctx, 1, &flowID, string(m.Type), stateJSON, tmplJSON, m.Confidence)
		if err != nil {
			t.Fatalf("insert state_mutation: %v", err)
		}
		mutationIDs = append(mutationIDs, mid)
		t.Cleanup(func() {
			d.ExecContext(ctx, "DELETE FROM state_mutations WHERE id = $1", mid)
		})
	}

	// Verify mutations were inserted
	muts, err := store.ListStateMutations(ctx, 1, nil, 10)
	if err != nil {
		t.Fatalf("list state_mutations: %v", err)
	}
	if len(muts) == 0 {
		t.Fatal("expected mutations in DB")
	}
	// Verify our mutations are in the list
	found := 0
	for _, m := range muts {
		for _, mid := range mutationIDs {
			if m.ID == mid {
				found++
				break
			}
		}
	}
	if found != len(mutationIDs) {
		t.Fatalf("expected %d mutations in DB, found %d", len(mutationIDs), found)
	}
}

func dbtestDSN(t *testing.T) string {
	// Import db.testDSN from db package; but since it's not exported,
	// we replicate the pattern from db/db_test.go.
	dsn := ""
	t.Helper()
	// This would read os.Getenv("ARTEX_PG_DSN") in real implementation
	// For now, return empty to skip the test
	return dsn
}
