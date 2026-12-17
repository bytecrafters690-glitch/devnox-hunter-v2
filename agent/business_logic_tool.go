package agent

// business_logic — the Step 10 business-logic state machine tool. It analyzes
// captured http_sequences to extract business flows (cart, checkout, coupon,
// invite, etc.), tracks state transitions, and suggests tamper mutations
// (coupon stacking, negative quantity, price tamper, bypass validation, invite
// abuse). The tool returns mutation suggestions as structured JSON; the agent
// can then execute them via http_sequence (tampered steps) and record results.

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/bizlogic"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const businessLogicToolName = "business_logic"

func (t *ToolSet) businessLogic() actool.CoreTool {
	return t.writeExpTool(businessLogicToolName,
		"Analyze a captured http_sequence to extract business logic and suggest tamper mutations. Supply the http_sequence_id of a previously recorded sequence (from http_sequence tool output or traffic evidence). The tool classifies the flow type (cart, checkout, coupon, invite, order, registration, password_reset) from URL patterns, extracts state variables from request/response bodies, and suggests mutation attacks (coupon_stacking, negative_quantity, price_tamper, quantity_tamper, bypass_validation, invite_abuse, cart_tamper). Each suggestion includes a tampered request template (the http_sequence step with mutated values) and confidence. Use the tampered template to run a http_sequence with the mutation, then call this tool again with record_mutation=true to mark the result (hit/miss/inconclusive/error). This tool does not send network traffic — it only analyzes existing sequences and stores mutation records. Execute mutations via http_sequence.",
		obj(map[string]any{
			"http_sequence_id": idp("the http_sequence.id of a previously recorded sequence"),
			"analyze": boolp("set true to analyze the sequence and extract flow type + variables (default true)"),
			"suggest_mutations": boolp("set true to generate mutation suggestions (default true)"),
			"record_mutation": boolp("set true to record a mutation execution result; requires mutation_id, result"),
			"mutation_id": idp("required when record_mutation=true: the state_mutations.id to update"),
			"result": str("required when record_mutation=true: hit/miss/inconclusive/error"),
		}, "http_sequence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				HTTPSequenceID   int64  `json:"http_sequence_id"`
				Analyze          bool   `json:"analyze"`
				SuggestMutations bool   `json:"suggest_mutations"`
				RecordMutation   bool   `json:"record_mutation"`
				MutationID       int64  `json:"mutation_id"`
				Result           string `json:"result"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid business_logic input: " + err.Error()), nil
			}
			if a.HTTPSequenceID == 0 {
				return actool.Errorf("http_sequence_id is required"), nil
			}
			// Default analyze + suggest when not recording
			if !a.RecordMutation {
				a.Analyze = true
				a.SuggestMutations = true
			}
			store := t.ts
			if store == nil {
				return actool.Errorf("exploration store not available"), nil
			}
			if a.RecordMutation {
				if a.MutationID == 0 || a.Result == "" {
					return actool.Errorf("mutation_id and result are required when record_mutation=true"), nil
				}
				if err := store.UpdateStateMutationResult(ctx, a.MutationID, a.Result); err != nil {
					return actool.Errorf("failed to record mutation result: " + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"recorded": true, "mutation_id": a.MutationID, "result": a.Result,
				})
			}
			// Fetch the http_sequence
			seq, err := store.GetHTTPSequence(ctx, a.HTTPSequenceID)
			if err != nil {
				return actool.Errorf("failed to fetch http_sequence: " + err.Error()), nil
			}
			analyzer := bizlogic.NewAnalyzer()
			flowType, steps := analyzer.ExtractFlowFull(seq.Spec)
			if flowType == "" {
				flowType = bizlogic.FlowType("generic")
			}
			// Extract initial state from variables and first step
			varsJSON, _ := json.Marshal(map[string]any{})
			stateJSON, _ := json.Marshal(map[string]any{})
			flowID, err := store.InsertBusinessFlow(ctx, db.BusinessFlowInput{
				TaskID:        t.taskID,
				HTTPSequenceID: a.HTTPSequenceID,
				FlowType:      string(flowType),
				Description:   "Extracted from http_sequence " + seq.Name,
				Variables:     varsJSON,
				StateSnapshot: stateJSON,
			})
			if err != nil {
				return actool.Errorf("failed to create business flow: " + err.Error()), nil
			}
			// Populate flow_transitions for each step
			prevState := map[string]any{}
			for _, step := range steps {
				fromJSON, _ := json.Marshal(prevState)
				toState := map[string]any{}
				// Merge extracted variables into state
				for k, v := range step.Extracted {
					toState[k] = v
				}
				// Merge params into state
				for k, v := range step.Params {
					toState[k] = v
				}
				toJSON, _ := json.Marshal(toState)
				paramsJSON, _ := json.Marshal(step.Params)
				ttJSON, _ := json.Marshal(step.TransitionType)
				_, err := store.InsertFlowTransition(ctx, flowID, step.Index, fromJSON, toJSON, ttJSON, paramsJSON)
				if err != nil {
					continue // don't fail entire flow on one transition error
				}
				prevState = toState
			}
			out := map[string]any{
				"flow_id":     flowID,
				"flow_type":   flowType,
				"description": "Extracted from http_sequence " + seq.Name,
				"steps":       steps,
			}
			if a.SuggestMutations {
				flow := bizlogic.Flow{
					Type:        flowType,
					Description: out["description"].(string),
					Variables:   map[string]any{},
					Steps:       steps,
					State:       map[string]any{},
				}
				mutations := analyzer.SuggestMutations(flow)
				var mutationIDs []int64
				for _, m := range mutations {
					tmplJSON, _ := json.Marshal(m.RequestTemplate)
					stateJSON, _ := json.Marshal(m.TargetState)
					mid, err := store.InsertStateMutation(ctx, t.taskID, &flowID,
						string(m.Type), stateJSON, tmplJSON, m.Confidence)
					if err != nil {
						continue
					}
					mutationIDs = append(mutationIDs, mid)
				}
				out["mutations"] = mutations
				out["mutation_ids"] = mutationIDs
			}
			return jsonResult(out)
		})
}
