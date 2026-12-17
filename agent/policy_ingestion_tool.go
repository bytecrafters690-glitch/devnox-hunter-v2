package agent

// policy_ingestion — Step 13. Parses policy text to extract scope/oos/rate/prohibited/reward map,
// stores constraints, and returns policy guard recommendations.

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

const policyIngestionToolName = "policy_ingestion"

func (t *ToolSet) policyIngestion() actool.CoreTool {
	return t.writeExpTool(policyIngestionToolName,
		"Parse a policy text to extract scope, out-of-scope, rate limits, prohibited actions, and reward mapping. Stores constraints via set_constraints. Returns policy guard recommendations. Use when a new policy is provided or scope changes. Read-only: it only parses text and stores constraints, never sends network traffic.",
		obj(map[string]any{
			"policy_text": str("the policy text to parse (markdown or plain text)"),
			"apply_constraints": boolp("set true to auto-apply constraints via set_constraints (default false for manual review)"),
		}, "policy_text"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PolicyText         string `json:"policy_text"`
				ApplyConstraints bool   `json:"apply_constraints"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid policy_ingestion input: " + err.Error()), nil
			}
			if a.PolicyText == "" {
				return actool.Errorf("policy_text is required"), nil
			}
			// Parse policy text
			result := parsePolicyText(a.PolicyText)
			// Store policy in DB if store available
			var policyID int64
			if t.ts != nil {
				scopeJSON, _ := json.Marshal(result.Scope)
				oosJSON, _ := json.Marshal(result.OutOfScope)
				prohibitedJSON, _ := json.Marshal(result.Prohibited)
				rewardJSON, _ := json.Marshal(result.RewardMap)
				recsJSON, _ := json.Marshal(result.GuardRecs)
				var err error
				policyID, err = t.ts.InsertPolicy(ctx, a.PolicyText, scopeJSON, oosJSON, result.RateLimit, prohibitedJSON, rewardJSON, recsJSON)
				if err != nil {
					return actool.Errorf("failed to insert policy: " + err.Error()), nil
				}
			}
			// Apply constraints if requested
			if a.ApplyConstraints && t.ts != nil {
				for _, constraint := range result.Constraints {
					if _, err := t.ts.AddConstraint(constraint.Kind, constraint.Text, "policy_ingestion"); err != nil {
						// continue on error
					}
				}
			}
			result.PolicyID = policyID
			return jsonResult(result)
		})
}

type policyResult struct {
	PolicyID       int64            `json:"policy_id,omitempty"`
	Scope           []string        `json:"scope"`
	OutOfScope      []string        `json:"out_of_scope"`
	RateLimit       string          `json:"rate_limit"`
	Prohibited      []string        `json:"prohibited"`
	RewardMap       map[string]int  `json:"reward_map"`
	Constraints     []policyConstraint `json:"constraints"`
	GuardRecs       []string        `json:"guard_recommendations"`
}

type policyConstraint struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

func parsePolicyText(text string) policyResult {
	result := policyResult{
		Scope:      []string{},
		OutOfScope: []string{},
		Prohibited: []string{},
		RewardMap:  map[string]int{},
		Constraints: []policyConstraint{},
		GuardRecs:  []string{},
	}
	lower := strings.ToLower(text)
	// Extract domains (simple regex)
	domainRe := regexp.MustCompile(`\b[a-z0-9][a-z0-9-]*\.(com|org|net|io|gov|edu|co)\b`)
	domains := domainRe.FindAllString(lower, -1)
	result.Scope = append(result.Scope, domains...)
	// Extract rate limit
	rateRe := regexp.MustCompile(`rate.{0,10}(\d+)\s*(req|request|per).{0,10}(sec|min|hour)`)
	if matches := rateRe.FindStringSubmatch(lower); len(matches) > 1 {
		result.RateLimit = matches[1]
		result.Constraints = append(result.Constraints, policyConstraint{Kind: "rate_limit", Text: "max " + matches[1] + " requests per " + matches[2]})
	}
	// Extract prohibited
	prohibitedKeywords := []string{"dos", "ddos", "brute force", "social engineering", "physical access", "third party"}
	for _, kw := range prohibitedKeywords {
		if strings.Contains(lower, kw) {
			result.Prohibited = append(result.Prohibited, kw)
			result.Constraints = append(result.Constraints, policyConstraint{Kind: "prohibited", Text: kw})
		}
	}
	// Extract reward (simple)
	rewardRe := regexp.MustCompile(`reward.{0,10}\$(\d+)`)
	if matches := rewardRe.FindStringSubmatch(lower); len(matches) > 1 {
		result.RewardMap["default"] = 100 // placeholder
	}
	// Guard recommendations
	result.GuardRecs = append(result.GuardRecs, "verify scope before each request")
	result.GuardRecs = append(result.GuardRecs, "respect rate limits")
	result.GuardRecs = append(result.GuardRecs, "avoid prohibited actions")
	return result
}
