package agent

// chain_engine — Step 12. Scans findings for chainable pairs per chain_rules,
// creates chains, and returns chain candidates for attack_paths linkage.

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

const chainEngineToolName = "chain_engine"

func (t *ToolSet) chainEngine() actool.CoreTool {
	return t.writeExpTool(chainEngineToolName,
		"Scan all findings in this task for chainable vulnerability pairs per chain_rules (e.g., SSRF + metadata leakage → credentials). Create chains between findings A and B where class_a→class_b matches a rule. Returns chain candidates for attack_paths linkage. Run after verify_finding has confirmed candidates. Read-only: it only reads findings and rules, never sends network traffic.",
		obj(map[string]any{
			"auto_execute": boolp("set true to auto-execute chain detection (default false for manual control)"),
		}, "auto_execute"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				AutoExecute bool `json:"auto_execute"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid chain_engine input: " + err.Error()), nil
			}
			store := t.ts
			if store == nil {
				return actool.Errorf("exploration store not available"), nil
			}
			// Fetch all findings for this task
			findings, err := store.ListFindings(ctx, 1000)
			if err != nil {
				return actool.Errorf("failed to list findings: " + err.Error()), nil
			}
			// Fetch chain rules
			rules, err := store.ListChainRules(ctx)
			if err != nil {
				return actool.Errorf("failed to list chain rules: " + err.Error()), nil
			}
			// Match findings to chain rules
			type chainCandidate struct {
				FindingA int64  `json:"finding_a"`
				FindingB int64  `json:"finding_b"`
				RuleID   int64  `json:"rule_id"`
				Impact   string `json:"impact"`
			}
			var candidates []chainCandidate
			for _, f1 := range findings {
				for _, f2 := range findings {
					if f1.ID >= f2.ID {
						continue // avoid duplicates
					}
					for _, rule := range rules {
						if f1.VulnClass == rule.ClassA && f2.VulnClass == rule.ClassB {
							candidates = append(candidates, chainCandidate{
								FindingA: f1.ID,
								FindingB: f2.ID,
								RuleID:   rule.ID,
								Impact:   rule.Impact,
							})
						}
					}
				}
			}
			// If auto_execute, insert chains
			if a.AutoExecute && len(candidates) > 0 {
				var inserted []int64
				for _, c := range candidates {
					chainID, err := store.InsertChain(ctx, c.FindingA, c.FindingB, c.RuleID, c.Impact)
					if err != nil {
						continue
					}
					inserted = append(inserted, chainID)
				}
				return jsonResult(map[string]any{
					"status":     "completed",
					"candidates": candidates,
					"chains":     inserted,
					"count":      len(inserted),
				})
			}
			return jsonResult(map[string]any{
				"status":     "analysis",
				"candidates": candidates,
				"count":      len(candidates),
				"note":       "Use auto_execute=true to create chains",
			})
		})
}
