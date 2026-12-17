package agent

// coverage_scheduler — Step 14. Per-endpoint × vuln-class coverage state,
// deterministic priority scheduling, dead-end pruning.

import (
	"context"
	"encoding/json"
	"strconv"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/covsched"
)

const coverageSchedulerToolName = "coverage_scheduler"

func (t *ToolSet) coverageScheduler() actool.CoreTool {
	return t.writeExpTool(coverageSchedulerToolName,
		"Vuln-class coverage scheduler. action=seed populates pending coverage cells for every endpoint asset × default class list (idempotent upsert). action=plan returns the deterministic work queue: pending cells sorted by class priority (sqli/xss/ssrf/rce first), terminal states (hit/exhausted/skipped) pruned. action=record marks a cell tested/hit/miss/exhausted after a probe. action=status returns per-state counts and unattempted-class gaps. Read-only except record/seed which only touch vuln_coverage rows; never sends network traffic.",
		obj(map[string]any{
			"action":       str("seed | plan | record | status (required)"),
			"asset_id":     intp("asset id of the endpoint (record action)"),
			"endpoint":     str("endpoint path or URL (record action)"),
			"vuln_class":   str("vuln class (record action)"),
			"state":        str("record action: tested|hit|miss|exhausted|skipped"),
			"last_result":  str("record action: short result note"),
			"limit":        intp("plan action: max cells to return (default 100)"),
			"classes":      str("optional comma-separated class list overriding DefaultClassList for seed"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action      string `json:"action"`
				AssetID     int64  `json:"asset_id"`
				Endpoint    string `json:"endpoint"`
				VulnClass   string `json:"vuln_class"`
				State       string `json:"state"`
				LastResult  string `json:"last_result"`
				Limit       int    `json:"limit"`
				Classes     string `json:"classes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid coverage_scheduler input: " + err.Error()), nil
			}
			store := t.ts
			if store == nil {
				return actool.Errorf("exploration store not available"), nil
			}
			switch a.Action {
			case "seed":
				classes := covsched.DefaultClassList
				if a.Classes != "" {
					classes = splitClasses(a.Classes)
				}
				assets, err := store.ListEndpointAssets(ctx, 500)
				if err != nil {
					return actool.Errorf("list endpoints: " + err.Error()), nil
				}
				seeded := 0
				for _, ep := range assets {
					epURL := ep.URL
					if ep.Method != "" {
						epURL = ep.Method + " " + epURL
					}
					for _, cls := range classes {
						if err := store.UpsertVulnCoverage(ctx, ep.ID, epURL, cls, "pending", covsched.Priority(cls)); err != nil {
							continue
						}
						seeded++
					}
				}
				return jsonResult(map[string]any{"status": "seeded", "cells": seeded, "endpoints": len(assets), "classes": len(classes)})
			case "plan":
				rows, err := store.ListVulnCoverage(ctx, "", a.Limit*4) // over-fetch; Plan prunes
				if err != nil {
					return actool.Errorf("list coverage: " + err.Error()), nil
				}
				cells := make([]covsched.EndpointCell, 0, len(rows))
				for _, r := range rows {
					cells = append(cells, covsched.EndpointCell{
						AssetID: r.AssetID, Endpoint: r.Endpoint, VulnClass: r.VulnClass,
						Priority: r.Priority, State: r.State,
					})
				}
				limit := a.Limit
				if limit <= 0 {
					limit = 100
				}
				plan := covsched.Plan(cells, limit)
				return jsonResult(map[string]any{"status": "planned", "queue": plan, "count": len(plan)})
			case "record":
				if a.AssetID == 0 || a.VulnClass == "" {
					return actool.Errorf("asset_id and vuln_class are required"), nil
				}
				state := a.State
				if state == "" {
					state = "tested"
				}
				endpoint := a.Endpoint
				// If endpoint not given, try to look up by asset
				if endpoint == "" {
					endpoint = "asset:" + strconv.FormatInt(a.AssetID, 10)
				}
				if err := store.RecordVulnCoverageResult(ctx, a.AssetID, endpoint, a.VulnClass, state, a.LastResult); err != nil {
					return actool.Errorf("record coverage: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"status": "recorded", "asset_id": a.AssetID, "vuln_class": a.VulnClass, "state": state})
			case "status":
				summary, err := store.CoverageSummary(ctx)
				if err != nil {
					return actool.Errorf("coverage summary: " + err.Error()), nil
				}
				// class-level gaps across all endpoints
				attempted := map[string]bool{}
				rows, err := store.ListVulnCoverage(ctx, "", 5000)
				if err != nil {
					return actool.Errorf("list coverage: " + err.Error()), nil
				}
				for _, r := range rows {
					if r.State == "tested" || r.State == "hit" || r.State == "miss" {
						attempted[r.VulnClass] = true
					}
				}
				return jsonResult(map[string]any{
					"status": "ok",
					"states": summary,
					"class_gaps": covsched.CoverageGap(covsched.DefaultClassList, attempted),
				})
			default:
				return actool.Errorf("unknown action " + a.Action + " (seed|plan|record|status)"), nil
			}
		})
}

func splitClasses(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}
