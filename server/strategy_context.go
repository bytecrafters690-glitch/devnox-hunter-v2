package server

import (
	"context"
	"encoding/json"
	"sort"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/detection"
	"github.com/Autumn-27/artex/strategy"
)

// Milestone D: strategy context integration.
//
// loadStrategyContext renders the stored Milestone D evidence in the vocabulary
// the pure strategy package refines and explains with. It writes nothing and
// executes nothing. Refinement only reorders operations the Milestone A planner
// already selected; it never adds one, removes one or changes a budget.

func (s *Server) loadStrategyContext(ctx context.Context, taskID int64, in *strategy.Input) strategy.Context {
	var out strategy.Context
	if s.m == nil || s.m.pg == nil || taskID <= 0 {
		return out
	}
	pg := s.m.pg

	if snap, err := pg.LatestIntelSnapshot(ctx, taskID); err == nil && snap != nil {
		if u, uerr := decodeUnderstanding(snap.Understanding); uerr == nil {
			out.Understanding = u
		}
	}
	if out.Understanding == nil && in != nil {
		live := strategy.BuildUnderstanding(*in)
		out.Understanding = &live
	}

	if rows, err := pg.ListAttackPaths(ctx, taskID, 200); err == nil {
		for _, p := range rows {
			pc := strategy.PathContext{
				Signature: p.Signature, State: p.State, Risk: p.Risk,
				Findings: p.Findings, Target: p.Target,
			}
			if len(p.MissingEvidence) > 0 {
				var missing []string
				if json.Unmarshal(p.MissingEvidence, &missing) == nil {
					pc.Missing = missing
				}
			}
			out.Paths = append(out.Paths, pc)
		}
	}

	if runs, err := pg.LatestVerificationRunsByTask(ctx, taskID, 500); err == nil {
		for _, r := range runs {
			if r.Outcome == "" {
				continue
			}
			out.Verifications = append(out.Verifications, strategy.VerificationContext{
				FindingID: r.FindingID, Outcome: r.Outcome, Adapter: r.Adapter,
			})
		}
		sort.Slice(out.Verifications, func(i, j int) bool {
			return out.Verifications[i].FindingID < out.Verifications[j].FindingID
		})
	}

	if recs, err := pg.ListRemediationRecords(ctx, taskID, 1000); err == nil {
		for _, r := range recs {
			out.Remediations = append(out.Remediations, strategy.RemediationContext{
				FindingID: r.FindingID, State: r.State,
			})
		}
		sort.Slice(out.Remediations, func(i, j int) bool {
			return out.Remediations[i].FindingID < out.Remediations[j].FindingID
		})
	}

	if runs, err := pg.ListDetectionRuns(ctx, taskID, 1000); err == nil && len(runs) > 0 {
		results := make([]detection.Result, 0, len(runs))
		for _, r := range runs {
			results = append(results, detectionResultFromRun(r))
		}
		c := detection.BuildCoverage(results)
		out.Detection = strategy.DetectionContext{
			Runs: c.Runs, Detected: c.Detected + c.PartiallyDetected,
			NotDetected: c.NotDetected, TelemetryMissing: c.TelemetryMissing,
			Unavailable: c.IntegrationUnavailable, RepeatedFailures: c.RepeatedFailures,
		}
	}
	return out
}

// refinePlanWithContext applies the Milestone D ordering to an already-built
// plan. The selection set and every budget stay untouched.
func refinePlanWithContext(plan advtool.ChainPlan, dctx strategy.Context) (advtool.ChainPlan, []string) {
	if dctx.Empty() || len(plan.Selected) < 2 {
		return plan, nil
	}
	refined, notes := strategy.Refine(strategy.Strategy{Plan: plan}, dctx)
	return refined.Plan, notes
}
