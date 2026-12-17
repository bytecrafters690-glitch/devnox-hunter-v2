package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/attackgraph"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/strategy"
)

// Milestone D: continuous target intelligence and evidence-backed attack paths.
//
// These handlers are adapters only. The strategy package derives the
// understanding, the attackgraph package derives and assesses the routes, and
// this file loads rows, persists derivation results and renders them. Reads do
// not write; the explicit refresh endpoints do. No handler executes a tool.

// intelligenceInput builds the strategy input for one task without writing.
func (s *Server) intelligenceInput(ctx context.Context, t *Task, now time.Time) (strategy.Input, error) {
	return s.strategyInput(ctx, t, now, nil)
}

func decodeUnderstanding(raw json.RawMessage) (*strategy.Understanding, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var u strategy.Understanding
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// getTaskIntelligence returns the live understanding with the stored snapshot it
// is compared against. It never writes, so polling is free of side effects.
func (s *Server) getTaskIntelligence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	in, err := s.intelligenceInput(ctx, t, now)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	live := strategy.BuildUnderstanding(in)
	payload := map[string]any{
		"task_id":       taskIDInt(t),
		"understanding": live,
		"stored":        nil,
		"changes":       []strategy.IntelChange{},
	}
	latest, err := pg.LatestIntelSnapshot(ctx, taskIDInt(t))
	if err != nil {
		writeErr(w, 500, "read intelligence snapshot: "+err.Error())
		return
	}
	if latest != nil {
		payload["stored"] = map[string]any{
			"id": latest.ID, "digest": latest.Digest, "created_at": latest.CreatedAt,
			"same_as_live": latest.Digest == live.Digest,
		}
		if prev, err := decodeUnderstanding(latest.Understanding); err == nil && prev != nil {
			changes := strategy.CompareUnderstanding(*prev, live)
			payload["changes"] = changes
			payload["relevant_changes"] = strategy.RelevantChanges(changes)
		}
	}
	writeJSON(w, 200, payload)
}

// refreshTaskIntelligence appends a snapshot only when the digest is new and
// reports the evolution since the previous snapshot. A re-observation that does
// not change the evidence class produces no new snapshot.
func (s *Server) refreshTaskIntelligence(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	in, err := s.intelligenceInput(ctx, t, now)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	live := strategy.BuildUnderstanding(in)
	var prev *strategy.Understanding
	if latest, err := pg.LatestIntelSnapshot(ctx, taskIDInt(t)); err == nil && latest != nil {
		if u, derr := decodeUnderstanding(latest.Understanding); derr == nil {
			prev = u
		}
	} else if err != nil {
		writeErr(w, 500, "read intelligence snapshot: "+err.Error())
		return
	}
	saved, created, err := pg.SaveIntelSnapshot(ctx, taskIDInt(t), live.Digest, live, live.Counts)
	if err != nil {
		writeErr(w, 500, "save intelligence snapshot: "+err.Error())
		return
	}
	changes := []strategy.IntelChange{}
	if prev != nil {
		changes = strategy.CompareUnderstanding(*prev, live)
	}
	relevant := strategy.RelevantChanges(changes)
	writeJSON(w, 200, map[string]any{
		"task_id":            taskIDInt(t),
		"understanding":      live,
		"created":            created,
		"snapshot_id":        saved.ID,
		"digest":             saved.Digest,
		"changes":            changes,
		"relevant_changes":   relevant,
		"strategy_warranted": len(relevant) > 0,
		"note": "an irrelevant observation does not create a new strategy version; " +
			"only a change that can alter a decision is reported as strategy-relevant",
	})
}

// attackPathDerivation is the pure result plus the evidence map it used.
type attackPathDerivation struct {
	Graph       *attackgraph.Result
	Assessments []attackgraph.Assessment
	Summary     attackgraph.AssessmentSummary
}

func deriveAttackPaths(facts *attackgraph.Input) attackPathDerivation {
	evidence := attackgraph.EvidenceFor(facts.Findings)
	res := attackgraph.Build(*facts, attackgraph.DefaultLimits())
	assessments := attackgraph.Assess(res, evidence)
	return attackPathDerivation{Graph: res, Assessments: assessments, Summary: attackgraph.Summarize(assessments)}
}

// getTaskAttackPaths returns the derivation for the current facts joined with the
// stored first-seen identity. It never writes.
func (s *Server) getTaskAttackPaths(w http.ResponseWriter, r *http.Request) {
	facts, taskID, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	pg := s.m.PG()
	derived := deriveAttackPaths(facts)
	stored := map[string]map[string]any{}
	if pg != nil {
		rows, err := pg.ListAttackPaths(r.Context(), taskID, 500)
		if err != nil {
			writeErr(w, 500, "read stored attack paths: "+err.Error())
			return
		}
		for _, p := range rows {
			stored[p.Signature] = map[string]any{
				"id": p.ID, "state": p.State, "first_seen": p.FirstSeen,
				"last_seen": p.LastSeen, "risk": p.Risk,
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"task_id":     taskID,
		"graph":       derived.Graph,
		"assessments": derived.Assessments,
		"summary":     derived.Summary,
		"stored":      stored,
		"note":        "a path is validated only when every weakness edge on it is verified; reachability alone is never a compromise",
	})
}

// attackPathRefresh is the result of one derivation+persist pass.
type attackPathRefresh struct {
	Derived  *attackPathDerivation
	Paths    []*db.AttackPath
	Rejected []db.AttackPathRejection
	Graph    db.GraphSnapshotResult
	Events   int
}

// refreshAttackPathsForTask derives the assessed paths from the latest recorded
// evidence and persists them. Re-derivation is what recalculates risk after a
// verification or an independently verified remediation changes a finding's
// evidence state; the function never upgrades a path by itself.
//
// A stored route that a fresh, untruncated derivation no longer contains is
// retained but moved to rejected with a history event: a verified fix removes
// the weakness edge that made it a candidate, and a stored row must not keep
// advertising its old risk. A truncated derivation is not authoritative about
// absence, so it reconciles nothing.
//
// The HTTP refresh endpoint and the retest worker share this function so a
// completed independent retest is reflected in the stored risk immediately.
func (s *Server) refreshAttackPathsForTask(ctx context.Context, taskID int64) (*attackPathRefresh, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("database not available")
	}
	facts, err := pg.AttackGraphInput(taskID)
	if err != nil {
		return nil, fmt.Errorf("read attack-graph facts: %w", err)
	}
	derived := deriveAttackPaths(facts)
	// The typed snapshot shares the derivation used for ranking, so the stored
	// graph can never disagree with the assessed paths. Ingested rows are never
	// overwritten by this write.
	snapshot, err := pg.ReplaceGraphSnapshot(ctx, taskID, derived.Graph.Entities, derived.Graph.Relationships)
	if err != nil {
		return nil, fmt.Errorf("persist graph snapshot: %w", err)
	}
	out := &attackPathRefresh{Derived: &derived, Graph: snapshot}
	out.Paths = make([]*db.AttackPath, 0, len(derived.Assessments))
	keep := make([]string, 0, len(derived.Assessments))
	for _, a := range derived.Assessments {
		keep = append(keep, a.Signature)
		steps, _ := json.Marshal(a.Steps)
		evidence, _ := json.Marshal(a.Evidence)
		prereq, _ := json.Marshal(a.Prerequisites)
		missing, _ := json.Marshal(a.MissingEvidence)
		breakdown, _ := json.Marshal(a.Breakdown)
		row, prev, created, err := pg.UpsertAttackPath(ctx, db.AttackPath{
			TaskID: taskID, Signature: a.Signature, State: string(a.State),
			Confidence: a.Confidence, Risk: a.Risk, ScoreBreakdown: breakdown,
			Entry: a.Entry, Target: a.Target, Hops: len(a.Steps), Findings: a.Findings,
			Steps: steps, Evidence: evidence, Prerequisites: prereq, MissingEvidence: missing,
		})
		if err != nil {
			log.Printf("[attack-paths] task %d upsert %s: %v", taskID, a.Signature, err)
			return nil, fmt.Errorf("persist attack path: %w", err)
		}
		out.Paths = append(out.Paths, row)
		kind := ""
		switch {
		case created:
			kind = "observed"
		case prev != row.State:
			kind = "state_change"
		}
		if kind != "" {
			pathID := row.ID
			if err := pg.RecordAttackPathEvent(ctx, db.AttackPathEvent{
				TaskID: taskID, PathID: &pathID, Signature: a.Signature, Kind: kind,
				PreviousState: prev, State: row.State, Reason: a.Why,
			}); err != nil {
				log.Printf("[attack-paths] task %d event %s: %v", taskID, a.Signature, err)
			} else {
				out.Events++
			}
		}
	}
	if !derived.Graph.Truncated {
		rejected, rerr := pg.RejectAbsentAttackPaths(ctx, taskID, keep)
		if rerr != nil {
			log.Printf("[attack-paths] task %d reconcile: %v", taskID, rerr)
			return nil, fmt.Errorf("reconcile absent attack paths: %w", rerr)
		}
		out.Rejected = rejected
		for _, r := range rejected {
			pathID := r.PathID
			if err := pg.RecordAttackPathEvent(ctx, db.AttackPathEvent{
				TaskID: taskID, PathID: &pathID, Signature: r.Signature, Kind: "state_change",
				PreviousState: r.PreviousState, State: "rejected",
				Reason: "route is absent from the fresh derivation: recorded evidence that made it a candidate was retracted (for example an independently verified fix); the stored row is retained as history",
			}); err != nil {
				log.Printf("[attack-paths] task %d rejection event %s: %v", taskID, r.Signature, err)
			} else {
				out.Events++
			}
		}
	}
	return out, nil
}

// refreshTaskAttackPaths persists the assessed state of every route and appends
// a history event whenever a state changes. This is the only write path for
// attack paths.
func (s *Server) refreshTaskAttackPaths(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.taskGraphInput(w, r)
	if !ok {
		return
	}
	out, err := s.refreshAttackPathsForTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id":      taskID,
		"paths":        out.Paths,
		"rejected":     out.Rejected,
		"summary":      out.Derived.Summary,
		"events":       out.Events,
		"assessments":  out.Derived.Assessments,
		"graph":        out.Graph,
		"graph_digest": out.Derived.Graph.GraphDigest,
		"note":         "path states are derived from recorded evidence; insertion never upgrades a path",
	})
}

// getTaskAttackPathEvents lists the append-only path history.
func (s *Server) getTaskAttackPathEvents(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := pg.ListAttackPathEvents(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "read attack path events: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "events": events})
}
