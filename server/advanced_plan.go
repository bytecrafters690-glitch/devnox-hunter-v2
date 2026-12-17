package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
)

// Autonomous tool-chain planning. The engine itself is pure (advtool.BuildPlan);
// this file supplies it with the task's observed profile (derived from the asset
// graph, optionally refined by the agent) and its persisted run history. Planning
// never executes a tool: every dispatch still goes through admitAdvancedRun, the
// target gate and the operator-only checks.

const advancedProfileAssetLimit = 1000

// targetProfile derives the profile from the task's assets and merges any
// agent-supplied signals on top. A supplied value only adds information; it can
// never remove a target the graph already holds.
func (s *Server) targetProfile(ctx context.Context, t *Task, supplied json.RawMessage) (advtool.TargetProfile, error) {
	var given advtool.TargetProfile
	if len(supplied) > 0 {
		if err := json.Unmarshal(supplied, &given); err != nil {
			return advtool.TargetProfile{}, errors.New("invalid profile: " + err.Error())
		}
	}
	if t == nil {
		return given, nil
	}
	derived, err := s.derivedTargetProfile(ctx, taskIDInt(t))
	if err != nil {
		return advtool.TargetProfile{}, err
	}
	return mergeProfiles(derived, given), nil
}

func (s *Server) derivedTargetProfile(ctx context.Context, taskID int64) (advtool.TargetProfile, error) {
	if s.m == nil || s.m.pg == nil {
		return advtool.TargetProfile{}, nil
	}
	assets, err := s.m.pg.Assets().QueryByTask(taskID, "", advancedProfileAssetLimit, 0)
	if err != nil {
		return advtool.TargetProfile{}, err
	}
	var kinds, techs, services, endpoints []string
	for _, a := range assets {
		techs = append(techs, a.Technologies...)
		if len(a.Auth) > 0 {
			kinds = append(kinds, "auth")
		}
		switch a.Type {
		case "service", "endpoint":
			kinds = append(kinds, "web_app")
			if a.URL != "" && len(endpoints) < 100 {
				endpoints = append(endpoints, a.URL)
			}
			if a.ServiceType != "" {
				services = append(services, a.ServiceType)
			}
			if hasAPITechnology(a.Technologies) || strings.Contains(strings.ToLower(a.URL), "/api") {
				kinds = append(kinds, "api")
			}
		case "ip":
			kinds = append(kinds, "network_service")
			for _, port := range a.OpenPorts {
				if svc, _ := port["service"].(string); svc != "" {
					services = append(services, svc)
					continue
				}
				if n, ok := numeric(port["port"]); ok {
					if svc := wellKnownService(n); svc != "" {
						services = append(services, svc)
					}
				}
			}
		case "subdomain", "root_domain":
			kinds = append(kinds, "host")
		case "app":
			kinds = append(kinds, "mobile_app")
		}
	}
	// A recorded CVE or code-execution finding is the evidence that lets the
	// planner select exploit execution without a manual hint.
	if findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, 1, 200); err == nil {
		for _, f := range findings {
			if cveFindingRe.MatchString(f.Name) {
				kinds = append(kinds, "vulnerability", "cve")
			}
			switch strings.ToLower(strings.TrimSpace(f.VulnClass)) {
			case "rce", "command_execution", "command_injection", "deserialization":
				kinds = append(kinds, "vulnerability", "rce")
			}
		}
	}
	for _, t := range techs {
		lv := strings.ToLower(t)
		for _, w := range []string{"router", "mikrotik", "ubiquiti", "netgear", "dlink", "tp-link",
			"tplink", "iot", "firmware", "embedded", "camera", "nvr", "dvr"} {
			if strings.Contains(lv, w) {
				kinds = append(kinds, "embedded")
			}
		}
	}
	return advtool.TargetProfile{
		Kinds:        cleanList(kinds),
		Technologies: cleanList(techs),
		Services:     cleanList(services),
		Endpoints:    cleanList(endpoints),
	}, nil
}

func hasAPITechnology(techs []string) bool {
	for _, t := range techs {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "api", "rest", "graphql", "grpc", "soap", "openapi", "swagger":
			return true
		}
	}
	return false
}

func numeric(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	case string:
		i, err := strconv.Atoi(n)
		return i, err == nil
	}
	return 0, false
}

func wellKnownService(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 21:
		return "ftp"
	case 23:
		return "telnet"
	case 25, 587:
		return "smtp"
	case 80:
		return "http"
	case 443:
		return "https"
	case 445:
		return "smb"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgres"
	case 389:
		return "ldap"
	case 636:
		return "ldaps"
	}
	return ""
}

func mergeProfiles(base, extra advtool.TargetProfile) advtool.TargetProfile {
	out := advtool.TargetProfile{
		Target:       strings.TrimSpace(base.Target),
		Kinds:        append(append([]string{}, base.Kinds...), extra.Kinds...),
		Technologies: append(append([]string{}, base.Technologies...), extra.Technologies...),
		Services:     append(append([]string{}, base.Services...), extra.Services...),
		Endpoints:    append(append([]string{}, base.Endpoints...), extra.Endpoints...),
	}
	if strings.TrimSpace(extra.Target) != "" {
		out.Target = strings.TrimSpace(extra.Target)
	}
	out.Kinds = cleanList(out.Kinds)
	out.Technologies = cleanList(out.Technologies)
	out.Services = cleanList(out.Services)
	out.Endpoints = cleanList(out.Endpoints)
	return out
}

func cleanList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// advancedRunHistory reduces the persisted runs to the fields that affect the
// next decision, in chronological order so the last target wins.
func (s *Server) advancedRunHistory(ctx context.Context, taskID int64) ([]advtool.RunRecord, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	runs, err := s.m.pg.ListToolRuns(ctx, taskID, "", 200)
	if err != nil {
		return nil, err
	}
	out := make([]advtool.RunRecord, 0, len(runs))
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		out = append(out, advtool.RunRecord{
			ID: r.ID, ToolID: r.ToolID, Operation: r.Operation,
			Target: r.Target, Status: r.Status,
		})
	}
	return out, nil
}

// AdvancedPlan is the agent-facing planner capability behind advanced_tool's
// action=plan. A nil profile derives the signals from the asset graph.
func (s *Server) AdvancedPlan(ctx context.Context, taskID int64, profile json.RawMessage) (any, error) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return nil, errors.New("task not found")
	}
	p, err := s.targetProfile(ctx, t, profile)
	if err != nil {
		return nil, err
	}
	history, err := s.advancedRunHistory(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return advtool.BuildPlan(p, history, s.planOptions(0, 0)), nil
}

// AdvancedHistory is the agent-facing read of the task's execution history.
func (s *Server) AdvancedHistory(ctx context.Context, taskID int64, limit int) (any, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	runs, err := s.m.pg.ListToolRuns(ctx, taskID, "", limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"runs": runs, "count": len(runs)}, nil
}

// getTaskAdvancedPlan is the dashboard's read-only view of the same plan the
// agent receives. It is a task-scoped GET and never triggers execution.
func (s *Server) getTaskAdvancedPlan(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	plan, err := s.AdvancedPlan(r.Context(), taskIDInt(t), nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"plan": plan})
}

// seedAdvancedToolPlanActions brings already-seeded databases the plan/history
// actions (SeedTool is first-insert only). It appends the documentation to the
// stored description and adds the enum/profile to the stored schema without
// touching a user's bindings, enabled flag or the rest of the schema.
func (s *Server) seedAdvancedToolPlanActions() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	enum, _ := json.Marshal([]string{"list", "health", "run", "plan", "history"})
	profile, _ := json.Marshal(map[string]any{
		"type":        "object",
		"description": "observed target profile for plan: target, kinds (web_app, api, network_service, binary, dependency, embedded/iot/router, vulnerability/cve/rce, shell/session), technologies, services, endpoints",
	})
	const note = "\nAdaptive chaining: action=plan ranks the installed tools for the observed target profile (score, reasons, skipped tools and why, chain depth/budget, stop reason) from this task's run history; action=history lists the task's runs. Planning never executes anything — dispatch selected operations with action=run, then plan again with the new results."
	_, err := s.m.pg.Exec(`UPDATE tools SET
  schema = jsonb_set(jsonb_set(schema,'{properties,action,enum}',$1::jsonb,true),'{properties,profile}',$2::jsonb,true),
  description = CASE WHEN position('action=plan' in description) > 0 THEN description ELSE description || $3 END,
  updated_at = now()
WHERE key='advanced_tool' AND system
  AND NOT (COALESCE(schema->'properties'->'action'->'enum','[]'::jsonb) ? 'plan')`,
		string(enum), string(profile), note)
	if err != nil {
		log.Printf("[advanced-tools] upgrade advanced_tool plan actions: %v", err)
	}
}
