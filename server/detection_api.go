package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/detection"
)

// Milestone D: continuous detection validation.
//
// The detection package classifies recorded activity against telemetry supplied
// by a connector. This adapter manages connector configuration, accepts an
// operator's telemetry import, persists the deterministic result and renders the
// coverage aggregate. It never executes an activity and never treats a missing
// connector or a missing data source as a failed detection.

const detectionEventLimit = 5000

// detectionConnectorView renders a stored connector in the package vocabulary.
func detectionConnectorView(c *db.DetectionConnector) detection.Connector {
	if c == nil {
		return detection.Connector{}
	}
	caps := c.Capabilities
	if len(caps) == 0 {
		caps = detection.CapabilitiesFor(detection.ConnectorKind(c.Kind))
	}
	reason := ""
	if !c.Enabled {
		reason = "the connector is disabled"
	}
	return detection.Connector{ID: c.ID, Name: c.Name, Kind: c.Kind,
		Enabled: c.Enabled, Capabilities: caps, Reason: reason}
}

func detectionResultFromRun(r *db.DetectionRun) detection.Result {
	out := detection.Result{
		Scenario: r.ScenarioID, ScenarioVersion: r.ScenarioVersion, Technique: r.Technique,
		Connector: r.ConnectorName, Status: detection.Status(r.Status), LatencyMS: r.LatencyMS,
		Confidence: r.Confidence, Reason: r.Reason, QueryPages: r.QueryPages,
		QueryRequests: r.QueryRequests, Truncated: r.Truncated,
	}
	if sc, ok := detection.ScenarioByID(r.ScenarioID); ok {
		out.ScenarioName = sc.Name
	}
	if tech, ok := detection.TechniqueByID(r.Technique); ok {
		out.Tactic = tech.Tactic
	}
	_ = json.Unmarshal(r.Expected, &out.Expected)
	_ = json.Unmarshal(r.Observed, &out.Observed)
	_ = json.Unmarshal(r.Missing, &out.Missing)
	_ = json.Unmarshal(r.IndicatorHits, &out.IndicatorHits)
	_ = json.Unmarshal(r.Evidence, &out.Evidence)
	return out
}

// listDetectionConnectors serves the connector inventory plus the static
// scenario/technique catalogue the dashboard renders.
func (s *Server) listDetectionConnectors(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	rows, err := pg.ListDetectionConnectors(r.Context())
	if err != nil {
		writeErr(w, 500, "read detection connectors: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"connectors": rows,
		"kinds":      detectionConnectorKinds(),
		"scenarios":  detection.Scenarios(),
		"techniques": detection.Techniques(),
		"adapters":   detection.Adapters(),
		"note":       "a disabled connector or a missing capability produces an explicit unavailable/missing result, never a failed detection",
		"live_note":  "the read-only adapters are implemented and fixture-tested, but live integration against a real tenant is unverified",
	})
}

func detectionConnectorKinds() []map[string]any {
	out := []map[string]any{}
	for _, k := range []detection.ConnectorKind{detection.ConnSIEM, detection.ConnEDR, detection.ConnXDR,
		detection.ConnIDSIPS, detection.ConnWAF, detection.ConnFirewall, detection.ConnEndpointLog,
		detection.ConnAppAudit, detection.ConnAuthLog, detection.ConnFileImport} {
		out = append(out, map[string]any{"kind": string(k), "capabilities": detection.CapabilitiesFor(k)})
	}
	return out
}

// upsertDetectionConnector stores one connector configuration. Config must
// contain non-secret settings only; credentials belong in the secret store.
func (s *Server) upsertDetectionConnector(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeErr(w, 400, "connector name is required")
		return
	}
	var req struct {
		Kind         string          `json:"kind"`
		Enabled      bool            `json:"enabled"`
		Capabilities []string        `json:"capabilities"`
		Config       json.RawMessage `json:"config"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	if !detection.ValidKind(req.Kind) {
		writeErr(w, 422, fmt.Sprintf("unknown connector kind %q", req.Kind))
		return
	}
	if len(req.Capabilities) == 0 {
		req.Capabilities = detection.CapabilitiesFor(detection.ConnectorKind(req.Kind))
	}
	filtered := make([]string, 0, len(req.Capabilities))
	allowed := map[string]bool{}
	for _, c := range detection.CapabilitiesFor(detection.ConnectorKind(req.Kind)) {
		allowed[c] = true
	}
	for _, c := range req.Capabilities {
		c = strings.TrimSpace(c)
		if c == "" || !allowed[c] {
			continue
		}
		filtered = append(filtered, c)
	}
	if len(filtered) == 0 {
		writeErr(w, 422, "the connector advertises no capability its kind can supply")
		return
	}
	var cfg any
	if len(req.Config) > 0 {
		if !json.Valid(req.Config) {
			writeErr(w, 400, "config is not valid JSON")
			return
		}
		cfg = json.RawMessage(req.Config)
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	saved, err := pg.UpsertDetectionConnector(r.Context(), name, req.Kind, req.Enabled, filtered, cfg)
	if err != nil {
		writeErr(w, 500, "save detection connector: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"connector": saved,
		"note": "configuration is non-secret metadata only; store credentials in the secret store"})
}

// getTaskDetections returns the task's runs and the coverage aggregate.
func (s *Server) getTaskDetections(w http.ResponseWriter, r *http.Request) {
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
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	runs, err := pg.ListDetectionRuns(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "read detection runs: "+err.Error())
		return
	}
	results := make([]detection.Result, 0, len(runs))
	for _, row := range runs {
		results = append(results, detectionResultFromRun(row))
	}
	writeJSON(w, 200, map[string]any{
		"task_id":  taskIDInt(t),
		"runs":     runs,
		"coverage": detection.BuildCoverage(results),
	})
}

// getTaskDetectionCoverage returns only the aggregate.
func (s *Server) getTaskDetectionCoverage(w http.ResponseWriter, r *http.Request) {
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
	runs, err := pg.ListDetectionRuns(r.Context(), taskIDInt(t), 1000)
	if err != nil {
		writeErr(w, 500, "read detection runs: "+err.Error())
		return
	}
	results := make([]detection.Result, 0, len(runs))
	for _, row := range runs {
		results = append(results, detectionResultFromRun(row))
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "coverage": detection.BuildCoverage(results)})
}

// evaluateTaskDetection correlates an imported telemetry set with a scenario's
// recorded activity and stores the deterministic result. The caller supplies
// telemetry; this handler never queries a SIEM or runs an attack.
func (s *Server) evaluateTaskDetection(w http.ResponseWriter, r *http.Request) {
	if !s.rt().DetectionValidation {
		writeErr(w, 403, "detection validation is disabled by configuration (DEVNOX_DETECTION_VALIDATION=false)")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		ScenarioID    string                     `json:"scenario_id"`
		ConnectorID   int64                      `json:"connector_id"`
		ConnectorName string                     `json:"connector_name"`
		Activity      detection.Activity         `json:"activity"`
		Events        []detection.TelemetryEvent `json:"events"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	sc, ok := detection.ScenarioByID(req.ScenarioID)
	if !ok {
		writeErr(w, 404, "unknown detection scenario")
		return
	}
	if len(req.Events) > detectionEventLimit {
		writeErr(w, 422, fmt.Sprintf("at most %d telemetry events may be evaluated at once", detectionEventLimit))
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	ctx := r.Context()
	activity := req.Activity
	if activity.RunID > 0 {
		run, err := pg.GetTaskToolRun(ctx, taskIDInt(t), activity.RunID)
		if errors.Is(err, db.ErrToolRunNotFound) {
			writeErr(w, 404, "the linked activity run does not belong to this task")
			return
		}
		if err != nil {
			writeErr(w, 500, "read activity run: "+err.Error())
			return
		}
		if activity.Ref == "" {
			activity.Ref = run.ToolID + "/" + run.Operation
		}
		if run.Status != db.ToolRunCompleted {
			activity.Executed = false
		}
	}

	var connector *db.DetectionConnector
	var err error
	switch {
	case req.ConnectorID > 0:
		rows, lerr := pg.ListDetectionConnectors(ctx)
		if lerr != nil {
			writeErr(w, 500, "read detection connectors: "+lerr.Error())
			return
		}
		for _, c := range rows {
			if c.ID == req.ConnectorID {
				connector = c
				break
			}
		}
	case strings.TrimSpace(req.ConnectorName) != "":
		connector, err = pg.GetDetectionConnector(ctx, strings.TrimSpace(req.ConnectorName))
		if err != nil {
			writeErr(w, 500, "read detection connector: "+err.Error())
			return
		}
	}
	var connectorID *int64
	view := detection.Connector{}
	if connector != nil {
		connectorID = &connector.ID
		view = detectionConnectorView(connector)
	} else if req.ConnectorID > 0 || strings.TrimSpace(req.ConnectorName) != "" {
		writeErr(w, 404, "detection connector not found")
		return
	} else {
		view = detection.Connector{Reason: "no connector was named for this run"}
	}

	result := detection.Evaluate(sc, view, activity, req.Events)
	expected, _ := json.Marshal(result.Expected)
	observed, _ := json.Marshal(result.Observed)
	missing, _ := json.Marshal(result.Missing)
	indicators, _ := json.Marshal(result.IndicatorHits)
	evidence, _ := json.Marshal(result.Evidence)
	var activityRunID *int64
	if activity.RunID > 0 {
		activityRunID = &activity.RunID
	}
	stored, err := pg.RecordDetectionRun(ctx, db.DetectionRun{
		TaskID: taskIDInt(t), ScenarioID: result.Scenario, ScenarioVersion: result.ScenarioVersion,
		Technique:   result.Technique,
		ConnectorID: connectorID, ConnectorName: result.Connector, Status: string(result.Status),
		ActivityRunID: activityRunID, ActivityRef: activity.Ref,
		Expected: expected, Observed: observed, Missing: missing, IndicatorHits: indicators,
		Evidence:  evidence,
		LatencyMS: result.LatencyMS, Confidence: result.Confidence, Reason: result.Reason,
		CreatedBy: s.approver(r),
	})
	if err != nil {
		writeErr(w, 500, "store detection run: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"run": stored, "result": result,
		"imported_events": len(req.Events),
		"note":            "the verdict comes only from the supplied telemetry; an unavailable integration or a missing data source is reported as such"})
}
