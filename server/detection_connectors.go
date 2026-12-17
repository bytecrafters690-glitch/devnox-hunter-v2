package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/detection"
)

// Read-only detection connectors: credential storage, health probes and bounded
// query execution. Credentials are written through the sealed column and are
// never returned. A disabled connector or a missing credential is blocked
// before any request; a failed request is failed, never a detection failure.

const detectionQueryWindowLimit = 24 * time.Hour

func detectionSettingsOf(c *db.DetectionConnector) (detection.ConnectorSettings, error) {
	var s detection.ConnectorSettings
	if len(c.Config) > 0 && string(c.Config) != "{}" {
		if err := json.Unmarshal(c.Config, &s); err != nil {
			return s, fmt.Errorf("connector config is not valid connector settings: %w", err)
		}
	}
	return detection.WithDefaults(s), nil
}

func detectionCredsOf(c db.DetectionCredentials) detection.Credentials {
	return detection.Credentials{Token: c.Token, Username: c.Username, Password: c.Password, APIKey: c.APIKey}
}

func (s *Server) detectionQuerier(ctx context.Context, pg *db.DB, c *db.DetectionConnector) (detection.Querier, string) {
	settings, err := detectionSettingsOf(c)
	if err != nil {
		return nil, err.Error()
	}
	creds, err := pg.DetectionConnectorCredentials(ctx, c.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "the connector no longer exists"
	}
	if err != nil {
		return nil, "the stored credentials could not be read"
	}
	if creds.Empty() {
		return nil, "no credentials are stored; set them before the connector can be queried"
	}
	q, err := detection.NewQuerier(detection.ConnectorKind(c.Kind), settings, detectionCredsOf(creds))
	if errors.Is(err, detection.ErrUnsupported) {
		return nil, "no read-only adapter is implemented for the connector's product"
	}
	if err != nil {
		return nil, err.Error()
	}
	return q, ""
}

// setDetectionConnectorCredentials stores or clears credential fields. The
// request body is write-only; the response never echoes a value.
func (s *Server) setDetectionConnectorCredentials(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	c, err := pg.GetDetectionConnector(r.Context(), name)
	if err != nil {
		writeErr(w, 500, "read detection connector: "+err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "detection connector not found")
		return
	}
	var body map[string]string
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	if len(body) == 0 {
		writeErr(w, 422, "supply at least one of token, username, password or api_key (an empty string clears it)")
		return
	}
	has, err := pg.SetDetectionConnectorCredentials(r.Context(), name, body)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "detection connector not found")
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "secrets at rest") {
			writeErr(w, 503, "the secret store is not initialized on this instance")
			return
		}
		writeErr(w, 422, err.Error())
		return
	}
	updated, err := pg.GetDetectionConnector(r.Context(), name)
	if err != nil || updated == nil {
		writeErr(w, 500, "reload detection connector")
		return
	}
	writeJSON(w, 200, map[string]any{
		"connector":       updated,
		"has_credentials": has,
		"fields_updated":  credentialFieldNames(body),
		"note":            "credentials are sealed with AES-256-GCM and are never returned; they are sent only as an Authorization header",
	})
}

func credentialFieldNames(body map[string]string) []string {
	order := []string{"token", "username", "password", "api_key"}
	out := make([]string, 0, len(body))
	for _, k := range order {
		if _, ok := body[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// checkDetectionConnectorHealth probes a connector and records the result.
func (s *Server) checkDetectionConnectorHealth(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	c, err := pg.GetDetectionConnector(r.Context(), name)
	if err != nil {
		writeErr(w, 500, "read detection connector: "+err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "detection connector not found")
		return
	}
	now := time.Now().UTC()
	if !c.Enabled {
		detail := "the connector is disabled; a disabled integration is unavailable, never healthy"
		_ = pg.UpdateDetectionConnectorHealth(r.Context(), name, false, detail)
		writeJSON(w, 200, map[string]any{"health": detection.Health{OK: false, Detail: detail, CheckedAt: now},
			"connector_name": c.Name})
		return
	}
	q, blocked := s.detectionQuerier(r.Context(), pg, c)
	if q == nil {
		health := detection.Health{OK: false, Detail: blocked, CheckedAt: now}
		_ = pg.UpdateDetectionConnectorHealth(r.Context(), name, false, blocked)
		if strings.Contains(blocked, "config") {
			writeErr(w, 422, blocked)
			return
		}
		writeJSON(w, 200, map[string]any{"health": health, "connector_name": c.Name,
			"note": "no request was made; the connector is unavailable, not unhealthy-detected"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	health, herr := q.Health(ctx)
	detail := health.Detail
	if herr != nil && detail == "" {
		detail = herr.Error()
	}
	_ = pg.UpdateDetectionConnectorHealth(r.Context(), name, health.OK, detail)
	writeJSON(w, 200, map[string]any{"health": health, "connector_name": c.Name,
		"note": "a probe only reads product metadata; it never modifies the tenant"})
}

// queryTaskDetection runs one bounded read-only connector query, correlates the
// returned telemetry with the recorded activity and stores both the run and the
// query audit.
func (s *Server) queryTaskDetection(w http.ResponseWriter, r *http.Request) {
	if !s.rt().DetectionValidation {
		writeErr(w, 403, "detection validation is disabled by configuration (DEVNOX_DETECTION_VALIDATION=false)")
		return
	}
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
	var req struct {
		ScenarioID    string             `json:"scenario_id"`
		ConnectorName string             `json:"connector_name"`
		Activity      detection.Activity `json:"activity"`
		WindowStart   *time.Time         `json:"window_start"`
		WindowEnd     *time.Time         `json:"window_end"`
		Limit         int                `json:"limit"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body: "+err.Error())
		return
	}
	sc, ok := detection.ScenarioByID(req.ScenarioID)
	if !ok {
		writeErr(w, 404, "unknown detection scenario")
		return
	}
	if err := sc.Validate(); err != nil {
		writeErr(w, 422, "the scenario contract is incomplete: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.ConnectorName)
	if name == "" {
		writeErr(w, 400, "connector_name is required")
		return
	}
	c, err := pg.GetDetectionConnector(r.Context(), name)
	if err != nil {
		writeErr(w, 500, "read detection connector: "+err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "detection connector not found")
		return
	}

	activity := req.Activity
	if activity.RunID > 0 {
		run, err := pg.GetTaskToolRun(r.Context(), taskIDInt(t), activity.RunID)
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

	start, end := activity.StartedAt, activity.EndedAt
	if req.WindowStart != nil {
		start = *req.WindowStart
	}
	if req.WindowEnd != nil {
		end = *req.WindowEnd
	}
	if end.IsZero() {
		end = time.Now().UTC()
	}
	if start.IsZero() {
		start = end.Add(-15 * time.Minute)
	}
	if end.Before(start) {
		writeErr(w, 422, "the query window ends before it starts")
		return
	}
	if end.Sub(start) > detectionQueryWindowLimit {
		writeErr(w, 422, "the query window is capped at 24 hours")
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}

	blocked := ""
	if !c.Enabled {
		blocked = "the connector is disabled; no request was made"
	}
	var q detection.Querier
	if blocked == "" {
		q, blocked = s.detectionQuerier(r.Context(), pg, c)
	}
	var outcome detection.QueryOutcome
	queryState := "blocked"
	var queryErr error
	if q != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		events, meta, err := q.Query(ctx, detection.Query{Scenario: sc.ID, Marker: activity.Marker,
			Start: start, End: end, Limit: limit})
		cancel()
		outcome = detection.QueryOutcome{Events: events, Pages: meta.Pages, Requests: meta.Requests,
			Truncated: meta.Truncated, DurationMS: meta.DurationMS}
		switch {
		case err != nil:
			outcome.Err = err.Error()
			queryState = "failed"
			queryErr = err
		default:
			queryState = "completed"
		}
	}
	if blocked != "" {
		outcome.Blocked = blocked
	}

	view := detectionConnectorView(c)
	result := detection.EvaluateQuery(sc, view, activity, outcome)

	expected, _ := json.Marshal(result.Expected)
	observed, _ := json.Marshal(result.Observed)
	missing, _ := json.Marshal(result.Missing)
	indicators, _ := json.Marshal(result.IndicatorHits)
	evidence, _ := json.Marshal(result.Evidence)
	var activityRunID *int64
	if activity.RunID > 0 {
		activityRunID = &activity.RunID
	}
	connectorID := c.ID
	stored, err := pg.RecordDetectionRun(r.Context(), db.DetectionRun{
		TaskID: taskIDInt(t), ScenarioID: result.Scenario, ScenarioVersion: result.ScenarioVersion,
		Technique: result.Technique, ConnectorID: &connectorID, ConnectorName: result.Connector,
		Status: string(result.Status), ActivityRunID: activityRunID, ActivityRef: activity.Ref,
		Expected: expected, Observed: observed, Missing: missing, IndicatorHits: indicators,
		Evidence: evidence, LatencyMS: result.LatencyMS, Confidence: result.Confidence,
		Reason: result.Reason, QueryPages: result.QueryPages, QueryRequests: result.QueryRequests,
		Truncated: result.Truncated, CreatedBy: s.approver(r),
	})
	if err != nil {
		writeErr(w, 500, "store detection run: "+err.Error())
		return
	}
	auditErr := ""
	if queryErr != nil {
		auditErr = queryErr.Error()
	}
	if blocked != "" {
		auditErr = blocked
	}
	audit, err := pg.RecordDetectionQuery(r.Context(), db.DetectionQuery{
		TaskID: taskIDInt(t), ConnectorID: &connectorID, ConnectorName: c.Name,
		ScenarioID: sc.ID, ScenarioVersion: sc.Version, WindowStart: &start, WindowEnd: &end,
		State: queryState, Pages: outcome.Pages, Requests: outcome.Requests,
		Events: len(outcome.Events), Truncated: outcome.Truncated, DurationMS: outcome.DurationMS,
		Error: auditErr, CreatedBy: s.approver(r),
	})
	if err != nil {
		writeErr(w, 500, "store detection query audit: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"run": stored, "result": result, "query": audit,
		"note": "the verdict comes only from the telemetry the read-only query returned; a refused or failed query is not a detection failure"})
}

// listTaskDetectionQueries returns the audit of every connector query.
func (s *Server) listTaskDetectionQueries(w http.ResponseWriter, r *http.Request) {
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
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	queries, err := pg.ListDetectionQueries(r.Context(), taskIDInt(t), limit)
	if err != nil {
		writeErr(w, 500, "read detection queries: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskIDInt(t), "queries": queries,
		"note": "every row is a read-only query, including refused and failed ones"})
}
