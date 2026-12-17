package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Milestone D: detection validation persistence (migration 0019, extended by
// 0023).
//
// A connector row records a telemetry integration the operator configured. The
// config column stores non-secret settings only; credentials live in the sealed
// credentials column and are never returned by a list or get query. A detection
// run stores the deterministic verdict plus the expected/observed/missing lists
// and the evidence the operator supplied, so a reader can re-check the
// classification without re-importing telemetry. detection_queries audits every
// read-only connector query, including refused and failed ones.

// DetectionConnector is one configured telemetry integration.
type DetectionConnector struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Kind         string          `json:"kind"`
	Enabled      bool            `json:"enabled"`
	Capabilities []string        `json:"capabilities"`
	Config       json.RawMessage `json:"config"`
	// HasCredentials reports that the sealed credential payload is non-empty.
	// The payload itself is never selected here.
	HasCredentials bool       `json:"has_credentials"`
	LastHealthAt   *time.Time `json:"last_health_at,omitempty"`
	LastHealthOK   *bool      `json:"last_health_ok,omitempty"`
	LastHealthErr  string     `json:"last_health_error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// DetectionCredentials is the decrypted credential payload. It never leaves the
// server except to build an Authorization header.
type DetectionCredentials struct {
	Token    string `json:"token,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	APIKey   string `json:"api_key,omitempty"`
}

// Empty reports whether no usable credential is present.
func (c DetectionCredentials) Empty() bool {
	return strings.TrimSpace(c.Token) == "" && strings.TrimSpace(c.APIKey) == "" &&
		(strings.TrimSpace(c.Username) == "" || strings.TrimSpace(c.Password) == "")
}

// DetectionRun is one stored detection-validation result.
type DetectionRun struct {
	ID              int64           `json:"id"`
	TaskID          int64           `json:"task_id"`
	ScenarioID      string          `json:"scenario_id"`
	ScenarioVersion string          `json:"scenario_version"`
	Technique       string          `json:"technique"`
	ConnectorID     *int64          `json:"connector_id,omitempty"`
	ConnectorName   string          `json:"connector_name"`
	Status          string          `json:"status"`
	ActivityRunID   *int64          `json:"activity_run_id,omitempty"`
	ActivityRef     string          `json:"activity_ref"`
	Expected        json.RawMessage `json:"expected"`
	Observed        json.RawMessage `json:"observed"`
	Missing         json.RawMessage `json:"missing"`
	IndicatorHits   json.RawMessage `json:"indicator_hits"`
	Evidence        json.RawMessage `json:"evidence"`
	LatencyMS       *int64          `json:"latency_ms,omitempty"`
	Confidence      float64         `json:"confidence"`
	Reason          string          `json:"reason"`
	QueryPages      int             `json:"query_pages"`
	QueryRequests   int             `json:"query_requests"`
	Truncated       bool            `json:"truncated"`
	CreatedBy       string          `json:"created_by"`
	CreatedAt       time.Time       `json:"created_at"`
}

// DetectionQuery is one audited read-only connector query.
type DetectionQuery struct {
	ID              int64      `json:"id"`
	TaskID          int64      `json:"task_id"`
	ConnectorID     *int64     `json:"connector_id,omitempty"`
	ConnectorName   string     `json:"connector_name"`
	ScenarioID      string     `json:"scenario_id"`
	ScenarioVersion string     `json:"scenario_version"`
	WindowStart     *time.Time `json:"window_start,omitempty"`
	WindowEnd       *time.Time `json:"window_end,omitempty"`
	State           string     `json:"state"`
	Pages           int        `json:"pages"`
	Requests        int        `json:"requests"`
	Events          int        `json:"events"`
	Truncated       bool       `json:"truncated"`
	DurationMS      int64      `json:"duration_ms"`
	Error           string     `json:"error,omitempty"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
}

const detectionConnectorCols = `id, name, kind, enabled,
 COALESCE(capabilities::text,'[]'), COALESCE(config::text,'{}'),
 (credentials <> '{}'::jsonb) AS has_credentials,
 last_health_at, last_health_ok, COALESCE(last_health_error,''),
 created_at, updated_at`

func scanDetectionConnector(row interface{ Scan(...any) error }) (*DetectionConnector, error) {
	c := &DetectionConnector{}
	var caps, config string
	if err := row.Scan(&c.ID, &c.Name, &c.Kind, &c.Enabled, &caps, &config,
		&c.HasCredentials, &c.LastHealthAt, &c.LastHealthOK, &c.LastHealthErr,
		&c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Config = json.RawMessage(config)
	if err := json.Unmarshal([]byte(caps), &c.Capabilities); err != nil {
		c.Capabilities = nil
	}
	return c, nil
}

// ListDetectionConnectors returns every connector by name.
func (d *DB) ListDetectionConnectors(ctx context.Context) ([]*DetectionConnector, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+detectionConnectorCols+` FROM detection_connectors ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DetectionConnector{}
	for rows.Next() {
		c, err := scanDetectionConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetDetectionConnector returns a connector by name, nil when absent.
func (d *DB) GetDetectionConnector(ctx context.Context, name string) (*DetectionConnector, error) {
	row := d.QueryRowContext(ctx, `SELECT `+detectionConnectorCols+` FROM detection_connectors WHERE name=$1`, name)
	c, err := scanDetectionConnector(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// UpsertDetectionConnector creates or updates a connector. An empty capability
// list is replaced by the family's defaults; the caller may narrow it.
func (d *DB) UpsertDetectionConnector(ctx context.Context, name, kind string, enabled bool, capabilities []string, config any) (*DetectionConnector, error) {
	if name == "" {
		return nil, errors.New("detection connector needs a name")
	}
	if capabilities == nil {
		capabilities = []string{}
	}
	caps, err := json.Marshal(capabilities)
	if err != nil {
		return nil, err
	}
	cfg := []byte("{}")
	if config != nil {
		b, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		cfg = b
	}
	row := d.QueryRowContext(ctx, `INSERT INTO detection_connectors (name, kind, enabled, capabilities, config)
 VALUES ($1,$2,$3,$4::jsonb,$5::jsonb)
 ON CONFLICT (name) DO UPDATE SET kind=EXCLUDED.kind, enabled=EXCLUDED.enabled,
  capabilities=EXCLUDED.capabilities, config=EXCLUDED.config, updated_at=now()
 RETURNING `+detectionConnectorCols,
		name, kind, enabled, string(caps), string(cfg))
	c, err := scanDetectionConnector(row)
	if err != nil {
		return nil, fmt.Errorf("upsert detection connector: %w", err)
	}
	return c, nil
}

// DetectionConnectorCredentials returns the decrypted credentials of a
// connector. The caller must never render, log or return this value.
func (d *DB) DetectionConnectorCredentials(ctx context.Context, name string) (DetectionCredentials, error) {
	var raw string
	err := d.QueryRowContext(ctx, `SELECT COALESCE(credentials::text,'{}') FROM detection_connectors WHERE name=$1`, name).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return DetectionCredentials{}, sql.ErrNoRows
	}
	if err != nil {
		return DetectionCredentials{}, err
	}
	plain, err := openSecret(colDetectCreds, raw)
	if err != nil {
		return DetectionCredentials{}, err
	}
	var out DetectionCredentials
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return DetectionCredentials{}, fmt.Errorf("decrypt detection credentials: %w", err)
	}
	return out, nil
}

// SetDetectionConnectorCredentials merges the supplied fields into the sealed
// credential payload. An empty string removes a field. Unknown keys are refused
// so the sealed column cannot become arbitrary storage.
func (d *DB) SetDetectionConnectorCredentials(ctx context.Context, name string, fields map[string]string) (bool, error) {
	allowed := map[string]bool{"token": true, "username": true, "password": true, "api_key": true}
	cur, err := d.DetectionConnectorCredentials(ctx, name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	for k, v := range fields {
		if !allowed[k] {
			return false, fmt.Errorf("unknown credential field %q; allowed fields are token, username, password and api_key", k)
		}
		switch k {
		case "token":
			cur.Token = strings.TrimSpace(v)
		case "username":
			cur.Username = strings.TrimSpace(v)
		case "password":
			cur.Password = v
		case "api_key":
			cur.APIKey = strings.TrimSpace(v)
		}
	}
	plain, err := json.Marshal(cur)
	if err != nil {
		return false, err
	}
	sealed, err := sealSecret(colDetectCreds, string(plain))
	if err != nil {
		return false, err
	}
	res, err := d.ExecContext(ctx, `UPDATE detection_connectors SET credentials=$1::jsonb, updated_at=now() WHERE name=$2`, sealed, name)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, sql.ErrNoRows
	}
	return !cur.Empty(), nil
}

// UpdateDetectionConnectorHealth records the last explicit probe.
func (d *DB) UpdateDetectionConnectorHealth(ctx context.Context, name string, ok bool, detail string) error {
	if len(detail) > 1000 {
		detail = detail[:1000]
	}
	_, err := d.ExecContext(ctx, `UPDATE detection_connectors
 SET last_health_at=now(), last_health_ok=$2, last_health_error=$3, updated_at=now()
 WHERE name=$1`, name, ok, detail)
	return err
}

// RecordDetectionRun appends one run.
func (d *DB) RecordDetectionRun(ctx context.Context, r DetectionRun) (*DetectionRun, error) {
	if r.TaskID <= 0 {
		return nil, errors.New("detection run needs a task")
	}
	if r.ScenarioID == "" {
		return nil, errors.New("detection run needs a scenario")
	}
	expected := jsonOrEmpty(r.Expected, "[]")
	observed := jsonOrEmpty(r.Observed, "[]")
	missing := jsonOrEmpty(r.Missing, "[]")
	indicators := jsonOrEmpty(r.IndicatorHits, "[]")
	evidence := jsonOrEmpty(r.Evidence, "{}")
	var latency any
	if r.LatencyMS != nil {
		latency = *r.LatencyMS
	}
	row := d.QueryRowContext(ctx, `INSERT INTO detection_runs
 (task_id, scenario_id, scenario_version, technique, connector_id, connector_name, status,
  activity_run_id, activity_ref, expected, observed, missing, indicator_hits, evidence,
  latency_ms, confidence, reason, query_pages, query_requests, truncated, created_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13::jsonb,$14::jsonb,
  $15,$16,$17,$18,$19,$20,$21)
 RETURNING id, task_id, scenario_id, scenario_version, technique, connector_id,
  COALESCE(connector_name,''), status, activity_run_id, COALESCE(activity_ref,''),
  expected::text, observed::text, missing::text, indicator_hits::text, evidence::text,
  latency_ms, confidence, COALESCE(reason,''), query_pages, query_requests, truncated,
  COALESCE(created_by,''), created_at`,
		r.TaskID, r.ScenarioID, r.ScenarioVersion, r.Technique, r.ConnectorID, r.ConnectorName,
		r.Status, r.ActivityRunID, r.ActivityRef, expected, observed, missing, indicators, evidence,
		latency, r.Confidence, r.Reason, r.QueryPages, r.QueryRequests, r.Truncated, r.CreatedBy)
	out := &DetectionRun{}
	var expectedText, observedText, missingText, indicatorText, evidenceText string
	if err := row.Scan(&out.ID, &out.TaskID, &out.ScenarioID, &out.ScenarioVersion, &out.Technique,
		&out.ConnectorID, &out.ConnectorName, &out.Status, &out.ActivityRunID, &out.ActivityRef,
		&expectedText, &observedText, &missingText, &indicatorText, &evidenceText, &out.LatencyMS,
		&out.Confidence, &out.Reason, &out.QueryPages, &out.QueryRequests, &out.Truncated,
		&out.CreatedBy, &out.CreatedAt); err != nil {
		return nil, err
	}
	out.Expected = json.RawMessage(expectedText)
	out.Observed = json.RawMessage(observedText)
	out.Missing = json.RawMessage(missingText)
	out.IndicatorHits = json.RawMessage(indicatorText)
	out.Evidence = json.RawMessage(evidenceText)
	return out, nil
}

// ListDetectionRuns returns a task's runs newest first.
func (d *DB) ListDetectionRuns(ctx context.Context, taskID int64, limit int) ([]*DetectionRun, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, scenario_id, scenario_version, technique,
 connector_id, COALESCE(connector_name,''), status, activity_run_id, COALESCE(activity_ref,''),
 expected::text, observed::text, missing::text, indicator_hits::text, evidence::text, latency_ms,
 confidence, COALESCE(reason,''), query_pages, query_requests, truncated, COALESCE(created_by,''), created_at
 FROM detection_runs WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DetectionRun{}
	for rows.Next() {
		r := &DetectionRun{}
		var expected, observed, missing, indicators, evidence string
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ScenarioID, &r.ScenarioVersion, &r.Technique,
			&r.ConnectorID, &r.ConnectorName, &r.Status, &r.ActivityRunID, &r.ActivityRef,
			&expected, &observed, &missing, &indicators, &evidence, &r.LatencyMS, &r.Confidence,
			&r.Reason, &r.QueryPages, &r.QueryRequests, &r.Truncated, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Expected = json.RawMessage(expected)
		r.Observed = json.RawMessage(observed)
		r.Missing = json.RawMessage(missing)
		r.IndicatorHits = json.RawMessage(indicators)
		r.Evidence = json.RawMessage(evidence)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordDetectionQuery appends one audited connector query.
func (d *DB) RecordDetectionQuery(ctx context.Context, q DetectionQuery) (*DetectionQuery, error) {
	if q.TaskID <= 0 || strings.TrimSpace(q.ConnectorName) == "" {
		return nil, errors.New("detection query needs a task and a connector")
	}
	if q.State != "completed" && q.State != "blocked" && q.State != "failed" {
		return nil, fmt.Errorf("invalid detection query state %q", q.State)
	}
	var start, end any
	if q.WindowStart != nil {
		start = *q.WindowStart
	}
	if q.WindowEnd != nil {
		end = *q.WindowEnd
	}
	row := d.QueryRowContext(ctx, `INSERT INTO detection_queries
 (task_id, connector_id, connector_name, scenario_id, scenario_version, window_start, window_end,
  state, pages, requests, events, truncated, duration_ms, error, created_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
 RETURNING id, task_id, connector_id, COALESCE(connector_name,''), scenario_id, scenario_version,
  window_start, window_end, state, pages, requests, events, truncated, duration_ms,
  COALESCE(error,''), COALESCE(created_by,''), created_at`,
		q.TaskID, q.ConnectorID, q.ConnectorName, q.ScenarioID, q.ScenarioVersion, start, end,
		q.State, q.Pages, q.Requests, q.Events, q.Truncated, q.DurationMS, q.Error, q.CreatedBy)
	out := &DetectionQuery{}
	if err := row.Scan(&out.ID, &out.TaskID, &out.ConnectorID, &out.ConnectorName, &out.ScenarioID,
		&out.ScenarioVersion, &out.WindowStart, &out.WindowEnd, &out.State, &out.Pages, &out.Requests,
		&out.Events, &out.Truncated, &out.DurationMS, &out.Error, &out.CreatedBy, &out.CreatedAt); err != nil {
		return nil, err
	}
	return out, nil
}

// ListDetectionQueries returns a task's audited queries newest first.
func (d *DB) ListDetectionQueries(ctx context.Context, taskID int64, limit int) ([]*DetectionQuery, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, connector_id, COALESCE(connector_name,''),
 scenario_id, scenario_version, window_start, window_end, state, pages, requests, events,
 truncated, duration_ms, COALESCE(error,''), COALESCE(created_by,''), created_at
 FROM detection_queries WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DetectionQuery{}
	for rows.Next() {
		q := &DetectionQuery{}
		if err := rows.Scan(&q.ID, &q.TaskID, &q.ConnectorID, &q.ConnectorName, &q.ScenarioID,
			&q.ScenarioVersion, &q.WindowStart, &q.WindowEnd, &q.State, &q.Pages, &q.Requests,
			&q.Events, &q.Truncated, &q.DurationMS, &q.Error, &q.CreatedBy, &q.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}
