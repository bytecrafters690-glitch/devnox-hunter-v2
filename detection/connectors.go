package detection

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Read-only telemetry connectors.
//
// Every connector in this file is a *reader*: it authenticates with operator
// credentials, issues one bounded query inside the activity window, pages a
// capped number of times and normalises the rows. It never writes to the
// product, never runs a search that modifies state, and never retries an
// authentication failure. Credentials arrive already decrypted from the secret
// store; they are never logged, stored in config or returned to a caller.
//
// Live integration status: none of these adapters has been exercised against a
// real tenant in this repository (no credentials were available), so
// AdapterInfo reports LiveVerified=false. The protocol handling, bounds,
// pagination, retry and normalisation are covered by httptest tests.

// Credentials is the decrypted credential payload of one connector. Exactly one
// of the forms is used per product; unused fields stay empty.
type Credentials struct {
	Token    string `json:"token,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	APIKey   string `json:"api_key,omitempty"`
}

func (c Credentials) empty() bool {
	return strings.TrimSpace(c.Token) == "" && strings.TrimSpace(c.APIKey) == "" &&
		(strings.TrimSpace(c.Username) == "" || strings.TrimSpace(c.Password) == "")
}

// ConnectorSettings is the non-secret configuration of a connector. BaseURL is
// the product endpoint; product-specific identifiers live beside it.
type ConnectorSettings struct {
	Product       string   `json:"product,omitempty"` // splunk | elastic | sentinel | defender
	BaseURL       string   `json:"base_url,omitempty"`
	Index         string   `json:"index,omitempty"`        // Elastic
	Table         string   `json:"table,omitempty"`        // Sentinel Log Analytics table
	WorkspaceID   string   `json:"workspace_id,omitempty"` // Sentinel
	TimeField     string   `json:"time_field,omitempty"`
	KindField     string   `json:"kind_field,omitempty"`
	RuleField     string   `json:"rule_field,omitempty"`
	AssetField    string   `json:"asset_field,omitempty"`
	AlertField    string   `json:"alert_field,omitempty"`
	AlertValues   []string `json:"alert_values,omitempty"`
	TimeoutMS     int      `json:"timeout_ms,omitempty"`
	MaxPages      int      `json:"max_pages,omitempty"`
	MaxEvents     int      `json:"max_events,omitempty"`
	MinIntervalMS int      `json:"min_interval_ms,omitempty"`
	// AllowInsecureHTTP exists for an isolated lab only; production endpoints
	// must be https.
	AllowInsecureHTTP bool `json:"allow_insecure_http,omitempty"`
}

func (s ConnectorSettings) timeout() time.Duration {
	ms := s.TimeoutMS
	if ms <= 0 {
		ms = 15000
	}
	if ms > 60000 {
		ms = 60000
	}
	if ms < 1000 {
		ms = 1000
	}
	return time.Duration(ms) * time.Millisecond
}

func (s ConnectorSettings) maxPages() int {
	n := s.MaxPages
	if n <= 0 {
		n = 5
	}
	if n > 20 {
		n = 20
	}
	return n
}

func (s ConnectorSettings) maxEvents() int {
	n := s.MaxEvents
	if n <= 0 {
		n = 500
	}
	if n > 5000 {
		n = 5000
	}
	return n
}

func (s ConnectorSettings) pageSize() int {
	n := s.maxEvents()
	if n > 100 {
		n = 100
	}
	return n
}

func (s ConnectorSettings) minInterval() time.Duration {
	ms := s.MinIntervalMS
	if ms < 0 {
		return 0
	}
	if ms == 0 {
		ms = 250
	}
	if ms > 5000 {
		ms = 5000
	}
	return time.Duration(ms) * time.Millisecond
}

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	// An Elastic index expression may contain wildcards and comma-separated
	// lists; it is path-escaped before use, so no other character is allowed.
	indexPattern = regexp.MustCompile(`^[A-Za-z0-9_.*,-]+$`)
)

// Validate checks non-secret settings before any network call.
func (s ConnectorSettings) Validate(kind ConnectorKind) error {
	u, err := url.Parse(strings.TrimSpace(s.BaseURL))
	if err != nil || u.Host == "" {
		return errors.New("connector base_url is required and must be an absolute URL")
	}
	if u.User != nil {
		return errors.New("connector base_url must not embed credentials; store them in the secret store")
	}
	if u.Scheme != "https" && !(s.AllowInsecureHTTP && u.Scheme == "http") {
		return errors.New("connector base_url must be https (http is allowed only with allow_insecure_http for an isolated lab)")
	}
	switch strings.ToLower(strings.TrimSpace(s.Product)) {
	case "splunk", "elastic", "sentinel", "defender":
	default:
		return fmt.Errorf("connector product %q is not implemented; supported products are splunk, elastic, sentinel and defender", s.Product)
	}
	if p := strings.ToLower(strings.TrimSpace(s.Product)); p == "elastic" && !indexPattern.MatchString(strings.TrimSpace(s.Index)) {
		return errors.New("elastic index is required and may contain only letters, digits, dot, dash, underscore, comma and wildcard")
	}
	if p := strings.ToLower(strings.TrimSpace(s.Product)); p == "sentinel" {
		if !identifierPattern.MatchString(strings.TrimSpace(s.Table)) {
			return errors.New("sentinel table is required and may contain only letters, digits, dot, dash and underscore")
		}
		if !identifierPattern.MatchString(strings.TrimSpace(s.WorkspaceID)) {
			return errors.New("sentinel workspace_id is required")
		}
	}
	if kind == ConnEDR || kind == ConnXDR {
		if strings.ToLower(strings.TrimSpace(s.Product)) != "defender" {
			return fmt.Errorf("%s connectors are implemented with the defender product only", kind)
		}
	}
	return nil
}

// Query is one bounded read.
type Query struct {
	Scenario string
	Marker   string
	Start    time.Time
	End      time.Time
	Limit    int
}

// QueryMeta reports how much read-only traffic produced the result.
type QueryMeta struct {
	Pages      int
	Requests   int
	Truncated  bool
	DurationMS int64
}

// Health is the result of a connector probe.
type Health struct {
	OK        bool      `json:"ok"`
	Detail    string    `json:"detail"`
	CheckedAt time.Time `json:"checked_at"`
	LatencyMS int64     `json:"latency_ms"`
}

// Querier is a read-only telemetry adapter.
type Querier interface {
	Kind() ConnectorKind
	Query(ctx context.Context, q Query) ([]TelemetryEvent, QueryMeta, error)
	Health(ctx context.Context) (Health, error)
}

// ErrUnsupported: no read-only adapter exists for this family.
var ErrUnsupported = errors.New("no read-only connector adapter is implemented for this connector family")

// ErrCredentials marks a missing or rejected credential. The message never
// contains the credential itself.
var ErrCredentials = errors.New("connector credentials are missing or were rejected")

// AdapterInfo describes one product adapter. LiveVerified is true only when the
// adapter has been exercised against a real tenant from this repository.
type AdapterInfo struct {
	Product        string `json:"product"`
	Kind           string `json:"kind"`
	Implemented    bool   `json:"implemented"`
	LiveVerified   bool   `json:"live_verified"`
	LeastPrivilege string `json:"least_privilege"`
	Docs           string `json:"docs"`
}

// Adapters returns the shipped adapter inventory. It deliberately states that
// live integration is unverified.
func Adapters() []AdapterInfo {
	return []AdapterInfo{
		{Product: "sentinel", Kind: "siem", Implemented: true, LiveVerified: false,
			LeastPrivilege: "Log Analytics Data Reader on the one workspace",
			Docs:           "https://learn.microsoft.com/azure/azure-monitor/logs/api/request-format"},
		{Product: "splunk", Kind: "siem", Implemented: true, LiveVerified: false,
			LeastPrivilege: "a Splunk role limited to search on the named index",
			Docs:           "https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch"},
		{Product: "elastic", Kind: "siem", Implemented: true, LiveVerified: false,
			LeastPrivilege: "an Elastic API key limited to read on the named index",
			Docs:           "https://www.elastic.co/guide/en/elasticsearch/reference/current/search-search.html"},
		{Product: "defender", Kind: "edr", Implemented: true, LiveVerified: false,
			LeastPrivilege: "Microsoft Graph SecurityEvents.Read.All (read alerts only)",
			Docs:           "https://learn.microsoft.com/graph/api/security-list-alerts_v2"},
	}
}

// WithDefaults fills empty field mappings from the product defaults.
func WithDefaults(s ConnectorSettings) ConnectorSettings {
	d := DefaultSettings(s.Product)
	if s.TimeField == "" {
		s.TimeField = d.TimeField
	}
	if s.KindField == "" {
		s.KindField = d.KindField
	}
	if s.RuleField == "" {
		s.RuleField = d.RuleField
	}
	if s.AssetField == "" {
		s.AssetField = d.AssetField
	}
	if s.AlertField == "" {
		s.AlertField = d.AlertField
	}
	if len(s.AlertValues) == 0 {
		s.AlertValues = d.AlertValues
	}
	return s
}

// NewQuerier builds the read-only adapter for a connector. Unsupported families
// and invalid settings fail before any request is made.
func NewQuerier(kind ConnectorKind, settings ConnectorSettings, creds Credentials) (Querier, error) {
	settings = WithDefaults(settings)
	if err := settings.Validate(kind); err != nil {
		return nil, err
	}
	if creds.empty() {
		return nil, ErrCredentials
	}
	c := &httpConn{settings: settings, creds: creds,
		pacer:  &pacer{gap: settings.minInterval()},
		client: &http.Client{Timeout: 0}, kind: kind}
	switch strings.ToLower(strings.TrimSpace(settings.Product)) {
	case "splunk":
		return &splunkQuerier{httpConn: c}, nil
	case "elastic":
		return &elasticQuerier{httpConn: c}, nil
	case "sentinel":
		return &sentinelQuerier{httpConn: c}, nil
	case "defender":
		return &defenderQuerier{httpConn: c}, nil
	}
	return nil, ErrUnsupported
}

// pacer enforces a minimum gap between requests to one connector.
type pacer struct {
	mu   sync.Mutex
	last time.Time
	gap  time.Duration
}

func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.IsZero() && p.gap > 0 {
		if d := time.Until(p.last.Add(p.gap)); d > 0 {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	p.last = time.Now()
	return nil
}

// httpConn carries the shared transport concerns: base URL joining, auth
// headers, per-request timeout, pacing and bounded retries.
type httpConn struct {
	settings ConnectorSettings
	creds    Credentials
	pacer    *pacer
	client   *http.Client
	kind     ConnectorKind
	requests int
}

func (c *httpConn) base() string { return strings.TrimRight(c.settings.BaseURL, "/") }

func (c *httpConn) auth(req *http.Request) {
	switch p := strings.ToLower(c.settings.Product); p {
	case "elastic":
		if c.creds.APIKey != "" {
			req.Header.Set("Authorization", "ApiKey "+c.creds.APIKey)
			return
		}
	case "sentinel", "defender", "splunk":
		if c.creds.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.creds.Token)
			return
		}
	}
	if c.creds.Username != "" || c.creds.Password != "" {
		req.SetBasicAuth(c.creds.Username, c.creds.Password)
	}
}

// do performs one request with pacing, a per-request deadline and up to two
// retries on throttling or transient server errors. The returned body is fully
// read and capped, so callers never hold a live connection.
func (c *httpConn) do(ctx context.Context, method, path string, body []byte, header map[string]string) ([]byte, int, error) {
	const maxBody = 4 << 20
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := c.pacer.wait(ctx); err != nil {
			return nil, 0, err
		}
		rctx, cancel := context.WithTimeout(ctx, c.settings.timeout())
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(rctx, method, path, reader)
		if err != nil {
			cancel()
			return nil, 0, err
		}
		c.auth(req)
		req.Header.Set("Accept", "application/json")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := c.client.Do(req)
		c.requests++
		if err != nil {
			cancel()
			lastErr = err
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return data, resp.StatusCode, nil
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return nil, resp.StatusCode, fmt.Errorf("%w (HTTP %d)", ErrCredentials, resp.StatusCode)
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
			lastErr = fmt.Errorf("connector answered HTTP %d", resp.StatusCode)
			delay := time.Duration(200*(1<<attempt)) * time.Millisecond
			if ra := retryAfter(resp.Header.Get("Retry-After")); ra > 0 && ra <= 2*time.Second {
				delay = ra
			}
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, resp.StatusCode, ctx.Err()
			case <-t.C:
			}
			continue
		default:
			return nil, resp.StatusCode, fmt.Errorf("connector answered HTTP %d", resp.StatusCode)
		}
	}
	return nil, 0, lastErr
}

func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}

// record is one decoded telemetry row.
type record map[string]any

func (r record) str(path string) string {
	if path == "" {
		return ""
	}
	var cur any = map[string]any(r)
	for _, part := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			v, ok := node[part]
			if !ok {
				return ""
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(node) {
				return ""
			}
			cur = node[i]
		default:
			return ""
		}
	}
	return scalarString(cur)
}

func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func (r record) time(field string) time.Time {
	raw := r.str(field)
	if raw == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(n).UTC()
		}
		if n > 1e9 {
			return time.Unix(n, 0).UTC()
		}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func (r record) alert(field string, values []string) bool {
	raw := strings.ToLower(strings.TrimSpace(r.str(field)))
	if raw == "" {
		return false
	}
	if len(values) == 0 {
		values = []string{"alert", "true", "1", "detected"}
	}
	for _, v := range values {
		if raw == strings.ToLower(strings.TrimSpace(v)) {
			return true
		}
	}
	return false
}

// normalise builds one TelemetryEvent, bounded to the query window. A record
// containing the query marker is tagged so correlation can attribute it.
func normalise(rec record, source string, s ConnectorSettings, marker string, forceAlert bool) TelemetryEvent {
	raw := mustJSON(rec)
	e := TelemetryEvent{
		Time:    rec.time(s.TimeField),
		Source:  source,
		Kind:    rec.str(s.KindField),
		Rule:    rec.str(s.RuleField),
		Asset:   rec.str(s.AssetField),
		Alert:   forceAlert || rec.alert(s.AlertField, s.AlertValues),
		Summary: truncate(raw, 300),
	}
	if e.Kind == "" {
		e.Kind = "event"
	}
	if marker != "" && strings.Contains(raw, marker) {
		e.Marker = marker
	}
	return e
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func inWindow(t, start, end time.Time) bool {
	if t.IsZero() {
		return true
	}
	if !start.IsZero() && t.Before(start) {
		return false
	}
	if !end.IsZero() && t.After(end) {
		return false
	}
	return true
}

func (c *httpConn) healthResult(start time.Time, err error) (Health, error) {
	h := Health{OK: err == nil, CheckedAt: time.Now().UTC(), LatencyMS: time.Since(start).Milliseconds()}
	if err != nil {
		h.Detail = "the connector probe failed: " + err.Error()
		return h, err
	}
	h.Detail = "read-only probe succeeded"
	return h, nil
}

// ---- Splunk ----

type splunkQuerier struct{ *httpConn }

func (q *splunkQuerier) Kind() ConnectorKind { return q.kind }

func (q *splunkQuerier) Health(ctx context.Context) (Health, error) {
	start := time.Now()
	_, _, err := q.do(ctx, http.MethodGet, q.base()+"/services/server/info?output_mode=json", nil, nil)
	return q.healthResult(start, err)
}

func (q *splunkQuerier) Query(ctx context.Context, in Query) ([]TelemetryEvent, QueryMeta, error) {
	start := time.Now()
	before := q.requests
	index := strings.TrimSpace(q.settings.Index)
	if index == "" {
		index = "main"
	}
	if !identifierPattern.MatchString(index) {
		return nil, QueryMeta{}, errors.New("splunk index may contain only letters, digits, dot, dash and underscore")
	}
	limit := in.Limit
	if limit <= 0 || limit > q.settings.maxEvents() {
		limit = q.settings.maxEvents()
	}
	parts := []string{fmt.Sprintf(`search index="%s"`, index)}
	if !in.Start.IsZero() {
		parts = append(parts, fmt.Sprintf("earliest=%d", in.Start.Unix()))
	}
	if !in.End.IsZero() {
		parts = append(parts, fmt.Sprintf("latest=%d", in.End.Unix()))
	}
	if m := strings.TrimSpace(in.Marker); m != "" {
		parts = append(parts, `"`+strings.ReplaceAll(m, `"`, "")+`"`)
	}
	parts = append(parts, fmt.Sprintf("| head %d", limit))
	form := url.Values{}
	form.Set("search", strings.Join(parts, " "))
	form.Set("output_mode", "json")
	body, _, err := q.do(ctx, http.MethodPost, q.base()+"/services/search/jobs/export",
		[]byte(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	meta := QueryMeta{Pages: 1, Requests: q.requests - before, DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		return nil, meta, err
	}
	var out []TelemetryEvent
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var envelope struct {
			Result record `json:"result"`
		}
		if json.Unmarshal(line, &envelope) != nil || envelope.Result == nil {
			continue
		}
		e := normalise(envelope.Result, "splunk", q.settings, in.Marker, false)
		if inWindow(e.Time, in.Start, in.End) {
			out = append(out, e)
		}
		if len(out) >= limit {
			meta.Truncated = true
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, meta, err
	}
	meta.DurationMS = time.Since(start).Milliseconds()
	return out, meta, nil
}

// ---- Elastic ----

type elasticQuerier struct{ *httpConn }

func (q *elasticQuerier) Kind() ConnectorKind { return q.kind }

func (q *elasticQuerier) Health(ctx context.Context) (Health, error) {
	start := time.Now()
	_, _, err := q.do(ctx, http.MethodGet, q.base()+"/", nil, nil)
	return q.healthResult(start, err)
}

func (q *elasticQuerier) Query(ctx context.Context, in Query) ([]TelemetryEvent, QueryMeta, error) {
	start := time.Now()
	before := q.requests
	limit := in.Limit
	if limit <= 0 || limit > q.settings.maxEvents() {
		limit = q.settings.maxEvents()
	}
	pageSize := q.settings.pageSize()
	if limit < pageSize {
		pageSize = limit
	}
	index := strings.TrimSpace(q.settings.Index)
	timeField := q.settings.TimeField
	if timeField == "" {
		timeField = "@timestamp"
	}
	var out []TelemetryEvent
	var searchAfter []any
	meta := QueryMeta{}
	for page := 0; page < q.settings.maxPages(); page++ {
		body := map[string]any{
			"size":             pageSize,
			"track_total_hits": false,
			"sort":             []any{map[string]any{timeField: map[string]any{"order": "asc", "unmapped_type": "date"}}},
		}
		var filters []any
		if !in.Start.IsZero() || !in.End.IsZero() {
			rng := map[string]any{}
			if !in.Start.IsZero() {
				rng["gte"] = in.Start.UTC().Format(time.RFC3339)
			}
			if !in.End.IsZero() {
				rng["lte"] = in.End.UTC().Format(time.RFC3339)
			}
			filters = append(filters, map[string]any{"range": map[string]any{timeField: rng}})
		}
		if m := strings.TrimSpace(in.Marker); m != "" {
			escaped := strings.ReplaceAll(strings.ReplaceAll(m, `\`, `\\`), `"`, `\"`)
			filters = append(filters, map[string]any{"query_string": map[string]any{"query": `"` + escaped + `"`}})
		}
		body["query"] = map[string]any{"bool": map[string]any{"filter": filters}}
		if searchAfter != nil {
			body["search_after"] = searchAfter
		}
		payload, _ := json.Marshal(body)
		data, _, err := q.do(ctx, http.MethodPost, q.base()+"/"+url.PathEscape(index)+"/_search", payload,
			map[string]string{"Content-Type": "application/json"})
		if err != nil {
			meta.DurationMS = time.Since(start).Milliseconds()
			return out, meta, err
		}
		var resp struct {
			Hits struct {
				Hits []struct {
					Source record `json:"_source"`
					Sort   []any  `json:"sort"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			meta.DurationMS = time.Since(start).Milliseconds()
			return out, meta, fmt.Errorf("elastic response is not search JSON: %w", err)
		}
		meta.Pages++
		if len(resp.Hits.Hits) == 0 {
			break
		}
		for _, h := range resp.Hits.Hits {
			e := normalise(h.Source, "elastic", q.settings, in.Marker, false)
			if inWindow(e.Time, in.Start, in.End) {
				out = append(out, e)
			}
			if len(out) >= limit {
				meta.Truncated = true
				break
			}
		}
		searchAfter = resp.Hits.Hits[len(resp.Hits.Hits)-1].Sort
		if len(out) >= limit || searchAfter == nil {
			break
		}
	}
	meta.Requests = q.requests - before
	meta.DurationMS = time.Since(start).Milliseconds()
	return out, meta, nil
}

// ---- Microsoft Sentinel (Log Analytics) ----

type sentinelQuerier struct{ *httpConn }

func (q *sentinelQuerier) Kind() ConnectorKind { return q.kind }

func (q *sentinelQuerier) endpoint() string {
	return q.base() + "/v1/workspaces/" + url.PathEscape(q.settings.WorkspaceID) + "/query"
}

func (q *sentinelQuerier) Health(ctx context.Context) (Health, error) {
	start := time.Now()
	payload, _ := json.Marshal(map[string]any{"query": "print 1", "timespan": "PT1H"})
	_, _, err := q.do(ctx, http.MethodPost, q.endpoint(), payload, map[string]string{"Content-Type": "application/json"})
	return q.healthResult(start, err)
}

func (q *sentinelQuerier) Query(ctx context.Context, in Query) ([]TelemetryEvent, QueryMeta, error) {
	start := time.Now()
	before := q.requests
	limit := in.Limit
	if limit <= 0 || limit > q.settings.maxEvents() {
		limit = q.settings.maxEvents()
	}
	timeField := q.settings.TimeField
	if timeField == "" {
		timeField = "TimeGenerated"
	}
	if !identifierPattern.MatchString(timeField) {
		return nil, QueryMeta{}, errors.New("sentinel time_field must be a simple column name")
	}
	clauses := []string{fmt.Sprintf("%s | where %s between (datetime(%s) .. datetime(%s))",
		q.settings.Table, timeField,
		in.Start.UTC().Format("2006-01-02T15:04:05Z"), in.End.UTC().Format("2006-01-02T15:04:05Z"))}
	if m := strings.TrimSpace(in.Marker); m != "" {
		clauses = append(clauses, `| where * has "`+strings.ReplaceAll(m, `"`, "")+`"`)
	}
	clauses = append(clauses, fmt.Sprintf("| take %d", limit))
	payload, _ := json.Marshal(map[string]any{"query": strings.Join(clauses, " ")})
	data, _, err := q.do(ctx, http.MethodPost, q.endpoint(), payload, map[string]string{"Content-Type": "application/json"})
	meta := QueryMeta{Pages: 1, Requests: q.requests - before, DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		return nil, meta, err
	}
	var resp struct {
		Tables []struct {
			Columns []struct {
				Name string `json:"name"`
			} `json:"columns"`
			Rows [][]any `json:"rows"`
		} `json:"tables"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, meta, fmt.Errorf("sentinel response is not a query result: %w", err)
	}
	var out []TelemetryEvent
	for _, table := range resp.Tables {
		names := make([]string, len(table.Columns))
		for i, c := range table.Columns {
			names[i] = c.Name
		}
		for _, row := range table.Rows {
			rec := make(record, len(names))
			for i, name := range names {
				if i < len(row) {
					rec[name] = row[i]
				}
			}
			e := normalise(rec, "sentinel", q.settings, in.Marker, false)
			if inWindow(e.Time, in.Start, in.End) {
				out = append(out, e)
			}
			if len(out) >= limit {
				meta.Truncated = true
				break
			}
		}
	}
	meta.DurationMS = time.Since(start).Milliseconds()
	return out, meta, nil
}

// ---- Microsoft Defender (Graph security alerts) ----

type defenderQuerier struct{ *httpConn }

func (q *defenderQuerier) Kind() ConnectorKind { return q.kind }

func (q *defenderQuerier) Health(ctx context.Context) (Health, error) {
	start := time.Now()
	_, _, err := q.do(ctx, http.MethodGet, q.base()+"/v1.0/security/alerts_v2?$top=1", nil, nil)
	return q.healthResult(start, err)
}

func (q *defenderQuerier) Query(ctx context.Context, in Query) ([]TelemetryEvent, QueryMeta, error) {
	start := time.Now()
	before := q.requests
	limit := in.Limit
	if limit <= 0 || limit > q.settings.maxEvents() {
		limit = q.settings.maxEvents()
	}
	pageSize := q.settings.pageSize()
	if limit < pageSize {
		pageSize = limit
	}
	next := q.base() + "/v1.0/security/alerts_v2?$top=" + strconv.Itoa(pageSize)
	if !in.Start.IsZero() && !in.End.IsZero() {
		filter := "lastUpdateDateTime ge " + in.Start.UTC().Format(time.RFC3339) +
			" and lastUpdateDateTime le " + in.End.UTC().Format(time.RFC3339)
		next += "&$filter=" + url.QueryEscape(filter)
	}
	var out []TelemetryEvent
	meta := QueryMeta{}
	for page := 0; page < q.settings.maxPages() && next != ""; page++ {
		data, _, err := q.do(ctx, http.MethodGet, next, nil, nil)
		if err != nil {
			meta.DurationMS = time.Since(start).Milliseconds()
			return out, meta, err
		}
		var resp struct {
			Value    []record `json:"value"`
			NextLink string   `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			meta.DurationMS = time.Since(start).Milliseconds()
			return out, meta, fmt.Errorf("defender response is not a Graph collection: %w", err)
		}
		meta.Pages++
		for _, rec := range resp.Value {
			e := normalise(rec, "defender", q.settings, in.Marker, true)
			// A Graph alert row is always an alert; the time field defaults to
			// the alert's last update.
			if e.Time.IsZero() {
				e.Time = extTime(rec)
			}
			if inWindow(e.Time, in.Start, in.End) {
				out = append(out, e)
			}
			if len(out) >= limit {
				meta.Truncated = true
				break
			}
		}
		switch {
		case len(out) >= limit:
			next = ""
		case resp.NextLink != "" && sameOrigin(resp.NextLink, q.base()):
			next = resp.NextLink
		case resp.NextLink != "":
			// Never follow a next link to another host: the token would leak.
			meta.Truncated = true
			next = ""
		default:
			next = ""
		}
	}
	meta.Requests = q.requests - before
	meta.DurationMS = time.Since(start).Milliseconds()
	return out, meta, nil
}

func extTime(rec record) time.Time {
	for _, f := range []string{"lastUpdateDateTime", "createdDateTime", "eventDateTime"} {
		if t := rec.time(f); !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}

func sameOrigin(raw, base string) bool {
	a, err1 := url.Parse(raw)
	b, err2 := url.Parse(base)
	if err1 != nil || err2 != nil {
		return false
	}
	return a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host)
}

// DefaultSettings fills the mapping defaults for a product so an operator only
// has to supply the endpoint and identifiers.
func DefaultSettings(product string) ConnectorSettings {
	s := ConnectorSettings{Product: strings.ToLower(strings.TrimSpace(product))}
	switch s.Product {
	case "splunk":
		s.TimeField, s.KindField, s.RuleField, s.AssetField, s.AlertField = "_time", "sourcetype", "search_name", "host", "alert"
		s.AlertValues = []string{"true", "1", "alert"}
	case "elastic":
		s.TimeField, s.KindField, s.RuleField, s.AssetField, s.AlertField = "@timestamp", "event.category", "rule.name", "host.name", "event.kind"
		s.AlertValues = []string{"alert"}
	case "sentinel":
		s.TimeField, s.KindField, s.RuleField, s.AssetField, s.AlertField = "TimeGenerated", "Type", "AlertName", "Computer", "AlertSeverity"
		s.AlertValues = []string{"high", "medium", "low", "informational"}
	case "defender":
		s.TimeField, s.KindField, s.RuleField, s.AssetField = "lastUpdateDateTime", "category", "detectionSource", "hostStates.0.fqdn"
	}
	return s
}
