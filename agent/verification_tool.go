package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/verification"
	actool "github.com/Autumn-27/norma/tool"
)

// verify_finding runs one deterministic check of an existing finding. The
// engine (package verification) sends a baseline/test request pair through the
// platform's own egress path — the rendered-URL target gate, the redirect gate,
// the pinned dialer and the egress governor — compares the responses with fixed
// rules, and maps them to a closed set of states. The model chooses the inputs;
// it never supplies the verdict, the evidence or the POE.
const verificationToolName = "verify_finding"

// intrusiveAllowedHook is installed by the server from the DEVNOX runtime
// configuration. When it reports false, an intrusive verification is refused
// before any request is sent, regardless of the model's approval flag.
var intrusiveAllowedHook = func() bool { return true }

// SetIntrusiveVerificationAllowed installs (or, with nil, removes) the hook.
func SetIntrusiveVerificationAllowed(f func() bool) {
	if f == nil {
		f = func() bool { return true }
	}
	intrusiveAllowedHook = f
}

// verificationSender is the engine's Sender for agent runs. It applies the same
// controls as the platform's other HTTP tools: the target gate on the rendered
// URL before anything is sent, the redirect gate on every hop, the pinned dialer
// in a gated scope, and the egress governor.
type verificationSender struct {
	proxy  string
	caCert string
}

// maxVerifyResponseBody mirrors the engine's comparison cap; the engine truncates
// the stored evidence further.
const maxVerifyResponseBody = 1 << 20

func (s verificationSender) Do(ctx context.Context, req verification.Request) (verification.Response, error) {
	if res := intercept.GateRenderedURL(ctx, verificationToolName, req.URL); res.Code != "" {
		return verification.Response{}, &verification.RefusedError{Reason: guard.TargetBlockMessage(res)}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	hreq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return verification.Response{}, &verification.RefusedError{Reason: "invalid verification request: " + err.Error()}
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			hreq.Header.Add(k, v)
		}
	}
	client := &http.Client{Transport: s.transport(ctx)}
	if req.NoRedirect {
		// The Location header is the observation; a followed redirect hides it.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		client.CheckRedirect = intercept.RedirectCheck(verificationToolName)
	}
	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		if intercept.ControlError(err) {
			// A platform refusal says nothing about the target: not a failed verdict.
			return verification.Response{}, &verification.RefusedError{Reason: err.Error()}
		}
		return verification.Response{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifyResponseBody))
	out := verification.Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data, Duration: time.Since(start)}
	if resp.Request != nil && resp.Request.URL != nil {
		out.FinalURL = resp.Request.URL.String()
	}
	return out, nil
}

// transport selects the connection path of one verification request: the
// recording proxy when one is configured (as the http tool does), else a direct
// connection that is pinned to the gate's decision in a gated scope.
func (s verificationSender) transport(ctx context.Context) http.RoundTripper {
	if tr := s.proxyTransport(); tr != nil {
		return egress.Current().Transport(verificationToolName, tr)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	if !intercept.GateOn(ctx) {
		return egress.Current().Transport(verificationToolName, base)
	}
	tr := base.Clone()
	// An environment proxy would be dialled instead of the target.
	tr.Proxy = nil
	tr.DialContext = intercept.PinnedDialer(verificationToolName, true)
	tr.DisableKeepAlives = true
	return egress.Current().Transport(verificationToolName, tr)
}

func (s verificationSender) proxyTransport() *http.Transport {
	raw := strings.TrimSpace(s.proxy)
	if raw == "" {
		return nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	pu, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if s.caCert != "" {
		if pem, err := os.ReadFile(s.caCert); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// SetProxy wires the recording proxy (and its CA) used by verify_finding, the
// same pair WebFetch and Bash use for the run.
func (t *ToolSet) SetProxy(proxy, caCert string) {
	t.verifyProxy, t.verifyCACert = proxy, caCert
}

// VerificationSender returns the engine's Sender for a verification run that is
// not started by an agent, such as a scheduled remediation retest. It applies
// exactly the same controls as verify_finding: the target gate on the rendered
// URL, the redirect gate on every hop, the pinned dialer in a gated scope and
// the egress governor.
func VerificationSender(proxy, caCert string) verification.Sender {
	return verificationSender{proxy: proxy, caCert: caCert}
}

// SetVerificationCallback wires an out-of-band collection endpoint checker. A
// deployment that has no collection service leaves it nil; an OOB probe is then
// not_tested rather than a guess.
func (t *ToolSet) SetVerificationCallback(cb func(ctx context.Context, token string) (bool, error)) {
	t.verifyOOB = cb
}

// SetOOBBase publishes the collection endpoint base to agents so payloads can
// embed the callback URL ({{token}} is replaced with the token; append
// "/<token>" to this base). Empty keeps OOB probes unavailable.
func (t *ToolSet) SetOOBBase(base string) { t.oobBase = strings.TrimRight(base, "/") }

func verificationRequestSchema() map[string]any {
	return obj(map[string]any{
		"method": str("HTTP method (default GET)"),
		"url":    str("absolute target URL; use the exact URL the finding's PoC used"),
		"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "request headers; credential headers are redacted in stored evidence"},
		"body": str("raw request body"),
	}, "url")
}

func boolp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// verifyFinding is the verify_finding tool. It runs inside a task (it needs the
// finding's row and the task's egress scope) and returns the engine's stored run
// plus the finding state the run produced.
func (t *ToolSet) verifyFinding() actool.CoreTool {
	desc := "Actively verify an existing finding with a deterministic check. You supply a baseline (control) request and, optionally, the parameter/payload to inject; the verification engine sends the pair through the platform's own egress path and decides the verdict from fixed comparison rules (reflection, open redirect, database-error differential, timing, protected-marker differential, out-of-band). The verdict is stored as a verification run and the finding's verification_status/poe_level are updated by deterministic rules: confirmed POE>=3 → verified; confirmed below 3 → unverified with the POE raised; rejected → false_positive; likely/suspected → unverified; inconclusive/not_tested/verification_failed leave the finding unchanged. A timeout or a refused target is never recorded as a rejection. Intrusive probes (error/timing/oob) send a payload and need approve_intrusive=true; they remain subject to the task's target gate and pin approval. Out-of-band probes need a deployment-configured collection endpoint (otherwise not_tested). Nothing here proves remediation: a confirmed verdict proves the defect, not a fix."
	if t.oobBase != "" {
		desc += " Out-of-band collection is live: embed \"" + t.oobBase + "/{{token}}\" in the payload (the token is substituted before the request is sent; any HTTP method reaches the sink)."
	}
	return t.writeExpTool(verificationToolName,
		desc,
		obj(map[string]any{
			"finding_id": idp("standalone finding ID (findings.id) to verify; it must belong to this task"),
			"adapter":    str("optional Milestone D adapter id (see GET /api/verification/adapters); omit to select the least intrusive adapter for the vuln_class"),
			"probe": map[string]any{"type": "string", "enum": []string{"reflection", "open_redirect", "error_differential", "timing", "differential", "oob"},
				"description": "comparison rule; omit to select it from the finding's vulnerability class or the adapter"},
			"vuln_class": str("optional vulnerability class override; defaults to the finding's vulnclass"),
			"baseline":   verificationRequestSchema(),
			"test":       verificationRequestSchema(),
			"parameter":  str("parameter to inject when test is omitted"),
			"parameter_in": map[string]any{"type": "string", "enum": []string{"query", "body", "header"},
				"description": "where the parameter lives (default query)"},
			"header":  str("header name when parameter_in=header"),
			"payload": str("value written into the parameter; timing and oob require it ({{token}} is replaced with the OOB token)"),
			"marker":  str("reflection marker; a unique one is generated when omitted"),
			"error_signatures": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "additional database-error substrings to look for (built-in corpus is always used)"},
			"redirect_host":     str("host an open redirect must reach; derived from the payload URL when omitted"),
			"proof_contains":    str("differential: a value only the protected response contains, proving which data was reached"),
			"min_delay_ms":      intp("timing: required median gap in milliseconds (default 2000)"),
			"approve_intrusive": boolp("required true for error/timing/oob probes; confirms a bounded, non-destructive payload was approved"),
			"approve_oob":       boolp("required true for oob probes"),
			"timeout_ms":        intp("per-request timeout in milliseconds (default 15000)"),
			"max_requests":      intp("cap on requests this run may send (default 8)"),
			"include_bodies":    boolp("include stored request/response bodies in the tool result (default false: hashes and status only)"),
		}, "finding_id", "baseline"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID        json.RawMessage     `json:"finding_id"`
				Adapter          string              `json:"adapter"`
				Probe            string              `json:"probe"`
				VulnClass        string              `json:"vuln_class"`
				Baseline         *verifyRequestInput `json:"baseline"`
				Test             *verifyRequestInput `json:"test"`
				Parameter        string              `json:"parameter"`
				ParameterIn      string              `json:"parameter_in"`
				Header           string              `json:"header"`
				Payload          string              `json:"payload"`
				Marker           string              `json:"marker"`
				ErrorSignatures  []string            `json:"error_signatures"`
				RedirectHost     string              `json:"redirect_host"`
				ProofContains    string              `json:"proof_contains"`
				MinDelayMS       int                 `json:"min_delay_ms"`
				ApproveIntrusive bool                `json:"approve_intrusive"`
				ApproveOOB       bool                `json:"approve_oob"`
				TimeoutMS        int                 `json:"timeout_ms"`
				MaxRequests      int                 `json:"max_requests"`
				IncludeBodies    bool                `json:"include_bodies"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id must be a valid standalone finding ID"), nil
			}
			if a.Baseline == nil || strings.TrimSpace(a.Baseline.URL) == "" {
				return actool.Errorf("a baseline request with a URL is required: the engine will not test presence without a control request"), nil
			}
			finding, err := t.ts.Finding(findingID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("cannot read finding %d: %v", findingID, err)), nil
			}
			if finding == nil {
				return actool.Errorf(fmt.Sprintf("finding %d not found", findingID)), nil
			}
			if t.taskID > 0 && (finding.TaskID == nil || *finding.TaskID != t.taskID) {
				return actool.Errorf(fmt.Sprintf("finding %d does not belong to this task; verify it from its own task", findingID)), nil
			}
			probe := verification.Kind(strings.TrimSpace(a.Probe))
			if probe != "" && !verification.ValidKind(probe) {
				return actool.Errorf(fmt.Sprintf("unknown probe %q", a.Probe)), nil
			}
			class := strings.TrimSpace(a.VulnClass)
			if class == "" {
				class = finding.VulnClass
			}
			// Auto-derive the injection point when the caller gave only a
			// baseline: query-param pick + bounded payload for object classes.
			// Underivable cases keep the honest probe refusal.
			if a.Test == nil && strings.TrimSpace(a.Parameter) == "" && a.Baseline != nil {
				if param, paramIn, payload := verification.DeriveInjectionPoint(a.Baseline.request(), class); param != "" {
					a.Parameter, a.ParameterIn, a.Payload = param, paramIn, payload
				}
			}
			if a.ApproveIntrusive && !intrusiveAllowedHook() {
				return actool.Errorf("intrusive verification is disabled by configuration (DEVNOX_INTRUSIVE_VERIFICATION=false)"), nil
			}
			adapter, blockedReason, aerr := selectAdapter(a.Adapter, class, a.ApproveIntrusive, a.Baseline)
			if aerr != nil {
				return actool.Errorf(aerr.Error()), nil
			}
			if probe == "" && adapter.Probe != "" {
				probe = adapter.Probe
			}
			var run *verification.Result
			if blockedReason != "" {
				// The check is valid but this target cannot host it. Record the
				// refusal instead of silently returning: an unrun check is evidence
				// of what did not happen, never a negative result.
				run = &verification.Result{
					State:     verification.NotTested,
					Probe:     probe,
					Refusal:   verification.RefusalRefused,
					Reasoning: blockedReason,
					Limitations: []string{
						"A platform control refused this check before any request was sent; the finding is unchanged.",
					},
				}
			} else {
				spec := verification.Spec{
					Class:            class,
					Probe:            probe,
					Baseline:         a.Baseline.request(),
					Test:             a.Test.request(),
					Parameter:        a.Parameter,
					ParameterIn:      a.ParameterIn,
					Header:           a.Header,
					Payload:          a.Payload,
					Marker:           a.Marker,
					ErrorSignatures:  a.ErrorSignatures,
					RedirectHost:     a.RedirectHost,
					ProofContains:    a.ProofContains,
					MinDelay:         time.Duration(a.MinDelayMS) * time.Millisecond,
					ApproveIntrusive: a.ApproveIntrusive,
					ApproveOOB:       a.ApproveOOB,
					Callback:         t.verifyOOB,
					Timeout:          time.Duration(a.TimeoutMS) * time.Millisecond,
					MaxRequests:      a.MaxRequests,
				}
				var err error
				run, err = verification.Run(ctx, verificationSender{proxy: t.verifyProxy, caCert: t.verifyCACert}, spec)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			outcome := verification.OutcomeOf(run, nil)
			metaAdapter := adapter
			if metaAdapter.ID == "" {
				metaAdapter = adapterForProbe(string(run.Probe))
			}
			comparison, _ := json.Marshal(run.Comparison)
			evidence, _ := json.Marshal(run.Evidence)
			stored, err := t.ts.RecordVerification(ctx, db.FindingVerificationInput{
				FindingID:   findingID,
				TaskID:      t.taskID,
				State:       string(run.State),
				VulnClass:   class,
				Probe:       string(run.Probe),
				POE:         run.POE,
				Comparison:  comparison,
				Reasoning:   run.Reasoning,
				Limitations: run.Limitations,
				Evidence:    evidence,
				Error:       run.Error,
				Requests:    run.Requests,
				Adapter:     metaAdapter.ID,
				Method:      string(metaAdapter.Method),
				Outcome:     string(outcome),
				Risk:        string(metaAdapter.Risk),
				Confidence:  verification.OutcomeConfidence(metaAdapter, outcome),
			})
			if err != nil {
				// The verdict is real but could not be stored; say so instead of
				// pretending the finding was evaluated.
				return actool.Errorf(fmt.Sprintf("the verification ran (%s) but the run could not be stored: %v", run.State, err)), nil
			}
			if t.notify != nil && (run.State == verification.Confirmed || run.State == verification.Likely || run.State == verification.Rejected) {
				t.notify()
			}
			if updated, _ := t.ts.Finding(findingID); updated != nil {
				finding = updated
			}
			return jsonResult(verifyFindingResult(stored, run, finding, a.IncludeBodies))
		})
}

// verifyRequestInput is the JSON form of one request in the tool schema.
type verifyRequestInput struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func (r *verifyRequestInput) request() *verification.Request {
	if r == nil {
		return nil
	}
	h := http.Header{}
	for k, v := range r.Headers {
		if strings.TrimSpace(k) != "" {
			h.Set(k, v)
		}
	}
	req := &verification.Request{Method: r.Method, URL: strings.TrimSpace(r.URL), Header: h}
	if r.Body != "" {
		req.Body = []byte(r.Body)
	}
	return req
}

// selectAdapter resolves the Milestone D adapter for one run. An explicit
// adapter must exist, be supported and carry a probe; an omitted adapter falls
// back to the least intrusive active adapter for the class. A check that is
// valid but cannot run on this target returns a blockedReason so the caller
// records the refusal; an adapter that requires approval is returned unchanged
// and the engine records requires_approval without sending anything. The engine
// remains the authority on the verdict either way.
func selectAdapter(id, class string, approveIntrusive bool, baseline *verifyRequestInput) (verification.Adapter, string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		if a, ok := verification.AdapterForClass(class, approveIntrusive); ok && a.Probe != "" {
			return a, "", nil
		}
		return verification.Adapter{}, "", nil
	}
	a, ok := verification.AdapterByID(id)
	if !ok {
		return verification.Adapter{}, "", fmt.Errorf("unknown adapter %q", id)
	}
	if !a.Supported {
		return verification.Adapter{}, "", fmt.Errorf("adapter %s is declared unsupported: %s", a.ID, a.UnsupportedReason)
	}
	if a.Probe == "" {
		return verification.Adapter{}, "", fmt.Errorf("adapter %s is passive: it analyses recorded evidence and sends no traffic; choose an active adapter or omit the adapter field", a.ID)
	}
	if a.RequiresFixture {
		if baseline == nil || !isLoopbackURL(baseline.URL) {
			return a, fmt.Sprintf("adapter %s is an isolated-fixture proof and must target a loopback fixture, not a remote host; nothing was sent", a.ID), nil
		}
	}
	return a, "", nil
}

// adapterForProbe recovers the adapter metadata for a run whose probe the engine
// selected itself.
func adapterForProbe(probe string) verification.Adapter {
	probe = strings.TrimSpace(probe)
	if probe == "" {
		return verification.Adapter{}
	}
	for _, a := range verification.Adapters() {
		if string(a.Probe) == probe {
			return a
		}
	}
	return verification.Adapter{}
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
}

// verifyFindingResult is the compact tool result: the stored run, a summary of
// each exchange (hashes unless include_bodies), and the finding state the run
// produced.
func verifyFindingResult(stored *db.FindingVerificationRun, run *verification.Result, finding *db.DBFinding, bodies bool) map[string]any {
	ev := make([]map[string]any, 0, len(run.Evidence))
	for _, e := range run.Evidence {
		item := map[string]any{
			"side":            e.Side,
			"request_method":  e.Request.Method,
			"request_url":     e.Request.URL,
			"request_sha256":  e.Request.SHA256,
			"response_status": e.Response.Status,
			"response_sha256": e.Response.SHA256,
			"duration_ms":     e.Response.DurationMS,
			"final_url":       e.Response.FinalURL,
			"body_truncated":  e.Request.BodyTruncated || e.Response.BodyTruncated,
		}
		if e.Response.Error != "" {
			item["error"] = e.Response.Error
		}
		if bodies {
			item["request_headers"] = e.Request.Headers
			item["request_body"] = e.Request.Body
			item["response_headers"] = e.Response.Headers
			item["response_body"] = e.Response.Body
		}
		ev = append(ev, item)
	}
	out := map[string]any{
		"verification_id": stored.ID,
		"finding_id":      stored.FindingID,
		"state":           run.State,
		"probe":           run.Probe,
		"poe":             run.POE,
		"adapter":         stored.Adapter,
		"method":          stored.Method,
		"outcome":         stored.Outcome,
		"risk":            stored.Risk,
		"confidence":      stored.Confidence,
		"reasoning":       run.Reasoning,
		"comparison":      run.Comparison,
		"limitations":     run.Limitations,
		"evidence":        ev,
		"requests":        run.Requests,
		"note":            storedReasoningNote(stored),
	}
	if finding != nil {
		out["finding"] = map[string]any{
			"verification_status": finding.VerificationStatus,
			"poe_level":           finding.PoELevel,
			"status":              finding.Status,
		}
	}
	if run.Error != "" {
		out["error"] = run.Error
	}
	return out
}

func storedReasoningNote(run *db.FindingVerificationRun) string {
	if run == nil {
		return ""
	}
	return run.State + " verification #" + strconv.FormatInt(run.ID, 10) + " stored"
}
