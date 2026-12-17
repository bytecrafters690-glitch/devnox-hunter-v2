package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/httpseq"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// http_sequence runs an ordered, stateful HTTP sequence: one client with one
// cookie jar, each step rendered from variables extracted out of earlier
// responses, every request through the target gate, the redirect policy, the
// pinned dialer or the recording proxy, and the egress governor. Each step the
// recording proxy captures comes back with its real traffic id, so the sequence
// is evidence a finding can be bound to — not just text.
const httpSequenceToolName = "http_sequence"

// SequenceCapture is the traffic store seen from http_sequence (implemented by
// *traffic.Traffic). nil means capture is off: the tool then refuses, because a
// sequence without recorded exchanges cannot become evidence.
type SequenceCapture interface {
	// CaptureTagHeader names the internal header a request carries so the
	// recording proxy can resolve its exchange.
	CaptureTagHeader() string
	CaptureTag() (string, error)
	ExchangeIDForTag(tag string, wait time.Duration) (string, bool)
	ReleaseCaptureTag(tag string)
}

// SetSequenceCapture wires the evidence capture used by http_sequence. nil =
// traffic capture is off, and the tool reports that instead of running.
func (t *ToolSet) SetSequenceCapture(c SequenceCapture) { t.seqCapture = c }

const (
	defaultSequenceTimeout = 15 * time.Second
	maxSequenceTimeout     = 60 * time.Second
	defaultSequenceBody    = 2 << 20
)

// sequenceDropped are request headers net/http computes itself; sending them
// could contradict the body actually written.
var sequenceDropped = map[string]bool{
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Connection":        true,
	"Proxy-Connection":  true,
	"Keep-Alive":        true,
	"Trailer":           true,
	"Upgrade":           true,
}

func (t *ToolSet) httpSequence() actool.CoreTool {
	stepSchema := obj(map[string]any{
		"method": str("HTTP method (default GET)"),
		"url":    str("absolute http/https URL; {{name}} is replaced with a variable value"),
		"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "request headers; values may use {{name}}"},
		"body": str("raw request body; {{name}} is replaced with a variable value"),
		"extract": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
			"description": "variable name -> regexp run over this step's response body; the first capture group (or the whole match) becomes the variable for later steps. A pattern that does not match stops the sequence at this step."},
	}, "url")
	return writeTool(httpSequenceToolName,
		"Run an ordered, stateful HTTP sequence against one target: one client and one cookie jar, so a login (or any Set-Cookie response) carries into the next step. Steps run in order; {{name}} in a URL, header or body is replaced by a variable from the call or extracted from an earlier response (extract: name -> regexp). Every request goes through the platform's egress path: the rendered-URL target gate, the pinned dialer (or the recording proxy when capture is on), and the egress governor. Redirects are NOT followed: a 3xx returns its Location and cookie state, so the next hop can be an explicit step. The first failed step (transport error, refused target, missing variable, extraction with no match) stops the sequence; no later step runs with stale state. When traffic capture is on, each step returns its real traffic_id — bind proof/verification steps with report_finding traffic_refs or bind_finding_traffic; the tool itself writes nothing. Extracted values and cookie values are never returned (names only), and a short redacted preview of each response is included. The tool does not prove a vulnerability or a fix.",
		obj(map[string]any{
			"steps": map[string]any{"type": "array", "minItems": 1, "maxItems": 20,
				"description": "ordered steps, at most 20", "items": stepSchema},
			"variables": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
				"description": "initial variables available to every step template (credentials, paths, payloads)"},
			"timeout_ms": intp("per-request timeout in milliseconds (default 15000, maximum 60000)"),
		}, "steps"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Steps     []sequenceStepInput `json:"steps"`
				Variables map[string]string   `json:"variables"`
				TimeoutMS int                 `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.seqCapture == nil {
				return actool.Errorf("http_sequence needs traffic capture to record the sequence as evidence; traffic capture is off (or no recording proxy is available), so the steps would not be bindable. Enable traffic capture first, or send the requests manually and keep their traffic IDs."), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = defaultSequenceTimeout
			}
			if timeout > maxSequenceTimeout {
				timeout = maxSequenceTimeout
			}
			steps := make([]httpseq.Step, 0, len(a.Steps))
			for _, s := range a.Steps {
				steps = append(steps, httpseq.Step{Method: s.Method, URL: s.URL, Headers: s.Headers, Body: s.Body, Extract: s.Extract})
			}
			limits := httpseq.DefaultLimits()
			if err := httpseq.Validate(steps, a.Variables, limits); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			send := t.sequenceSender(ctx, timeout, limits)
			res, err := httpseq.Run(ctx, steps, a.Variables, send, limits)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"completed": res.Completed,
				"steps":     res.Steps,
				"variables": res.Variables,
				"note":      "Each traffic_id names the recorded exchange of that step; bind the steps that prove the finding with report_finding traffic_refs (role baseline/proof/verification/supporting) or bind_finding_traffic. Extracted and cookie values are not returned.",
			}
			if res.StoppedAt > 0 {
				out["stopped_at"] = res.StoppedAt
				out["error"] = res.Error
			}
			return jsonResult(out)
		})
}

type sequenceStepInput struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Extract map[string]string `json:"extract"`
}

// sequenceSender builds the Sender of one run: a client with its own cookie jar
// that never follows redirects, so every request is exactly one recorded
// exchange and the next hop is an explicit step.
func (t *ToolSet) sequenceSender(ctx context.Context, timeout time.Duration, limits httpseq.Limits) httpseq.SendFunc {
	jar, _ := cookiejar.New(nil)
	tr := t.sequenceTransport(ctx)
	client := &http.Client{
		Transport:     tr,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, o httpseq.Outbound) httpseq.Inbound {
		if res := intercept.GateRenderedURL(ctx, httpSequenceToolName, o.URL); res.Code != "" {
			return httpseq.Inbound{Err: guard.TargetBlockMessage(res)}
		}
		u, err := url.Parse(o.URL)
		if err != nil || u.Host == "" {
			return httpseq.Inbound{Err: "invalid URL: " + o.URL}
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		header := http.Header{}
		for k, vs := range o.Header {
			if sequenceDropped[http.CanonicalHeaderKey(k)] {
				continue
			}
			for _, v := range vs {
				header.Add(k, v)
			}
		}
		var tag string
		if t.seqCapture != nil {
			if tg, err := t.seqCapture.CaptureTag(); err == nil {
				tag = tg
				header.Set(t.seqCapture.CaptureTagHeader(), tg)
			}
		}
		defer func() {
			if tag != "" {
				t.seqCapture.ReleaseCaptureTag(tag)
			}
		}()

		var body io.Reader
		if len(o.Body) > 0 {
			body = strings.NewReader(string(o.Body))
		}
		req, err := http.NewRequestWithContext(reqCtx, o.Method, o.URL, body)
		if err != nil {
			return httpseq.Inbound{Err: "invalid request: " + err.Error()}
		}
		req.Header = header
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			// A platform refusal (gate, pin) says nothing about the target;
			// either way the step did not complete.
			return httpseq.Inbound{Err: err.Error()}
		}
		defer resp.Body.Close()
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(limits.MaxBody)+1))
		if readErr != nil {
			return httpseq.Inbound{Err: "reading response: " + readErr.Error()}
		}
		truncated := false
		if len(data) > limits.MaxBody {
			data = data[:limits.MaxBody]
			truncated = true
		}
		in := httpseq.Inbound{
			Status:     resp.StatusCode,
			Header:     resp.Header.Clone(),
			Body:       data,
			Truncated:  truncated,
			DurationMS: time.Since(start).Milliseconds(),
			CookiesSet: cookieNames(resp.Header),
		}
		if tag != "" {
			if id, ok := t.seqCapture.ExchangeIDForTag(tag, 5*time.Second); ok {
				in.TrafficID, in.Recorded = id, true
			}
		}
		return in
	}
}

// sequenceTransport selects the connection path exactly as verify_finding does:
// the recording proxy when one is configured (which exits through the global
// egress proxy), else a direct connection pinned to the gate's decision.
func (t *ToolSet) sequenceTransport(ctx context.Context) http.RoundTripper {
	if tr := t.sequenceProxyTransport(); tr != nil {
		return egress.Current().Transport(httpSequenceToolName, tr)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	if !intercept.GateOn(ctx) {
		return egress.Current().Transport(httpSequenceToolName, base)
	}
	tr := base.Clone()
	tr.Proxy = nil // an environment proxy would be dialled instead of the target
	tr.DialContext = intercept.PinnedDialer(httpSequenceToolName, true)
	tr.DisableKeepAlives = true
	return egress.Current().Transport(httpSequenceToolName, tr)
}

func (t *ToolSet) sequenceProxyTransport() *http.Transport {
	raw := strings.TrimSpace(t.verifyProxy)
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
	if t.verifyCACert != "" {
		if pem, err := os.ReadFile(t.verifyCACert); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// cookieNames lists the cookies a response set, without their values.
func cookieNames(h http.Header) []string {
	seen := map[string]bool{}
	for _, line := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		return nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
