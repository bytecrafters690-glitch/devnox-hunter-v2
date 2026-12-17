// Package probe implements the Step-9 missing-class primitives: bounded,
// deterministic, gated vulnerability-class checks that replay crafted requests
// through the platform's Sender (target gate + pinned dialer + egress proxy —
// the same path verify_finding and identity_diff use). Every check emits a
// structured Hit with verdict hit|miss|inconclusive|error; nothing here writes
// findings — hits are candidates for verify_finding.
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/verification"
)

// Hit is one probe observation.
type Hit struct {
	Probe   string `json:"probe"`   // variant name inside the class
	Verdict string `json:"verdict"` // hit | miss | inconclusive | error
	Signal  string `json:"signal"`  // what was observed
	Detail  string `json:"detail,omitempty"`
}

// Result aggregates one class run.
type Result struct {
	Class    string `json:"class"`
	Endpoint string `json:"endpoint"`
	Param    string `json:"param,omitempty"`
	Requests int    `json:"requests"`
	Hits     []Hit  `json:"hits"`
}

// Env is the shared probe context: the gated sender plus request accounting.
type Env struct {
	Sender verification.Sender
	Max    int // request budget for the whole call (0 = 40)
	sent   int
}

// Sent reports how many requests the env has transmitted.
func (e *Env) Sent() int { return e.sent }

func (e *Env) budget() int {
	if e.Max <= 0 {
		return 40
	}
	return e.Max
}

// Send transmits one request through the gated sender, counting it against the
// call budget. Over-budget sends return an error hit, never a silent skip.
func (e *Env) Send(ctx context.Context, req verification.Request) (verification.Response, error) {
	if e.sent >= e.budget() {
		return verification.Response{}, fmt.Errorf("probe request budget exhausted (%d)", e.budget())
	}
	e.sent++
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	return e.Sender.Do(ctx, req)
}

// Spec describes the request template a check mutates.
type Spec struct {
	Method   string
	URL      string
	Header   http.Header
	Body     []byte
	Param    string // parameter name to inject into
	Location string // query (default) | body | header | path | json
}

// WithParam returns a copy of spec with param set to value at Location.
// query: url.Values; body: form-encoded or JSON field; header: Header[name];
// path: replaces a literal {param} segment in the URL; json: top-level JSON key.
func (s Spec) WithParam(value string) (verification.Request, error) {
	req := verification.Request{Method: s.Method, URL: s.URL, Header: cloneHeader(s.Header), Body: append([]byte(nil), s.Body...), NoRedirect: true}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	loc := strings.ToLower(s.Location)
	if loc == "" {
		loc = "query"
	}
	switch loc {
	case "query":
		u, err := url.Parse(req.URL)
		if err != nil {
			return req, err
		}
		q := u.Query()
		q.Set(s.Param, value)
		u.RawQuery = q.Encode()
		req.URL = u.String()
	case "header":
		if req.Header == nil {
			req.Header = http.Header{}
		}
		req.Header.Set(s.Param, value)
	case "body":
		ct := req.Header.Get("Content-Type")
		if strings.Contains(strings.ToLower(ct), "json") {
			var m map[string]any
			if len(req.Body) > 0 {
				if err := json.Unmarshal(req.Body, &m); err != nil {
					return req, fmt.Errorf("json body: %w", err)
				}
			}
			if m == nil {
				m = map[string]any{}
			}
			m[s.Param] = value
			b, err := json.Marshal(m)
			if err != nil {
				return req, err
			}
			req.Body = b
		} else {
			form, err := url.ParseQuery(string(req.Body))
			if err != nil {
				return req, err
			}
			form.Set(s.Param, value)
			req.Body = []byte(form.Encode())
			if req.Header == nil {
				req.Header = http.Header{}
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	case "json":
		var m map[string]any
		if len(req.Body) > 0 {
			if err := json.Unmarshal(req.Body, &m); err != nil {
				return req, fmt.Errorf("json body: %w", err)
			}
		}
		if m == nil {
			m = map[string]any{}
		}
		m[s.Param] = value
		b, err := json.Marshal(m)
		if err != nil {
			return req, err
		}
		req.Body = b
		if req.Header == nil {
			req.Header = http.Header{}
		}
		req.Header.Set("Content-Type", "application/json")
	case "path":
		ph := "{" + s.Param + "}"
		if !strings.Contains(req.URL, ph) {
			return req, fmt.Errorf("path param %q: URL has no {%s} placeholder", s.Param, s.Param)
		}
		req.URL = strings.ReplaceAll(req.URL, ph, url.PathEscape(value))
	default:
		return req, fmt.Errorf("unknown injection location %q", loc)
	}
	return req, nil
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
