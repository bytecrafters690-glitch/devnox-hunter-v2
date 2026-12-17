// Package diff is the differential identity-matrix engine (Step 7). It replays
// one request template across a set of identities (anonymous, userA, userB,
// admin, ...) and scores how differently each identity's response looks after
// normalization. Divergence between identities on the same resource is the
// signal for IDOR/BOLA, mass assignment, forced browsing and auth bypass.
//
// The package is transport-agnostic: callers inject a verification.Sender so
// every request still goes through the platform's target gate, pinned dialer
// and egress proxy — the same controls verify_finding uses.
package diff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/verification"
)

// Identity is one replay principal. Headers carry its credentials — typically
// a Cookie and/or Authorization header obtained earlier (login flow,
// http_sequence, browser session). An empty Headers slice is the anonymous
// identity and should be listed first: every other identity is compared to it
// and to each other.
type Identity struct {
	Name    string            `json:"name"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Request is the template replayed once per identity. Body is sent verbatim
// to every identity (the caller parameterises it, e.g. an object id).
type Request struct {
	Method string            `json:"method"`
	URL    string            `json:"url"`
	Header map[string]string `json:"header,omitempty"`
	Body   string            `json:"body,omitempty"`
}

// Options bounds one matrix run.
type Options struct {
	// Timeout bounds each request. Zero means 15s.
	Timeout time.Duration
	// MaxBody caps the response body kept for normalization/scoring per cell.
	// Zero means 256 KiB.
	MaxBody int
	// MaxIdentities caps the matrix width. Zero means 8.
	MaxIdentities int
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 256 << 10
	}
	if o.MaxIdentities <= 0 {
		o.MaxIdentities = 8
	}
	return o
}

// Cell is one identity's observed response.
type Cell struct {
	Identity    string              `json:"identity"`
	Status      int                 `json:"status"`
	Bytes       int                 `json:"bytes"`
	DurationMS  int64               `json:"duration_ms"`
	BodySHA256  string              `json:"body_sha256"`
	NormSHA256  string              `json:"norm_sha256"`
	SetCookies  int                 `json:"set_cookies"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Error       string              `json:"error,omitempty"`
}

// PairDiff is the scored divergence between two identities' responses.
type PairDiff struct {
	A            string   `json:"a"`
	B            string   `json:"b"`
	StatusDelta  int      `json:"status_delta"`
	LengthRatio  float64  `json:"length_ratio"`  // min/max body bytes, 0 when either empty
	Similarity   float64  `json:"similarity"`    // 0..1 on normalized bodies
	TimingRatio  float64  `json:"timing_ratio"`  // slower/faster, capped at 10
	HeaderDelta  []string `json:"header_delta"`  // header names whose values differ
	Score        float64  `json:"score"`         // 0..1 divergence
	Signals      []string `json:"signals"`
}

// Result is one matrix run.
type Result struct {
	Request    Request    `json:"request"`
	Identities []Identity `json:"identities"`
	Cells      []Cell     `json:"cells"`
	Pairs      []PairDiff `json:"pairs"`
	// Confidence is the maximum pairwise divergence score (0..1).
	Confidence float64 `json:"confidence"`
	// Verdict: "uniform" (<0.4), "partial" (0.4-0.7), "divergent" (>0.7) —
	// the same bands the master loop uses for candidate selection.
	Verdict string `json:"verdict"`
}

// Runner executes matrices through an injected sender.
type Runner struct {
	Sender verification.Sender
	Opts   Options
}

// Sender is the transport contract — verification.Sender satisfies it.
type Sender = verification.Sender

// Run replays req once per identity, in order, and scores every pair.
// Per-identity cookie jars persist Set-Cookie across the matrix so a login
// response captured during the run refreshes that identity's session.
func (r *Runner) Run(ctx context.Context, req Request, ids []Identity) (*Result, error) {
	if r.Sender == nil {
		return nil, fmt.Errorf("diff: nil sender")
	}
	opts := r.Opts.withDefaults()
	if len(ids) == 0 {
		return nil, fmt.Errorf("diff: no identities")
	}
	if len(ids) > opts.MaxIdentities {
		ids = ids[:opts.MaxIdentities]
	}
	res := &Result{Request: req, Identities: append([]Identity(nil), ids...)}

	// Per-identity cookie jars, seeded from each identity's Cookie header and
	// updated from Set-Cookie on every response (the "refresh" half of jars).
	jars := make([]map[string]string, len(ids))
	for i, id := range ids {
		jars[i] = parseCookieHeader(headerValue(id.Headers, "Cookie"))
	}

	bodies := make([][]byte, len(ids))
	for i, id := range ids {
		cell, body := r.do(ctx, req, id, jars[i], opts)
		res.Cells = append(res.Cells, cell)
		bodies[i] = body
	}

	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			res.Pairs = append(res.Pairs, ScorePair(res.Cells[i], res.Cells[j], bodies[i], bodies[j], res.Cells[i].Headers, res.Cells[j].Headers))
		}
	}
	res.Confidence, res.Verdict = Summarize(res.Pairs)
	return res, nil
}

func (r *Runner) do(ctx context.Context, req Request, id Identity, jar map[string]string, opts Options) (Cell, []byte) {
	cell := Cell{Identity: id.Name}
	vreq := verification.Request{
		Method: strings.ToUpper(strings.TrimSpace(req.Method)),
		URL:    strings.TrimSpace(req.URL),
		Header: http.Header{},
		Body:   []byte(req.Body),
	}
	if vreq.Method == "" {
		vreq.Method = http.MethodGet
	}
	for k, v := range req.Header {
		vreq.Header.Set(k, v)
	}
	for k, v := range id.Headers {
		lk := strings.ToLower(k)
		if lk == "cookie" {
			continue // cookies come from the jar below
		}
		vreq.Header.Set(k, v)
	}
	if len(jar) > 0 {
		vreq.Header.Set("Cookie", joinCookies(jar))
	}

	rctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	resp, err := r.Sender.Do(rctx, vreq)
	if err != nil {
		cell.Error = err.Error()
		return cell, nil
	}
	body := resp.Body
	if len(body) > opts.MaxBody {
		body = body[:opts.MaxBody]
	}
	cell.Status = resp.Status
	cell.Bytes = len(resp.Body)
	cell.DurationMS = resp.Duration.Milliseconds()
	cell.BodySHA256 = sha256hex(resp.Body)
	cell.NormSHA256 = sha256hex(Normalize(body))
	cell.Headers = map[string][]string(resp.Header)
	// Refresh the jar from Set-Cookie so the next request under this identity
	// carries the rotated session.
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if c, err := http.ParseSetCookie(sc); err == nil && c.Name != "" {
			jar[c.Name] = c.Value
			cell.SetCookies++
		}
	}
	return cell, body
}

// headerValue is a case-insensitive header lookup on a plain map.
func headerValue(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func parseCookieHeader(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if i := strings.IndexByte(part, '='); i > 0 {
			out[strings.TrimSpace(part[:i])] = strings.TrimSpace(part[i+1:])
		}
	}
	return out
}

func joinCookies(jar map[string]string) string {
	keys := make([]string, 0, len(jar))
	for k := range jar {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+jar[k])
	}
	return strings.Join(parts, "; ")
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
