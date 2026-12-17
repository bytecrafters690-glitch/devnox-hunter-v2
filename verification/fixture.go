// Fixture runner: proves an adapter against a controlled local fixture.
//
// A fixture is a loopback-only HTTP target an operator or a test controls. The
// runner refuses any non-loopback target before a request is built, runs the
// engine through a Sender that can only reach loopback, stores the same evidence
// the production path stores, and performs the adapter's declared cleanup.
// A pass here proves the engine's detection path, never a production target.
package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// FixtureTarget is one controlled fixture and the request shapes it expects.
// BaseURL and every request URL must be loopback.
type FixtureTarget struct {
	Name     string
	BaseURL  string
	Baseline Request
	// Test overrides the derived test request. When nil the engine derives it
	// from Baseline, Parameter and Payload.
	Test          *Request
	Parameter     string
	ParameterIn   string
	HeaderName    string
	Payload       string
	ProofContains string
	RedirectHost  string
	MinDelay      time.Duration
	// Timeout bounds each request; the adapter's own bound is also applied.
	Timeout          time.Duration
	ApproveIntrusive bool
	ApproveOOB       bool
	Callback         func(ctx context.Context, token string) (bool, error)
	// Cleanup is run after the probe, whatever its verdict.
	Cleanup func() error
}

// FixtureOutcome is the stored record of one fixture proof.
type FixtureOutcome struct {
	Adapter        string  `json:"adapter"`
	AdapterVersion string  `json:"adapter_version"`
	Fixture        string  `json:"fixture"`
	Outcome        Outcome `json:"outcome"`
	State          State   `json:"state"`
	Probe          Kind    `json:"probe,omitempty"`
	Requests       int     `json:"requests"`
	EvidenceCount  int     `json:"evidence_count"`
	// EvidenceDigest covers the stored exchanges, so two proofs of the same
	// fixture can be compared without diffing bodies.
	EvidenceDigest string `json:"evidence_digest"`
	CleanupRan     bool   `json:"cleanup_ran"`
	CleanupError   string `json:"cleanup_error,omitempty"`
	Reasoning      string `json:"reasoning"`
	Note           string `json:"note"`
}

// RunFixture executes one adapter against a controlled fixture. An unknown,
// unsupported, passive or non-fixture-safe adapter produces an explicit
// outcome; a programmer error (nil sender) is returned as an error.
func RunFixture(ctx context.Context, adapterID string, target FixtureTarget, sender Sender) (*FixtureOutcome, error) {
	if sender == nil {
		return nil, errors.New("verification: fixture runner needs a sender")
	}
	out := &FixtureOutcome{Adapter: strings.TrimSpace(adapterID), Fixture: target.Name}
	adapter, ok := AdapterByID(adapterID)
	if !ok {
		out.Outcome = OutcomeUnsupported
		out.State = NotTested
		out.Reasoning = fmt.Sprintf("adapter %q is not part of the contract", adapterID)
		return out, nil
	}
	out.AdapterVersion = adapter.Version
	if !adapter.Supported {
		out.Outcome = OutcomeUnsupported
		out.State = NotTested
		out.Reasoning = "adapter " + adapter.ID + " is declared unsupported: " + adapter.UnsupportedReason
		return out, nil
	}
	if adapter.Method == MethodPassive {
		out.Outcome = OutcomeUnsupported
		out.State = NotTested
		out.Reasoning = "adapter " + adapter.ID + " is passive: it reads recorded evidence and cannot be proven against a fixture"
		return out, nil
	}
	if !adapter.RequiresFixture {
		out.Note = "adapter " + adapter.ID + " is not fixture-only; the runner still refuses any non-loopback target"
	}
	if err := fixtureLoopback(target); err != nil {
		out.Outcome = OutcomeBlocked
		out.State = NotTested
		out.Reasoning = "fixture refused before any request was built: " + err.Error()
		out.Note = "A fixture proof must target a loopback service; nothing was sent."
		runFixtureCleanup(out, target)
		return out, nil
	}
	timeout := target.Timeout
	if timeout <= 0 {
		timeout = time.Duration(adapter.TimeoutSeconds) * time.Second
	}
	maxReq := adapter.Resources.MaxRequests
	if maxReq <= 0 {
		maxReq = defaultMaxReq
	}
	spec := Spec{
		Class:            adapter.Class,
		Probe:            adapter.Probe,
		Baseline:         &target.Baseline,
		Test:             target.Test,
		Parameter:        target.Parameter,
		ParameterIn:      target.ParameterIn,
		Header:           target.HeaderName,
		Payload:          target.Payload,
		ProofContains:    target.ProofContains,
		RedirectHost:     target.RedirectHost,
		MinDelay:         target.MinDelay,
		ApproveIntrusive: target.ApproveIntrusive,
		ApproveOOB:       target.ApproveOOB,
		Callback:         target.Callback,
		Timeout:          timeout,
		MaxRequests:      maxReq,
	}
	res, err := Run(ctx, sender, spec)
	if err != nil {
		return nil, err
	}
	out.State = res.State
	out.Probe = res.Probe
	out.Requests = res.Requests
	out.EvidenceCount = len(res.Evidence)
	out.EvidenceDigest = fixtureDigest(res.Evidence)
	out.Outcome = OutcomeOf(res, nil)
	out.Reasoning = res.Reasoning
	runFixtureCleanup(out, target)
	return out, nil
}

func runFixtureCleanup(out *FixtureOutcome, target FixtureTarget) {
	if target.Cleanup == nil {
		return
	}
	out.CleanupRan = true
	if err := target.Cleanup(); err != nil {
		out.CleanupError = err.Error()
	}
}

func fixtureDigest(evidence []Evidence) string {
	if len(evidence) == 0 {
		return ""
	}
	b, err := json.Marshal(evidence)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fixtureLoopback refuses a target that is not a loopback HTTP(S) URL.
func fixtureLoopback(t FixtureTarget) error {
	urls := []string{t.BaseURL, t.Baseline.URL}
	if t.Test != nil {
		urls = append(urls, t.Test.URL)
	}
	for _, raw := range urls {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid fixture URL %q", raw)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("fixture URL %q must be http(s)", raw)
		}
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("fixture host %q is not loopback", u.Hostname())
		}
	}
	if strings.TrimSpace(t.Baseline.URL) == "" {
		return errors.New("a fixture baseline request URL is required")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch h {
	case "localhost", "::1":
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// LoopbackSender is a Sender that can only reach loopback addresses. It is the
// transport of the fixture runner and of the tests, never the production path:
// production verification keeps using the platform's gated sender.
type LoopbackSender struct {
	Client  *http.Client
	Timeout time.Duration
}

// Do performs one request and refuses anything that is not loopback, including
// a redirect hop that leaves loopback.
func (s LoopbackSender) Do(ctx context.Context, req Request) (Response, error) {
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return Response{}, &RefusedError{Reason: "fixture sender needs an absolute http(s) URL"}
	}
	if !isLoopbackHost(u.Hostname()) {
		return Response{}, &RefusedError{Reason: "fixture sender refuses non-loopback host " + u.Hostname()}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	cctx := ctx
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = strings.NewReader(string(req.Body))
	}
	hreq, err := http.NewRequestWithContext(cctx, method, req.URL, body)
	if err != nil {
		return Response{}, err
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			hreq.Header.Add(k, v)
		}
	}
	client := http.Client{}
	if s.Client != nil {
		client = *s.Client
	}
	if req.NoRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		client.CheckRedirect = func(next *http.Request, _ []*http.Request) error {
			if !isLoopbackHost(next.URL.Hostname()) {
				return &RefusedError{Reason: "fixture redirect leaves loopback to " + next.URL.Hostname()}
			}
			return nil
		}
	}
	start := time.Now()
	resp, err := client.Do(hreq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	out := Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: data, Duration: time.Since(start)}
	if resp.Request != nil && resp.Request.URL != nil {
		out.FinalURL = resp.Request.URL.String()
	}
	return out, nil
}
