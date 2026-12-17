// Package verification runs active, deterministic checks for a finding.
//
// The package owns the verdict: it sends a baseline/test request pair through a
// Sender the caller provides, compares what came back with fixed rules, and
// maps the observation to one of a small, explicit set of states. The model
// supplies the requests and the payloads; it never supplies the verdict, the
// evidence or the POE level. A timeout, a refused target or a cancelled run is
// reported as such — never as "no vulnerability".
//
// The package has no database, network or agent dependency: a caller can run a
// probe against a fake Sender (tests) or against an HTTP client that enforces
// the target gate and the egress governor.
package verification

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// State is the verdict of one verification run. The set is closed; callers may
// persist these strings and match on them.
type State string

const (
	// Confirmed: the probe observed the evidence the check is designed to see
	// (an unescaped marker, an injected SQL error, an external Location, a
	// callback, a protected marker only present in the test response).
	Confirmed State = "confirmed"
	// Likely: the observation strongly suggests the defect but does not prove
	// the specific exploit (a 5xx change, an external redirect, a timing gap
	// below the full threshold).
	Likely State = "likely"
	// Suspected: a weak, non-actionable signal that deserves a human look.
	Suspected State = "suspected"
	// Rejected: the pair is comparable and the expected evidence is absent or
	// pre-exists in the baseline. The defect did not reproduce in this run.
	Rejected State = "rejected"
	// Inconclusive: the requests ran but the observation cannot decide either
	// way (for example an OOB callback that never arrived may be an egress
	// block, not a clean target).
	Inconclusive State = "inconclusive"
	// NotTested: the probe was not sent — scope refusal, missing approval,
	// missing baseline/test, cancellation before completion, or no collection
	// endpoint for an OOB check.
	NotTested State = "not_tested"
	// VerificationFailed: at least one request could not complete (timeout,
	// connection error, cancellation mid-pair). This is never "clean".
	VerificationFailed State = "verification_failed"
)

// ValidState reports whether s is one of the seven states.
func ValidState(s string) bool {
	switch State(s) {
	case Confirmed, Likely, Suspected, Rejected, Inconclusive, NotTested, VerificationFailed:
		return true
	}
	return false
}

// Kind is the deterministic check a run performs. It is selected by the
// vulnerability class (PolicyFor) or supplied explicitly by the caller.
type Kind string

const (
	KindReflection   Kind = "reflection"
	KindOpenRedirect Kind = "open_redirect"
	KindError        Kind = "error_differential"
	KindTiming       Kind = "timing"
	KindDifferential Kind = "differential"
	KindOOB          Kind = "oob"
	KindUnknown      Kind = ""
)

// ValidKind reports whether k names a probe the engine implements.
func ValidKind(k Kind) bool {
	switch k {
	case KindReflection, KindOpenRedirect, KindError, KindTiming, KindDifferential, KindOOB:
		return true
	}
	return false
}

// Policy is what the engine assumes for a vulnerability class when the caller
// does not name a probe.
type Policy struct {
	Kind      Kind
	Intrusive bool
	// MaxPOE is the highest proof-of-exploit level a confirmed result of this
	// kind can reach. Structural observations (reflection, redirect, error) top
	// out below the level the platform requires for "verified"; extraction and
	// callback observations reach it.
	MaxPOE int
	Note   string
}

// PolicyFor maps a vulnerability class (free text, as reported by an agent) to
// a probe. Unknown classes get the differential probe: it is the only one that
// can confirm data extraction without running an intrusive payload.
func PolicyFor(class string) Policy {
	c := strings.ToLower(strings.TrimSpace(class))
	c = strings.NewReplacer("_", " ", "-", " ", "/", " ", "  ", " ").Replace(c)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(c, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("blind") && has("sql", "injection", "sqli"):
		return Policy{Kind: KindTiming, Intrusive: true, MaxPOE: 1, Note: "blind SQL injection timing check"}
	case has("ssrf", "xxe", "command injection", "os command", "rce", "remote code execution", "deserialization", "ssti", "template injection"):
		return Policy{Kind: KindOOB, Intrusive: true, MaxPOE: 3, Note: "out-of-band interaction check"}
	case has("sql", "sqli", "injection"):
		return Policy{Kind: KindError, Intrusive: true, MaxPOE: 1, Note: "error-based injection differential"}
	case has("open redirect", "unvalidated redirect"):
		return Policy{Kind: KindOpenRedirect, Intrusive: false, MaxPOE: 2, Note: "Location header check"}
	case has("xss", "cross site scripting", "cross-site scripting", "reflected"):
		return Policy{Kind: KindReflection, Intrusive: false, MaxPOE: 2, Note: "unescaped reflection check"}
	case has("idor", "bola", "access control", "authorization", "authorisation", "authz", "privilege escalation", "object reference", "broken access"):
		return Policy{Kind: KindDifferential, Intrusive: false, MaxPOE: 3, Note: "baseline/test differential check"}
	case has("timing", "race"):
		return Policy{Kind: KindTiming, Intrusive: true, MaxPOE: 1, Note: "timing differential"}
	default:
		return Policy{Kind: KindDifferential, Intrusive: false, MaxPOE: 3, Note: "baseline/test differential check"}
	}
}

// Intrusive reports whether k sends a payload that can alter, inject into or
// time the target. The caller must obtain explicit approval for those.
func Intrusive(k Kind) bool {
	switch k {
	case KindError, KindTiming, KindOOB:
		return true
	}
	return false
}

// defaultMaxPOE is the highest POE a confirmed result of k can reach when the
// caller names the probe explicitly and no class policy applies.
func defaultMaxPOE(k Kind) int {
	switch k {
	case KindReflection, KindOpenRedirect:
		return 2
	case KindError, KindTiming:
		return 1
	case KindDifferential, KindOOB:
		return 3
	}
	return 0
}

// Request is one HTTP request the engine sends. NoRedirect stops the client
// from following a 3xx so the engine can inspect the Location header.
type Request struct {
	Method     string
	URL        string
	Header     http.Header
	Body       []byte
	NoRedirect bool
}

// Response is what the sender observed. Duration is wall-clock time measured by
// the sender around the exchange.
type Response struct {
	Status   int
	Header   http.Header
	Body     []byte
	Duration time.Duration
	FinalURL string
}

// Sender performs one request. Its context carries the target-gate scope; an
// implementation must apply the same gate and egress rules as every other
// platform-owned HTTP path.
type Sender interface {
	Do(ctx context.Context, req Request) (Response, error)
}

// RefusedError reports that a request was not sent because a platform control
// refused it (the target gate, a block rule, a missing approval). The engine
// turns it into NotTested, not into a failed or rejected verdict.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return e.Reason }

// Spec is one verification run.
type Spec struct {
	// Class selects the policy when Probe is empty.
	Class string
	// Probe overrides the policy.
	Probe Kind

	// Baseline is the control request. It is required for every probe.
	Baseline *Request
	// Test is the request carrying the payload. When nil, the engine derives it
	// from Baseline by replacing Parameter with Payload.
	Test *Request

	// Parameter and ParameterIn locate the injection point used to derive Test:
	// "query" (default), "body" (form-encoded only) or "header" (Header names it).
	Parameter   string
	ParameterIn string
	Header      string
	// Payload overrides the value written into the parameter. Empty selects the
	// per-kind default (marker, redirect URL, quote); timing and OOB require it.
	Payload string

	// Marker is the reflection marker. Empty generates a unique one.
	Marker string
	// ErrorSignatures extends the built-in error corpus.
	ErrorSignatures []string
	// RedirectHost is the host an open redirection must reach. Empty derives it
	// from the payload URL.
	RedirectHost string
	// ProofContains is the marker proving data extraction (differential) or the
	// interaction token (OOB). It must be absent from the baseline response.
	ProofContains string
	// MinDelay is the timing gap that confirms a delay. Zero means 2s.
	MinDelay time.Duration

	// ApproveIntrusive and ApproveOOB are the explicit approvals the operator
	// must give for payloads that can alter the target or call out of band.
	ApproveIntrusive bool
	ApproveOOB       bool
	// Callback reports whether the OOB token reached the collection endpoint.
	// Without it an OOB probe is NotTested.
	Callback func(ctx context.Context, token string) (bool, error)

	// Timeout bounds each request. Zero means 15s.
	Timeout time.Duration
	// MaxRequests caps the requests one run may send. Zero means 8.
	MaxRequests int
}

// Comparison is the machine record of what the two responses showed. It is
// stored with the run so a reader can check the verdict without re-reading the
// bodies.
type Comparison struct {
	Rule           string   `json:"rule"`
	BaselineStatus int      `json:"baseline_status,omitempty"`
	TestStatus     int      `json:"test_status,omitempty"`
	BaselineMS     int64    `json:"baseline_ms,omitempty"`
	TestMS         int64    `json:"test_ms,omitempty"`
	BaselineBytes  int      `json:"baseline_bytes,omitempty"`
	TestBytes      int      `json:"test_bytes,omitempty"`
	MarkerRaw      int      `json:"marker_raw,omitempty"`
	MarkerEscaped  int      `json:"marker_escaped,omitempty"`
	Location       string   `json:"location,omitempty"`
	Signatures     []string `json:"signatures,omitempty"`
	ProofPresent   bool     `json:"proof_present,omitempty"`
	ProofBaseline  bool     `json:"proof_in_baseline,omitempty"`
	Samples        int      `json:"samples,omitempty"`
}

// Evidence is one stored request/response exchange. Header values that carry
// credentials are redacted; bodies are truncated at MaxEvidenceBody.
type Evidence struct {
	Side     string           `json:"side"`
	Request  EvidenceRequest  `json:"request"`
	Response EvidenceResponse `json:"response"`
}

// EvidenceRequest is the request part of one exchange.
type EvidenceRequest struct {
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	BodyTruncated bool              `json:"body_truncated,omitempty"`
	SHA256        string            `json:"sha256"`
}

// EvidenceResponse is the response part of one exchange.
type EvidenceResponse struct {
	Status        int               `json:"status,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	BodyTruncated bool              `json:"body_truncated,omitempty"`
	DurationMS    int64             `json:"duration_ms,omitempty"`
	FinalURL      string            `json:"final_url,omitempty"`
	SHA256        string            `json:"sha256"`
	Error         string            `json:"error,omitempty"`
}

// Refusal explains why a run did not send its probe. It is only set when the
// state is NotTested, and it lets the outcome layer distinguish "the operator
// must approve this" from "this check is not available" and from "a control
// refused the target" — three very different situations that must never be
// reported as a negative result.
type Refusal string

const (
	RefusalNone         Refusal = ""
	RefusalApproval     Refusal = "approval_required"
	RefusalUnsupported  Refusal = "unsupported"
	RefusalRefused      Refusal = "refused"
	RefusalCancelled    Refusal = "cancelled"
	RefusalMissingInput Refusal = "missing_input"
)

// Result is the outcome of one run.
type Result struct {
	State       State      `json:"state"`
	Probe       Kind       `json:"probe"`
	POE         int        `json:"poe"`
	Comparison  Comparison `json:"comparison"`
	Reasoning   string     `json:"reasoning"`
	Refusal     Refusal    `json:"refusal,omitempty"`
	Limitations []string   `json:"limitations,omitempty"`
	Evidence    []Evidence `json:"evidence"`
	Error       string     `json:"error,omitempty"`
	Requests    int        `json:"requests"`
}

const (
	// MaxEvidenceBody caps a body kept in the stored evidence.
	MaxEvidenceBody = 64 << 10
	// maxResponseBody caps what a sender is expected to return (comparison uses
	// this much; evidence stores the smaller cap above).
	maxResponseBody = 1 << 20
	defaultTimeout  = 15 * time.Second
	defaultMaxReq   = 8
)

// Run executes one probe against sender. A non-nil error is returned only for
// invalid input (a caller bug); every target-side outcome is a Result.
func Run(ctx context.Context, sender Sender, spec Spec) (*Result, error) {
	if sender == nil {
		return nil, errors.New("verification: nil sender")
	}
	kind := spec.Probe
	if kind == "" {
		kind = PolicyFor(spec.Class).Kind
	}
	if kind == KindUnknown {
		return nil, errors.New("verification: no probe policy for class " + spec.Class)
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxReq := spec.MaxRequests
	if maxReq <= 0 {
		maxReq = defaultMaxReq
	}
	r := &run{sender: sender, kind: kind, spec: spec, timeout: timeout, maxReq: maxReq,
		policy: policyFor(spec),
		limitations: []string{
			"The verdict reflects the responses of this run only; caching, WAF rules and application state can change the result.",
			"Stored request and response bodies are truncated at 64 KiB; credential-bearing header values are redacted.",
		}}
	defer func() {
		r.res.Limitations = r.limitations
	}()
	r.run(ctx)
	return &r.res, nil
}

// policyFor resolves the effective policy of a run: the class policy, or the
// probe's own defaults when the caller names the probe explicitly.
func policyFor(spec Spec) Policy {
	p := PolicyFor(spec.Class)
	if spec.Probe != "" {
		p = Policy{Kind: spec.Probe, Intrusive: Intrusive(spec.Probe), MaxPOE: defaultMaxPOE(spec.Probe)}
	}
	return p
}

type run struct {
	sender      Sender
	kind        Kind
	spec        Spec
	policy      Policy
	timeout     time.Duration
	maxReq      int
	res         Result
	limitations []string

	markerVal string
	payload   string
	token     string
	testReq   *Request
}

func (r *run) note(format string, args ...any) {
	r.limitations = append(r.limitations, fmt.Sprintf(format, args...))
}

func (r *run) run(ctx context.Context) {
	r.res.Probe = r.kind
	r.markerVal = r.spec.Marker
	if r.markerVal == "" {
		r.markerVal = newMarker()
	}
	if r.kind == KindOOB {
		r.token = r.spec.ProofContains
		if r.token == "" {
			r.token = oobToken()
		}
	}
	policy := r.policy
	if policy.Intrusive && !r.spec.ApproveIntrusive {
		r.res.State = NotTested
		r.res.Refusal = RefusalApproval
		r.res.Reasoning = "intrusive probe not approved: the caller did not pass approve_intrusive, so no payload was sent. The finding is unchanged; a human can approve the probe."
		r.note("A refused intrusive probe records no target response; it neither confirms nor rejects the finding.")
		return
	}
	if ctx.Err() != nil {
		r.res.State = NotTested
		r.res.Refusal = RefusalCancelled
		r.res.Reasoning = "the run was cancelled before it started"
		return
	}
	if r.kind == KindOOB && r.spec.Callback == nil {
		r.res.State = NotTested
		r.res.Refusal = RefusalUnsupported
		r.res.Reasoning = "out-of-band check not run: no callback collection endpoint is configured. The token was not sent, so the finding is unchanged."
		r.note("An OOB check needs an operator-provided collection endpoint; without it the engine refuses to send the payload.")
		return
	}
	if r.spec.Baseline == nil {
		r.res.State = NotTested
		r.res.Refusal = RefusalMissingInput
		r.res.Reasoning = "no baseline request was supplied; the engine will not test presence without a control request."
		return
	}
	test, payload, err := r.buildTest()
	if err != nil {
		r.res.State = NotTested
		r.res.Refusal = RefusalMissingInput
		r.res.Reasoning = "the test request could not be built: " + err.Error()
		return
	}
	r.payload = payload
	r.testReq = test
	if r.kind == KindOpenRedirect {
		// The Location header is the observation; a followed redirect hides it.
		r.testReq = cloneRequest(test)
		r.testReq.NoRedirect = true
	}
	if r.kind == KindOOB {
		r.testReq = substituteToken(r.testReq, r.token)
	}
	switch r.kind {
	case KindTiming:
		r.runTiming(ctx, r.testReq)
	case KindOOB:
		r.runOOB(ctx, r.testReq)
	default:
		r.runPair(ctx, r.testReq)
	}
}

// buildTest returns the explicit test request or derives one from the baseline
// by replacing the named parameter with the payload.
func (r *run) buildTest() (*Request, string, error) {
	if r.spec.Test != nil {
		return r.spec.Test, r.spec.Payload, nil
	}
	if r.spec.Parameter == "" && r.spec.ParameterIn != "header" {
		return nil, "", errors.New("no test request and no parameter to derive one from")
	}
	payload := r.spec.Payload
	if r.kind == KindOOB && strings.Contains(payload, "{{token}}") {
		payload = strings.ReplaceAll(payload, "{{token}}", r.token)
	}
	if payload == "" {
		switch r.kind {
		case KindReflection:
			payload = r.markerVal
		case KindOpenRedirect:
			host := r.spec.RedirectHost
			if host == "" {
				host = "artex-vrfy.invalid"
			}
			payload = "https://" + host + "/"
		case KindError:
			payload = "'"
		case KindTiming, KindOOB:
			return nil, "", errors.New("the " + string(r.kind) + " probe needs an explicit payload or test request")
		default:
			return nil, "", errors.New("the " + string(r.kind) + " probe needs a test request")
		}
	}
	base := cloneRequest(r.spec.Baseline)
	switch r.spec.ParameterIn {
	case "", "query":
		u, err := url.Parse(base.URL)
		if err != nil {
			return nil, "", err
		}
		q := u.Query()
		q.Set(r.spec.Parameter, payload)
		u.RawQuery = q.Encode()
		base.URL = u.String()
	case "body":
		ct := base.Header.Get("Content-Type")
		if !strings.Contains(strings.ToLower(ct), "application/x-www-form-urlencoded") {
			return nil, "", errors.New("body injection needs an application/x-www-form-urlencoded baseline request")
		}
		v, err := url.ParseQuery(string(base.Body))
		if err != nil {
			return nil, "", err
		}
		v.Set(r.spec.Parameter, payload)
		base.Body = []byte(v.Encode())
	case "header":
		if r.spec.Header == "" {
			return nil, "", errors.New("header injection needs the header name")
		}
		base.Header.Set(r.spec.Header, payload)
	default:
		return nil, "", errors.New("unknown parameter location " + r.spec.ParameterIn)
	}
	return base, payload, nil
}

// marker is the reflection marker chosen for this run.
func (r *run) marker() string { return r.markerVal }

func newMarker() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "<artex-vrfy-marker>"
	}
	return "<artex-vrfy-" + hex.EncodeToString(b) + ">"
}

// send performs one request with its own deadline and records evidence. A
// refused or failed request surfaces as (nil, error); the caller decides the
// verdict.
func (r *run) send(ctx context.Context, side string, req *Request) (*Response, error) {
	if r.res.Requests >= r.maxReq {
		return nil, errors.New("request cap reached")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	r.res.Requests++
	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	start := time.Now()
	resp, err := r.sender.Do(cctx, *req)
	if err == nil {
		// The engine times the exchange itself: a sender that reports its own
		// duration is welcome, but the verdict must not depend on it.
		resp.Duration = time.Since(start)
	}
	ev := Evidence{Side: side, Request: evidenceRequest(req)}
	if err != nil {
		ev.Response = EvidenceResponse{DurationMS: time.Since(start).Milliseconds(), SHA256: hashString("error\n" + err.Error()), Error: err.Error()}
		r.res.Evidence = append(r.res.Evidence, ev)
		return nil, err
	}
	if len(resp.Body) > maxResponseBody {
		resp.Body = resp.Body[:maxResponseBody]
	}
	ev.Response = evidenceResponse(&resp)
	r.res.Evidence = append(r.res.Evidence, ev)
	return &resp, nil
}

func (r *run) runPair(ctx context.Context, test *Request) {
	baseResp, err := r.send(ctx, "baseline", r.spec.Baseline)
	if err != nil {
		r.fail(err, "baseline")
		return
	}
	testResp, err := r.send(ctx, "test", test)
	if err != nil {
		r.fail(err, "test")
		return
	}
	r.compare(baseResp, testResp)
}

func (r *run) fail(err error, side string) {
	var refused *RefusedError
	switch {
	case errors.As(err, &refused):
		r.res.State = NotTested
		r.res.Refusal = RefusalRefused
		r.res.Reasoning = "the " + side + " request was refused by a platform control, so nothing was sent: " + refused.Reason
		r.note("A refused request records no target response; it neither confirms nor rejects the finding.")
	case errors.Is(err, context.Canceled):
		r.res.State = NotTested
		r.res.Refusal = RefusalCancelled
		r.res.Error = err.Error()
		r.res.Reasoning = "the run was cancelled before the " + side + " request completed"
	case errors.Is(err, context.DeadlineExceeded):
		r.res.State = VerificationFailed
		r.res.Error = err.Error()
		r.res.Reasoning = "the " + side + " request timed out. A timeout is not evidence that the vulnerability is absent; the check is failed, not clean."
		r.note("A timed-out probe is stored as verification_failed; it never counts as a rejection.")
	default:
		r.res.State = VerificationFailed
		r.res.Error = err.Error()
		r.res.Reasoning = "the " + side + " request could not complete (" + err.Error() + "); the pair is incomplete, so no verdict is possible."
	}
}

func (r *run) compare(base, test *Response) {
	r.res.Comparison.BaselineStatus = base.Status
	r.res.Comparison.TestStatus = test.Status
	r.res.Comparison.BaselineMS = base.Duration.Milliseconds()
	r.res.Comparison.TestMS = test.Duration.Milliseconds()
	r.res.Comparison.BaselineBytes = len(base.Body)
	r.res.Comparison.TestBytes = len(test.Body)
	switch r.kind {
	case KindReflection:
		r.compareReflection(base, test)
	case KindOpenRedirect:
		r.compareRedirect(base, test)
	case KindError:
		r.compareError(base, test)
	case KindDifferential:
		r.compareDifferential(base, test)
	default:
		r.res.State = Inconclusive
		r.res.Reasoning = "no comparison rule for probe " + string(r.kind)
	}
}

func (r *run) compareReflection(base, test *Response) {
	marker := r.marker()
	baseRaw := strings.Count(string(base.Body), marker)
	raw := strings.Count(string(test.Body), marker)
	escapedMarker := html.EscapeString(marker)
	escaped := 0
	if escapedMarker != marker {
		escaped = strings.Count(string(test.Body), escapedMarker)
	}
	r.res.Comparison.Rule = "reflection"
	r.res.Comparison.MarkerRaw = raw
	r.res.Comparison.MarkerEscaped = escaped
	switch {
	case raw > 0 && baseRaw == 0:
		r.res.State = Confirmed
		r.res.POE = r.policy.MaxPOE
		r.res.Reasoning = fmt.Sprintf("the test response contains the marker %q %d time(s) unescaped and the baseline contains it 0 times; the input reaches the response as markup (structural evidence, POE %d).", marker, raw, r.res.POE)
		if base.Status != test.Status {
			r.note("The baseline and test responses have different status codes (%d vs %d); the reflection may be on an error page.", base.Status, test.Status)
		}
	case raw > 0:
		r.res.State = Suspected
		r.res.Reasoning = "the marker is present in both the baseline and the test response, so the reflection cannot be attributed to the injected parameter."
	case escaped > 0:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the marker is reflected only HTML-escaped (%q), which does not demonstrate script execution; the XSS claim did not reproduce.", escapedMarker)
		r.note("Escaped reflection is not proof of script execution; a different sink or encoding was not tested.")
	default:
		r.res.State = Rejected
		r.res.Reasoning = "the marker is absent from the test response; the parameter is not reflected by this request, so the XSS claim did not reproduce."
	}
}

func (r *run) compareRedirect(base, test *Response) {
	loc := test.Header.Get("Location")
	r.res.Comparison.Rule = "open_redirect"
	r.res.Comparison.Location = loc
	expected := strings.ToLower(strings.TrimSpace(r.spec.RedirectHost))
	if expected == "" {
		if u, err := url.Parse(r.payload); err == nil && u.Host != "" {
			expected = strings.ToLower(u.Hostname())
		}
	}
	testURL, _ := url.Parse(test.FinalURL)
	if testURL == nil || testURL.Host == "" {
		testURL, _ = url.Parse(r.testReq.URL)
	}
	hopHost := ""
	if loc != "" && testURL != nil {
		if hop, err := testURL.Parse(loc); err == nil {
			hopHost = strings.ToLower(hop.Hostname())
		}
	}
	external := hopHost != "" && testURL != nil && hopHost != strings.ToLower(testURL.Hostname())
	switch {
	case test.Status >= 300 && test.Status < 400 && hopHost != "" && expected != "" && hopHost == expected:
		r.res.State = Confirmed
		r.res.POE = 2
		r.res.Reasoning = fmt.Sprintf("the test request returned %d with Location %q, whose host is the injected host %q; the application redirects to an attacker-controlled destination (structural evidence, POE 2).", test.Status, loc, expected)
	case external:
		r.res.State = Likely
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the test request returned %d with an external Location %q; the destination is not the expected injected host, so the redirection is external but attacker control is not proven.", test.Status, loc)
	case test.Status >= 300 && test.Status < 400:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the test request returned %d but Location %q stays on the tested host or is absent; the open redirection did not reproduce.", test.Status, loc)
	case strings.Contains(strings.ToLower(string(test.Body)), "http-equiv=\"refresh\"") && expected != "" && strings.Contains(strings.ToLower(string(test.Body)), expected):
		r.res.State = Likely
		r.res.POE = 1
		r.res.Reasoning = "the test response is not a redirect but contains a meta refresh naming the injected host; this is a likely client-side redirection."
	default:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the test request returned %d without a redirect to the injected host; the open redirection did not reproduce.", test.Status)
	}
	if base.Status != test.Status && r.res.State == Rejected {
		r.note("The status code changed from %d to %d; the redirect rule did not match, but the change is unexplained.", base.Status, test.Status)
	}
}

var defaultErrorSignatures = []string{
	"you have an error in your sql syntax",
	"warning: mysql", "mysql_fetch", "mysqli_", "pg_query", "pg_exec", "postgresql", "sqlstate",
	"sqlite error", "sqlite3_", "unclosed quotation mark", "quoted string not properly terminated",
	"ora-0", "oracle error", "odbc", "jdbc", "microsoft ole db", "native client",
	"syntax error at or near", "sql command not properly ended",
}

func signatures(body []byte, extra []string) []string {
	low := strings.ToLower(string(body))
	var hit []string
	for _, s := range append(append([]string{}, defaultErrorSignatures...), extra...) {
		if s != "" && strings.Contains(low, strings.ToLower(s)) {
			hit = append(hit, s)
		}
	}
	sort.Strings(hit)
	return unique(hit)
}

func (r *run) compareError(base, test *Response) {
	baseHits := signatures(base.Body, r.spec.ErrorSignatures)
	testHits := signatures(test.Body, r.spec.ErrorSignatures)
	r.res.Comparison.Rule = "error_differential"
	r.res.Comparison.Signatures = testHits
	switch {
	case len(testHits) > 0 && len(baseHits) == 0:
		r.res.State = Confirmed
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the test response contains database error signature(s) %q that the baseline does not; the injected quote reaches the query (error evidence, POE 1).", testHits)
	case len(testHits) > 0 && len(baseHits) > 0:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the error signature(s) %q appear in the baseline too, so the test does not attribute them to the payload.", testHits)
	case test.Status >= 500 && base.Status < 500:
		r.res.State = Likely
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the test request returned %d where the baseline returned %d, but no known database error signature was found; a server error was induced, the cause is not proven (POE 1).", test.Status, base.Status)
	case test.Status >= 500 && base.Status >= 500:
		r.res.State = Rejected
		r.res.Reasoning = "both the baseline and the test returned server errors; the payload did not add a distinguishable failure."
	default:
		r.res.State = Rejected
		r.res.Reasoning = "the test response shows no database error signature and no server-error change; the injection did not reproduce."
	}
}

func (r *run) compareDifferential(base, test *Response) {
	r.res.Comparison.Rule = "differential"
	proof := r.spec.ProofContains
	if proof == "" {
		proof = r.spec.Payload
	}
	baseHas := proof != "" && strings.Contains(string(base.Body), proof)
	testHas := proof != "" && strings.Contains(string(test.Body), proof)
	r.res.Comparison.ProofPresent = testHas
	r.res.Comparison.ProofBaseline = baseHas
	switch {
	case proof != "" && testHas && !baseHas:
		r.res.State = Confirmed
		r.res.POE = 3
		r.res.Reasoning = fmt.Sprintf("the test response contains the protected marker %q and the baseline does not; the pair demonstrates access to data the control request could not reach (data evidence, POE 3).", short(proof))
	case proof != "" && baseHas:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the marker %q is present in the baseline too, so the difference does not demonstrate additional access.", short(proof))
	case proof != "" && !testHas:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the marker %q is absent from the test response; the differential does not reproduce.", short(proof))
	case (base.Status == 401 || base.Status == 403 || base.Status == 404) && test.Status >= 200 && test.Status < 300:
		r.res.State = Likely
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the baseline was refused (%d) and the test succeeded (%d), a strong access-control signal, but no protected marker proves which data was reached (POE 1).", base.Status, test.Status)
		r.note("Supply proof_contains (a value only the protected response contains) to raise this to data evidence.")
	case base.Status == test.Status && base.Status >= 200 && base.Status < 300 && len(base.Body) != len(test.Body):
		r.res.State = Suspected
		r.res.Reasoning = fmt.Sprintf("both responses returned %d but their bodies differ in length (%d vs %d bytes); the difference alone is not attributed to the tested identity.", base.Status, len(base.Body), len(test.Body))
	default:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the baseline (%d, %d bytes) and test (%d, %d bytes) responses are not distinguishable by the differential rule; the finding did not reproduce.", base.Status, len(base.Body), test.Status, len(test.Body))
	}
}

func (r *run) runTiming(ctx context.Context, test *Request) {
	minDelay := r.spec.MinDelay
	if minDelay <= 0 {
		minDelay = 2 * time.Second
	}
	const samples = 3
	var baseTimes, testTimes []time.Duration
	for i := 0; i < samples; i++ {
		baseResp, err := r.send(ctx, "baseline", r.spec.Baseline)
		if err != nil {
			r.fail(err, "baseline")
			return
		}
		testResp, err := r.send(ctx, "test", test)
		if err != nil {
			r.fail(err, "test")
			return
		}
		baseTimes = append(baseTimes, baseResp.Duration)
		testTimes = append(testTimes, testResp.Duration)
	}
	baseMed, testMed := median(baseTimes), median(testTimes)
	gap := testMed - baseMed
	r.res.Comparison.Rule = "timing"
	r.res.Comparison.BaselineMS = baseMed.Milliseconds()
	r.res.Comparison.TestMS = testMed.Milliseconds()
	r.res.Comparison.Samples = samples
	switch {
	case gap >= minDelay:
		r.res.State = Confirmed
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the median test response took %s against a %s baseline (%s slower), at or above the %s threshold; a time-based injection is confirmed (timing evidence, POE 1).", testMed.Round(time.Millisecond), baseMed.Round(time.Millisecond), gap.Round(time.Millisecond), minDelay)
	case gap >= minDelay/2:
		r.res.State = Likely
		r.res.POE = 1
		r.res.Reasoning = fmt.Sprintf("the median test response is %s slower than the baseline, above half the %s threshold; the delay is suggestive but below the confirmation bound (POE 1).", gap.Round(time.Millisecond), minDelay)
	case gap > baseMed:
		r.res.State = Suspected
		r.res.Reasoning = fmt.Sprintf("the median test response is %s slower than the baseline, below the confirmation bound; network jitter cannot be excluded.", gap.Round(time.Millisecond))
	default:
		r.res.State = Rejected
		r.res.Reasoning = fmt.Sprintf("the test median (%s) is not slower than the baseline median (%s); the time-based injection did not reproduce.", testMed.Round(time.Millisecond), baseMed.Round(time.Millisecond))
	}
	r.note("Timing is sensitive to network jitter and server load; the run uses %d alternating samples and a %s threshold.", samples, minDelay)
}

func (r *run) runOOB(ctx context.Context, test *Request) {
	if !r.spec.ApproveOOB {
		r.res.State = NotTested
		r.res.Refusal = RefusalApproval
		r.res.Reasoning = "out-of-band probe not approved: the caller did not pass approve_oob, so no token was sent."
		return
	}
	token := r.token
	if !requestCarries(test, token) {
		r.res.State = NotTested
		r.res.Refusal = RefusalMissingInput
		r.res.Reasoning = "the OOB token is not present in the test request; the engine will not send a payload it cannot attribute."
		return
	}
	if _, err := r.send(ctx, "test", test); err != nil {
		r.fail(err, "test")
		return
	}
	delays := []time.Duration{1 * time.Second, 2 * time.Second, 3 * time.Second}
	for _, d := range delays {
		select {
		case <-ctx.Done():
			r.res.State = NotTested
			r.res.Refusal = RefusalCancelled
			r.res.Reasoning = "the run was cancelled while waiting for the out-of-band callback"
			return
		case <-time.After(d):
		}
		hit, err := r.spec.Callback(ctx, token)
		if err != nil {
			r.res.State = VerificationFailed
			r.res.Error = err.Error()
			r.res.Reasoning = "the out-of-band collection endpoint could not be queried: " + err.Error()
			return
		}
		if hit {
			r.res.State = Confirmed
			r.res.POE = 3
			r.res.Comparison.Rule = "oob"
			r.res.Reasoning = fmt.Sprintf("the OOB token %q reached the collection endpoint after the test request; the target made an out-of-band interaction (interaction evidence, POE 3).", short(token))
			return
		}
	}
	r.res.State = Inconclusive
	r.res.Comparison.Rule = "oob"
	r.res.Reasoning = "the test request succeeded but the OOB token did not reach the collection endpoint within 6s. This is not a rejection: egress filtering or DNS restrictions may block the callback."
	r.note("No callback arrived; confirm that the target can reach the collection endpoint before treating this as a negative result.")
}

func requestCarries(req *Request, token string) bool {
	if token == "" {
		return false
	}
	if strings.Contains(req.URL, token) || strings.Contains(string(req.Body), token) {
		return true
	}
	for _, v := range req.Header {
		for _, s := range v {
			if strings.Contains(s, token) {
				return true
			}
		}
	}
	return false
}

// substituteToken replaces the {{token}} placeholder of an explicit OOB test
// request, so a caller can write the payload once and let the engine choose the
// attribution token.
func substituteToken(req *Request, token string) *Request {
	if req == nil {
		return req
	}
	c := cloneRequest(req)
	c.URL = strings.ReplaceAll(c.URL, "{{token}}", token)
	c.Body = []byte(strings.ReplaceAll(string(c.Body), "{{token}}", token))
	for k, vs := range c.Header {
		for i, v := range vs {
			c.Header[k][i] = strings.ReplaceAll(v, "{{token}}", token)
		}
	}
	return c
}

// ---------- evidence helpers ----------

var secretHeaderNames = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "x-auth-token": true,
}

func evidenceRequest(req *Request) EvidenceRequest {
	ev := EvidenceRequest{Method: req.Method, URL: req.URL, Headers: redactHeader(req.Header)}
	if len(req.Body) > MaxEvidenceBody {
		ev.Body = string(req.Body[:MaxEvidenceBody])
		ev.BodyTruncated = true
	} else {
		ev.Body = string(req.Body)
	}
	ev.SHA256 = hashString(canonicalRequest(req))
	return ev
}

func evidenceResponse(resp *Response) EvidenceResponse {
	ev := EvidenceResponse{Status: resp.Status, Headers: redactHeader(resp.Header),
		DurationMS: resp.Duration.Milliseconds(), FinalURL: resp.FinalURL}
	if len(resp.Body) > MaxEvidenceBody {
		ev.Body = string(resp.Body[:MaxEvidenceBody])
		ev.BodyTruncated = true
	} else {
		ev.Body = string(resp.Body)
	}
	h := sha256.New()
	fmt.Fprintf(h, "status:%d\n", resp.Status)
	writeHeaderHash(h, resp.Header)
	h.Write([]byte("\n"))
	h.Write(resp.Body)
	ev.SHA256 = hex.EncodeToString(h.Sum(nil))
	return ev
}

func canonicalRequest(req *Request) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s %s\n", req.Method, req.URL)
	writeHeaderHash(h, req.Header)
	h.Write([]byte("\n"))
	h.Write(req.Body)
	return hex.EncodeToString(h.Sum(nil))
}

func writeHeaderHash(w io.Writer, header http.Header) {
	names := make([]string, 0, len(header))
	for k := range header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(w, "%s:%s\n", strings.ToLower(k), strings.Join(header[k], ","))
	}
}

func redactHeader(header http.Header) map[string]string {
	if len(header) == 0 {
		return nil
	}
	out := make(map[string]string, len(header))
	for k, v := range header {
		if secretHeaderNames[strings.ToLower(k)] {
			out[k] = "[redacted]"
			continue
		}
		out[k] = strings.Join(v, ", ")
	}
	return out
}

func hashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func cloneRequest(req *Request) *Request {
	c := *req
	c.Header = req.Header.Clone()
	if req.Body != nil {
		c.Body = append([]byte(nil), req.Body...)
	}
	return &c
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), ds...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

func unique(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func short(s string) string {
	if len([]rune(s)) <= 40 {
		return s
	}
	return string([]rune(s)[:40]) + "…"
}

func oobToken() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "artex-oob-token"
	}
	return "artex-oob-" + hex.EncodeToString(b)
}
