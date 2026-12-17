package verification

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSender struct {
	mu   sync.Mutex
	reqs []Request
	fn   func(Request) (Response, error)
}

func (f *fakeSender) Do(_ context.Context, req Request) (Response, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	return f.fn(req)
}

func (f *fakeSender) requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.reqs...)
}

func req(method, raw string) *Request {
	u, _ := url.Parse(raw)
	return &Request{Method: method, URL: u.String(), Header: http.Header{}}
}

func ok(status int, body string) Response {
	return Response{Status: status, Body: []byte(body), Header: http.Header{}, Duration: time.Millisecond}
}

func paramOf(t *testing.T, r Request, name string) string {
	t.Helper()
	u, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(name)
}

func TestPolicyFor(t *testing.T) {
	cases := []struct {
		class string
		kind  Kind
		intr  bool
	}{
		{"Reflected XSS", KindReflection, false},
		{"Open Redirect", KindOpenRedirect, false},
		{"SQL Injection", KindError, true},
		{"Blind SQL Injection", KindTiming, true},
		{"IDOR", KindDifferential, false},
		{"SSRF", KindOOB, true},
		{"Unknown Class", KindDifferential, false},
	}
	for _, c := range cases {
		p := PolicyFor(c.class)
		if p.Kind != c.kind || p.Intrusive != c.intr {
			t.Fatalf("PolicyFor(%q) = %v intrusive=%v, want %v intrusive=%v", c.class, p.Kind, p.Intrusive, c.kind, c.intr)
		}
	}
}

func TestReflectionConfirmed(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		return ok(200, "result: "+paramOf(t, r, "q")), nil
	}}
	res, err := Run(context.Background(), f, Spec{
		Class: "xss", Baseline: req("GET", "https://target.test/search?q=hello"), Parameter: "q",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != Confirmed || res.POE != 2 {
		t.Fatalf("state=%s poe=%d reasoning=%s", res.State, res.POE, res.Reasoning)
	}
	if len(res.Evidence) != 2 {
		t.Fatalf("evidence entries=%d, want 2", len(res.Evidence))
	}
	marker := paramOf(t, f.requests()[1], "q")
	if marker == "hello" || !strings.HasPrefix(marker, "<artex-vrfy-") {
		t.Fatalf("test did not carry a unique marker: %q", marker)
	}
	for _, ev := range res.Evidence {
		if ev.Request.SHA256 == "" || ev.Response.SHA256 == "" {
			t.Fatalf("%s evidence lacks a content hash", ev.Side)
		}
	}
}

func TestReflectionEscapedIsRejected(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		return ok(200, "result: "+html.EscapeString(paramOf(t, r, "q"))), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "xss", Baseline: req("GET", "https://target.test/search?q=hello"), Parameter: "q",
	})
	if res.State != Rejected {
		t.Fatalf("escaped reflection state=%s, want rejected (%s)", res.State, res.Reasoning)
	}
}

func TestReflectionAbsentIsRejected(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "static page"), nil }}
	res, _ := Run(context.Background(), f, Spec{
		Class: "xss", Baseline: req("GET", "https://target.test/search?q=hello"), Parameter: "q",
	})
	if res.State != Rejected {
		t.Fatalf("state=%s, want rejected", res.State)
	}
}

func TestErrorSignatureConfirmed(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		if paramOf(t, r, "id") == "1" {
			return ok(200, "product 1"), nil
		}
		return ok(500, "You have an error in your SQL syntax; check the manual"), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "SQL Injection", Baseline: req("GET", "https://target.test/item?id=1"), Parameter: "id", ApproveIntrusive: true,
	})
	if res.State != Confirmed || res.POE != 1 {
		t.Fatalf("state=%s poe=%d (%s)", res.State, res.POE, res.Reasoning)
	}
}

func TestErrorSignatureInBaselineIsRejected(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		return ok(500, "You have an error in your SQL syntax"), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "SQL Injection", Baseline: req("GET", "https://target.test/item?id=1"), Parameter: "id", ApproveIntrusive: true,
	})
	if res.State != Rejected {
		t.Fatalf("state=%s, want rejected", res.State)
	}
}

func TestIntrusiveWithoutApprovalSendsNothing(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "unexpected"), nil }}
	res, _ := Run(context.Background(), f, Spec{
		Class: "SQL Injection", Baseline: req("GET", "https://target.test/item?id=1"), Parameter: "id",
	})
	if res.State != NotTested {
		t.Fatalf("state=%s, want not_tested", res.State)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("refused probe sent %d requests, want 0", n)
	}
}

func TestTimeoutIsNotClean(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		if paramOf(t, r, "q") == "hello" {
			return ok(200, "fine"), nil
		}
		return Response{}, fmt.Errorf("dial: %w", context.DeadlineExceeded)
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "xss", Baseline: req("GET", "https://target.test/search?q=hello"), Parameter: "q", Timeout: time.Second,
	})
	if res.State != VerificationFailed {
		t.Fatalf("timeout state=%s, want verification_failed", res.State)
	}
	if res.State == Rejected || res.State == Confirmed {
		t.Fatalf("a timeout must never be a verdict")
	}
}

func TestOpenRedirectConfirmed(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		target := paramOf(t, r, "next")
		if strings.HasPrefix(target, "https://evil.test") {
			resp := ok(302, "")
			resp.Header.Set("Location", target)
			return resp, nil
		}
		return ok(200, "home"), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "Open Redirect", Baseline: req("GET", "https://target.test/login?next=/home"), Parameter: "next",
		Payload: "https://evil.test/phish", RedirectHost: "evil.test",
	})
	if res.State != Confirmed || res.POE != 2 {
		t.Fatalf("state=%s poe=%d (%s)", res.State, res.POE, res.Reasoning)
	}
	if res.Comparison.Location != "https://evil.test/phish" {
		t.Fatalf("Location=%q", res.Comparison.Location)
	}
}

func TestTimingConfirmed(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		d := 2 * time.Millisecond
		if strings.Contains(paramOf(t, r, "id"), "SLEEP") {
			d = 40 * time.Millisecond
		}
		time.Sleep(d)
		return ok(200, "ok"), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "Blind SQL Injection", Baseline: req("GET", "https://target.test/item?id=1"), Parameter: "id",
		Payload: "1' AND SLEEP(5)-- -", ApproveIntrusive: true, MinDelay: 20 * time.Millisecond,
	})
	if res.State != Confirmed {
		t.Fatalf("state=%s (%s)", res.State, res.Reasoning)
	}
	if res.Comparison.Samples != 3 {
		t.Fatalf("samples=%d, want 3", res.Comparison.Samples)
	}
	if n := len(f.requests()); n != 6 {
		t.Fatalf("requests=%d, want 6", n)
	}
}

func TestDifferentialDataEvidence(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		if strings.Contains(r.URL, "victim") {
			return ok(200, `{"user":"bob","invoice":"ALICE-42"}`), nil
		}
		return ok(403, "forbidden"), nil
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class:         "IDOR",
		Baseline:      req("GET", "https://target.test/invoice?user=self"),
		Test:          req("GET", "https://target.test/invoice?user=victim"),
		ProofContains: "ALICE-42",
	})
	if res.State != Confirmed || res.POE != 3 {
		t.Fatalf("state=%s poe=%d (%s)", res.State, res.POE, res.Reasoning)
	}
}

func TestDifferentialProofInBaselineRejected(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "ALICE-42 public"), nil }}
	res, _ := Run(context.Background(), f, Spec{
		Class:    "IDOR",
		Baseline: req("GET", "https://target.test/a"), Test: req("GET", "https://target.test/b"),
		ProofContains: "ALICE-42",
	})
	if res.State != Rejected {
		t.Fatalf("state=%s, want rejected", res.State)
	}
}

func TestOOBConfirmed(t *testing.T) {
	token := "artex-oob-testtoken"
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "ok"), nil }}
	var asked sync.Map
	res, _ := Run(context.Background(), f, Spec{
		Class: "SSRF", Baseline: req("GET", "https://target.test/fetch?url=home"),
		Test:             req("GET", "https://target.test/fetch?url=http://{{token}}.oob.test/"),
		ApproveIntrusive: true, ApproveOOB: true, ProofContains: token,
		Callback: func(context.Context, string) (bool, error) {
			asked.Store(token, true)
			return true, nil
		},
	})
	if res.State != Confirmed || res.POE != 3 {
		t.Fatalf("state=%s poe=%d (%s)", res.State, res.POE, res.Reasoning)
	}
	if _, ok := asked.Load(token); !ok {
		t.Fatalf("callback was not asked for the token")
	}
	sent := f.requests()[0]
	if !strings.Contains(sent.URL, token) {
		t.Fatalf("the token was not substituted into the test request: %s", sent.URL)
	}
}

func TestOOBWithoutApprovalIsNotTested(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "ok"), nil }}
	res, _ := Run(context.Background(), f, Spec{
		Class: "SSRF", Baseline: req("GET", "https://target.test/fetch?url=home"),
		Test:             req("GET", "https://target.test/fetch?url=http://artex-oob-x.oob.test/"),
		ApproveIntrusive: true, Callback: func(context.Context, string) (bool, error) { return false, nil },
	})
	if res.State != NotTested || len(f.requests()) != 0 {
		t.Fatalf("state=%s requests=%d, want not_tested with 0 requests", res.State, len(f.requests()))
	}
}

func TestRefusedIsNotATargetVerdict(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		return Response{}, &RefusedError{Reason: "TARGET_APPROVAL_PENDING: not pinned"}
	}}
	res, _ := Run(context.Background(), f, Spec{
		Class: "xss", Baseline: req("GET", "https://target.test/?q=1"), Parameter: "q",
	})
	if res.State != NotTested || !strings.Contains(res.Reasoning, "refused") {
		t.Fatalf("state=%s reasoning=%s", res.State, res.Reasoning)
	}
}

func TestCancelledIsNotTested(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "x"), nil }}
	res, _ := Run(ctx, f, Spec{Class: "xss", Baseline: req("GET", "https://target.test/?q=1"), Parameter: "q"})
	if res.State != NotTested {
		t.Fatalf("state=%s, want not_tested", res.State)
	}
}

func TestEvidenceRedactsCredentialHeaders(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "page"), nil }}
	base := req("GET", "https://target.test/?q=1")
	base.Header.Set("Cookie", "session=supersecret")
	base.Header.Set("Authorization", "Bearer hunter2")
	res, _ := Run(context.Background(), f, Spec{Class: "xss", Baseline: base, Parameter: "q"})
	ev := res.Evidence[0]
	if ev.Request.Headers["Cookie"] != "[redacted]" || ev.Request.Headers["Authorization"] != "[redacted]" {
		t.Fatalf("credential headers were not redacted: %#v", ev.Request.Headers)
	}
	if strings.Contains(fmt.Sprint(ev.Request.Headers), "supersecret") {
		t.Fatalf("cookie value leaked into evidence")
	}
}

func TestLargeBodyIsTruncated(t *testing.T) {
	body := strings.Repeat("A", MaxEvidenceBody+10)
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, body), nil }}
	res, _ := Run(context.Background(), f, Spec{Class: "xss", Baseline: req("GET", "https://target.test/?q=1"), Parameter: "q"})
	for _, ev := range res.Evidence {
		if len(ev.Response.Body) > MaxEvidenceBody || !ev.Response.BodyTruncated {
			t.Fatalf("response body not truncated at %d: %d", MaxEvidenceBody, len(ev.Response.Body))
		}
	}
}

func TestMissingBaselineIsNotTested(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) { return ok(200, "x"), nil }}
	res, _ := Run(context.Background(), f, Spec{Class: "xss", Test: req("GET", "https://target.test/?q=1")})
	if res.State != NotTested {
		t.Fatalf("state=%s, want not_tested", res.State)
	}
}

// An explicit probe carries its own POE ceiling; a class that maps elsewhere
// (SQL injection → error differential, POE 1) must not lower a reflection run.
func TestExplicitProbeUsesItsOwnPOECeiling(t *testing.T) {
	f := &fakeSender{fn: func(r Request) (Response, error) {
		return ok(200, "result: "+paramOf(t, r, "q")), nil
	}}
	res, err := Run(context.Background(), f, Spec{
		Class: "SQL Injection", Probe: KindReflection,
		Baseline: req("GET", "https://target.test/search?q=hello"), Parameter: "q",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != Confirmed || res.POE != 2 {
		t.Fatalf("state=%s poe=%d, want confirmed poe 2", res.State, res.POE)
	}
}
