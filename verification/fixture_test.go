package verification

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixtureServer is a real loopback HTTP target the runner proves adapters
// against. Each handler exposes one observable behaviour; no handler reaches
// outside the process.
type fixtureRecorder struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (r *fixtureRecorder) record(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[token] = true
}

func (r *fixtureRecorder) Callback(_ context.Context, token string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[token], nil
}

func fixtureServer(t *testing.T) (*httptest.Server, *fixtureRecorder) {
	t.Helper()
	rec := &fixtureRecorder{seen: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/escape", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>%s</body></html>", html.EscapeString(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/redirect-safe", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/diff", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Identity") != "privileged" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"record":"tenant-b","secret":"SECRET-CANARY"}`)
	})
	mux.HandleFunc("/sql", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "'") {
			http.Error(w, "SQLSTATE[42000]: syntax error", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/sql-safe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/timing", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "sleep") {
			time.Sleep(120 * time.Millisecond)
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/oob", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r.URL.Query().Get("u"))
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprintf(w, "%s", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, rec
}

func getReq(rawURL string) Request {
	return Request{Method: http.MethodGet, URL: rawURL, Header: http.Header{}}
}

func TestFixtureRunnerPositiveAndNegative(t *testing.T) {
	srv, rec := fixtureServer(t)
	sender := LoopbackSender{}
	ctx := context.Background()

	t.Run("reflection confirmed", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_reflection", FixtureTarget{
			Name: "reflect-raw", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/reflect?q=hi"),
			Parameter: "q",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed || out.State != Confirmed {
			t.Fatalf("outcome = %s/%s, want confirmed (%s)", out.Outcome, out.State, out.Reasoning)
		}
		if out.Requests != 2 || out.EvidenceCount != 2 || out.EvidenceDigest == "" {
			t.Fatalf("evidence not stored: %+v", out)
		}
	})

	t.Run("reflection negative", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_reflection", FixtureTarget{
			Name: "reflect-escaped", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/escape?q=hi"),
			Parameter: "q",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeNotReproduced {
			t.Fatalf("outcome = %s, want not_reproduced (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("open redirect confirmed", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_open_redirect", FixtureTarget{
			Name: "redirect-external", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/redirect?next=/home"),
			Parameter: "next",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed {
			t.Fatalf("outcome = %s, want confirmed (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("open redirect negative", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_open_redirect", FixtureTarget{
			Name: "redirect-safe", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/redirect-safe?next=/home"),
			Parameter: "next",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeNotReproduced {
			t.Fatalf("outcome = %s, want not_reproduced (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("differential confirmed with protected marker", func(t *testing.T) {
		test := getReq(srv.URL + "/diff")
		test.Header.Set("X-Identity", "privileged")
		out, err := RunFixture(ctx, "http_differential", FixtureTarget{
			Name: "diff-canary", BaseURL: srv.URL,
			Baseline:      getReq(srv.URL + "/diff"),
			Test:          &test,
			ProofContains: "SECRET-CANARY",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed {
			t.Fatalf("outcome = %s, want confirmed (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("differential negative", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_differential", FixtureTarget{
			Name: "diff-denied", BaseURL: srv.URL,
			Baseline:      getReq(srv.URL + "/diff"),
			Test:          ptrReq(getReq(srv.URL + "/diff")),
			ProofContains: "SECRET-CANARY",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeNotReproduced {
			t.Fatalf("outcome = %s, want not_reproduced (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("error differential confirmed", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_error_differential", FixtureTarget{
			Name: "sql-error", BaseURL: srv.URL,
			Baseline:         getReq(srv.URL + "/sql?q=hi"),
			Parameter:        "q",
			ApproveIntrusive: true,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed {
			t.Fatalf("outcome = %s, want confirmed (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("error differential negative", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_error_differential", FixtureTarget{
			Name: "sql-safe", BaseURL: srv.URL,
			Baseline:         getReq(srv.URL + "/sql-safe?q=hi"),
			Parameter:        "q",
			ApproveIntrusive: true,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeNotReproduced {
			t.Fatalf("outcome = %s, want not_reproduced (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("timing confirmed above threshold", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_timing", FixtureTarget{
			Name: "timing-sleep", BaseURL: srv.URL,
			Baseline:         getReq(srv.URL + "/timing?q=hello"),
			Parameter:        "q",
			Payload:          "sleep(1)",
			MinDelay:         50 * time.Millisecond,
			ApproveIntrusive: true,
			Timeout:          2 * time.Second,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed {
			t.Fatalf("outcome = %s, want confirmed (%s)", out.Outcome, out.Reasoning)
		}
	})

	t.Run("oob confirmed by callback", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_oob", FixtureTarget{
			Name: "oob-collected", BaseURL: srv.URL,
			Baseline:         getReq(srv.URL + "/oob?u=none"),
			Test:             ptrReq(getReq(srv.URL + "/oob?u={{token}}")),
			ApproveIntrusive: true,
			ApproveOOB:       true,
			Callback:         rec.Callback,
			Timeout:          2 * time.Second,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeConfirmed {
			t.Fatalf("outcome = %s, want confirmed (%s)", out.Outcome, out.Reasoning)
		}
	})
}

func ptrReq(r Request) *Request { return &r }

func TestFixtureRunnerRecordsNonVerdictOutcomes(t *testing.T) {
	srv, _ := fixtureServer(t)
	sender := LoopbackSender{}
	ctx := context.Background()

	t.Run("requires approval", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_error_differential", FixtureTarget{
			Name: "sql-unapproved", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/sql?q=hi"),
			Parameter: "q",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeRequiresApproval || out.Requests != 0 {
			t.Fatalf("outcome = %s requests=%d, want requires_approval with no traffic", out.Outcome, out.Requests)
		}
	})

	t.Run("unsupported without callback", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_oob", FixtureTarget{
			Name: "oob-unconfigured", BaseURL: srv.URL,
			Baseline:         getReq(srv.URL + "/oob?u=none"),
			Test:             ptrReq(getReq(srv.URL + "/oob?u={{token}}")),
			ApproveIntrusive: true,
			ApproveOOB:       true,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeUnsupported || out.Requests != 0 {
			t.Fatalf("outcome = %s requests=%d, want unsupported with no traffic", out.Outcome, out.Requests)
		}
	})

	t.Run("blocked non-loopback target", func(t *testing.T) {
		out, err := RunFixture(ctx, "http_reflection", FixtureTarget{
			Name: "remote", BaseURL: "http://10.0.0.5/",
			Baseline:  getReq("http://10.0.0.5/reflect?q=hi"),
			Parameter: "q",
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeBlocked || out.Requests != 0 {
			t.Fatalf("outcome = %s requests=%d, want blocked with no traffic", out.Outcome, out.Requests)
		}
	})

	t.Run("timeout is failed, not clean", func(t *testing.T) {
		out, err := RunFixture(ctx, "fixture_reflection", FixtureTarget{
			Name: "slow", BaseURL: srv.URL,
			Baseline:  getReq(srv.URL + "/slow?q=hi"),
			Parameter: "q",
			Timeout:   40 * time.Millisecond,
		}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeFailed || out.State != VerificationFailed {
			t.Fatalf("outcome = %s/%s, want failed (%s)", out.Outcome, out.State, out.Reasoning)
		}
	})

	t.Run("unknown adapter is unsupported", func(t *testing.T) {
		out, err := RunFixture(ctx, "no_such_adapter", FixtureTarget{Name: "x"}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeUnsupported {
			t.Fatalf("outcome = %s, want unsupported", out.Outcome)
		}
	})

	t.Run("passive adapter cannot be fixture-proven", func(t *testing.T) {
		out, err := RunFixture(ctx, "passive_headers", FixtureTarget{Name: "x"}, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != OutcomeUnsupported {
			t.Fatalf("outcome = %s, want unsupported", out.Outcome)
		}
	})
}

func TestFixtureRunnerCleansUpWhateverTheVerdict(t *testing.T) {
	srv, _ := fixtureServer(t)
	var cleaned int
	out, err := RunFixture(context.Background(), "http_reflection", FixtureTarget{
		Name: "cleanup", BaseURL: srv.URL,
		Baseline:  getReq(srv.URL + "/escape?q=hi"),
		Parameter: "q",
		Cleanup: func() error {
			cleaned++
			return fmt.Errorf("fixture reset refused")
		},
	}, LoopbackSender{})
	if err != nil {
		t.Fatal(err)
	}
	if !out.CleanupRan || cleaned != 1 || out.CleanupError == "" {
		t.Fatalf("cleanup not recorded: %+v cleaned=%d", out, cleaned)
	}
	if out.Outcome != OutcomeNotReproduced {
		t.Fatalf("cleanup error changed the verdict: %s", out.Outcome)
	}
}

func TestLoopbackSenderRefusesNonLoopback(t *testing.T) {
	if _, err := (LoopbackSender{}).Do(context.Background(), getReq("http://example.com/")); err == nil {
		t.Fatal("non-loopback target must be refused")
	}
	var refused *RefusedError
	if _, err := (LoopbackSender{}).Do(context.Background(), getReq("http://93.184.216.34/")); err == nil || !asRefused(err, &refused) {
		t.Fatal("a public IP must be refused as a platform control")
	}
}

func asRefused(err error, target **RefusedError) bool {
	for err != nil {
		if r, ok := err.(*RefusedError); ok {
			*target = r
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
