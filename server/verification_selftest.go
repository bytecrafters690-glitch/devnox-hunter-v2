package server

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/verification"
)

// verificationSelfTest proves the detection engine on the machine that runs it.
//
// The endpoint spins an in-process loopback fixture, runs real adapters against
// it through the loopback sender, and reports the stored digests. It never
// contacts a configured target, never touches a finding, and sends no traffic
// outside 127.0.0.1. A failing check is reported as a failure with its reason;
// nothing is upgraded or hidden.
type selfTestCheck struct {
	Name            string `json:"name"`
	Adapter         string `json:"adapter"`
	ExpectedOutcome string `json:"expected_outcome"`
	Outcome         string `json:"outcome"`
	State           string `json:"state"`
	Passed          bool   `json:"passed"`
	Requests        int    `json:"requests"`
	EvidenceDigest  string `json:"evidence_digest"`
	Reasoning       string `json:"reasoning"`
}

type selfTestResult struct {
	OK         bool            `json:"ok"`
	FixtureURL string          `json:"fixture_url"`
	Checks     []selfTestCheck `json:"checks"`
	Adapters   int             `json:"adapters"`
	DurationMS int64           `json:"duration_ms"`
	Note       string          `json:"note"`
}

func (s *Server) verificationSelfTest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	base, stop, err := startSelfTestFixture(ctx)
	if err != nil {
		writeErr(w, 500, "self-test fixture could not start: "+err.Error())
		return
	}
	defer stop()
	out := runSelfTestChecks(ctx, base)
	out.Adapters = len(verification.Adapters())
	out.DurationMS = time.Since(start).Milliseconds()
	out.Note = "The self-test runs real adapters against an in-process loopback fixture: it proves this deployment's detection engine, not any configured target. No finding, task or stored evidence is touched."
	writeJSON(w, 200, out)
}

func startSelfTestFixture(ctx context.Context) (string, func(), error) {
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
	mux.HandleFunc("/diff", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SelfTest-Identity") != "privileged" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"record":"selftest","secret":"SELFTEST-CANARY"}`)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	stop := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}
	go func() {
		<-ctx.Done()
		stop()
	}()
	return "http://" + ln.Addr().String(), stop, nil
}

func runSelfTestChecks(ctx context.Context, base string) selfTestResult {
	req := func(path string) verification.Request {
		return verification.Request{Method: http.MethodGet, URL: base + path, Header: http.Header{}}
	}
	run := func(name, adapterID, expected string, target verification.FixtureTarget) selfTestCheck {
		check := selfTestCheck{Name: name, Adapter: adapterID, ExpectedOutcome: expected}
		out, err := verification.RunFixture(ctx, adapterID, target, verification.LoopbackSender{})
		if err != nil {
			check.Reasoning = err.Error()
			return check
		}
		check.Outcome = string(out.Outcome)
		check.State = string(out.State)
		check.Requests = out.Requests
		check.EvidenceDigest = out.EvidenceDigest
		check.Reasoning = out.Reasoning
		check.Passed = string(out.Outcome) == expected
		return check
	}
	diffTest := req("/diff")
	diffTest.Header.Set("X-SelfTest-Identity", "privileged")
	checks := []selfTestCheck{
		run("reflection detected", "http_reflection", string(verification.OutcomeConfirmed),
			verification.FixtureTarget{Name: "selftest-reflect", BaseURL: base,
				Baseline: req("/reflect?q=hi"), Parameter: "q"}),
		run("escaped reflection not confirmed", "http_reflection", string(verification.OutcomeNotReproduced),
			verification.FixtureTarget{Name: "selftest-escape", BaseURL: base,
				Baseline: req("/escape?q=hi"), Parameter: "q"}),
		run("external redirect detected", "http_open_redirect", string(verification.OutcomeConfirmed),
			verification.FixtureTarget{Name: "selftest-redirect", BaseURL: base,
				Baseline: req("/redirect?next=/home"), Parameter: "next"}),
		run("protected marker differential detected", "http_differential", string(verification.OutcomeConfirmed),
			verification.FixtureTarget{Name: "selftest-diff", BaseURL: base,
				Baseline: req("/diff"), Test: &diffTest, ProofContains: "SELFTEST-CANARY"}),
	}
	result := selfTestResult{FixtureURL: base, Checks: checks, OK: true}
	for _, c := range checks {
		if !c.Passed {
			result.OK = false
		}
	}
	return result
}
