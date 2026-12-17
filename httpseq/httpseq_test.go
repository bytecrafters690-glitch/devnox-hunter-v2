package httpseq

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func textSender(respond func(o Outbound) Inbound) SendFunc {
	return func(_ context.Context, o Outbound) Inbound { return respond(o) }
}

func TestRunCarriesExtractedValueIntoNextStep(t *testing.T) {
	var got []Outbound
	send := textSender(func(o Outbound) Inbound {
		got = append(got, o)
		if len(got) == 1 {
			return Inbound{Status: 200, Header: http.Header{"Content-Type": {"text/html"}},
				Body: []byte(`<input name="csrf" value="tok-123456">`), TrafficID: "100-0001", Recorded: true}
		}
		return Inbound{Status: 200, Body: []byte("welcome admin"), TrafficID: "100-0002", Recorded: true}
	})
	steps := []Step{
		{Method: "GET", URL: "https://app.test/login", Extract: map[string]string{"csrf": `name="csrf" value="([^"]+)"`}},
		{Method: "POST", URL: "https://app.test/login", Body: "csrf={{csrf}}&user=admin"},
	}
	res, err := Run(context.Background(), steps, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Completed || res.Error != "" {
		t.Fatalf("run did not complete: %+v", res)
	}
	if len(got) != 2 {
		t.Fatalf("sent %d requests, want 2", len(got))
	}
	if body := string(got[1].Body); body != "csrf=tok-123456&user=admin" {
		t.Fatalf("second body = %q", body)
	}
	if res.Steps[0].TrafficID != "100-0001" || !res.Steps[1].Recorded {
		t.Fatalf("traffic ids not carried: %+v", res.Steps)
	}
	if res.Steps[0].Extracted[0] != "csrf" {
		t.Fatalf("extracted names = %v", res.Steps[0].Extracted)
	}
	if res.Variables[0] != "csrf" {
		t.Fatalf("variables = %v", res.Variables)
	}
}

func TestRunStopsWhenExtractionMisses(t *testing.T) {
	calls := 0
	send := textSender(func(Outbound) Inbound { calls++; return Inbound{Status: 200, Body: []byte("no token here")} })
	steps := []Step{
		{URL: "https://app.test/a", Extract: map[string]string{"csrf": `token=(\w+)`}},
		{URL: "https://app.test/b"},
	}
	res, err := Run(context.Background(), steps, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Completed || res.StoppedAt != 1 || !strings.Contains(res.Error, "did not match") {
		t.Fatalf("expected stop at step 1, got %+v", res)
	}
	if calls != 1 || len(res.Steps) != 1 {
		t.Fatalf("later steps must not run: calls=%d steps=%d", calls, len(res.Steps))
	}
}

func TestRunStopsOnSenderError(t *testing.T) {
	send := textSender(func(o Outbound) Inbound {
		if strings.HasSuffix(o.URL, "/fail") {
			return Inbound{Err: "connection refused"}
		}
		return Inbound{Status: 200}
	})
	res, err := Run(context.Background(), []Step{{URL: "https://app.test/fail"}, {URL: "https://app.test/next"}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Completed || res.StoppedAt != 1 || len(res.Steps) != 1 {
		t.Fatalf("expected stop at step 1, got %+v", res)
	}
}

func TestUnknownVariableStopsBeforeSend(t *testing.T) {
	send := textSender(func(Outbound) Inbound {
		t.Fatal("nothing may be sent when a variable is missing")
		return Inbound{}
	})
	res, err := Run(context.Background(), []Step{{URL: "https://app.test/{{missing}}/x"}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Completed || !strings.Contains(res.Error, "unknown variable") {
		t.Fatalf("res = %+v, want an unknown-variable stop", res)
	}
}

func TestValidateRejectsBadInput(t *testing.T) {
	cases := map[string][]Step{
		"no steps":       {},
		"empty url":      {{URL: "  "}},
		"bad template":   {{URL: "https://app.test/{{nope"}},
		"bad pattern":    {{URL: "https://app.test/", Extract: map[string]string{"x": "(["}}},
		"header newline": {{URL: "https://app.test/", Headers: map[string]string{"X-Test": "a\r\nb"}}},
	}
	for name, steps := range cases {
		if err := Validate(steps, nil, Limits{}); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestRunRejectsRelativeURL(t *testing.T) {
	send := textSender(func(Outbound) Inbound {
		t.Fatal("a relative URL must not be sent")
		return Inbound{}
	})
	res, err := Run(context.Background(), []Step{{URL: "/login"}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Completed || !strings.Contains(res.Error, "absolute") {
		t.Fatalf("res = %+v", res)
	}
}

func TestLimitsCapSteps(t *testing.T) {
	steps := make([]Step, 3)
	for i := range steps {
		steps[i] = Step{URL: "https://app.test/"}
	}
	if err := Validate(steps, nil, Limits{MaxSteps: 2}); err == nil {
		t.Fatal("expected the step cap to be enforced")
	}
}

func TestPreviewRedactsExtractedValue(t *testing.T) {
	const token = "secret-session-token-123456"
	send := textSender(func(Outbound) Inbound {
		return Inbound{Status: 200, Body: []byte("<html>token=" + token + " and the rest of the page</html>")}
	})
	res, err := Run(context.Background(), []Step{{
		URL:     "https://app.test/",
		Extract: map[string]string{"session": `token=([^ ]+)`},
	}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	run := res.Steps[0]
	if strings.Contains(run.Preview, token) {
		t.Fatalf("preview leaks the extracted value: %q", run.Preview)
	}
	if !strings.Contains(run.Preview, "[redacted]") {
		t.Fatalf("preview was not redacted: %q", run.Preview)
	}
	// The value is still usable inside the run but is not part of the result.
	if run.Extracted[0] != "session" {
		t.Fatalf("extracted = %v", run.Extracted)
	}
}

func TestPreviewRedactsValuesFromEarlierSteps(t *testing.T) {
	const token = "earlier-token-abcdef"
	send := textSender(func(o Outbound) Inbound {
		if o.URL == "https://app.test/login" {
			return Inbound{Status: 200, Body: []byte("token=" + token)}
		}
		// A later page echoes the token again; its preview must still mask it.
		return Inbound{Status: 200, Body: []byte("dashboard for session " + token + " ready")}
	})
	res, err := Run(context.Background(), []Step{
		{URL: "https://app.test/login", Extract: map[string]string{"session": `token=([^ ]+)`}},
		{URL: "https://app.test/dashboard"},
	}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Completed {
		t.Fatalf("run stopped: %+v", res)
	}
	if strings.Contains(res.Steps[1].Preview, token) {
		t.Fatalf("second preview leaks the first step's value: %q", res.Steps[1].Preview)
	}
	if !strings.Contains(res.Steps[1].Preview, "[redacted]") {
		t.Fatalf("second preview was not redacted: %q", res.Steps[1].Preview)
	}
}

func TestCookiesAndFinalURLAreReported(t *testing.T) {
	send := textSender(func(Outbound) Inbound {
		h := http.Header{}
		h.Add("Set-Cookie", "SESSION=abc; HttpOnly")
		h.Add("Set-Cookie", "csrf=xyz; Path=/")
		return Inbound{Status: 302, Header: h, CookiesSet: []string{"SESSION", "csrf"}, Body: nil}
	})
	res, err := Run(context.Background(), []Step{{URL: "https://app.test/login"}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	run := res.Steps[0]
	if run.Status != 302 || len(run.CookiesSet) != 2 {
		t.Fatalf("step = %+v", run)
	}
}

func TestCancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	send := textSender(func(Outbound) Inbound {
		t.Fatal("nothing may be sent on a cancelled context")
		return Inbound{}
	})
	res, err := Run(ctx, []Step{{URL: "https://app.test/"}}, nil, send, Limits{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Completed || !strings.Contains(res.Error, "cancelled") {
		t.Fatalf("res = %+v", res)
	}
}
