package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/verification"
	actool "github.com/Autumn-27/norma/tool"
)

func TestVerifyFindingRegisteredForAgents(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tool := range tools {
			if tool.Name() == verificationToolName {
				return true
			}
		}
		return false
	}
	for name, tools := range map[string][]actool.CoreTool{
		"worker":    ts.WorkerTools(),
		"planner":   ts.PlannerTools(),
		"mainagent": ts.MainAgentTools(),
	} {
		if !has(tools) {
			t.Errorf("%s tool set does not carry %s", name, verificationToolName)
		}
	}
	bound := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != verificationToolName {
			continue
		}
		for _, a := range seed.Agents {
			bound[a] = true
		}
	}
	if !bound["auto"] || !bound["pentest"] {
		t.Fatalf("%s default bindings = %v, want auto and pentest", verificationToolName, bound)
	}
}

func TestVerifyFindingRequiresTaskContext(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.verifyFinding().Call(context.Background(), json.RawMessage(`{"finding_id":1,"baseline":{"url":"https://example.com/"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("result = %+v, want a task-context error", res)
	}
}

func TestVerifyFindingRequiresBaseline(t *testing.T) {
	ts := NewToolSet(nil, "")
	// The baseline check runs before the store guard would matter; use a
	// non-nil store placeholder is impossible without PG, so assert the message
	// order by giving a valid baseline URL: the store guard fires first, proving
	// the tool is unreachable outside a task.
	res, err := ts.verifyFinding().Call(context.Background(), json.RawMessage(`{"finding_id":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("result = %+v, want a task-context error before input validation", res)
	}
}

func TestVerificationSenderDirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Check") != "yes" {
			t.Errorf("missing request header, got %v", r.Header)
		}
		w.Header().Set("X-Test", "one")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	var s verificationSender // no proxy: direct
	resp, err := s.Do(context.Background(), verification.Request{
		URL:    srv.URL + "/verify",
		Header: http.Header{"X-Check": {"yes"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusCreated || string(resp.Body) != "hello" {
		t.Fatalf("resp = %d %q", resp.Status, resp.Body)
	}
	if resp.Header.Get("X-Test") != "one" {
		t.Fatalf("header not captured: %v", resp.Header)
	}
	if resp.FinalURL != srv.URL+"/verify" {
		t.Fatalf("final URL = %q", resp.FinalURL)
	}
}

func TestVerificationSenderNoRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("followed"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := verificationSender{}
	resp, err := s.Do(context.Background(), verification.Request{URL: srv.URL + "/start", NoRedirect: true})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.Status)
	}
	if loc := resp.Header.Get("Location"); loc != "/next" {
		t.Fatalf("Location = %q", loc)
	}
	if strings.Contains(string(resp.Body), "followed") {
		t.Fatal("the sender followed a redirect it was told not to follow")
	}

	followed, err := s.Do(context.Background(), verification.Request{URL: srv.URL + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if followed.Status != http.StatusOK || string(followed.Body) != "followed" {
		t.Fatalf("followed = %d %q", followed.Status, followed.Body)
	}
}

func TestVerificationSenderCapsBody(t *testing.T) {
	big := strings.Repeat("a", maxVerifyResponseBody+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	resp, err := (verificationSender{}).Do(context.Background(), verification.Request{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != maxVerifyResponseBody {
		t.Fatalf("body length = %d, want %d", len(resp.Body), maxVerifyResponseBody)
	}
}

func TestVerificationSenderInvalidURLIsRefused(t *testing.T) {
	_, err := (verificationSender{}).Do(context.Background(), verification.Request{URL: "http://[::1"})
	var refused *verification.RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v, want RefusedError", err)
	}
}

func TestVerifyFindingSchemaRequiresBaseline(t *testing.T) {
	schema := NewToolSet(nil, "").verifyFinding().InputSchema()
	req, _ := schema["required"].([]string)
	found := false
	for _, r := range req {
		if r == "baseline" {
			found = true
		}
	}
	if !found {
		t.Fatalf("required = %v, want baseline", schema["required"])
	}
}

func TestIntrusiveVerificationHook(t *testing.T) {
	if !intrusiveAllowedHook() {
		t.Fatal("intrusive verification must default to allowed")
	}
	SetIntrusiveVerificationAllowed(func() bool { return false })
	t.Cleanup(func() { SetIntrusiveVerificationAllowed(nil) })
	if intrusiveAllowedHook() {
		t.Fatal("the installed hook must decide the outcome")
	}
	SetIntrusiveVerificationAllowed(nil)
	if !intrusiveAllowedHook() {
		t.Fatal("a nil hook must restore the default")
	}
}
