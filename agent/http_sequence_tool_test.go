package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/httpseq"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeCapture records the tags http_sequence registers and hands back a stable
// exchange id per tag, standing in for the recording proxy.
type fakeCapture struct {
	mu   sync.Mutex
	n    int
	seen []string
}

func (f *fakeCapture) CaptureTagHeader() string { return "X-ARTEX-Capture-Tag" }

func (f *fakeCapture) CaptureTag() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	tag := fmt.Sprintf("%032x", f.n)
	f.seen = append(f.seen, tag)
	return tag, nil
}

func (f *fakeCapture) ExchangeIDForTag(tag string, _ time.Duration) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, t := range f.seen {
		if t == tag {
			return fmt.Sprintf("cap-%d", i+1), true
		}
	}
	return "", false
}

func (f *fakeCapture) ReleaseCaptureTag(string) {}

func callHTTPSequence(t *testing.T, ts *ToolSet, raw string) actool.Result {
	t.Helper()
	res, err := ts.httpSequence().Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res
}

func loginServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "s3cr3t-session", Path: "/"})
		fmt.Fprint(w, `<form><input name="csrf" value="tok-987654"></form>`)
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("SESSION")
		if err != nil || c.Value != "s3cr3t-session" {
			http.Error(w, "no session", http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil || r.Form.Get("csrf") != "tok-987654" {
			http.Error(w, "bad csrf", http.StatusForbidden)
			return
		}
		if got := r.Header.Get("X-ARTEX-Capture-Tag"); got == "" {
			http.Error(w, "capture tag missing", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "welcome admin: flag{sequenced}")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPSequenceCarriesSessionAndExtractionAsEvidence(t *testing.T) {
	srv := loginServer(t)
	ts := NewToolSet(nil, "tester")
	capture := &fakeCapture{}
	ts.SetSequenceCapture(capture)

	raw := fmt.Sprintf(`{
		"steps": [
			{"method":"GET","url":%q,"extract":{"csrf":"name=\"csrf\" value=\"([^\"]+)\""}},
			{"method":"POST","url":%q,"headers":{"Content-Type":"application/x-www-form-urlencoded"},"body":"csrf={{csrf}}"}
		],
		"variables": {"user": "admin"}
	}`, srv.URL+"/login", srv.URL+"/admin")
	res := callHTTPSequence(t, ts, raw)
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out httpseq.Result
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result json: %v\n%s", err, res.Flatten())
	}
	if !out.Completed || out.Error != "" || len(out.Steps) != 2 {
		t.Fatalf("sequence = %+v", out)
	}
	if out.Steps[1].Status != http.StatusOK {
		t.Fatalf("second step status = %d, want 200 (%+v)", out.Steps[1].Status, out.Steps)
	}
	if len(out.Steps[0].CookiesSet) != 1 || out.Steps[0].CookiesSet[0] != "SESSION" {
		t.Fatalf("cookies = %v", out.Steps[0].CookiesSet)
	}
	if out.Steps[0].TrafficID != "cap-1" || out.Steps[1].TrafficID != "cap-2" {
		t.Fatalf("traffic ids = %q, %q", out.Steps[0].TrafficID, out.Steps[1].TrafficID)
	}
	for _, s := range out.Steps {
		if !s.Recorded {
			t.Fatalf("step %d not recorded: %+v", s.Index, s)
		}
	}
	if !strings.Contains(out.Steps[1].Preview, "flag{sequenced}") {
		t.Fatalf("preview = %q", out.Steps[1].Preview)
	}
	if strings.Contains(res.Flatten(), "s3cr3t-session") || strings.Contains(res.Flatten(), "tok-987654") {
		t.Fatal("result leaks a cookie or an extracted value")
	}
	if len(capture.seen) != 2 {
		t.Fatalf("capture tags registered = %d, want 2", len(capture.seen))
	}
}

func TestHTTPSequenceRefusesWithoutCapture(t *testing.T) {
	srv := loginServer(t)
	ts := NewToolSet(nil, "tester")
	raw := fmt.Sprintf(`{"steps":[{"method":"GET","url":%q}]}`, srv.URL+"/login")
	res := callHTTPSequence(t, ts, raw)
	if !res.IsError || !strings.Contains(res.Flatten(), "traffic capture") {
		t.Fatalf("res = %v / %s", res.IsError, res.Flatten())
	}
}

func TestHTTPSequenceStopsWhenExtractionMisses(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "no token on this page")
	}))
	defer srv.Close()
	ts := NewToolSet(nil, "tester")
	ts.SetSequenceCapture(&fakeCapture{})

	raw := fmt.Sprintf(`{"steps":[
		{"method":"GET","url":%q,"extract":{"csrf":"name=\"csrf\" value=\"([^\"]+)\""}},
		{"method":"GET","url":%q}
	]}`, srv.URL+"/a", srv.URL+"/b")
	res := callHTTPSequence(t, ts, raw)
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
	var out httpseq.Result
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result json: %v", err)
	}
	if out.Completed || out.StoppedAt != 1 || !strings.Contains(out.Error, "did not match") {
		t.Fatalf("sequence = %+v", out)
	}
	if hits != 1 {
		t.Fatalf("later steps ran: %d requests", hits)
	}
}

func TestHTTPSequenceSeededForAgents(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tool := range tools {
			if tool.Name() == httpSequenceToolName {
				return true
			}
		}
		return false
	}
	if !has(ts.PlannerTools()) || !has(ts.MainAgentTools()) || !has(ts.WorkerTools()) {
		t.Fatal("http_sequence is missing from planner/mainagent/worker tool sets")
	}
	var seed *ToolSeed
	bound := map[string]bool{}
	seeds := BuiltinToolSeeds()
	for i := range seeds {
		s := seeds[i]
		if s.Key != httpSequenceToolName {
			continue
		}
		seed = &s
		for _, a := range s.Agents {
			bound[a] = true
		}
	}
	if seed == nil || strings.TrimSpace(seed.Desc) == "" || len(seed.Schema) == 0 {
		t.Fatal("http_sequence seed is missing a description or schema")
	}
	if !bound["planner"] || !bound["mainagent"] || !bound["pentest"] {
		t.Errorf("http_sequence bindings = %v", seed.Agents)
	}
}
