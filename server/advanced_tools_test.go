package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newAdvancedTestServer builds a real server over the test database. The
// advanced-tool API persists runs, so tests skip when PostgreSQL is absent
// (the same contract as the other PG-backed server tests).
func newAdvancedTestServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s, s.Handler(), tok
}

func advDo(h http.Handler, tok, method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestAdvancedToolsRequireAuth(t *testing.T) {
	_, h, _ := newAdvancedTestServer(t)
	for _, path := range []string{"/api/advanced-tools", "/api/advanced-tools/capabilities",
		"/api/config/effective",
		"/api/advanced-tools/nuclei_templates",
		"/api/advanced-tool-runs", "/api/advanced-tools/starkiller/launch"} {
		rec, _ := advDo(h, "", "GET", path, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a token: got %d, want 401", path, rec.Code)
		}
	}
}

func TestAdvancedCapabilitiesReport(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)
	rec, out := advDo(h, tok, "GET", "/api/advanced-tools/capabilities", nil)
	if rec.Code != 200 {
		t.Fatalf("capabilities: %d (%v)", rec.Code, out)
	}
	tools, _ := out["tools"].([]any)
	if len(tools) != 15 {
		t.Fatalf("expected 15 tools, got %d", len(tools))
	}
	seenUnsupported := false
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		caps, _ := tool["capabilities"].([]any)
		if len(caps) == 0 {
			t.Fatalf("%v has no capabilities", tool["tool_id"])
		}
		if tool["summary"] == nil {
			t.Fatalf("%v has no summary", tool["tool_id"])
		}
		for _, c := range caps {
			cap_, _ := c.(map[string]any)
			if cap_["state"] == nil || cap_["adapter"] == nil {
				t.Fatalf("%v capability is missing state/adapter: %v", tool["tool_id"], cap_)
			}
			if cap_["runs"] == nil {
				t.Fatalf("%v capability has no run observability", tool["tool_id"])
			}
			if cap_["implemented"] == false && cap_["state"] == "unsupported" {
				seenUnsupported = true
			}
		}
	}
	if seenUnsupported {
		t.Fatal("every declared capability must be implemented and dispatchable")
	}
}

func TestAdvancedToolsCatalogDefaultsEnabled(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)
	rec, out := advDo(h, tok, "GET", "/api/advanced-tools", nil)
	if rec.Code != 200 {
		t.Fatalf("catalog: %d (%v)", rec.Code, out)
	}
	tools, _ := out["tools"].([]any)
	if len(tools) != 15 {
		t.Fatalf("catalog has %d tools, want 15", len(tools))
	}
	required := map[string]bool{"nuclei_templates": false, "osv_scanner": false, "seclists": false,
		"kiterunner": false, "jwt_tool": false, "testssl": false, "masscan": false, "hydra": false,
		"ghidra": false, "metasploit": false, "routersploit": false, "sliver": false, "empire": false,
		"starkiller": false, "browser": false}
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		id, _ := tool["id"].(string)
		if _, ok := required[id]; !ok {
			t.Fatalf("unexpected tool %q in catalog", id)
		}
		required[id] = true
		if enabled, _ := tool["enabled"].(bool); !enabled {
			t.Fatalf("tool %q is not enabled by default", id)
		}
	}
	for id, seen := range required {
		if !seen {
			t.Fatalf("tool %q missing from catalog", id)
		}
	}

	// Agent-only hardening must be visible in the catalog.
	_, hydra := advDo(h, tok, "GET", "/api/advanced-tools/hydra", nil)
	ops, _ := hydra["operations"].([]any)
	if len(ops) == 0 {
		t.Fatalf("hydra has no operations: %v", hydra)
	}
	op, _ := ops[0].(map[string]any)
	if allowed, _ := op["agent_allowed"].(bool); !allowed {
		t.Fatal("hydra attack must be agent-dispatchable")
	}
	if auth, _ := op["requires_authorization"].(bool); !auth {
		t.Fatal("hydra attack must require authorization")
	}

	if rec, _ := advDo(h, tok, "GET", "/api/advanced-tools/not_a_tool", nil); rec.Code != 404 {
		t.Fatalf("unknown tool: got %d, want 404", rec.Code)
	}
}

func TestAdvancedToolConfigValidation(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)
	rec, out := advDo(h, tok, "PUT", "/api/advanced-tools/jwt_tool", map[string]any{
		"config": map[string]string{"unknown_key": "x"},
	})
	if rec.Code != 400 {
		t.Fatalf("unknown config key: got %d (%v), want 400", rec.Code, out)
	}
	rec, out = advDo(h, tok, "PUT", "/api/advanced-tools/jwt_tool", map[string]any{
		"config": map[string]string{"binary_path": "a\nb"},
	})
	if rec.Code != 400 {
		t.Fatalf("newline in config: got %d (%v), want 400", rec.Code, out)
	}

	// Disable → catalog reports disabled; health still answers.
	rec, out = advDo(h, tok, "PUT", "/api/advanced-tools/jwt_tool", map[string]any{"enabled": false})
	if rec.Code != 200 {
		t.Fatalf("disable: %d (%v)", rec.Code, out)
	}
	t.Cleanup(func() {
		advDo(h, tok, "PUT", "/api/advanced-tools/jwt_tool", map[string]any{
			"enabled": true, "config": map[string]string{"binary_path": ""},
		})
	})
	_, out = advDo(h, tok, "GET", "/api/advanced-tools/jwt_tool", nil)
	if enabled, _ := out["enabled"].(bool); enabled {
		t.Fatal("jwt_tool still enabled after disabling it")
	}
	if rec, _ := advDo(h, tok, "GET", "/api/advanced-tools/jwt_tool/health", nil); rec.Code != 200 {
		t.Fatalf("health of a disabled tool: %d", rec.Code)
	}

	// A disabled tool refuses runs (the run never reaches execution).
	rec, out = advDo(h, tok, "POST", "/api/advanced-tools/jwt_tool/run", map[string]any{
		"operation": "decode", "input": map[string]string{"token": sampleJWT()},
	})
	if rec.Code == 202 || rec.Code == 200 {
		t.Fatalf("disabled tool accepted a run: %d (%v)", rec.Code, out)
	}
}

func TestAdvancedToolRunPolicyRefusals(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)

	// hydra requires an explicit authorize flag and a task (network).
	rec, out := advDo(h, tok, "POST", "/api/advanced-tools/hydra/run", map[string]any{
		"operation": "attack",
		"input":     map[string]any{"target": "127.0.0.1", "service": "ssh", "userlist": "seclists:Usernames/top-usernames-shortlist.txt", "passlist": "seclists:Passwords/top-100.txt"},
	})
	if rec.Code < 400 || !strings.Contains(strings.ToLower(bodyOf(rec)), "authoriz") {
		t.Fatalf("hydra without authorize: got %d (%v)", rec.Code, out)
	}
	rec, out = advDo(h, tok, "POST", "/api/advanced-tools/hydra/run", map[string]any{
		"operation": "attack", "authorize": true,
		"input": map[string]any{"target": "127.0.0.1", "service": "ssh", "userlist": "seclists:Usernames/top-usernames-shortlist.txt", "passlist": "seclists:Passwords/top-100.txt"},
	})
	if (rec.Code != 403 && rec.Code != 409) || !strings.Contains(strings.ToLower(bodyOf(rec)), "task") {
		t.Fatalf("hydra global run: got %d (%s)", rec.Code, bodyOf(rec))
	}

	// Network operations cannot run outside a task: the target gate needs a task.
	rec, out = advDo(h, tok, "POST", "/api/advanced-tools/nuclei_templates/run", map[string]any{
		"operation": "scan", "input": map[string]any{"targets": []string{"https://example.com"}},
	})
	if (rec.Code != 403 && rec.Code != 409) || !strings.Contains(strings.ToLower(bodyOf(rec)), "task") {
		t.Fatalf("global network run: got %d (%s) (%v)", rec.Code, bodyOf(rec), out)
	}

	// Invalid input is a 400 and never creates a run row.
	rec, _ = advDo(h, tok, "POST", "/api/advanced-tools/jwt_tool/run", map[string]any{
		"operation": "decode", "input": map[string]string{"token": "not-a-jwt"},
	})
	if rec.Code != 400 {
		t.Fatalf("invalid jwt input: got %d", rec.Code)
	}

	_, listBody := advDo(h, tok, "GET", "/api/advanced-tool-runs", nil)
	list, _ := listBody["runs"].([]any)
	for _, r := range list {
		row, _ := r.(map[string]any)
		if row["tool_id"] == "hydra" || row["tool_id"] == "nuclei_templates" {
			t.Fatal("a refused run was persisted")
		}
	}
}

func TestAdvancedToolJWTDecodeRun(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)
	raw := sampleJWT()
	rec, out := advDo(h, tok, "POST", "/api/advanced-tools/jwt_tool/run", map[string]any{
		"operation": "decode", "input": map[string]string{"token": raw},
	})
	if rec.Code != 202 {
		t.Fatalf("jwt decode run: %d (%v)", rec.Code, out)
	}
	run, _ := out["run"].(map[string]any)
	id, _ := run["id"].(string)
	if id == "" {
		t.Fatalf("no run id in %v", out)
	}

	var final map[string]any
	for i := 0; i < 100; i++ {
		rr, body := advDo(h, tok, "GET", "/api/advanced-tool-runs/"+id, nil)
		if rr.Code != 200 {
			t.Fatalf("get run: %d (%v)", rr.Code, body)
		}
		final, _ = body["run"].(map[string]any)
		st, _ := final["status"].(string)
		if st == "completed" || st == "failed" || st == "cancelled" || st == "rejected" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status, _ := final["status"].(string); status != "completed" {
		t.Fatalf("jwt decode run status = %v (%v)", final["status"], final)
	}
	summary, _ := final["summary"].(map[string]any)
	if alg, _ := summary["alg"].(string); alg != "HS256" {
		t.Fatalf("decode summary alg = %v (%v)", summary["alg"], summary)
	}
	// The raw token must not be persisted in the stored command or output.
	blob, _ := json.Marshal(final)
	if strings.Contains(string(blob), raw) {
		t.Fatal("the raw JWT was persisted in the run record")
	}
}

func TestStarkillerLaunchTicketAndSession(t *testing.T) {
	_, h, tok := newAdvancedTestServer(t)
	dist := t.TempDir()
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<html>starkiller</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, out := advDo(h, tok, "PUT", "/api/advanced-tools/starkiller", map[string]any{
		"enabled": true, "config": map[string]string{"dist_dir": dist},
	})
	if rec.Code != 200 {
		t.Fatalf("configure starkiller: %d (%v)", rec.Code, out)
	}
	t.Cleanup(func() {
		advDo(h, tok, "PUT", "/api/advanced-tools/starkiller", map[string]any{
			"enabled": true, "config": map[string]string{"dist_dir": "/opt/starkiller/dist"},
		})
	})

	// Static files are not reachable without a session.
	rec, _ = advDo(h, "", "GET", "/starkiller/", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /starkiller/: got %d, want 401", rec.Code)
	}

	rec, out = advDo(h, tok, "GET", "/api/advanced-tools/starkiller/launch", nil)
	if rec.Code != 200 {
		t.Fatalf("launch: %d (%v)", rec.Code, out)
	}
	launchURL, _ := out["url"].(string)
	if !strings.HasPrefix(launchURL, "/starkiller/?ticket=") {
		t.Fatalf("unexpected launch url %q", launchURL)
	}
	// The API token must never appear in the launch URL.
	if strings.Contains(launchURL, tok) {
		t.Fatal("API token leaked into the Starkiller launch URL")
	}

	req := httptest.NewRequest("GET", launchURL, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("ticket exchange: got %d (%v)", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	var session *http.Cookie
	for _, c := range cookies {
		if c.Name == starkillerCookieName {
			session = c
		}
	}
	if session == nil || !session.HttpOnly {
		t.Fatalf("no HttpOnly session cookie: %v", cookies)
	}

	// Reusing the one-time ticket is refused.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", launchURL, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ticket replay: got %d, want 403", rec.Code)
	}

	// The session cookie serves the built GUI.
	req = httptest.NewRequest("GET", "/starkiller/", nil)
	req.AddCookie(session)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "starkiller") {
		t.Fatalf("session fetch: got %d (%q)", w.Code, w.Body.String())
	}
}

func TestAdvancedAgentInterfaceRefusesAuthorizationWhenAutonomyDisabled(t *testing.T) {
	s, _, _ := newAdvancedTestServer(t)
	created, err := s.m.CreateTaskWithOptions("agent autonomy policy", "refusal path", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	task, ok := s.m.Task(created.ID)
	if !ok {
		t.Fatalf("task %s not loaded", created.ID)
	}
	s.runtime.cfg.AutonomousExecution = false
	if _, err := s.RunAdvancedTool(context.Background(), taskIDInt(task), "hydra", "attack",
		json.RawMessage(`{"target":"127.0.0.1"}`)); err == nil ||
		!strings.Contains(err.Error(), "autonomous execution is disabled") {
		t.Fatalf("the agent interface accepted an authorization-gated run with autonomy disabled: %v", err)
	}
	if _, err := s.AdvancedHealth(context.Background(), "not_a_tool"); err == nil {
		t.Fatal("health accepted an unknown tool")
	}
	cat, err := s.AdvancedCatalog(context.Background())
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if m, _ := cat.(map[string]any); len(m) == 0 {
		t.Fatalf("empty catalog: %v", cat)
	}
}

func sampleJWT() string {
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := enc.EncodeToString([]byte(`{"sub":"artex-test","iat":1700000000}`))
	return header + "." + payload + "." + enc.EncodeToString([]byte("signature"))
}

func bodyOf(rec *httptest.ResponseRecorder) string { return rec.Body.String() }
