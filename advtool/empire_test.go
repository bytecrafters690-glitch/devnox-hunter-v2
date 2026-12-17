package advtool

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func clearEmpireCreds(t *testing.T) {
	t.Helper()
	SetEmpireCredentials("", "")
	t.Cleanup(func() { SetEmpireCredentials("", "") })
}

func TestEmpireCredentialsConfigured(t *testing.T) {
	clearEmpireCreds(t)
	if EmpireCredentialsConfigured() {
		t.Fatal("empty credentials must not count as configured")
	}
	SetEmpireCredentials(" empireadmin ", "password123")
	if !EmpireCredentialsConfigured() {
		t.Fatal("a username/password pair must count as configured")
	}
	SetEmpireCredentials("empireadmin", "")
	if EmpireCredentialsConfigured() {
		t.Fatal("an empty password must clear the pair")
	}
}

func TestEmpireBaseURL(t *testing.T) {
	ok := map[string]string{
		"http://127.0.0.1:1337":          "http://127.0.0.1:1337",
		"http://127.0.0.1:1337/":         "http://127.0.0.1:1337",
		"http://127.0.0.1:1337/api/v2":   "http://127.0.0.1:1337",
		"http://127.0.0.1:1337/api/v2/":  "http://127.0.0.1:1337",
		"https://empire.example:1337/em": "https://empire.example:1337/em",
	}
	for in, want := range ok {
		got, _, err := empireBaseURL(in)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
	bad := []string{
		"http://user:pass@127.0.0.1:1337",
		"http://127.0.0.1:1337/?x=1",
		"http://127.0.0.1:1337/#frag",
		"ftp://127.0.0.1:1337",
		"127.0.0.1:1337",
	}
	for _, in := range bad {
		if _, _, err := empireBaseURL(in); err == nil {
			t.Errorf("%s: expected a validation error", in)
		}
	}
}

// empireFixture is a minimal Empire v7 REST surface: form login, healthz and
// authenticated listener/module records. Option values carry a secret marker the
// client must never decode or return.
func empireFixture(t *testing.T) *httptest.Server {
	t.Helper()
	const token = "tok-secret-123"
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("username") != "empireadmin" || r.PostForm.Get("password") != "password123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+token+`","token_type":"bearer"}`)
	})
	mux.HandleFunc("/api/v2/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/api/v2/listeners/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"records":[{"id":1,"name":"http","template":"http","enabled":true,"host_address":"10.0.0.5","options":{"Password":{"value":"sekrit-listener-option"}}}]}`)
	})
	mux.HandleFunc("/api/v2/modules/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"records":[{"id":2,"name":"powershell/management/skeleton_key","enabled":true,"authors":["BC Security"],"description":"Example module","language":"powershell","needs_admin":true,"opsec_safe":false,"techniques":["T1059"],"tactics":["execution"],"options":{"Password":{"value":"module-secret"}}}]}`)
	})
	mux.HandleFunc("/api/v2/agents/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"records":[{"id":7,"name":"AGENT7","session_id":"abc123","hostname":"WIN10","internal_ip":"10.0.0.9","platform":"windows","architecture":"x64","username":"corp\\bob","process":"powershell","pid":1234,"check_in":5,"alive":true,"tasking":"sekrit-tasking"}]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func runEmpireOp(t *testing.T, toolID, op string, cfg map[string]string) Result {
	t.Helper()
	r := &Runner{}
	return r.Run(context.Background(), RunRequest{
		ToolID: toolID, Operation: op, Config: cfg, Enabled: true,
	})
}

func assertNoSecret(t *testing.T, label string, res Result) {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"tok-secret-123", "sekrit-listener-option", "module-secret", "password123", "sekrit-tasking"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("%s leaked %q in its stored result: %s", label, secret, b)
		}
	}
}

func TestEmpireHealthListenersModules(t *testing.T) {
	clearEmpireCreds(t)
	srv := empireFixture(t)
	SetEmpireCredentials("empireadmin", "password123")
	cfg := map[string]string{"api_url": srv.URL + "/api/v2/"}

	health := runEmpireOp(t, "empire", "health", cfg)
	if health.Status != StatusCompleted {
		t.Fatalf("health: status=%s error=%s", health.Status, health.Error)
	}
	if health.Summary["reachable"] != true || health.Summary["authenticated"] != true {
		t.Fatalf("health did not report reachability and authentication: %+v", health.Summary)
	}
	if health.Summary["health"] != "ok" {
		t.Fatalf("health endpoint payload not normalized: %+v", health.Summary)
	}
	assertNoSecret(t, "health", health)

	listeners := runEmpireOp(t, "empire", "listeners", cfg)
	if listeners.Status != StatusCompleted {
		t.Fatalf("listeners: status=%s error=%s", listeners.Status, listeners.Error)
	}
	if listeners.Summary["listener_count"] != 1 || listeners.Summary["enabled"] != 1 {
		t.Fatalf("listener counts: %+v", listeners.Summary)
	}
	if len(listeners.Observations) != 1 || listeners.Observations[0]["name"] != "http" {
		t.Fatalf("listener observation: %+v", listeners.Observations)
	}
	if _, ok := listeners.Observations[0]["options"]; ok {
		t.Fatal("listener options must never be decoded")
	}
	assertNoSecret(t, "listeners", listeners)

	modules := runEmpireOp(t, "empire", "modules", cfg)
	if modules.Status != StatusCompleted {
		t.Fatalf("modules: status=%s error=%s", modules.Status, modules.Error)
	}
	if modules.Summary["module_count"] != 1 || modules.Summary["needs_admin"] != 1 {
		t.Fatalf("module counts: %+v", modules.Summary)
	}
	if len(modules.Observations) != 1 {
		t.Fatalf("module observation: %+v", modules.Observations)
	}
	if _, ok := modules.Observations[0]["options"]; ok {
		t.Fatal("module options must never be decoded")
	}
	assertNoSecret(t, "modules", modules)

	agents := runEmpireOp(t, "empire", "agent", cfg)
	if agents.Status != StatusCompleted {
		t.Fatalf("agents: status=%s error=%s", agents.Status, agents.Error)
	}
	if agents.Summary["agent_count"] != 1 || agents.Summary["alive"] != 1 {
		t.Fatalf("agent counts: %+v", agents.Summary)
	}
	if len(agents.Observations) != 1 || agents.Observations[0]["hostname"] != "WIN10" {
		t.Fatalf("agent observation: %+v", agents.Observations)
	}
	if _, ok := agents.Observations[0]["tasking"]; ok {
		t.Fatal("agent tasking must never be decoded")
	}
	assertNoSecret(t, "agents", agents)

	sync := runEmpireOp(t, "starkiller", "empire_sync", cfg)
	if sync.Status != StatusCompleted {
		t.Fatalf("empire_sync: status=%s error=%s", sync.Status, sync.Error)
	}
	if sync.Summary["listener_count"] != 1 || sync.Summary["module_count"] != 1 {
		t.Fatalf("sync counts: %+v", sync.Summary)
	}
	assertNoSecret(t, "empire_sync", sync)
}

func TestEmpireHealthWithoutCredentials(t *testing.T) {
	clearEmpireCreds(t)
	srv := empireFixture(t)
	health := runEmpireOp(t, "empire", "health", map[string]string{"api_url": srv.URL})
	if health.Status != StatusCompleted {
		t.Fatalf("status=%s error=%s", health.Status, health.Error)
	}
	if health.Summary["reachable"] != true || health.Summary["auth_configured"] != false {
		t.Fatalf("health must probe without credentials: %+v", health.Summary)
	}
	if health.Summary["authenticated"] != false {
		t.Fatalf("health must not claim authentication without credentials: %+v", health.Summary)
	}
}

func TestEmpireRejectsBadCredentials(t *testing.T) {
	clearEmpireCreds(t)
	srv := empireFixture(t)
	SetEmpireCredentials("empireadmin", "wrong-password")
	res := runEmpireOp(t, "empire", "listeners", map[string]string{"api_url": srv.URL})
	if res.Status != StatusFailed {
		t.Fatalf("status=%s summary=%+v", res.Status, res.Summary)
	}
	if !strings.Contains(res.Error, "rejected the credentials") {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	assertNoSecret(t, "rejected login", res)
}

func TestEmpireRequiresConfiguration(t *testing.T) {
	clearEmpireCreds(t)
	res := runEmpireOp(t, "empire", "listeners", map[string]string{})
	if res.Status != StatusRejected || !strings.Contains(res.Error, "api_url") {
		t.Fatalf("missing URL: status=%s error=%s", res.Status, res.Error)
	}
	SetEmpireCredentials("", "")
	res = runEmpireOp(t, "empire", "modules", map[string]string{"api_url": "http://127.0.0.1:1"})
	if res.Status != StatusRejected || !strings.Contains(res.Error, "ARTEX_EMPIRE_USER") {
		t.Fatalf("missing credentials: status=%s error=%s", res.Status, res.Error)
	}
}

func TestEmpireDoesNotFollowRedirects(t *testing.T) {
	clearEmpireCreds(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"tok-secret-123"}`)
		case "/api/v2/listeners/":
			http.Redirect(w, r, target.URL+"/api/v2/listeners/", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	SetEmpireCredentials("empireadmin", "password123")

	res := runEmpireOp(t, "empire", "listeners", map[string]string{"api_url": srv.URL})
	if res.Status != StatusFailed || !strings.Contains(res.Error, "307") {
		t.Fatalf("a redirect must not be followed: status=%s error=%s", res.Status, res.Error)
	}
	if hits.Load() != 0 {
		t.Fatal("the bearer token was forwarded to the redirect target")
	}
	assertNoSecret(t, "redirect", res)
}

func TestEmpireCapabilityReadiness(t *testing.T) {
	clearEmpireCreds(t)
	tool, ok := Find("empire")
	if !ok {
		t.Fatal("empire tool is not registered")
	}
	capByOp := func(cfg map[string]string, enabled bool) map[string]Capability {
		out := map[string]Capability{}
		for _, c := range DescribeTool(tool, cfg, enabled) {
			out[c.Operation] = c
		}
		return out
	}

	caps := capByOp(map[string]string{}, true)
	if c := caps["health"]; c.State != CapRequiresConfiguration || !strings.Contains(c.Detail, "api_url") {
		t.Fatalf("health without a URL: %+v", c)
	}
	caps = capByOp(map[string]string{"api_url": "http://127.0.0.1:1337"}, true)
	if c := caps["health"]; c.State != CapReady {
		t.Fatalf("health with a URL must be ready: %+v", c)
	}
	if c := caps["listeners"]; c.State != CapRequiresConfiguration || !strings.Contains(c.Detail, "ARTEX_EMPIRE_USER") {
		t.Fatalf("listeners without credentials: %+v", c)
	}
	SetEmpireCredentials("empireadmin", "password123")
	caps = capByOp(map[string]string{"api_url": "http://127.0.0.1:1337"}, true)
	if c := caps["listeners"]; c.State != CapReady {
		t.Fatalf("listeners with credentials must be ready: %+v", c)
	}
	if c := caps["modules"]; c.State != CapReady {
		t.Fatalf("modules with credentials must be ready: %+v", c)
	}
	if c := caps["listeners"]; !c.Implemented || c.Adapter != AdapterNative {
		t.Fatalf("listeners must be implemented natively: %+v", c)
	}

	sk, ok := Find("starkiller")
	if !ok {
		t.Fatal("starkiller tool is not registered")
	}
	var sync Capability
	found := false
	for _, c := range DescribeTool(sk, map[string]string{"api_url": "http://127.0.0.1:1337"}, true) {
		if c.Operation == "empire_sync" {
			sync, found = c, true
		}
	}
	if !found || sync.State != CapReady || sync.Adapter != AdapterNative {
		t.Fatalf("starkiller empire_sync must be ready without the GUI build: %+v", sync)
	}
}
