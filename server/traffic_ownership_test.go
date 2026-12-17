package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func recordServerOwnedTraffic(t *testing.T, s *Server, owner *int64, rawURL, body string) string {
	t.Helper()
	if err := s.m.Traffic().RecordExternal(traffic.ExternalExchange{
		Method:          "GET",
		URL:             rawURL,
		Status:          200,
		ResponseHeaders: map[string]string{"content-type": "text/plain"},
		ResponseBody:    body,
		OwnerUserID:     owner,
	}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.m.Traffic().DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, rawURL).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMCPProxyConfigScopesPlaywright(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "playwright.json")
	base := []byte(`{"browser":{"contextOptions":{"viewport":{"width":900,"height":700}}}}`)
	if err := os.WriteFile(basePath, base, 0o600); err != nil {
		t.Fatal(err)
	}
	mcpServer := &db.MCPServer{
		Name:      "playwright",
		Transport: "stdio",
		Command:   "npx",
		Args:      json.RawMessage(`["--headless","--proxy-server","http://old-proxy:8080","--proxy-bypass","*","--config","` + basePath + `"]`),
		Env:       json.RawMessage(`{"KEEP":"yes","PLAYWRIGHT_MCP_PROXY_SERVER":"http://old-proxy:8080"}`),
	}
	scopedProxy := "http://artex:member-token@127.0.0.1:8788"
	got, cleanup, err := mcpProxyConfig(context.Background(), mcpServer, func(context.Context) string { return scopedProxy })
	if err != nil {
		t.Fatal(err)
	}
	if got == mcpServer || cleanup == nil {
		t.Fatal("member Playwright MCP must use an isolated config and cleanup")
	}
	defer cleanup()
	args := jsonStrSlice(got.Args)
	if len(args) < 2 || args[0] != "--headless" {
		t.Fatalf("unexpected scoped args: %#v", args)
	}
	if joined := strings.Join(args, " "); strings.Contains(joined, "old-proxy") || strings.Contains(joined, "--proxy-server") || strings.Contains(joined, "--proxy-bypass") {
		t.Fatalf("conflicting proxy args survived: %#v", args)
	}
	var configPath string
	for i, arg := range args {
		if arg == "--config" && i+1 < len(args) {
			configPath = args[i+1]
		}
	}
	if configPath == "" || configPath == basePath {
		t.Fatalf("missing per-run config: %#v", args)
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode=%o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Browser struct {
			LaunchOptions struct {
				Proxy map[string]string `json:"proxy"`
			} `json:"launchOptions"`
			ContextOptions struct {
				Proxy    map[string]string `json:"proxy"`
				Viewport map[string]int    `json:"viewport"`
			} `json:"contextOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	for name, proxy := range map[string]map[string]string{
		"launch":  config.Browser.LaunchOptions.Proxy,
		"context": config.Browser.ContextOptions.Proxy,
	} {
		if proxy["server"] != "http://127.0.0.1:8788" || proxy["username"] != "artex" || proxy["password"] != "member-token" || proxy["bypass"] != "<-loopback>" {
			t.Fatalf("%s proxy=%#v", name, proxy)
		}
	}
	if config.Browser.ContextOptions.Viewport["width"] != 900 {
		t.Fatalf("existing browser config was not preserved: %#v", config.Browser.ContextOptions.Viewport)
	}
	env := jsonStrMap(got.Env)
	if env["HTTP_PROXY"] != scopedProxy || env["KEEP"] != "yes" {
		t.Fatalf("scoped env=%#v", env)
	}
	for _, key := range []string{"PLAYWRIGHT_MCP_PROXY_SERVER", "PLAYWRIGHT_MCP_PROXY_BYPASS", "PLAYWRIGHT_MCP_CONFIG"} {
		if _, ok := env[key]; ok {
			t.Fatalf("conflicting environment key survived: %s", key)
		}
	}
	if string(mcpServer.Args) != `["--headless","--proxy-server","http://old-proxy:8080","--proxy-bypass","*","--config","`+basePath+`"]` {
		t.Fatalf("source MCP args mutated: %s", mcpServer.Args)
	}
	cleanup()
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("per-run config was not removed: %v", err)
	}

	generic := *mcpServer
	generic.Name = "generic"
	generic.Command = "server"
	generic.Args = json.RawMessage(`["--serve"]`)
	genericGot, genericCleanup, err := mcpProxyConfig(context.Background(), &generic, func(context.Context) string { return scopedProxy })
	if err != nil {
		t.Fatal(err)
	}
	if genericCleanup != nil || string(genericGot.Args) != string(generic.Args) || jsonStrMap(genericGot.Env)["HTTPS_PROXY"] != scopedProxy {
		t.Fatalf("generic stdio MCP scoping failed: cleanup=%v args=%s env=%s", genericCleanup != nil, genericGot.Args, genericGot.Env)
	}

	adminGot, adminCleanup, err := mcpProxyConfig(context.Background(), mcpServer, func(context.Context) string { return "http://127.0.0.1:8788" })
	if err != nil || adminGot != mcpServer || adminCleanup != nil {
		t.Fatalf("administrator MCP should pass through: got=%p cleanup=%t err=%v", adminGot, adminCleanup != nil, err)
	}
}

func TestTrafficAPIMemberIsolationAndIngest(t *testing.T) {
	s, adminRequest := ingestServer(t)
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.SetTrafficEnabled(false) })
	one, err := s.m.pg.CreateUser("traffic-one", "traffic-one", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := s.m.pg.CreateUser("traffic-two", "traffic-two", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id IN ($1,$2)`, one.ID, two.ID)
	})
	oneToken, err := signUserToken(s.jwtKey, one)
	if err != nil {
		t.Fatal(err)
	}
	twoToken, err := signUserToken(s.jwtKey, two)
	if err != nil {
		t.Fatal(err)
	}
	request := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	ingest := `{"exchanges":[{"method":"GET","url":"https://one.example/ingested","owner_user_id":999,"status":200,"responseBody":"one-secret"}]}`
	if w := request(oneToken, "POST", "/api/traffic/ingest", ingest); w.Code != 200 {
		t.Fatalf("member ingest: %d %s", w.Code, w.Body)
	}
	oneID := recordServerOwnedTraffic(t, s, &one.ID, "https://one.example/direct", "one-direct")
	twoID := recordServerOwnedTraffic(t, s, &two.ID, "https://two.example/private", "two-secret")
	foreignBlobBody := strings.Repeat("foreign-blob-", 30000)
	globalID := recordServerOwnedTraffic(t, s, nil, "https://global.example/private", foreignBlobBody)
	var foreignHash string
	if err := s.m.Traffic().DB().QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, globalID).Scan(&foreignHash); err != nil || foreignHash == "" {
		t.Fatalf("foreign blob hash=%q err=%v", foreignHash, err)
	}

	var page struct {
		Count     int    `json:"count"`
		Proxy     string `json:"proxy"`
		Exchanges []struct {
			Host string `json:"host"`
		} `json:"exchanges"`
	}
	w := request(oneToken, "GET", "/api/traffic", "")
	if w.Code != 200 {
		t.Fatalf("member list: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("member list decode: %v: %s", err, w.Body)
	}
	if page.Count != 2 || len(page.Exchanges) != 2 || !strings.Contains(w.Body.String(), "one.example") || strings.Contains(w.Body.String(), "two.example") || strings.Contains(w.Body.String(), "global.example") {
		t.Fatalf("member list leaked traffic: %s", w.Body)
	}
	proxy, err := url.Parse(page.Proxy)
	if err != nil || proxy.User == nil || len(page.Exchanges) == 0 {
		t.Fatalf("member proxy=%q err=%v", page.Proxy, err)
	}
	if w = request(oneToken, "GET", "/api/traffic/hosts", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "one.example") || strings.Contains(w.Body.String(), "two.example") || strings.Contains(w.Body.String(), "global.example") {
		t.Fatalf("member hosts: %d %s", w.Code, w.Body)
	}

	for _, id := range []string{twoID, globalID} {
		if w = request(oneToken, "GET", "/api/traffic/exchange?id="+url.QueryEscape(id), ""); w.Code != 404 || !strings.Contains(w.Body.String(), "traffic not found") {
			t.Fatalf("foreign exchange %s: %d %s", id, w.Code, w.Body)
		}
		if w = request(oneToken, "GET", "/api/traffic/stream?exchange="+url.QueryEscape(id), ""); w.Code != 404 {
			t.Fatalf("foreign stream %s: %d %s", id, w.Code, w.Body)
		}
	}
	if w = request(oneToken, "GET", "/api/traffic/exchange?id="+url.QueryEscape(oneID), ""); w.Code != 200 {
		t.Fatalf("own exchange: %d %s", w.Code, w.Body)
	}
	blobPath := "/api/traffic/blob?hash=" + url.QueryEscape(foreignHash)
	if w = request(oneToken, "GET", blobPath, ""); w.Code != 404 {
		t.Fatalf("foreign blob: %d %s", w.Code, w.Body)
	}
	if w = request(twoToken, "GET", blobPath, ""); w.Code != 404 {
		t.Fatalf("global blob visible to another member: %d %s", w.Code, w.Body)
	}
	if w = adminRequest("GET", blobPath, ""); w.Code != 200 {
		t.Fatalf("administrator blob: %d %s", w.Code, w.Body)
	}

	for _, tc := range []struct {
		token, want, deny string
	}{{oneToken, "one.example", "two.example"}, {twoToken, "two.example", "one.example"}} {
		w = request(tc.token, "GET", "/api/traffic/export/har", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), tc.want) || strings.Contains(w.Body.String(), tc.deny) || strings.Contains(w.Body.String(), "global.example") {
			t.Fatalf("scoped HAR: %d %s", w.Code, w.Body)
		}
	}
	if w = adminRequest("GET", "/api/traffic/export/har", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "one.example") || !strings.Contains(w.Body.String(), "two.example") || !strings.Contains(w.Body.String(), "global.example") {
		t.Fatalf("administrator HAR: %d %s", w.Code, w.Body)
	}

	w = request(oneToken, "GET", "/api/stats", "")
	var stats struct {
		Traffic int `json:"traffic"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &stats) != nil || stats.Traffic != 2 {
		t.Fatalf("member stats: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/api/traffic/replay", "/api/traffic/import/har"} {
		if w = request(oneToken, "POST", path, `{}`); w.Code != 403 {
			t.Fatalf("member %s: %d %s", path, w.Code, w.Body)
		}
	}
	if w = request(oneToken, "DELETE", "/api/traffic?host=two.example", ""); w.Code != 403 {
		t.Fatalf("member delete: %d %s", w.Code, w.Body)
	}
}

func TestFindingTrafficBindingRejectsForeignAndGlobal(t *testing.T) {
	s, _ := ingestServer(t)
	one, err := s.m.pg.CreateUser("evidence-one", "evidence-one", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := s.m.pg.CreateUser("evidence-two", "evidence-two", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id IN ($1,$2)`, one.ID, two.ID) })
	token, err := signUserToken(s.jwtKey, one)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	task, err := s.m.CreateTaskWithOptions("member evidence", "isolation", db.TaskCreateOptions{OwnerUserID: &one.ID})
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})
	finding, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{TaskID: tid, ExplorationID: task.ExpID, Worker: "test", Summary: "member", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ownID := recordServerOwnedTraffic(t, s, &one.ID, "https://one.example/evidence", "own")
	foreignID := recordServerOwnedTraffic(t, s, &two.ID, "https://two.example/evidence", "foreign")
	globalID := recordServerOwnedTraffic(t, s, nil, "https://global.example/evidence", "global")
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", finding.FindingID)
	for _, id := range []string{foreignID, globalID} {
		body := fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q}]}`, id)
		if w := request("POST", base, body); w.Code != 404 || !strings.Contains(w.Body.String(), "traffic not found") {
			t.Fatalf("bind %s: %d %s", id, w.Code, w.Body)
		}
	}
	if w := request("POST", base, fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q}]}`, ownID)); w.Code != 200 {
		t.Fatalf("bind own traffic: %d %s", w.Code, w.Body)
	}

	oldBinding := s.m.pg.GetBool(settingAgentTrafficBinding, false)
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingAgentTrafficBinding, strconv.FormatBool(oldBinding)) })
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid})
	ctx = intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: task.ID})
	tool := s.toolBindFindingTraffic()
	for _, id := range []string{foreignID, globalID} {
		res, err := tool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":%q}]}`, finding.FindingID, id)), nil)
		if err != nil || !strings.Contains(res.Flatten(), "traffic not found") {
			t.Fatalf("agent bind %s: result=%s err=%v", id, res.Flatten(), err)
		}
	}
	if owner := s.trafficOwnerForContext(context.Background()); owner == nil || *owner != -1 {
		t.Fatalf("unscoped agent traffic owner=%v, want fail-closed sentinel", owner)
	}
}
