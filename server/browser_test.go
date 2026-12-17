package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/browserengine"
	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

func runBrowserWorkerHelperIfRequested() bool {
	if os.Getenv("ARTEX_BROWSER_TEST_HELPER") != "1" {
		return false
	}
	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	sequence := uint64(0)
	emit := func(value map[string]any, fixed ...uint64) bool {
		next := sequence + 1
		if len(fixed) > 0 {
			next = fixed[0]
		} else {
			sequence = next
		}
		value["seq"] = next
		value["ts"] = time.Now().UTC()
		return encoder.Encode(value) == nil
	}
	targetURL := ""
	for scanner.Scan() {
		var command browserengine.Command
		if json.Unmarshal(scanner.Bytes(), &command) != nil {
			return true
		}
		switch command.Type {
		case "start":
			targetURL = command.Config.TargetURL
			if os.Getenv("ARTEX_BROWSER_TEST_HELPER_FAST_COMPLETE") == "1" {
				if !emit(map[string]any{"type": "ready", "command": "start", "commandId": command.ID, "mode": command.Config.Mode, "phase": "running"}) ||
					!emit(map[string]any{"type": "page", "url": targetURL, "title": "Completed before subscription", "phase": "discovering"}) ||
					!emit(map[string]any{"type": "campaign_completed", "pages": 1, "actions": 0, "candidates": 0, "verifiedObservations": 0, "phase": "completed"}) {
					return true
				}
				break
			}
			if !emit(map[string]any{"type": "ready", "command": "start", "commandId": command.ID, "mode": command.Config.Mode, "phase": "running"}) ||
				!emit(map[string]any{"type": "status", "state": "running", "phase": "discovering"}) ||
				!emit(map[string]any{"type": "check", "category": "fixture", "status": "pass", "phase": "discovering"}) ||
				!emit(map[string]any{"type": "check", "category": "fixture", "status": "pass", "phase": "discovering"}) ||
				!emit(map[string]any{"type": "page", "url": targetURL, "title": "Browser fixture", "phase": "discovering"}) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("frame-6")), "phase": "running"}) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("frame-7")), "phase": "running"}) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("frame-8")), "phase": "running"}) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("frame-9")), "phase": "running"}) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("initial-frame")), "phase": "running"}) {
				return true
			}
		case "action":
			if !emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("stale-frame")), "phase": "running"}, 9) ||
				!emit(map[string]any{"type": "interaction", "kind": "reload", "phase": "running"}, 6) ||
				!emit(map[string]any{"type": "frame", "data": base64.StdEncoding.EncodeToString([]byte("live-frame")), "phase": "running"}, 11) ||
				!emit(map[string]any{"type": "page", "url": targetURL, "title": "Reloaded", "phase": "running"}, 7) ||
				!emit(map[string]any{"type": "command_ok", "command": "action", "commandId": command.ID, "ok": true, "phase": "running"}, 12) {
				return true
			}
		case "mode":
			if !emit(map[string]any{"type": "mode_changed", "mode": command.Mode, "commandId": command.ID, "phase": "running"}) ||
				!emit(map[string]any{"type": "command_ok", "command": "mode", "commandId": command.ID, "ok": true, "phase": "running"}) {
				return true
			}
		case "stop":
			_ = emit(map[string]any{"type": "command_ok", "command": "stop", "commandId": command.ID, "ok": true, "phase": "stopping"})
			_ = emit(map[string]any{"type": "finished", "phase": "stopping"})
			return true
		default:
			if !emit(map[string]any{"type": "command_error", "command": command.Type, "commandId": command.ID, "ok": false, "message": "unsupported command"}) {
				return true
			}
		}
	}
	return true
}

type fakeBrowserRepository struct {
	mu       sync.Mutex
	sessions map[string]browserengine.Session
	events   map[string][]browserengine.Event
	nextID   int64
}

func newFakeBrowserRepository() *fakeBrowserRepository {
	return &fakeBrowserRepository{sessions: make(map[string]browserengine.Session), events: make(map[string][]browserengine.Event)}
}

func (r *fakeBrowserRepository) CreateBrowserSession(_ context.Context, session browserengine.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[session.ID] = session
	return nil
}

func (r *fakeBrowserRepository) UpdateBrowserSession(_ context.Context, session browserengine.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[session.ID] = session
	return nil
}

func (r *fakeBrowserRepository) GetBrowserSession(_ context.Context, id string) (browserengine.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[id]
	if !ok {
		return browserengine.Session{}, errors.New("browser session not found")
	}
	return session, nil
}

func (r *fakeBrowserRepository) ListBrowserSessions(_ context.Context, filter browserengine.SessionFilter) ([]browserengine.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sessions := make([]browserengine.Session, 0)
	for _, session := range r.sessions {
		if filter.TaskID != "" && session.TaskID != filter.TaskID {
			continue
		}
		if filter.UserID != "" && session.UserID != filter.UserID {
			continue
		}
		sessions = append(sessions, session)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].CreatedAt.After(sessions[j].CreatedAt) })
	if filter.Limit > 0 && len(sessions) > filter.Limit {
		sessions = sessions[:filter.Limit]
	}
	return sessions, nil
}

func (r *fakeBrowserRepository) AddBrowserEvent(_ context.Context, event browserengine.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextID++
	event.ID = r.nextID
	r.events[event.SessionID] = append(r.events[event.SessionID], event)
	return nil
}

func (r *fakeBrowserRepository) ListBrowserEvents(_ context.Context, sessionID string, after int64, limit int) ([]browserengine.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	events := make([]browserengine.Event, 0)
	for _, event := range r.events[sessionID] {
		if event.ID > after {
			events = append(events, event)
		}
	}
	if limit > 0 && len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func (r *fakeBrowserRepository) MarkInterruptedBrowserSessions(context.Context) (int64, error) {
	return 0, nil
}

func TestBrowserPublicModelsRedactAndConfineArtifacts(t *testing.T) {
	session := browserengine.Session{
		ID: uuid.NewString(), TaskID: "42", UserID: "7",
		TargetURL:    "https://user:password@example.test/start?token=private",
		CurrentURL:   "https://user:password@example.test/next?api_key=private",
		CurrentTitle: "Bearer abc.def.ghi",
		Mode:         browserengine.ModeHeadless, Status: browserengine.StatusRunning,
		Summary: browserengine.Summary{VerifiedObservations: 3},
	}
	encoded, err := json.Marshal(browserPublicSession(session))
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, wanted := range []string{`"task_id":"42"`, `"verified_observations":3`, `[REDACTED]`} {
		if !strings.Contains(text, wanted) {
			t.Fatalf("public session missing %q: %s", wanted, text)
		}
	}
	for _, forbidden := range []string{"password@", "private", "abc.def.ghi", "userId", "verifiedObservations"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("public session leaked %q: %s", forbidden, text)
		}
	}

	event := browserPublicEvent(browserengine.Event{
		ID: 9, SessionID: session.ID, Seq: 4, Type: "artifact", Level: "info", CreatedAt: time.Now().UTC(),
		Data: json.RawMessage(`{"kind":"screenshot","label":"https://u:p@example.test/?token=private","name":"../outside.jpg","path":"/tmp/private/outside.jpg","password":"private","sha256":"abc","bytes":12}`),
	})
	if event.Data["name"] != "[invalid artifact]" {
		t.Fatalf("unsafe artifact name survived: %#v", event.Data)
	}
	for _, forbidden := range []string{"path", "password"} {
		if _, ok := event.Data[forbidden]; ok {
			t.Fatalf("artifact event exposed %s: %#v", forbidden, event.Data)
		}
	}
	label := fmt.Sprint(event.Data["label"])
	if !strings.Contains(label, "REDACTED") || strings.Contains(label, "private") || strings.Contains(label, "u:p@") {
		t.Fatalf("artifact label was not redacted: %#v", event.Data)
	}

	event = browserPublicEvent(browserengine.Event{
		Type: "check", Data: json.RawMessage(`{"nested":{"authorization":"Bearer private"},"url":"https://example.test/?token=private"}`),
	})
	if event.Data["nested"].(map[string]any)["authorization"] != "[REDACTED]" || strings.Contains(fmt.Sprint(event.Data["url"]), "private") {
		t.Fatalf("nested event data was not redacted: %#v", event.Data)
	}
}

func TestBrowserSessionAccessible(t *testing.T) {
	session := browserengine.Session{TaskID: "10", UserID: "7"}
	for _, tc := range []struct {
		name     string
		taskID   string
		identity sessionIdentity
		want     bool
	}{
		{"owner", "10", sessionIdentity{ID: 7, Role: db.RoleMember}, true},
		{"other member", "10", sessionIdentity{ID: 8, Role: db.RoleMember}, false},
		{"admin", "10", sessionIdentity{ID: 8, Role: db.RoleAdmin}, true},
		{"wrong task", "11", sessionIdentity{ID: 7, Role: db.RoleMember}, false},
		{"malformed owner", "10", sessionIdentity{ID: 7, Role: db.RoleMember}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := session
			if tc.name == "malformed owner" {
				candidate.UserID = "not-a-number"
			}
			if got := browserSessionAccessible(candidate, tc.taskID, tc.identity); got != tc.want {
				t.Fatalf("accessible=%v, want %v", got, tc.want)
			}
		})
	}
}

func browserRequest(t *testing.T, s *Server, token, method, path, body, origin string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestBrowserAPIRequiresAuthorizationAndScopesSessions(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	for _, body := range []string{`{"target_url":"https://example.test/"}`, `{"target_url":"https://example.test/","authorize":false}`} {
		code, out := g.do(t, "POST", "/api/tasks/"+task.ID+"/browser/start", body)
		if code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "authorization") {
			t.Fatalf("unauthorized start: %d %v", code, out)
		}
	}

	one, err := g.m.pg.CreateUser("browser-one", "browser-one", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := g.m.pg.CreateUser("browser-two", "browser-two", "", "", db.RoleMember, db.StatusActive, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM users WHERE id IN ($1,$2)`, one.ID, two.ID)
	})
	oneToken, err := signUserToken(g.s.jwtKey, one)
	if err != nil {
		t.Fatal(err)
	}
	twoToken, err := signUserToken(g.s.jwtKey, two)
	if err != nil {
		t.Fatal(err)
	}
	oneTask := g.newTask(t, db.TaskCreateOptions{OwnerUserID: &one.ID})
	twoTask := g.newTask(t, db.TaskCreateOptions{OwnerUserID: &two.ID})

	repo := newFakeBrowserRepository()
	cfg := browserengine.RuntimeConfig{Enabled: true, NodePath: "node", DataDir: t.TempDir(), MaxSessions: 4, ExecUID: 10001, ExecGID: 10001, DropPrivileges: false, DisplayBase: 99, IdleTimeoutMS: 600000}
	manager, err := browserengine.NewManager(context.Background(), cfg, repo)
	if err != nil {
		t.Fatal(err)
	}
	g.s.browserMu.Lock()
	g.s.browser = manager
	g.s.browserCfg = cfg
	g.s.browserMu.Unlock()
	t.Cleanup(g.s.closeBrowser)

	now := time.Now().UTC()
	for _, seed := range []struct {
		taskID string
		owner  int64
	}{{oneTask.ID, one.ID}, {twoTask.ID, two.ID}} {
		if err := repo.CreateBrowserSession(context.Background(), browserengine.Session{
			ID: uuid.NewString(), TaskID: seed.taskID, UserID: strconv.FormatInt(seed.owner, 10),
			TargetURL: "https://example.test/", Mode: browserengine.ModeHeadless, Status: browserengine.StatusCompleted,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	foreign, err := repo.ListBrowserSessions(context.Background(), browserengine.SessionFilter{TaskID: twoTask.ID})
	if err != nil || len(foreign) != 1 {
		t.Fatalf("foreign session fixture: %+v %v", foreign, err)
	}

	base := "/api/tasks/" + oneTask.ID + "/browser"
	if rec := browserRequest(t, g.s, oneToken, "GET", base, "", ""); rec.Code != 200 || strings.Contains(rec.Body.String(), `"task_id":"`+twoTask.ID+`"`) {
		t.Fatalf("member list leaked another task: %d %s", rec.Code, rec.Body)
	}
	if rec := browserRequest(t, g.s, twoToken, "GET", base, "", ""); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), `"task_id":"`+oneTask.ID+`"`) {
		t.Fatalf("other member list leaked task: %d %s", rec.Code, rec.Body)
	}
	if rec := browserRequest(t, g.s, oneToken, "GET", base+"/events?session="+foreign[0].ID, "", ""); rec.Code != 403 {
		t.Fatalf("session query bypassed ownership: %d %s", rec.Code, rec.Body)
	}
	if rec := browserRequest(t, g.s, g.token, "GET", base+"/events?session="+foreign[0].ID, "", ""); rec.Code != 403 {
		t.Fatalf("session query bypassed task scope: %d %s", rec.Code, rec.Body)
	}
	if rec := browserRequest(t, g.s, g.token, "GET", base+"/events?session=not-a-uuid", "", ""); rec.Code != 400 {
		t.Fatalf("malformed session id: %d %s", rec.Code, rec.Body)
	}
	if rec := browserRequest(t, g.s, g.token, "GET", base+"/events?session="+foreign[0].ID, "", ""); rec.Code != 403 {
		t.Fatalf("administrator cross-task access should still be denied: %d %s", rec.Code, rec.Body)
	}
}

func newBrowserWorkerFixture(t *testing.T, g *gateServer) (*browserengine.Manager, browserengine.Session) {
	t.Helper()
	repo := newFakeBrowserRepository()
	cfg := browserengine.RuntimeConfig{Enabled: true, NodePath: os.Args[0], DataDir: t.TempDir(), MaxSessions: 4, ExecUID: 10001, ExecGID: 10001, DropPrivileges: false, DisplayBase: 99, IdleTimeoutMS: 600000}
	manager, err := browserengine.NewManager(context.Background(), cfg, repo)
	if err != nil {
		t.Fatal(err)
	}
	g.s.browserMu.Lock()
	g.s.browser = manager
	g.s.browserCfg = cfg
	g.s.browserMu.Unlock()
	t.Cleanup(g.s.closeBrowser)
	t.Setenv("ARTEX_BROWSER_TEST_HELPER", "1")
	session, err := manager.Start(context.Background(), strconv.FormatInt(db.LegacyAdminUserID, 10), browserengine.StartRequest{
		TaskID: "1", TargetURL: "https://example.test/", Authorize: true, Mode: browserengine.ModeHeadless,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		session, err = manager.GetSession(session.ID)
		if err != nil {
			t.Fatal(err)
		}
		if session.Status == browserengine.StatusRunning {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker did not become ready: %+v", session)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return manager, session
}

func browserWebSocketURL(server *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(server.URL, "http") + path
}

func dialBrowserStream(server *httptest.Server, path string) (*websocket.Conn, *http.Response, error) {
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	return dialer.Dial(browserWebSocketURL(server, path), nil)
}

func TestBrowserStreamTicketsAndIndependentCursors(t *testing.T) {
	g := newGateServer(t)
	manager, session := newBrowserWorkerFixture(t, g)
	server := httptest.NewServer(g.s.Handler())
	t.Cleanup(server.Close)
	path := "/api/tasks/1/browser/stream?ticket="

	g.s.browserMu.Lock()
	g.s.browserTickets["origin-ticket"] = browserStreamTicket{SessionID: session.ID, TaskID: "1", UserID: db.LegacyAdminUserID, Admin: true, ExpiresAt: time.Now().Add(time.Minute)}
	g.s.browserMu.Unlock()
	req := httptest.NewRequest("GET", path+"origin-ticket", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	g.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed origin: %d %s", rec.Code, rec.Body)
	}
	g.s.browserMu.Lock()
	_, exists := g.s.browserTickets["origin-ticket"]
	g.s.browserMu.Unlock()
	if !exists {
		t.Fatal("disallowed origin consumed the ticket")
	}

	for _, tc := range []struct {
		name, ticket, task string
		expires            time.Time
	}{
		{"expired", "expired-ticket", "1", time.Now().Add(-time.Second)},
		{"wrong task", "task-ticket", "2", time.Now().Add(time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.s.browserMu.Lock()
			g.s.browserTickets[tc.ticket] = browserStreamTicket{SessionID: session.ID, TaskID: "1", UserID: db.LegacyAdminUserID, Admin: true, ExpiresAt: tc.expires}
			g.s.browserMu.Unlock()
			requestPath := path + tc.ticket
			if tc.name == "wrong task" {
				requestPath = "/api/tasks/" + tc.task + path + tc.ticket
			}
			conn, resp, err := dialBrowserStream(server, requestPath)
			if conn != nil {
				conn.Close()
			}
			if resp != nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("ticket redemption: conn=%v resp=%v err=%v", conn != nil, resp, err)
			}
		})
	}

	g.s.browserMu.Lock()
	g.s.browserTickets["replay-ticket"] = browserStreamTicket{SessionID: session.ID, TaskID: "1", UserID: db.LegacyAdminUserID, Admin: true, ExpiresAt: time.Now().Add(time.Minute)}
	g.s.browserMu.Unlock()
	conn, resp, err := dialBrowserStream(server, path+"replay-ticket")
	if err != nil {
		t.Fatalf("first redemption: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("first redemption status=%d", resp.StatusCode)
	}
	if _, replayResp, replayErr := dialBrowserStream(server, path+"replay-ticket"); replayErr == nil || replayResp == nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ticket replay: resp=%v err=%v", replayResp, replayErr)
	} else if replayResp.Body != nil {
		replayResp.Body.Close()
	}

	g.s.browserMu.Lock()
	g.s.browserTickets["concurrent-ticket"] = browserStreamTicket{SessionID: session.ID, TaskID: "1", UserID: db.LegacyAdminUserID, Admin: true, ExpiresAt: time.Now().Add(time.Minute)}
	g.s.browserMu.Unlock()
	start := make(chan struct{})
	type result struct {
		conn *websocket.Conn
		resp *http.Response
		err  error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			c, r, e := dialBrowserStream(server, path+"concurrent-ticket")
			results <- result{c, r, e}
		}()
	}
	close(start)
	successes := 0
	for range 2 {
		result := <-results
		if result.conn != nil {
			successes++
			result.conn.Close()
		}
		if result.resp != nil && result.resp.Body != nil {
			result.resp.Body.Close()
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent redemption successes=%d, want 1", successes)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		events, err := manager.Events(session.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		frame, seq, frameErr := manager.LatestFrame(session.ID)
		hasPage := false
		for _, event := range events {
			hasPage = hasPage || event.Type == "page" && event.Seq == 5
		}
		if hasPage && frameErr == nil && len(frame) > 0 && seq == 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker history/frame not ready: events=%+v frame=%d/%d err=%v", events, seq, len(frame), frameErr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	g.s.browserMu.Lock()
	g.s.browserTickets["cursor-ticket"] = browserStreamTicket{SessionID: session.ID, TaskID: "1", UserID: db.LegacyAdminUserID, Admin: true, ExpiresAt: time.Now().Add(time.Minute)}
	g.s.browserMu.Unlock()
	cursorConn, _, err := dialBrowserStream(server, path+"cursor-ticket")
	if err != nil {
		t.Fatal(err)
	}
	defer cursorConn.Close()
	_ = cursorConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	seenInitialFrame := false
	seenInitialEvent := false
	for !seenInitialFrame || !seenInitialEvent {
		_, message, err := cursorConn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Type  string              `json:"type"`
			Seq   uint64              `json:"seq"`
			Event browserengine.Event `json:"event"`
		}
		if json.Unmarshal(message, &payload) != nil {
			t.Fatalf("invalid stream message: %s", message)
		}
		if payload.Type == "frame" && payload.Seq == 10 {
			seenInitialFrame = true
		}
		if payload.Type == "event" && payload.Event.Seq == 5 {
			seenInitialEvent = true
		}
	}

	actionDone := make(chan error, 1)
	go func() {
		_, err := manager.Action(context.Background(), session.ID, browserengine.Action{Kind: "reload"})
		actionDone <- err
	}()
	seenEvent := false
	seenFrame := false
	seenReloadedPage := false
	for !seenEvent || !seenFrame || !seenReloadedPage {
		_, message, err := cursorConn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Type  string `json:"type"`
			Seq   uint64 `json:"seq"`
			Event struct {
				Type string `json:"type"`
				Seq  uint64 `json:"seq"`
			} `json:"event"`
		}
		if json.Unmarshal(message, &payload) != nil {
			t.Fatalf("invalid live message: %s", message)
		}
		switch {
		case payload.Type == "frame" && payload.Seq == 9:
			t.Fatal("stale frame bypassed the independent frame cursor")
		case payload.Type == "event" && payload.Event.Type == "interaction" && payload.Event.Seq == 6:
			seenEvent = true
		case payload.Type == "frame" && payload.Seq == 11:
			seenFrame = true
		case payload.Type == "event" && payload.Event.Type == "page" && payload.Event.Seq == 7:
			seenReloadedPage = true
		}
	}
	select {
	case err := <-actionDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker action did not complete")
	}
}
