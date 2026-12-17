package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/browserengine"
	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const browserStreamTicketTTL = 30 * time.Second

type browserStreamTicket struct {
	SessionID string
	TaskID    string
	UserID    int64
	Admin     bool
	ExpiresAt time.Time
}

type browserStartBody struct {
	TargetURL         string   `json:"target_url"`
	Authorize         bool     `json:"authorize"`
	Mode              string   `json:"mode"`
	MaxPages          int      `json:"max_pages"`
	MaxActions        int      `json:"max_actions"`
	MaxMinutes        int      `json:"max_minutes"`
	ActionDelayMS     int      `json:"action_delay_ms"`
	ViewportWidth     int      `json:"viewport_width"`
	ViewportHeight    int      `json:"viewport_height"`
	Checks            []string `json:"checks"`
	UserAgent         string   `json:"user_agent"`
	IgnoreHTTPSErrors bool     `json:"ignore_https_errors"`
}

type browserModeBody struct {
	Mode string `json:"mode"`
}

type browserActionBody struct {
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Selector string `json:"selector"`
	Value    string `json:"value"`
	Label    string `json:"label"`
}

type browserConfigView struct {
	TargetURL         string   `json:"target_url"`
	Mode              string   `json:"mode"`
	MaxPages          int      `json:"max_pages"`
	MaxActions        int      `json:"max_actions"`
	MaxMinutes        int      `json:"max_minutes"`
	ActionDelayMS     int      `json:"action_delay_ms"`
	IdleTimeoutMS     int      `json:"idle_timeout_ms"`
	ViewportWidth     int      `json:"viewport_width"`
	ViewportHeight    int      `json:"viewport_height"`
	Checks            []string `json:"checks"`
	UserAgent         string   `json:"user_agent,omitempty"`
	IgnoreHTTPSErrors bool     `json:"ignore_https_errors"`
}

type browserSummaryView struct {
	Pages                int `json:"pages"`
	Actions              int `json:"actions"`
	Candidates           int `json:"candidates"`
	VerifiedObservations int `json:"verified_observations"`
	Artifacts            int `json:"artifacts"`
}

type browserSessionView struct {
	ID           string             `json:"id"`
	TaskID       string             `json:"task_id"`
	TargetURL    string             `json:"target_url"`
	Mode         string             `json:"mode"`
	Status       string             `json:"status"`
	Phase        string             `json:"phase"`
	CurrentURL   string             `json:"current_url,omitempty"`
	CurrentTitle string             `json:"current_title,omitempty"`
	Config       browserConfigView  `json:"config"`
	Summary      browserSummaryView `json:"summary"`
	Error        string             `json:"error,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
	StartedAt    *time.Time         `json:"started_at,omitempty"`
	FinishedAt   *time.Time         `json:"finished_at,omitempty"`
}

type browserEventView struct {
	ID        int64          `json:"id,omitempty"`
	SessionID string         `json:"session_id"`
	Seq       uint64         `json:"seq"`
	Type      string         `json:"type"`
	Level     string         `json:"level"`
	Phase     string         `json:"phase"`
	CreatedAt time.Time      `json:"created_at"`
	Data      map[string]any `json:"data"`
}

type browserCommandView struct {
	ID      string           `json:"id"`
	Type    string           `json:"type"`
	OK      bool             `json:"ok"`
	Message string           `json:"message,omitempty"`
	Event   browserEventView `json:"event"`
}

type browserCapabilitiesView struct {
	Enabled          bool `json:"enabled"`
	Available        bool `json:"available"`
	HeadlessDefault  bool `json:"headless_default"`
	VisibleSupported bool `json:"visible_supported"`
	LiveFrames       bool `json:"live_frames"`
	ModeSwitching    bool `json:"mode_switching"`
	MaxSessions      int  `json:"max_sessions"`
}

func (s *Server) browserManager() (*browserengine.Manager, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	if s.browserClosed {
		return nil, fmt.Errorf("browser engine is shutting down")
	}
	if s.browser != nil {
		return s.browser, nil
	}
	if s.browserInitErr != nil {
		return nil, s.browserInitErr
	}
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("browser persistence is unavailable")
	}
	cfg := browserengine.ConfigFromEnv(s.dataDir)
	status := browserengine.InspectRuntime(cfg)
	if cfg.ExecutablePath == "" {
		cfg.ExecutablePath = status.ChromiumPath
	}
	if s.execPriv.Enabled {
		cfg.ExecUID = int(s.execPriv.UID)
		cfg.ExecGID = int(s.execPriv.GID)
		cfg.DropPrivileges = true
	} else {
		cfg.DropPrivileges = false
	}
	s.browserCfg = cfg
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	manager, err := browserengine.NewManager(context.WithoutCancel(parent), cfg, s.m.pg)
	if err != nil {
		s.browserInitErr = err
		return nil, err
	}
	s.browser = manager
	return manager, nil
}

func (s *Server) closeBrowser() {
	s.browserMu.Lock()
	manager := s.browser
	s.browser = nil
	s.browserClosed = true
	clear(s.browserTickets)
	s.browserMu.Unlock()
	if manager != nil {
		manager.Close()
	}
}

func (s *Server) browserCapabilities() browserCapabilitiesView {
	s.browserMu.Lock()
	cfg := s.browserCfg
	initErr := s.browserInitErr
	s.browserMu.Unlock()
	if cfg.MaxSessions == 0 {
		cfg = browserengine.ConfigFromEnv(s.dataDir)
	}
	status := browserengine.InspectRuntime(cfg)
	return browserCapabilitiesView{
		Enabled:          cfg.Enabled,
		Available:        status.HeadlessReady && initErr == nil,
		HeadlessDefault:  true,
		VisibleSupported: status.XvfbAvailable,
		LiveFrames:       status.HeadlessReady,
		ModeSwitching:    status.HeadlessReady,
		MaxSessions:      cfg.MaxSessions,
	}
}

func (s *Server) browserStatus(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	manager, err := s.browserManager()
	if err != nil {
		writeErr(w, 503, "browser engine unavailable: "+err.Error())
		return
	}
	id, _ := identityOf(r)
	filter := browserengine.SessionFilter{TaskID: t.ID, Limit: 50}
	if id.isMember() {
		filter.UserID = strconv.FormatInt(id.ID, 10)
	}
	sessions, err := manager.ListSessions(filter)
	if err != nil {
		writeErr(w, 500, "list browser sessions: "+err.Error())
		return
	}
	views := make([]browserSessionView, 0, len(sessions))
	for _, session := range sessions {
		views = append(views, browserPublicSession(session))
	}
	response := map[string]any{"capabilities": s.browserCapabilities(), "sessions": views}
	if len(views) > 0 {
		response["session"] = views[0]
	}
	writeJSON(w, 200, response)
}

func (s *Server) browserStart(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var in browserStartBody
	if !decodeOperationBody(w, r, &in) {
		return
	}
	if !in.Authorize {
		writeErr(w, 400, "explicit authorization is required for browser testing")
		return
	}
	if !s.rt().ToolExecution {
		writeErr(w, 403, "browser execution is disabled by configuration (DEVNOX_TOOL_EXECUTION=false)")
		return
	}
	if !s.advState(r.Context(), "browser").Enabled {
		writeErr(w, 403, "the browser tool is disabled in the advanced-tool settings")
		return
	}
	if reason, err := gatePrecheck(r.Context(), t, "browser", in.TargetURL); err != nil {
		writeErr(w, 500, "browser target precheck: "+err.Error())
		return
	} else if reason != "" {
		writeErr(w, 403, reason)
		return
	}
	mode := browserengine.Mode(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = browserengine.ModeHeadless
	}
	if mode == browserengine.ModeVisible && !s.browserCapabilities().VisibleSupported {
		writeErr(w, 409, "visible mode requires Xvfb on the server")
		return
	}
	manager, err := s.browserManager()
	if err != nil {
		writeErr(w, 503, "browser engine unavailable: "+err.Error())
		return
	}
	id, _ := identityOf(r)
	session, err := manager.Start(r.Context(), strconv.FormatInt(id.ID, 10), browserengine.StartRequest{
		TaskID: t.ID, TargetURL: in.TargetURL, Authorize: true, Mode: mode,
		MaxPages: in.MaxPages, MaxActions: in.MaxActions, MaxMinutes: in.MaxMinutes,
		ActionDelayMS: in.ActionDelayMS, ViewportWidth: in.ViewportWidth,
		ViewportHeight: in.ViewportHeight, Checks: in.Checks, UserAgent: in.UserAgent,
		IgnoreHTTPSErrors: in.IgnoreHTTPSErrors,
	})
	if err != nil {
		browserWriteError(w, err)
		return
	}
	writeJSON(w, 201, browserPublicSession(session))
}

func (s *Server) browserStop(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	if err := manager.Stop(session.ID, "operator"); err != nil {
		browserWriteError(w, err)
		return
	}
	writeJSON(w, 202, map[string]any{"id": session.ID, "status": "stopping"})
}

func (s *Server) browserSetMode(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	var in browserModeBody
	if !decodeOperationBody(w, r, &in) {
		return
	}
	mode := browserengine.Mode(strings.TrimSpace(in.Mode))
	if mode != browserengine.ModeHeadless && mode != browserengine.ModeVisible {
		writeErr(w, 400, "mode must be headless or visible")
		return
	}
	if mode == browserengine.ModeVisible && !s.browserCapabilities().VisibleSupported {
		writeErr(w, 409, "visible mode requires Xvfb on the server")
		return
	}
	result, err := manager.SetMode(r.Context(), session.ID, mode)
	if err != nil {
		browserWriteError(w, err)
		return
	}
	if !result.OK {
		writeErr(w, 409, browserPublicCommand(result).Message)
		return
	}
	writeJSON(w, 200, browserPublicCommand(result))
}

func (s *Server) browserAction(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	var in browserActionBody
	if !decodeOperationBody(w, r, &in) {
		return
	}
	if in.Kind == "navigate" {
		t, exists := s.m.Task(r.PathValue("id"))
		if !exists {
			writeErr(w, 404, "task not found")
			return
		}
		if reason, err := gatePrecheck(r.Context(), t, "browser", in.URL); err != nil {
			writeErr(w, 500, "browser target precheck: "+err.Error())
			return
		} else if reason != "" {
			writeErr(w, 403, reason)
			return
		}
	}
	result, err := manager.Action(r.Context(), session.ID, browserengine.Action{
		Kind: in.Kind, URL: in.URL, Selector: in.Selector, Value: in.Value, Label: in.Label,
	})
	if err != nil {
		browserWriteError(w, err)
		return
	}
	if !result.OK {
		writeErr(w, 409, browserPublicCommand(result).Message)
		return
	}
	writeJSON(w, 200, browserPublicCommand(result))
}

func (s *Server) browserEvents(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	events, err := manager.Events(session.ID, after, limit)
	if err != nil {
		writeErr(w, 500, "read browser events: "+err.Error())
		return
	}
	views := make([]browserEventView, 0, len(events))
	for _, event := range events {
		views = append(views, browserPublicEvent(event))
	}
	writeJSON(w, 200, map[string]any{"events": views})
}

func (s *Server) browserFrame(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	frame, seq, err := manager.LatestFrame(session.ID)
	if err != nil {
		browserWriteError(w, err)
		return
	}
	if len(frame) == 0 {
		writeErr(w, 409, "the browser has not produced a frame yet")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Seq", strconv.FormatUint(seq, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)
}

func (s *Server) browserArtifact(w http.ResponseWriter, r *http.Request) {
	manager, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	name := r.PathValue("artifact")
	file, err := manager.OpenArtifact(session.ID, name)
	if err != nil {
		browserWriteError(w, err)
		return
	}
	defer file.Close()
	contentType := "application/octet-stream"
	switch strings.ToLower(name[strings.LastIndex(name, ".")+1:]) {
	case "png":
		contentType = "image/png"
	case "jpg", "jpeg":
		contentType = "image/jpeg"
	case "json":
		contentType = "application/json"
	case "txt":
		contentType = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, file)
}

func (s *Server) browserStreamTicketHandler(w http.ResponseWriter, r *http.Request) {
	_, session, ok := s.browserSessionForRequest(w, r)
	if !ok {
		return
	}
	if session.Status != browserengine.StatusStarting && session.Status != browserengine.StatusRunning {
		writeErr(w, 409, "browser session is not running")
		return
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		writeErr(w, 500, "create browser stream ticket")
		return
	}
	ticket := base64.RawURLEncoding.EncodeToString(random)
	id, _ := identityOf(r)
	s.browserMu.Lock()
	now := time.Now()
	for key, existing := range s.browserTickets {
		if !existing.ExpiresAt.After(now) {
			delete(s.browserTickets, key)
		}
	}
	s.browserTickets[ticket] = browserStreamTicket{
		SessionID: session.ID, TaskID: session.TaskID, UserID: id.ID,
		Admin: id.isAdmin(), ExpiresAt: now.Add(browserStreamTicketTTL),
	}
	s.browserMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"ticket":     ticket,
		"expires_in": int(browserStreamTicketTTL.Seconds()),
		"stream_url": "/api/tasks/" + session.TaskID + "/browser/stream?ticket=" + url.QueryEscape(ticket),
	})
}

func (s *Server) browserStream(w http.ResponseWriter, r *http.Request) {
	if !s.crossOriginAllowed(r, r.Header.Get("Origin")) {
		writeErr(w, 403, "origin not allowed")
		return
	}
	ticket := r.URL.Query().Get("ticket")
	s.browserMu.Lock()
	entry, exists := s.browserTickets[ticket]
	if exists {
		delete(s.browserTickets, ticket)
	}
	s.browserMu.Unlock()
	if !exists || !entry.ExpiresAt.After(time.Now()) || entry.TaskID != r.PathValue("id") {
		writeErr(w, 401, "invalid or expired browser stream ticket")
		return
	}
	manager, err := s.browserManager()
	if err != nil {
		writeErr(w, 503, "browser engine unavailable: "+err.Error())
		return
	}
	session, err := manager.GetSession(entry.SessionID)
	if err != nil {
		browserWriteError(w, err)
		return
	}
	identity := sessionIdentity{ID: entry.UserID, Role: db.RoleMember}
	if entry.Admin {
		identity.Role = db.RoleAdmin
	}
	if !browserSessionAccessible(session, entry.TaskID, identity) {
		writeErr(w, 403, "browser session does not belong to this task or caller")
		return
	}
	events, err := manager.Subscribe(session.ID)
	if err != nil {
		browserWriteError(w, err)
		return
	}
	defer manager.Unsubscribe(session.ID, events)
	upgrader := websocket.Upgrader{
		ReadBufferSize: 1024, WriteBufferSize: 1024,
		CheckOrigin: func(req *http.Request) bool { return s.crossOriginAllowed(req, req.Header.Get("Origin")) },
		Error:       func(http.ResponseWriter, *http.Request, int, error) {},
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(64 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				cancel()
				return
			}
		}
	}()
	send := func(value any) error {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteJSON(value)
	}
	if err := send(map[string]any{"type": "hello", "session": browserPublicSession(session)}); err != nil {
		return
	}
	var lastFrameSeq uint64
	if frame, seq, err := manager.LatestFrame(session.ID); err == nil && len(frame) > 0 {
		if err := send(map[string]any{"type": "frame", "seq": seq, "data": base64.StdEncoding.EncodeToString(frame)}); err != nil {
			return
		}
		lastFrameSeq = seq
	}
	var lastEventSeq uint64
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	history, err := manager.Events(session.ID, after, 1000)
	if err != nil {
		_ = send(map[string]any{"type": "stream_error", "message": "event history is unavailable"})
	} else {
		for _, event := range history {
			if event.Seq <= lastEventSeq {
				continue
			}
			if err := send(map[string]any{"type": "event", "event": browserPublicEvent(event)}); err != nil {
				return
			}
			lastEventSeq = event.Seq
		}
	}
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event, open := <-events:
			if !open {
				_ = send(map[string]any{"type": "stream_closed"})
				return
			}
			if event.Type == "frame" {
				if event.Seq <= lastFrameSeq {
					continue
				}
				var payload struct {
					Frame string `json:"data"`
					Seq   uint64 `json:"seq"`
				}
				if json.Unmarshal(event.Data, &payload) != nil || payload.Frame == "" {
					continue
				}
				if err := send(map[string]any{"type": "frame", "seq": payload.Seq, "data": payload.Frame}); err != nil {
					return
				}
				lastFrameSeq = payload.Seq
				continue
			}
			if event.Seq <= lastEventSeq {
				continue
			}
			if err := send(map[string]any{"type": "event", "event": browserPublicEvent(event)}); err != nil {
				return
			}
			lastEventSeq = event.Seq
		case <-ticker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
				return
			}
		}
	}
}

func (s *Server) browserSessionForRequest(w http.ResponseWriter, r *http.Request) (*browserengine.Manager, browserengine.Session, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return nil, browserengine.Session{}, false
	}
	manager, err := s.browserManager()
	if err != nil {
		writeErr(w, 503, "browser engine unavailable: "+err.Error())
		return nil, browserengine.Session{}, false
	}
	id, _ := identityOf(r)
	filter := browserengine.SessionFilter{TaskID: t.ID, Limit: 1}
	if id.isMember() {
		filter.UserID = strconv.FormatInt(id.ID, 10)
	}
	var session browserengine.Session
	if requested := strings.TrimSpace(r.URL.Query().Get("session")); requested != "" {
		if _, err := uuid.Parse(requested); err != nil {
			writeErr(w, 400, "invalid browser session id")
			return nil, browserengine.Session{}, false
		}
		session, err = manager.GetSession(requested)
		if err != nil {
			browserWriteError(w, err)
			return nil, browserengine.Session{}, false
		}
	} else {
		sessions, listErr := manager.ListSessions(filter)
		if listErr != nil {
			writeErr(w, 500, "list browser sessions: "+listErr.Error())
			return nil, browserengine.Session{}, false
		}
		if len(sessions) == 0 {
			writeErr(w, 404, "browser session not found")
			return nil, browserengine.Session{}, false
		}
		session = sessions[0]
	}
	if !browserSessionAccessible(session, t.ID, id) {
		writeErr(w, 403, "browser session does not belong to this task or caller")
		return nil, browserengine.Session{}, false
	}
	return manager, session, true
}

func browserSessionAccessible(session browserengine.Session, taskID string, identity sessionIdentity) bool {
	if session.TaskID != taskID {
		return false
	}
	if identity.isAdmin() {
		return true
	}
	owner, err := strconv.ParseInt(session.UserID, 10, 64)
	return err == nil && owner == identity.ID
}

func browserWriteError(w http.ResponseWriter, err error) {
	switch {
	case db.IsBrowserSessionNotFound(err):
		writeErr(w, 404, "browser session not found")
	case strings.Contains(err.Error(), "active browser session"):
		writeErr(w, 409, err.Error())
	case strings.Contains(err.Error(), "capacity"):
		writeErr(w, 429, err.Error())
	case strings.Contains(err.Error(), "disabled"), strings.Contains(err.Error(), "shutting down"):
		writeErr(w, 503, err.Error())
	case strings.Contains(err.Error(), "not running"), strings.Contains(err.Error(), "invalid artifact"), strings.Contains(err.Error(), "not a regular file"):
		writeErr(w, 409, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

func browserPublicSession(session browserengine.Session) browserSessionView {
	return browserSessionView{
		ID: session.ID, TaskID: session.TaskID, TargetURL: redactBrowserURL(session.TargetURL),
		Mode: string(session.Mode), Status: string(session.Status), Phase: session.Phase,
		CurrentURL: redactBrowserURL(session.CurrentURL), CurrentTitle: sanitizeBrowserText(session.CurrentTitle),
		Config: browserConfigView{
			TargetURL: redactBrowserURL(session.Config.TargetURL), Mode: string(session.Config.Mode),
			MaxPages: session.Config.MaxPages, MaxActions: session.Config.MaxActions,
			MaxMinutes: session.Config.MaxMinutes, ActionDelayMS: session.Config.ActionDelayMS,
			IdleTimeoutMS: session.Config.IdleTimeoutMS, ViewportWidth: session.Config.ViewportWidth,
			ViewportHeight: session.Config.ViewportHeight, Checks: session.Config.Checks,
			UserAgent: sanitizeBrowserText(session.Config.UserAgent), IgnoreHTTPSErrors: session.Config.IgnoreHTTPSErrors,
		},
		Summary: browserSummaryView{
			Pages: session.Summary.Pages, Actions: session.Summary.Actions,
			Candidates: session.Summary.Candidates, VerifiedObservations: session.Summary.VerifiedObservations,
			Artifacts: session.Summary.Artifacts,
		},
		Error:     sanitizeBrowserText(session.Error),
		CreatedAt: session.CreatedAt, UpdatedAt: session.UpdatedAt, StartedAt: session.StartedAt, FinishedAt: session.FinishedAt,
	}
}

func browserPublicEvent(event browserengine.Event) browserEventView {
	data := make(map[string]any)
	_ = json.Unmarshal(event.Data, &data)
	data = sanitizeBrowserMap(data)
	if event.Type == "artifact" {
		artifact := make(map[string]any)
		for _, key := range []string{"kind", "label", "name", "sha256", "bytes"} {
			if value, ok := data[key]; ok {
				artifact[key] = value
			}
		}
		if name, ok := artifact["name"].(string); ok {
			if !browserArtifactNameRE.MatchString(name) || name == "." || name == ".." {
				artifact["name"] = "[invalid artifact]"
			}
		}
		data = artifact
	}
	return browserEventView{
		ID: event.ID, SessionID: event.SessionID, Seq: event.Seq, Type: event.Type,
		Level: event.Level, Phase: event.Phase, CreatedAt: event.CreatedAt,
		Data: sanitizeBrowserMap(data),
	}
}

func browserPublicCommand(result browserengine.CommandResult) browserCommandView {
	return browserCommandView{
		ID: result.ID, Type: result.Type, OK: result.OK,
		Message: sanitizeBrowserText(result.Message), Event: browserPublicEvent(result.Event),
	}
}

var (
	browserSensitiveKeyRE = regexp.MustCompile(`(?i)(password|passwd|secret|token|authorization|cookie|api[-_]?key|access[-_]?key|private[-_]?key|credential)`)
	browserArtifactNameRE = regexp.MustCompile(`^[\w.-]+$`)
	browserSecretTextRE   = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[-_]?key|access[-_]?key)\s*[:=]\s*[^&\s"',;]+`)
	browserBearerRE       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`)
	browserURLTextRE      = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

func sanitizeBrowserMap(input map[string]any) map[string]any {
	output := make(map[string]any, len(input))
	for key, value := range input {
		if browserSensitiveKeyRE.MatchString(key) {
			output[key] = "[REDACTED]"
			continue
		}
		output[key] = sanitizeBrowserValue(value)
	}
	return output
}

func sanitizeBrowserValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return sanitizeBrowserMap(typed)
	case []any:
		output := make([]any, len(typed))
		for index, item := range typed {
			output[index] = sanitizeBrowserValue(item)
		}
		return output
	case string:
		return sanitizeBrowserText(typed)
	default:
		return value
	}
}

func sanitizeBrowserText(value string) string {
	if value == "" {
		return ""
	}
	value = browserBearerRE.ReplaceAllString(value, "Bearer [REDACTED]")
	value = browserSecretTextRE.ReplaceAllString(value, "${1}=[REDACTED]")
	return browserURLTextRE.ReplaceAllStringFunc(value, redactBrowserURL)
}

func redactBrowserURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return sanitizeBrowserURLText(raw)
	}
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
	}
	query := parsed.Query()
	for key := range query {
		if browserSensitiveKeyRE.MatchString(key) {
			query[key] = []string{"[REDACTED]"}
		}
	}
	parsed.RawQuery = query.Encode()
	if browserSecretTextRE.MatchString(parsed.Fragment) {
		parsed.Fragment = "[REDACTED]"
	}
	return parsed.String()
}

func sanitizeBrowserURLText(value string) string {
	value = browserBearerRE.ReplaceAllString(value, "Bearer [REDACTED]")
	return browserSecretTextRE.ReplaceAllString(value, "${1}=[REDACTED]")
}
