package server

import (
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// usernameRE bounds local usernames: 3-32 chars, leading alphanumeric, then
// letters/digits/dot/underscore/hyphen. The legacy administrator names are
// rejected separately (they authenticate against the global password).
var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`)

func validateUsername(name string) string {
	if name == "" {
		return "Username cannot be empty"
	}
	if !usernameRE.MatchString(name) {
		return "Username must be 3-32 characters: letters, digits, dot, underscore or hyphen, starting with a letter or digit"
	}
	if isLegacyUsername(name) {
		return "That username is reserved"
	}
	return ""
}

// GET /api/me — the authenticated caller's identity and onboarding state. Used by
// the UI to show role-aware navigation and to prompt members to add their own LLM
// key before running AI features.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	id, ok := identityOf(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	resp := map[string]any{
		"id":           id.ID,
		"username":     id.Username,
		"display_name": id.DisplayName,
		"role":         id.Role,
		"legacy":       id.Legacy,
		"llm_ready":    false,
	}
	if s.m != nil && s.m.pg != nil {
		if id.isMember() {
			if p, err := s.m.pg.UserActiveProfile(id.ID); err == nil && p != nil {
				resp["llm_ready"] = true
				resp["llm_profile_name"] = p.Name
			}
		} else if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			resp["llm_ready"] = true
			resp["llm_profile_name"] = p.Name
		}
	}
	writeJSON(w, 200, resp)
}

// POST /api/auth/register — public registration. New accounts are created in the
// pending state and cannot log in until an administrator approves them.
func (s *Server) authRegister(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		writeErr(w, 429, "Too many registration attempts, try again later")
		return
	}
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	username := strings.TrimSpace(req.Username)
	email := strings.TrimSpace(req.Email)
	if msg := validateUsername(username); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validateEmail(email); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	// Friendly, specific conflicts; CreateUser still guards the race below.
	if existing, err := pg.UserByUsername(username); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if existing != nil {
		writeErr(w, 409, "Username is already taken")
		return
	}
	if existing, err := pg.UserByEmail(email); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if existing != nil {
		writeErr(w, 409, "Email is already registered")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.CreateUser(username, strings.TrimSpace(req.DisplayName), email, string(hash), db.RoleMember, db.StatusPending, "")
	if err != nil {
		if errors.Is(err, db.ErrUserExists) {
			writeErr(w, 409, "Username or email is already registered")
			return
		}
		writeErr(w, 500, "Registration failed: "+err.Error())
		return
	}
	log.Printf("[auth] registration pending approval: %s (#%d)", u.Username, u.ID)
	writeJSON(w, 201, map[string]any{"status": db.StatusPending, "username": u.Username})
}

// GET /api/users — administrator listing of local accounts.
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if users == nil {
		users = []*db.User{}
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

// userTarget resolves {id} and blocks edits to the built-in administrator row.
func (s *Server) userTarget(w http.ResponseWriter, r *http.Request) (*db.DB, *db.User, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad user id")
		return nil, nil, false
	}
	u, err := pg.UserByID(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if u == nil {
		writeErr(w, 404, "user not found")
		return nil, nil, false
	}
	if u.ID == db.LegacyAdminUserID {
		writeErr(w, 400, "the built-in administrator account cannot be changed here")
		return nil, nil, false
	}
	return pg, u, true
}

// POST /api/users/{id}/approve — pending/disabled -> active.
func (s *Server) approveUser(w http.ResponseWriter, r *http.Request) {
	pg, u, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	updated, err := pg.UpdateUserStatus(u.ID, db.StatusActive)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[auth] user #%d (%s) approved by %s", u.ID, u.Username, s.approver(r))
	writeJSON(w, 200, updated)
}

// POST /api/users/{id}/disable — active -> disabled, all sessions invalidated.
func (s *Server) disableUser(w http.ResponseWriter, r *http.Request) {
	pg, u, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	if id, ok := identityOf(r); ok && id.ID == u.ID {
		writeErr(w, 400, "you cannot disable your own account")
		return
	}
	if u.Role == db.RoleAdmin && u.Status == db.StatusActive {
		if n, err := pg.CountActiveAdmins(); err != nil {
			writeErr(w, 500, err.Error())
			return
		} else if n <= 1 {
			writeErr(w, 409, "the last active administrator cannot be disabled")
			return
		}
	}
	updated, err := pg.UpdateUserStatus(u.ID, db.StatusDisabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, updated)
}

// POST /api/users/{id}/role — promote or demote a local account.
func (s *Server) setUserRole(w http.ResponseWriter, r *http.Request) {
	pg, u, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	role := strings.TrimSpace(req.Role)
	if role != db.RoleAdmin && role != db.RoleMember {
		writeErr(w, 400, "role must be admin or member")
		return
	}
	if id, ok := identityOf(r); ok && id.ID == u.ID {
		writeErr(w, 400, "you cannot change your own role")
		return
	}
	if u.Role == db.RoleAdmin && role != db.RoleAdmin && u.Status == db.StatusActive {
		if n, err := pg.CountActiveAdmins(); err != nil {
			writeErr(w, 500, err.Error())
			return
		} else if n <= 1 {
			writeErr(w, 409, "the last active administrator cannot be demoted")
			return
		}
	}
	updated, err := pg.SetUserRole(u.ID, role)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, updated)
}

// POST /api/users/{id}/password — administrator password reset. All existing
// sessions for the account are invalidated.
func (s *Server) adminResetUserPassword(w http.ResponseWriter, r *http.Request) {
	pg, u, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	if err := pg.SetUserPassword(u.ID, string(hash)); err != nil {
		if errors.Is(err, db.ErrUserNotFound) {
			writeErr(w, 404, "user not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/users/pending-count — badge for the admin navigation.
func (s *Server) pendingUserCount(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	n := 0
	for _, u := range users {
		if u.Status == db.StatusPending {
			n++
		}
	}
	writeJSON(w, 200, map[string]any{"pending": n})
}
