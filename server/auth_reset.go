package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// resetTokenTTL bounds how long a password-reset link stays valid.
const resetTokenTTL = 30 * time.Minute

// validateEmail performs a pragmatic format check: one @, a dotted domain, no
// whitespace or control characters, sane length. It is not RFC-complete; it only
// rejects clearly-invalid addresses at the registration boundary.
func validateEmail(email string) string {
	e := strings.TrimSpace(email)
	if e == "" {
		return "Email cannot be empty"
	}
	if len(e) > 254 {
		return "Email is too long"
	}
	if strings.ContainsAny(e, " \t\r\n<>()[]\\,;:\"") {
		return "Email contains invalid characters"
	}
	at := strings.LastIndexByte(e, '@')
	if at <= 0 || at != strings.IndexByte(e, '@') {
		return "Enter a valid email address"
	}
	local, domain := e[:at], e[at+1:]
	if local == "" || domain == "" || !strings.Contains(domain, ".") {
		return "Enter a valid email address"
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return "Enter a valid email address"
	}
	return ""
}

// newResetToken returns a URL-safe random token and the SHA-256 hash stored in
// the database. Only the hash is persisted, so a database read cannot rebuild a
// usable link.
func newResetToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, tokenHash(raw), nil
}

func tokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// POST /api/auth/forgot — starts email password recovery. The response is always
// the same generic 200 regardless of whether the address matches an account, so
// the endpoint cannot be used to enumerate users.
func (s *Server) authForgot(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		writeErr(w, 429, "Too many requests, try again later")
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	ident := strings.TrimSpace(req.Identifier)
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"message": "If an account matches that username or email, a password-reset link has been sent to its email address.",
	})
	if ident == "" {
		return
	}
	var (
		u   *db.User
		err error
	)
	if strings.Contains(ident, "@") {
		u, err = pg.UserByEmail(ident)
	} else {
		u, err = pg.UserByUsername(ident)
	}
	if err != nil {
		log.Printf("[auth-reset] lookup failed: %v", err)
		return
	}
	// Only locally-registered accounts with a password can reset by email. The
	// legacy administrator (id 1) uses the global settings password instead.
	if u == nil || u.ID == db.LegacyAdminUserID || u.PasswordHash == "" || strings.TrimSpace(u.Email) == "" {
		return
	}
	raw, hash, err := newResetToken()
	if err != nil {
		log.Printf("[auth-reset] token generation failed: %v", err)
		return
	}
	if err := pg.CreatePasswordReset(u.ID, hash, ip, resetTokenTTL); err != nil {
		log.Printf("[auth-reset] store failed for user %d: %v", u.ID, err)
		return
	}
	base := s.mailConfig().BaseURL
	if base == "" {
		base = requestBaseURL(r)
	}
	link := strings.TrimRight(base, "/") + "/reset?token=" + url.QueryEscape(raw)
	// Send off the request path so response timing does not reveal account existence.
	go func(to, name, uname, resetLink string) {
		if err := s.sendResetMail(to, name, uname, resetLink); err != nil {
			log.Printf("[auth-reset] send to user failed: %v", err)
		}
	}(u.Email, u.DisplayName, u.Username, link)
}

// sendResetMail composes and sends the recovery email.
func (s *Server) sendResetMail(to, displayName, username, link string) error {
	name := strings.TrimSpace(displayName)
	if name == "" {
		name = username
	}
	minutes := int(resetTokenTTL / time.Minute)
	subject := "Reset your DEVNOX HUNTER password"
	text := fmt.Sprintf(`Hi %s,

A password reset was requested for your DEVNOX HUNTER account (username: %s).

Open the link below to choose a new password. It expires in %d minutes and can be used once:
%s

If you did not request this, you can ignore this email — your password will not change.

— DEVNOX SOLUTIONS
`, name, username, minutes, link)
	html := fmt.Sprintf(`<div style="font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:560px;margin:0 auto;color:#111">
<h2 style="margin:0 0 12px">Reset your password</h2>
<p>Hi %s,</p>
<p>A password reset was requested for your <strong>DEVNOX HUNTER</strong> account (username: <strong>%s</strong>).</p>
<p><a href="%s" style="display:inline-block;background:#111;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">Choose a new password</a></p>
<p style="color:#555">This link expires in %d minutes and can be used once. If the button does not work, copy this URL into your browser:<br><span style="word-break:break-all">%s</span></p>
<p style="color:#888">If you did not request this, you can ignore this email — your password will not change.</p>
<p style="color:#888">— DEVNOX SOLUTIONS</p>
</div>`, name, username, link, minutes, link)
	return s.sendMail(to, subject, text, html)
}

// GET /api/auth/reset/validate?token=... — lets the reset page show an
// invalid/expired state before the user types a new password. Never consumes.
func (s *Server) authResetValidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("token"))
	if raw == "" {
		writeJSON(w, 200, map[string]any{"valid": false})
		return
	}
	ok, err := pg.PasswordResetValid(tokenHash(raw))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"valid": ok})
}

// POST /api/auth/reset — consumes a reset token and sets a new password. Every
// existing session for the account is invalidated (token_version bump).
func (s *Server) authReset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		writeErr(w, 429, "Too many attempts, try again later")
		return
	}
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		writeErr(w, 400, "Reset link is invalid or has expired")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	userID, err := pg.ConsumePasswordReset(tokenHash(strings.TrimSpace(req.Token)))
	if err != nil {
		if err == db.ErrPasswordResetInvalid {
			writeErr(w, 400, "Reset link is invalid or has expired")
			return
		}
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	u, err := pg.UserByID(userID)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || u.ID == db.LegacyAdminUserID {
		writeErr(w, 400, "Reset link is invalid or has expired")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	if err := pg.SetUserPassword(userID, string(hash)); err != nil {
		if err == db.ErrUserNotFound {
			writeErr(w, 400, "Reset link is invalid or has expired")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	s.loginLimit.reset(ip)
	log.Printf("[auth-reset] password reset completed for user #%d (%s)", userID, u.Username)
	writeJSON(w, 200, map[string]any{"ok": true, "username": u.Username})
}
