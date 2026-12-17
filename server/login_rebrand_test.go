package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// The product is displayed as DEVNOX HUNTER; the stored account identifier is
// still ARTEX. All three spellings must reach the same account.
func TestLoginAcceptsRebrandedUsernames(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	getSetting := func(key string) (string, bool, error) {
		if key != authPassKey {
			return "", false, nil
		}
		return string(hash), true, nil
	}
	clk := newFakeClock()
	login := func(username string) int {
		s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(clk.now), pwdLimit: newLoginLimiter(clk.now)}
		body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, oldPassword)
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
		r.RemoteAddr = "192.0.2.20:40000"
		w := httptest.NewRecorder()
		s.login(w, r, getSetting)
		return w.Code
	}
	for _, username := range []string{"ARTEX", "DEVNOX HUNTER", "DEVNOX"} {
		if code := login(username); code != 200 {
			t.Errorf("username %q: status=%d want 200", username, code)
		}
	}
	if code := login("DEVNOX HUNTERS"); code != 401 {
		t.Errorf("unknown username: status=%d want 401", code)
	}
}
