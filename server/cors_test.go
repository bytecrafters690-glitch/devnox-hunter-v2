package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCORSOrigins(t *testing.T) {
	got, err := ParseCORSOrigins(" HTTP://Localhost:5173/ , https://ui.example.com ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://localhost:5173", "https://ui.example.com"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v want %v", got, want)
	}
	if p, err := ParseCORSOrigins("  "); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"*", "https://a.com/path", "ftp://a.com", "a.com", "https://user:pass@a.com", "https://a.com?x=1"} {
		if _, err := ParseCORSOrigins(bad); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func TestCORSAllowlist(t *testing.T) {
	s := &Server{corsOrigins: []string{"http://localhost:5173"}}
	called := false
	h := s.cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(200)
	}))

	t.Run("allowed origin", func(t *testing.T) {
		called = false
		r := httptest.NewRequest("GET", "http://api.local/api/tasks", nil)
		r.Header.Set("Origin", "http://localhost:5173")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !called {
			t.Fatalf("status=%d called=%v", w.Code, called)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
			t.Fatalf("ACAO=%q", w.Header().Get("Access-Control-Allow-Origin"))
		}
		if !strings.Contains(w.Header().Get("Vary"), "Origin") {
			t.Fatalf("Vary=%q", w.Header().Get("Vary"))
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing nosniff")
		}
	})

	t.Run("disallowed origin refused", func(t *testing.T) {
		called = false
		r := httptest.NewRequest("POST", "http://api.local/api/tasks", strings.NewReader("{}"))
		r.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 || called {
			t.Fatalf("status=%d called=%v", w.Code, called)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("ACAO set for a disallowed origin")
		}
	})

	t.Run("preflight allowed", func(t *testing.T) {
		called = false
		r := httptest.NewRequest("OPTIONS", "http://api.local/api/tasks", nil)
		r.Header.Set("Origin", "http://localhost:5173")
		r.Header.Set("Access-Control-Request-Method", "POST")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("status=%d", w.Code)
		}
		if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
			t.Fatalf("allow-headers=%q", w.Header().Get("Access-Control-Allow-Headers"))
		}
	})

	t.Run("preflight disallowed", func(t *testing.T) {
		r := httptest.NewRequest("OPTIONS", "http://api.local/api/tasks", nil)
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Access-Control-Request-Method", "POST")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("status=%d want 403", w.Code)
		}
	})

	t.Run("same origin allowed", func(t *testing.T) {
		called = false
		r := httptest.NewRequest("POST", "http://api.local/api/tasks", strings.NewReader("{}"))
		r.Header.Set("Origin", "http://api.local")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !called {
			t.Fatalf("status=%d called=%v", w.Code, called)
		}
	})

	t.Run("no origin allowed", func(t *testing.T) {
		called = false
		r := httptest.NewRequest("GET", "http://api.local/api/tasks", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !called {
			t.Fatalf("status=%d called=%v", w.Code, called)
		}
	})
}

func TestCookieCSRFGuard(t *testing.T) {
	s := &Server{jwtKey: []byte(queryTokenTestKey), corsOrigins: []string{"http://localhost:5173"}}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))

	req := func(method, origin, secFetch string) *http.Request {
		r := httptest.NewRequest(method, "http://api.local/api/tasks", strings.NewReader("{}"))
		r.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if secFetch != "" {
			r.Header.Set("Sec-Fetch-Site", secFetch)
		}
		return r
	}

	cases := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"cookie post cross-origin", req("POST", "https://evil.example", ""), 403},
		{"cookie post cross-site fetch metadata", req("POST", "", "cross-site"), 403},
		{"cookie post same-origin", req("POST", "http://api.local", "same-origin"), 200},
		{"cookie post allowlisted", req("POST", "http://localhost:5173", ""), 200},
		{"cookie post no browser headers", req("POST", "", ""), 200},
		{"cookie get cross-origin read", req("GET", "https://evil.example", ""), 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, c.req)
			if w.Code != c.want {
				t.Fatalf("status=%d want %d body=%s", w.Code, c.want, w.Body.String())
			}
		})
	}

	bearer := httptest.NewRequest("POST", "http://api.local/api/tasks", strings.NewReader("{}"))
	bearer.Header.Set("Authorization", "Bearer "+tok)
	bearer.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, bearer)
	if w.Code != 200 {
		t.Fatalf("bearer must be exempt from the cookie CSRF gate: status=%d", w.Code)
	}
}
