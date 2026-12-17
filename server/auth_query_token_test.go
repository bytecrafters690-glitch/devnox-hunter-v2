package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const queryTokenTestKey = "query-token-test-signing-key-01"

func TestExtractTokenIgnoresQueryString(t *testing.T) {
	cases := []struct {
		name string
		req  func() *http.Request
		want string
	}{
		{"bearer", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.Header.Set("Authorization", "Bearer abc.def.ghi")
			return r
		}, "abc.def.ghi"},
		{"bearer padded", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.Header.Set("Authorization", "Bearer   abc.def.ghi ")
			return r
		}, "abc.def.ghi"},
		{"cookie", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: "cookie-tok"})
			return r
		}, "cookie-tok"},
		{"query rejected", func() *http.Request {
			return httptest.NewRequest("GET", "/api/tasks?token=query-tok", nil)
		}, ""},
		{"query rejected on sse path", func() *http.Request {
			return httptest.NewRequest("GET", "/api/logs/stream?token=query-tok", nil)
		}, ""},
		{"none", func() *http.Request {
			return httptest.NewRequest("GET", "/api/tasks", nil)
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := extractToken(c.req()); got != c.want {
				t.Fatalf("extractToken=%q want %q", got, c.want)
			}
		})
	}
}

func TestExtractRequestTokenQueryOnlyForSSE(t *testing.T) {
	cases := []struct {
		name string
		path string
		acc  string
		want string
	}{
		{"ordinary route", "/api/tasks", "", ""},
		{"ordinary route with sse accept", "/api/traffic/stream", "text/event-stream", ""},
		{"logs stream", "/api/logs/stream", "", "query-tok"},
		{"activity stream", "/api/exploration/activity/stream", "", "query-tok"},
		{"side questions events", "/api/side-questions/req-1/events", "", "query-tok"},
		{"side questions non-events", "/api/side-questions/req-1/cancel", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", c.path+"?token=query-tok", nil)
			if c.acc != "" {
				r.Header.Set("Accept", c.acc)
			}
			if got := extractRequestToken(r); got != c.want {
				t.Fatalf("extractRequestToken(%s)=%q want %q", c.path, got, c.want)
			}
		})
	}
}

func TestExtractRequestTokenPrefersHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/logs/stream?token=query-tok", nil)
	r.Header.Set("Authorization", "Bearer header-tok")
	if got := extractRequestToken(r); got != "header-tok" {
		t.Fatalf("got %q want header-tok", got)
	}
}

func TestRequireAuthRejectsQueryTokenOnOrdinaryRoutes(t *testing.T) {
	s := &Server{jwtKey: []byte(queryTokenTestKey)}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))

	cases := []struct {
		name string
		req  func() *http.Request
		want int
	}{
		{"query on ordinary route", func() *http.Request {
			return httptest.NewRequest("GET", "/api/tasks?token="+tok, nil)
		}, 401},
		{"query on json traffic stream", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/traffic/stream?exchange=x&token="+tok, nil)
			r.Header.Set("Accept", "text/event-stream")
			return r
		}, 401},
		{"bearer on ordinary route", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.Header.Set("Authorization", "Bearer "+tok)
			return r
		}, 200},
		{"cookie on ordinary route", func() *http.Request {
			r := httptest.NewRequest("GET", "/api/tasks", nil)
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: tok})
			return r
		}, 200},
		{"query on logs stream", func() *http.Request {
			return httptest.NewRequest("GET", "/api/logs/stream?token="+tok, nil)
		}, 200},
		{"query on activity stream", func() *http.Request {
			return httptest.NewRequest("GET", "/api/exploration/activity/stream?task=t&token="+tok, nil)
		}, 200},
		{"query on side question events", func() *http.Request {
			return httptest.NewRequest("GET", "/api/side-questions/r1/events?token="+tok, nil)
		}, 200},
		{"no credentials", func() *http.Request {
			return httptest.NewRequest("GET", "/api/tasks", nil)
		}, 401},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, c.req())
			if w.Code != c.want {
				t.Fatalf("status=%d want %d body=%s", w.Code, c.want, w.Body.String())
			}
		})
	}
}

func TestApproverIgnoresQueryToken(t *testing.T) {
	s := &Server{jwtKey: []byte(queryTokenTestKey)}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if who := s.approver(httptest.NewRequest("GET", "/api/tasks?token="+tok, nil)); who != "" {
		t.Fatalf("approver accepted a query token: %q", who)
	}
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	if who := s.approver(r); who == "" {
		t.Fatal("approver rejected a Bearer token")
	}
}
