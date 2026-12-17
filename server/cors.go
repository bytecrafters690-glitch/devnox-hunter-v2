package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// DefaultCORSOrigins is the split-origin development setup: `next dev` on :5173
// calls the Go API on :8787. Production serves the UI from the same binary, so
// same-origin requests need no entry here. ARTEX_CORS_ORIGINS replaces this
// list; an empty value disables cross-origin access entirely.
func DefaultCORSOrigins() []string {
	return []string{"http://localhost:5173", "http://127.0.0.1:5173"}
}

// ParseCORSOrigins parses ARTEX_CORS_ORIGINS: comma-separated absolute http(s)
// origins of the form scheme://host[:port]. Paths, wildcards, userinfo and
// query strings are rejected.
func ParseCORSOrigins(raw string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		u, err := url.Parse(f)
		if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil ||
			(u.Scheme != "http" && u.Scheme != "https") ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%q is not an http(s) origin (scheme://host[:port])", f)
		}
		out = append(out, strings.ToLower(u.Scheme+"://"+u.Host))
	}
	return out, nil
}

// WithCORSOrigins sets the browser origins allowed to call the API cross-origin.
func WithCORSOrigins(o []string) Option {
	return func(s *Server) { s.corsOrigins = o }
}

func (s *Server) originAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	origin = strings.TrimSuffix(origin, "/")
	for _, o := range s.corsOrigins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

// requestScheme is the scheme the browser used to reach this server. A trusted
// proxy's X-Forwarded-Proto wins because TLS terminates there.
func (s *Server) requestScheme(r *http.Request) string {
	if s.peerTrusted(r) {
		if xf := r.Header.Get("X-Forwarded-Proto"); xf != "" {
			if v := strings.ToLower(strings.TrimSpace(strings.Split(xf, ",")[0])); v == "http" || v == "https" {
				return v
			}
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (s *Server) peerTrusted(r *http.Request) bool {
	a, err := netip.ParseAddr(peerIP(r))
	return err == nil && isTrusted(a, s.trustedProxies)
}

// crossOriginAllowed reports whether a browser request carrying Origin may be
// served: either this server's own origin or an allowlisted one.
func (s *Server) crossOriginAllowed(r *http.Request, origin string) bool {
	if origin == "" {
		return true
	}
	if s.originAllowed(origin) {
		return true
	}
	return strings.EqualFold(origin, s.requestScheme(r)+"://"+r.Host)
}

// cors serves the API with an explicit origin allowlist instead of a wildcard.
// Same-origin requests and requests without Origin (CLI clients) pass through.
// A browser request from any other origin is refused before it reaches a handler.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		origin := r.Header.Get("Origin")
		allowed := s.originAllowed(origin)
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			if r.Header.Get("Access-Control-Request-Method") != "" && !allowed {
				writeErr(w, 403, "origin not allowed")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !s.crossOriginAllowed(r, origin) {
			writeErr(w, 403, "origin not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// cookieMutationAllowed is the CSRF check for requests authenticated by the
// artex_token cookie. Bearer tokens are exempt: a cross-origin page cannot set
// the Authorization header without a preflight, which the CORS allowlist denies.
func (s *Server) cookieMutationAllowed(r *http.Request) bool {
	if !isMutatingMethod(r.Method) {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		return s.crossOriginAllowed(r, origin)
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return false
}

func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}
