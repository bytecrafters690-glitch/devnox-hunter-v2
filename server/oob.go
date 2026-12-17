package server

// Out-of-band (OOB) interaction collection. Blind classes (SSRF, XXE, blind
// XSS, some SQLi/RCE/log4j sinks) prove impact only when the target reaches a
// listener the attacker controls. This file provides that listener:
//
//   - POST/GET /oob/{token}  — public sink the TARGET calls back to. No JWT:
//     the caller is the target application, not an operator. The 80-bit token
//     minted per verification run is the only credential; non-token paths are
//     rejected before any row is written.
//   - /api/tasks/{id}/oob/interactions — authenticated list/ingest. External
//     listeners (DNS server, SMTP sink on another host) forward callbacks here
//     with kind=dns|smtp.
//   - oobCheckerFor(taskID) — the func agent.SetVerificationCallback consumes:
//     verification.Run mints the token, embeds it via {{token}}, sends the
//     payload, then polls this checker until the sink records a hit.
//
// Deployment note: ARTEX_OOB_BASE_URL must be a URL the TARGET can reach
// (public DNS name or reachable address), e.g. https://oob.example.com/oob.
// Empty disables OOB probes (verify_finding reports not_tested, by design).

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// oobTokenPattern matches the tokens verification.oobToken mints
// ("artex-oob-" + 20 lowercase hex chars = 80 bits).
var oobTokenPattern = regexp.MustCompile(`^artex-oob-[0-9a-f]{20}$`)

const maxOOBBodyPreview = 2 << 10

// oobSink handles every method under /oob/. It is mounted on the root mux
// outside the JWT middleware — see Handler().
func (s *Server) oobSink(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	token := strings.Trim(strings.TrimPrefix(r.URL.Path, "/oob/"), "/")
	if i := strings.IndexByte(token, '/'); i >= 0 {
		token = token[:i]
	}
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if !oobTokenPattern.MatchString(token) {
		// Not a collection path — let the webui 404 handle it.
		http.NotFound(w, r)
		return
	}

	body, _ := io.ReadAll(io.LimitReader(r.Body, maxOOBBodyPreview+1))
	if len(body) > maxOOBBodyPreview {
		body = body[:maxOOBBodyPreview]
	}
	detail, _ := json.Marshal(map[string]any{
		"method":     r.Method,
		"path":       r.URL.Path,
		"query":      r.URL.Query().Encode(),
		"user_agent": r.UserAgent(),
		"remote":     clientIP(r, s.trustedProxies),
		"body":       string(body),
	})
	if err := pg.RecordOOBInteraction(r.Context(), token, "http", clientIP(r, s.trustedProxies), detail); err != nil {
		// Still answer 200 — a target retrying on 5xx just adds noise; the row
		// loss is logged.
		writeErr(w, 500, "record failed")
		return
	}
	pg.PruneOOBInteractions(r.Context())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// oobBaseURL is the collection base agents embed in payloads
// ({{token}} → <base>/<token>). Empty disables the feature.
func (s *Server) oobBaseURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("ARTEX_OOB_BASE_URL")), "/")
}

// oobCheckerFor returns the verification callback for one task. On a hit it
// binds the interaction rows to the task (the sink could not know the owner).
func (s *Server) oobCheckerFor(taskID int64) func(ctx context.Context, token string) (bool, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil
	}
	return func(ctx context.Context, token string) (bool, error) {
		hit, err := pg.OOBTokenHit(ctx, token)
		if err != nil || !hit {
			return hit, err
		}
		_ = pg.BindOOBTokenTask(ctx, token, taskID) // best-effort attribution
		return true, nil
	}
}

// taskOOBInteractions lists callbacks bound to the task (GET) — the operator
// view of what came back.
func (s *Server) taskOOBInteractions(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := pg.OOBInteractionsForTask(r.Context(), taskID, limit)
	if err != nil {
		writeErr(w, 500, "query failed")
		return
	}
	if rows == nil {
		rows = []*db.OOBInteraction{}
	}
	writeJSON(w, 200, map[string]any{"interactions": rows, "count": len(rows)})
}

// ingestOOBInteraction accepts callbacks forwarded by external listeners
// (DNS/SMTP collectors running off-box). Authenticated + task-scoped, unlike
// the public HTTP sink.
func (s *Server) ingestOOBInteraction(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	var in struct {
		Token  string          `json:"token"`
		Kind   string          `json:"kind"`
		Source string          `json:"source"`
		Detail json.RawMessage `json:"detail"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	if !oobTokenPattern.MatchString(in.Token) {
		writeErr(w, 400, "token must match artex-oob-<20 hex>")
		return
	}
	switch in.Kind {
	case "dns", "smtp", "http":
	default:
		writeErr(w, 400, "kind must be dns, smtp or http")
		return
	}
	if len(in.Detail) == 0 {
		in.Detail = json.RawMessage(`{}`)
	}
	if err := pg.RecordOOBInteraction(r.Context(), in.Token, in.Kind, in.Source, in.Detail); err != nil {
		writeErr(w, 500, "record failed")
		return
	}
	_ = pg.BindOOBTokenTask(r.Context(), in.Token, taskID)
	writeJSON(w, 202, map[string]any{"recorded": true})
}
