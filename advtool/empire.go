package advtool

// Read-only Empire REST client. DEVNOX HUNTER never starts an Empire server,
// creates a listener/stager/agent or dispatches a module: these operations log
// in, read health, listener and module metadata, and discard the access token.
//
// Credentials are not tool configuration. They are read once from
// ARTEX_EMPIRE_USER / ARTEX_EMPIRE_PASSWORD at startup, kept in memory here and
// removed from the process environment by the server, so an agent shell can
// never read them. Module and listener options are not decoded: Empire stores
// secrets (passwords, keys) in option values.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	empireTokenPath     = "/token"
	empireHealthPath    = "/api/v2/healthz"
	empireListenersPath = "/api/v2/listeners/"
	empireModulesPath   = "/api/v2/modules/"
	empireAgentsPath    = "/api/v2/agents/"
	empireMaxBody       = 4 << 20
)

var (
	empireMu   sync.RWMutex
	empireUser string
	empirePass string
)

// SetEmpireCredentials stores the REST credentials read from the environment.
// An empty user or password clears the pair, which makes the authenticated
// operations report requires_configuration.
func SetEmpireCredentials(user, pass string) {
	empireMu.Lock()
	empireUser = strings.TrimSpace(user)
	empirePass = pass
	empireMu.Unlock()
}

// EmpireCredentialsConfigured reports whether a username/password pair was
// captured at startup. It never returns the values.
func EmpireCredentialsConfigured() bool {
	_, _, ok := empireCreds()
	return ok
}

func empireCreds() (string, string, bool) {
	empireMu.RLock()
	defer empireMu.RUnlock()
	return empireUser, empirePass, empireUser != "" && empirePass != ""
}

// empireBaseURL validates the operator-configured API URL and normalizes it to
// the server root: a trailing slash or an /api/v2 suffix entered by the operator
// is removed so paths can be appended verbatim. Embedded credentials, queries
// and fragments are refused.
func empireBaseURL(raw string) (string, *url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, errors.New("the Empire API URL is not configured (set api_url)")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", nil, errors.New("the configured Empire API URL must be an absolute http(s) URL")
	}
	if u.User != nil {
		return "", nil, errors.New("the configured Empire API URL must not embed credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", nil, errors.New("the configured Empire API URL must not contain a query or fragment")
	}
	p := strings.TrimRight(u.Path, "/")
	p = strings.TrimSuffix(p, "/api/v2")
	u.Path = p
	u.RawPath = ""
	return u.String(), u, nil
}

// newEmpireClient never follows a redirect: the bearer token must not travel to
// a host the operator did not configure.
func newEmpireClient() *http.Client {
	return &http.Client{
		Timeout:       45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func readEmpireBody(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, empireMaxBody+1))
	if err != nil {
		return nil, errors.New("the Empire API response could not be read")
	}
	if len(body) > empireMaxBody {
		return nil, errors.New("the Empire API response exceeded the size limit")
	}
	return body, nil
}

func empireLogin(ctx context.Context, c *http.Client, base, user, pass string) (string, error) {
	form := url.Values{"username": {user}, "password": {pass}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+empireTokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("could not build the Empire login request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("the Empire login request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := readEmpireBody(resp)
	if err != nil {
		return "", err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", fmt.Errorf("the Empire API rejected the credentials (HTTP %d); check ARTEX_EMPIRE_USER and ARTEX_EMPIRE_PASSWORD", resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return "", fmt.Errorf("the Empire login endpoint answered HTTP %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", errors.New("the Empire login response is not valid JSON")
	}
	if tok.AccessToken == "" {
		return "", errors.New("the Empire login response did not contain an access token")
	}
	return tok.AccessToken, nil
}

func empireGetJSON(ctx context.Context, c *http.Client, endpoint, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errors.New("could not build the Empire API request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("the Empire API request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := readEmpireBody(resp)
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("the Empire API rejected the access token (HTTP %d)", resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("the Empire API answered HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("the Empire API returned an unexpected JSON document")
	}
	return nil
}

// empireHealthProbe reads the unauthenticated health endpoint.
func empireHealthProbe(ctx context.Context, c *http.Client, base string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+empireHealthPath, nil)
	if err != nil {
		return 0, "", errors.New("could not build the Empire health request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := readEmpireBody(resp)
	if err != nil {
		return 0, "", err
	}
	var h struct {
		Status string `json:"status"`
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 && json.Unmarshal(body, &h) == nil {
		return resp.StatusCode, h.Status, nil
	}
	return resp.StatusCode, "", nil
}

// empireAuth prepares an authenticated call and returns the terminal status and
// message the run should report when it cannot. The token is only returned in
// memory; nothing here logs or stores it.
func empireAuth(ctx context.Context, cfg map[string]string) (base, redacted string, c *http.Client, token, failStatus, failMsg string) {
	raw := strings.TrimSpace(cfg["api_url"])
	if raw == "" {
		return "", "", nil, "", StatusRejected, "the Empire API URL is not configured (set api_url on the Empire tool)"
	}
	base, u, err := empireBaseURL(raw)
	if err != nil {
		return "", "", nil, "", StatusRejected, err.Error()
	}
	user, pass, ok := empireCreds()
	if !ok {
		return "", "", nil, "", StatusRejected, "Empire API credentials are not configured (set ARTEX_EMPIRE_USER and ARTEX_EMPIRE_PASSWORD)"
	}
	c = newEmpireClient()
	tok, err := empireLogin(ctx, c, base, user, pass)
	if err != nil {
		return "", "", nil, "", StatusFailed, err.Error()
	}
	return base, u.Redacted(), c, tok, "", ""
}

// empireFail maps a transport/API error to the run's terminal status, keeping a
// cancelled or expired caller context distinct from an API failure.
func empireFail(ctx context.Context, err error, res Result) Result {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		res.Status, res.Error = StatusCancelled, "cancelled by the operator"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Status, res.Error = StatusFailed, "the Empire API call exceeded its time limit"
	default:
		res.Status, res.Error = StatusFailed, truncate(err.Error(), 500)
	}
	return res
}

// empireListener is the read-only subset of the listener DTO. options,
// created_at and tags are intentionally absent: options can hold secrets.
type empireListener struct {
	ID          any    `json:"id"`
	Name        string `json:"name"`
	Template    string `json:"template"`
	Enabled     bool   `json:"enabled"`
	HostAddress string `json:"host_address"`
}

// empireModule is the read-only subset of the module DTO. options, background
// and comments are intentionally absent: options can hold secrets.
type empireModule struct {
	ID          any              `json:"id"`
	Name        string           `json:"name"`
	Enabled     bool             `json:"enabled"`
	Authors     empireStringList `json:"authors"`
	Description string           `json:"description"`
	Language    string           `json:"language"`
	NeedsAdmin  bool             `json:"needs_admin"`
	OpsecSafe   bool             `json:"opsec_safe"`
	Techniques  empireStringList `json:"techniques"`
	Tactics     empireStringList `json:"tactics"`
}

// empireStringList tolerates the two author encodings Empire uses (plain
// handles or objects) and ignores anything else instead of failing the listing.
type empireStringList []string

func (l *empireStringList) UnmarshalJSON(b []byte) error {
	var raw []any
	if err := json.Unmarshal(b, &raw); err != nil {
		*l = nil
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case map[string]any:
			if h, ok := x["handle"].(string); ok {
				out = append(out, h)
			} else if n, ok := x["name"].(string); ok {
				out = append(out, n)
			}
		}
	}
	*l = out
	return nil
}

func (r *Runner) runEmpireHealth(ctx context.Context, cfg map[string]string, res Result) Result {
	raw := strings.TrimSpace(cfg["api_url"])
	if raw == "" {
		res.Status = StatusCompleted
		res.Summary = map[string]any{"configured": false, "auth_configured": EmpireCredentialsConfigured()}
		res.Note = "no Empire API URL is configured; set api_url on the Empire tool"
		return res
	}
	base, u, err := empireBaseURL(raw)
	if err != nil {
		res.Status = StatusRejected
		res.Error = err.Error()
		return res
	}
	c := newEmpireClient()
	status, health, err := empireHealthProbe(ctx, c, base)
	if err != nil {
		if ctx.Err() != nil {
			return empireFail(ctx, err, res)
		}
		res.Status = StatusCompleted
		res.Summary = map[string]any{
			"configured": true, "reachable": false, "url": u.Redacted(),
			"auth_configured": EmpireCredentialsConfigured(), "authenticated": false,
		}
		res.Note = "the API did not answer: " + truncate(err.Error(), 300)
		return res
	}
	summ := map[string]any{
		"configured": true, "reachable": status >= 200 && status <= 299,
		"url": u.Redacted(), "http_status": status,
		"auth_configured": EmpireCredentialsConfigured(), "authenticated": false,
	}
	if health != "" {
		summ["health"] = health
	}
	if user, pass, ok := empireCreds(); ok && status >= 200 && status <= 299 {
		if _, err := empireLogin(ctx, c, base, user, pass); err != nil {
			if ctx.Err() != nil {
				return empireFail(ctx, err, res)
			}
			summ["auth_error"] = truncate(err.Error(), 300)
		} else {
			summ["authenticated"] = true
		}
	}
	res.Status = StatusCompleted
	res.Summary = summ
	res.Note = "health probe only: the access token is discarded and never stored or returned; no listener, stager or agent is created"
	return res
}

func (r *Runner) runEmpireListeners(ctx context.Context, cfg map[string]string, res Result) Result {
	base, redacted, c, token, failStatus, failMsg := empireAuth(ctx, cfg)
	if failStatus != "" {
		res.Status, res.Error = failStatus, failMsg
		return res
	}
	var doc struct {
		Records []empireListener `json:"records"`
	}
	if err := empireGetJSON(ctx, c, base+empireListenersPath, token, &doc); err != nil {
		return empireFail(ctx, err, res)
	}
	obs := make([]map[string]any, 0, len(doc.Records))
	enabled := 0
	for _, l := range doc.Records {
		if l.Enabled {
			enabled++
		}
		obs = append(obs, map[string]any{
			"kind": "empire_listener", "id": l.ID, "name": l.Name,
			"template": l.Template, "enabled": l.Enabled, "host_address": l.HostAddress,
		})
	}
	obs, truncNote := capObservations(obs)
	res.Status = StatusCompleted
	res.Summary = map[string]any{
		"url": redacted, "listener_count": len(doc.Records), "enabled": enabled,
	}
	res.Observations = obs
	res.Note = joinNote("read-only listener metadata; option values are never decoded, stored or returned, and no listener was created or changed", truncNote)
	return res
}

func (r *Runner) runEmpireModules(ctx context.Context, cfg map[string]string, res Result) Result {
	base, redacted, c, token, failStatus, failMsg := empireAuth(ctx, cfg)
	if failStatus != "" {
		res.Status, res.Error = failStatus, failMsg
		return res
	}
	var doc struct {
		Records []empireModule `json:"records"`
	}
	if err := empireGetJSON(ctx, c, base+empireModulesPath, token, &doc); err != nil {
		return empireFail(ctx, err, res)
	}
	languages := map[string]int{}
	enabled, needsAdmin, opsecSafe := 0, 0, 0
	obs := make([]map[string]any, 0, len(doc.Records))
	for _, m := range doc.Records {
		if m.Enabled {
			enabled++
		}
		if m.NeedsAdmin {
			needsAdmin++
		}
		if m.OpsecSafe {
			opsecSafe++
		}
		if m.Language != "" {
			languages[m.Language]++
		}
		obs = append(obs, map[string]any{
			"kind": "empire_module", "id": m.ID, "name": m.Name, "enabled": m.Enabled,
			"language": m.Language, "needs_admin": m.NeedsAdmin, "opsec_safe": m.OpsecSafe,
			"authors": capStrings(m.Authors, 10), "techniques": capStrings(m.Techniques, 20),
			"tactics": capStrings(m.Tactics, 20), "description": truncate(m.Description, 240),
		})
	}
	obs, truncNote := capObservations(obs)
	res.Status = StatusCompleted
	res.Summary = map[string]any{
		"url": redacted, "module_count": len(doc.Records), "returned": len(obs),
		"enabled": enabled, "needs_admin": needsAdmin, "opsec_safe": opsecSafe,
		"languages": topCounts(languages, 20),
	}
	res.Observations = obs
	res.Note = joinNote("read-only module metadata; module options (which can contain secrets) are never decoded, stored or returned, and no module was executed", truncNote)
	return res
}

// empireAgent is the read-only subset of the agent DTO. Tasking output, module
// results and credential-bearing fields are intentionally absent.
type empireAgent struct {
	ID           any    `json:"id"`
	Name         string `json:"name"`
	SessionID    string `json:"session_id"`
	Hostname     string `json:"hostname"`
	InternalIP   string `json:"internal_ip"`
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
	Username     string `json:"username"`
	Process      string `json:"process"`
	PID          any    `json:"pid"`
	CheckIn      any    `json:"check_in"`
	Alive        bool   `json:"alive"`
}

func (r *Runner) runEmpireAgents(ctx context.Context, cfg map[string]string, res Result) Result {
	base, redacted, c, token, failStatus, failMsg := empireAuth(ctx, cfg)
	if failStatus != "" {
		res.Status, res.Error = failStatus, failMsg
		return res
	}
	var doc struct {
		Records []empireAgent `json:"records"`
	}
	if err := empireGetJSON(ctx, c, base+empireAgentsPath, token, &doc); err != nil {
		return empireFail(ctx, err, res)
	}
	obs := make([]map[string]any, 0, len(doc.Records))
	alive := 0
	for _, a := range doc.Records {
		if a.Alive {
			alive++
		}
		obs = append(obs, map[string]any{
			"kind": "empire_agent", "id": a.ID, "name": a.Name, "session_id": a.SessionID,
			"hostname": a.Hostname, "internal_ip": a.InternalIP, "platform": a.Platform,
			"architecture": a.Architecture, "username": a.Username, "process": a.Process,
			"pid": a.PID, "check_in": a.CheckIn, "alive": a.Alive,
		})
	}
	obs, truncNote := capObservations(obs)
	res.Status = StatusCompleted
	res.Summary = map[string]any{
		"url": redacted, "agent_count": len(doc.Records), "alive": alive,
	}
	res.Observations = obs
	res.Note = joinNote("read-only agent metadata; no agent was tasked, staged, killed or modified", truncNote)
	return res
}

// runStarkillerEmpireSync confirms the configured Empire endpoint for the
// Starkiller GUI by reading counts and sample names through the same read-only
// client. Starkiller itself stays the static GUI served under /starkiller/.
func (r *Runner) runStarkillerEmpireSync(ctx context.Context, cfg map[string]string, res Result) Result {
	base, redacted, c, token, failStatus, failMsg := empireAuth(ctx, cfg)
	if failStatus != "" {
		res.Status, res.Error = failStatus, failMsg
		return res
	}
	var listeners struct {
		Records []empireListener `json:"records"`
	}
	if err := empireGetJSON(ctx, c, base+empireListenersPath, token, &listeners); err != nil {
		return empireFail(ctx, err, res)
	}
	var modules struct {
		Records []empireModule `json:"records"`
	}
	if err := empireGetJSON(ctx, c, base+empireModulesPath, token, &modules); err != nil {
		return empireFail(ctx, err, res)
	}
	listenerNames := make([]string, 0, 10)
	for _, l := range listeners.Records {
		if l.Name != "" && len(listenerNames) < 10 {
			listenerNames = append(listenerNames, l.Name)
		}
	}
	moduleNames := make([]string, 0, 10)
	for _, m := range modules.Records {
		if m.Name != "" && len(moduleNames) < 10 {
			moduleNames = append(moduleNames, m.Name)
		}
	}
	res.Status = StatusCompleted
	res.Summary = map[string]any{
		"url": redacted, "authenticated": true,
		"listener_count": len(listeners.Records), "module_count": len(modules.Records),
		"listeners": listenerNames, "modules": moduleNames,
	}
	res.Note = "Empire metadata sync for the Starkiller GUI: counts and sample names only; Starkiller remains the static GUI under /starkiller/, the token is discarded, and no option value is read"
	return res
}

func capStrings(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return in[:max]
}
