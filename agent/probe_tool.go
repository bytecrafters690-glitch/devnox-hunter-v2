package agent

// vuln_probe — the Step-9 missing-class primitive runner. One tool, one class
// per call: the agent names a vuln class plus the request template (url,
// method, param, injection location, headers, body); the probe package replays
// a bounded battery of class-appropriate mutations through the same gated
// sender verify_finding and identity_diff use (target gate + pinned dialer +
// egress proxy). Results are structured hits/misses — candidates for
// verify_finding, never findings themselves.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/probe"
	actool "github.com/Autumn-27/norma/tool"
)

const vulnProbeToolName = "vuln_probe"

func (t *ToolSet) vulnProbe() actool.CoreTool {
	classes := probe.ClassNames()
	sort.Strings(classes)
	return t.writeExpTool(vulnProbeToolName,
		"Run a bounded, deterministic vulnerability-class probe battery against one request template. Supply class plus the request shape: url (must be in the task's declared scope), optional method/param/location to say WHERE to inject, optional headers/body as the base template. Supported classes: "+strings.Join(classes, ", ")+". Each class replays a small set of probes (exposure paths, CORS origin reflection, CRLF header injection, open-redirect payloads, HPP duplicate params, SSTI engine markers, XXE entities, LFI paths, command-injection metachars, SQL error signatures, deserialization markers, prototype-pollution keys, unkeyed-header cache reflection, dangling-CNAME takeover fingerprints). Every hit is a CANDIDATE signal — confirm with verify_finding before reporting a finding. Requests are capped (default 40 per call) and all traffic goes through the task's target gate and egress proxy. Read-only intent: probes inject detection payloads, not destructive ones.",
		obj(map[string]any{
			"class": str("vuln class to probe — one of: " + strings.Join(classes, ", ")),
			"url":   str("absolute target URL — must be in the task's declared scope"),
			"method": str("HTTP method (default GET)"),
			"param": str("parameter name to inject into (required for injection classes; ignored by exposure/cors/graphql_introspect/cache_poison/subdomain_takeover)"),
			"location": map[string]any{"type": "string", "enum": []string{"query", "body", "header", "path", "json"},
				"description": "where param is injected: query string (default), form/json body field, request header name, {param} placeholder in the URL path, or top-level JSON key"},
			"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
				"description": "base headers applied to every probe request"},
			"body": str("optional base request body (form-encoded or JSON; required for xxe/deserialization body classes)"),
			"max_requests": map[string]any{"type": "integer", "description": "request budget for this call (default 40, hard cap 60)"},
		}, "class", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Class       string            `json:"class"`
				URL         string            `json:"url"`
				Method      string            `json:"method"`
				Param       string            `json:"param"`
				Location    string            `json:"location"`
				Headers     map[string]string `json:"headers"`
				Body        string            `json:"body"`
				MaxRequests int               `json:"max_requests"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid vuln_probe input: " + err.Error()), nil
			}
			if a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			check, ok := probe.Checks[strings.ToLower(a.Class)]
			if !ok {
				return actool.Errorf(fmt.Sprintf("unknown class %q — supported: %s", a.Class, strings.Join(classes, ", "))), nil
			}
			if a.MaxRequests <= 0 {
				a.MaxRequests = 40
			}
			if a.MaxRequests > 60 {
				a.MaxRequests = 60
			}
			hdr := http.Header{}
			for k, v := range a.Headers {
				hdr.Set(k, v)
			}
			spec := probe.Spec{
				Method: a.Method, URL: a.URL, Header: hdr,
				Body: []byte(a.Body), Param: a.Param, Location: a.Location,
			}
			sender := VerificationSender(t.verifyProxy, t.verifyCACert)
			env := &probe.Env{Sender: sender, Max: a.MaxRequests}
			res := check(ctx, env, spec)
			res.Requests = envRequestsSent(env)

			hits := 0
			for _, h := range res.Hits {
				if h.Verdict == "hit" {
					hits++
				}
			}
			out := map[string]any{
				"class":    res.Class,
				"endpoint": res.Endpoint,
				"requests": res.Requests,
				"hits":     hits,
				"result":   res,
				"note":     "hits are candidate signals only — confirm with verify_finding before reporting; misses/inconclusive are not proof of safety",
			}
			return jsonResult(out)
		})
}

// envRequestsSent reports how many requests the env budget actually sent.
func envRequestsSent(e *probe.Env) int { return e.Sent() }
