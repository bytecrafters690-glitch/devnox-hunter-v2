package verification

import (
	"net/url"
	"strconv"
)

// Injection-point parameter names that commonly carry user input. Ordered by
// likelihood; the first present in the baseline query wins.
var preferredParams = []string{
	"q", "query", "search", "id", "url", "u", "next", "redirect", "redir",
	"file", "path", "page", "include", "name", "user", "username", "cmd",
	"host", "port", "data", "input", "value", "key", "token", "lang",
	"template", "style", "callback", "redirect_uri", "return", "returnto",
	"target", "dest", "destination", "to", "continue", "view", "doc",
	"document", "folder", "pg", "p", "cat", "category", "tag", "keyword",
}

// objectParamClasses are classes whose differential check needs a *different*
// object reference as payload. When the baseline parameter value is numeric we
// can derive payload = value+1 (bounded, non-destructive GET mutation).
var objectParamClasses = map[string]bool{
	"idor": true, "bola": true, "access control": true, "authorization": true,
	"authorisation": true, "authz": true, "auth_bypass": true,
	"authentication": true, "broken access": true, "mass_assignment": true,
	"forced_browsing": true, "privilege escalation": true,
}

// DeriveInjectionPoint inspects a baseline request and proposes the parameter
// a verification probe should mutate, plus a class-appropriate payload when
// one can be derived safely. It returns empty strings when nothing can be
// derived — callers then keep the original "needs explicit spec" behaviour.
//
// Rules:
//   - Only query parameters are considered (body/header need the operator).
//   - Parameter pick: first preferred name present, else the sole query param.
//   - Payload: numeric object params get value+1 for object-param classes;
//     all other classes get "" so the per-kind default applies (reflection
//     marker, redirect URL, error quote). Differential classes without a
//     derivable payload still return the parameter — the run then reports
//     the honest "needs a test request" refusal.
func DeriveInjectionPoint(baseline *Request, class string) (param, paramIn, payload string) {
	if baseline == nil || baseline.URL == "" {
		return "", "", ""
	}
	u, err := url.Parse(baseline.URL)
	if err != nil {
		return "", "", ""
	}
	q := u.Query()
	if len(q) == 0 {
		return "", "", ""
	}
	for _, name := range preferredParams {
		if _, ok := q[name]; ok {
			param = name
			break
		}
	}
	if param == "" && len(q) == 1 {
		for k := range q {
			param = k
		}
	}
	if param == "" {
		return "", "", ""
	}
	paramIn = "query"
	if objectParamClasses[class] {
		vals := q[param]
		if len(vals) > 0 {
			if n, err := strconv.Atoi(vals[0]); err == nil && n >= 0 && n < 99999 {
				payload = strconv.Itoa(n + 1)
			}
		}
	}
	return param, paramIn, payload
}
