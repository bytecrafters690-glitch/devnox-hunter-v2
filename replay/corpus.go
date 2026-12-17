package replay

// Known-bug corpus (Step 15): deterministic cases that replay the real probe
// checks against scripted vulnerable and benign servers. Each Select func
// inspects the injected request and answers like a real server would — hit
// cases must produce ≥1 hit verdict, nohit cases must produce none (FP gate).

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/probe"
	"github.com/Autumn-27/artex/verification"
)

// Case is one corpus entry.
type Case struct {
	Name   string
	Class  string
	Spec   probe.Spec
	Select func(verification.Request) (verification.Response, bool)
	Expect string // "hit" | "nohit"
}

// CorpusVersion tags the built-in corpus for eval_runs records.
const CorpusVersion = "builtin-v1"

func q(req verification.Request) url.Values {
	u, err := url.Parse(req.URL)
	if err != nil {
		return url.Values{}
	}
	return u.Query()
}

func bodyStr(req verification.Request) string { return string(req.Body) }

// vulnServer wraps a Select so unmatched requests get a benign 200 — probes
// always get a response, never a transport error.
func vulnServer(classify func(verification.Request) (verification.Response, bool)) func(verification.Request) (verification.Response, bool) {
	return func(req verification.Request) (verification.Response, bool) {
		if r, ok := classify(req); ok {
			return r, true
		}
		return Resp(200, "<html><body>ok "+q(req).Encode()+"</body></html>"), true
	}
}

// Corpus returns the built-in known-bug corpus. subdomain_takeover is excluded:
// it resolves DNS, not HTTP, so it cannot replay through a Sender.
func Corpus() []Case {
	return []Case{
		{
			Name:  "sqli-error-mysql",
			Class: "sqli_error",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/search?q=hello", Param: "q"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("q")
				if strings.ContainsAny(v, "'\"") || strings.Contains(v, "OR '1'=") {
					return Resp(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "sqli-error-clean",
			Class: "sqli_error",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/search?q=hello", Param: "q"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				return Resp(200, "<html>results for your query</html>"), true // parameterized — never errors
			}),
			Expect: "nohit",
		},
		{
			Name:  "ssti-jinja2",
			Class: "ssti",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/render?name=world", Param: "name"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("name")
				switch {
				case strings.Contains(v, "{{7*7}}"):
					return Resp(200, "<h1>Hello 49</h1>"), true
				case strings.Contains(v, "${7*7}"):
					return Resp(200, "<h1>Hello 49</h1>"), true
				case strings.Contains(v, "<%= 7*7 %>"):
					return Resp(200, "<h1>Hello 49</h1>"), true
				case strings.Contains(v, "{$smarty.version}"):
					return Resp(200, "<h1>Smarty 4.0</h1>"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "ssti-clean",
			Class: "ssti",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/render?name=world", Param: "name"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				return Resp(200, "<h1>Hello "+q(req).Get("name")+"</h1>"), true // reflects raw, never evaluates
			}),
			Expect: "nohit",
		},
		{
			Name:  "lfi-passwd",
			Class: "lfi",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/download?file=readme.txt", Param: "file"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("file")
				if strings.Contains(v, "etc/passwd") || strings.Contains(v, "..%2f") || strings.Contains(v, "....//") {
					return Resp(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "cmdi-id",
			Class: "cmdi",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/ping?host=127.0.0.1", Param: "host"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("host")
				if strings.Contains(v, ";id") || strings.Contains(v, "|id") || strings.Contains(v, "`id`") || strings.Contains(v, "$(id)") || strings.Contains(v, "&&id") {
					return Resp(200, "PING output\nuid=33(www-data) gid=33(www-data) groups=33(www-data)"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "cmdi-clean",
			Class: "cmdi",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/ping?host=127.0.0.1", Param: "host"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				return Resp(200, "usage: ping -c1 <host>"), true
			}),
			Expect: "nohit",
		},
		{
			Name:  "open-redirect",
			Class: "open_redirect",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/go?url=/home", Param: "url"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("url")
				if strings.Contains(v, "artex-redirect-check.invalid") {
					return verification.Response{
						Status: 302,
						Header: http.Header{"Location": []string{"https://artex-redirect-check.invalid/"}},
						Body:   []byte("redirecting"),
					}, true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "crlf-inject",
			Class: "crlf",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/set?name=bob", Param: "name"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("name")
				// vulnerable server decodes %0d%0a a second time into a real header
				if strings.Contains(v, "%0d%0a") || strings.Contains(v, "\r\n") {
					return verification.Response{
						Status: 200,
						Header: http.Header{"Content-Type": []string{"text/html"}, "X-Injected": []string{"yes"}},
						Body:   []byte("cookie set"),
					}, true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "hpp-dupe",
			Class: "hpp",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/item?id=1", Param: "id"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				vals := q(req)["id"]
				if len(vals) > 1 {
					return Resp(200, "item id: "+strings.Join(vals, " ")), true // concatenates duplicates
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "xxe-file-read",
			Class: "xxe",
			Spec: probe.Spec{Method: "POST", URL: "http://target.test/xml", Location: "body"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				b := bodyStr(req)
				if strings.Contains(b, "<!ENTITY") && strings.Contains(b, "file:///etc/passwd") {
					return Resp(200, "<r>root:x:0:0:root:/root:/bin/bash</r>"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "graphql-introspect",
			Class: "graphql_introspect",
			Spec: probe.Spec{Method: "POST", URL: "http://target.test/graphql"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				if strings.Contains(bodyStr(req), "__schema") {
					return RespJSON(200, `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"}}}}`), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "graphql-closed",
			Class: "graphql_introspect",
			Spec: probe.Spec{Method: "POST", URL: "http://target.test/graphql"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				return RespJSON(200, `{"errors":[{"message":"introspection disabled"}]}`), true
			}),
			Expect: "nohit",
		},
		{
			Name:  "cors-credentialed",
			Class: "cors",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/api/me", Param: "x"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				if req.Header.Get("Origin") == "https://artex-cors-check.invalid" {
					return verification.Response{
						Status: 200,
						Header: http.Header{
							"Content-Type":                 []string{"application/json"},
							"Access-Control-Allow-Origin":  []string{"https://artex-cors-check.invalid"},
							"Access-Control-Allow-Credentials": []string{"true"},
						},
						Body: []byte(`{"user":"admin"}`),
					}, true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "exposure-git-env",
			Class: "exposure",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				p := req.URL
				switch {
				case strings.HasSuffix(p, "/.git/HEAD"):
					return Resp(200, "ref: refs/heads/main\n"), true
				case strings.HasSuffix(p, "/.env"):
					return Resp(200, "DB_PASSWORD=supersecret\n"), true
				case strings.Contains(p, "/actuator/health"):
					return RespJSON(200, `{"status":"UP"}`), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "exposure-clean",
			Class: "exposure",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				return Resp(404, "not found"), true
			}),
			Expect: "nohit",
		},
		{
			Name:  "deserialization-reflect",
			Class: "deserialization",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/load?data=abc", Param: "data"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				v := q(req).Get("data")
				if strings.Contains(v, "O:8:") || strings.Contains(v, "__VIEWSTATE") || strings.Contains(v, "rO0AB") {
					return Resp(200, "loaded object: "+v), true // echoes marker back
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "proto-pollution",
			Class: "prototype_pollution",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/profile?name=x", Param: "name"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				if strings.Contains(req.URL, "__proto__") || strings.Contains(req.URL, "constructor") {
					return Resp(200, `{"ok":true,"polluted":"yes"}`), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
		{
			Name:  "cache-poison",
			Class: "cache_poison",
			Spec: probe.Spec{Method: "GET", URL: "http://target.test/page", Param: "x"},
			Select: vulnServer(func(req verification.Request) (verification.Response, bool) {
				if h := req.Header.Get("X-Forwarded-Host"); h != "" {
					return Resp(200, "<link href=\"https://"+h+"/style.css\">"), true
				}
				return verification.Response{}, false
			}),
			Expect: "hit",
		},
	}
}
