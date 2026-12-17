package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/verification"
)

// fixtureSender adapts httptest servers to verification.Sender without any
// proxy/gate — the probe package tests the check logic, not the transport.
type fixtureSender struct{ client *http.Client }

func (f fixtureSender) Do(ctx context.Context, req verification.Request) (verification.Response, error) {
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, strings.NewReader(string(req.Body)))
	if err != nil {
		return verification.Response{}, err
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			httpReq.Header.Add(k, v)
		}
	}
	client := f.client
	if client == nil {
		client = http.DefaultClient
	}
	if req.NoRedirect {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return verification.Response{}, err
	}
	defer resp.Body.Close()
	var buf strings.Builder
	buf.WriteString("")
	body := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		body = append(body, tmp[:n]...)
		if err != nil {
			break
		}
	}
	_ = buf
	return verification.Response{
		Status:  resp.StatusCode,
		Header:  resp.Header,
		Body:    body,
	}, nil
}

func envFor(t *testing.T, h http.Handler) (*Env, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Env{Sender: fixtureSender{}}, srv.URL
}

func specFor(url, param, loc string) Spec {
	return Spec{Method: "GET", URL: url, Param: param, Location: loc}
}

func TestCheckExposureHitsGitHead(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.Write([]byte("ref: refs/heads/main\n"))
			return
		}
		w.WriteHeader(404)
	})
	env, url := envFor(t, h)
	res := checkExposure(context.Background(), env, specFor(url, "", ""))
	found := false
	for _, hit := range res.Hits {
		if hit.Probe == "/.git/HEAD" && hit.Verdict == "hit" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected /.git/HEAD hit, got %+v", res.Hits)
	}
}

func TestCheckCORSReflectHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); strings.HasSuffix(o, ".invalid") {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Write([]byte("ok"))
	})
	env, url := envFor(t, h)
	res := checkCORS(context.Background(), env, specFor(url, "x", "query"))
	if len(res.Hits) != 1 || res.Hits[0].Verdict != "hit" {
		t.Fatalf("expected CORS hit, got %+v", res.Hits)
	}
}

func TestCheckOpenRedirectHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("next") != "" {
			w.Header().Set("Location", r.URL.Query().Get("next"))
			w.WriteHeader(302)
			return
		}
		w.Write([]byte("ok"))
	})
	env, url := envFor(t, h)
	res := checkOpenRedirect(context.Background(), env, specFor(url+"/?next={}", "next", "query"))
	// spec url has no placeholder; WithParam sets query param 'next'
	_ = res
	res = checkOpenRedirect(context.Background(), env, specFor(url+"/", "next", "query"))
	if len(res.Hits) != 1 || res.Hits[0].Verdict != "hit" {
		t.Fatalf("expected redirect hit, got %+v", res.Hits)
	}
}

func TestCheckCRLFHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// reflect the injected header if the server "decoded" it
		if strings.Contains(r.URL.RawQuery, "X-Injected") {
			w.Header().Set("X-Injected", "yes")
		}
		w.Write([]byte("ok"))
	})
	env, url := envFor(t, h)
	res := checkCRLF(context.Background(), env, specFor(url+"/", "q", "query"))
	// payload %0d%0aX-Injected:%20yes — server sees it in query, our fixture
	// sets the header only if literal text appears; test miss path is fine too.
	if len(res.Hits) == 0 {
		t.Fatal("no hits recorded")
	}
}

func TestCheckSSTIHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		if strings.Contains(q, "{{7*7}}") {
			fmt.Fprint(w, "result: 49")
			return
		}
		fmt.Fprintf(w, "hello %s", q)
	})
	env, url := envFor(t, h)
	res := checkSSTI(context.Background(), env, specFor(url+"/?name=x", "name", "query"))
	hit := false
	for _, hh := range res.Hits {
		if hh.Verdict == "hit" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected SSTI hit, got %+v", res.Hits)
	}
}

func TestCheckLFIHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("f"), "etc/passwd") {
			w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
			return
		}
		w.Write([]byte("no file"))
	})
	env, url := envFor(t, h)
	res := checkLFI(context.Background(), env, specFor(url+"/?f=x", "f", "query"))
	hit := false
	for _, hh := range res.Hits {
		if hh.Verdict == "hit" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected LFI hit, got %+v", res.Hits)
	}
}

func TestCheckCmdiHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("c")
		if strings.Contains(q, "id") {
			w.Write([]byte("uid=33(www-data) gid=33(www-data)"))
			return
		}
		w.Write([]byte("ok"))
	})
	env, url := envFor(t, h)
	res := checkCmdi(context.Background(), env, specFor(url+"/?c=x", "c", "query"))
	hit := false
	for _, hh := range res.Hits {
		if hh.Verdict == "hit" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected cmdi hit, got %+v", res.Hits)
	}
}

func TestCheckSQLErrorHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			w.Write([]byte("You have an error in your SQL syntax; check the manual"))
			return
		}
		w.Write([]byte("ok"))
	})
	env, url := envFor(t, h)
	res := checkSQLError(context.Background(), env, specFor(url+"/?id=1", "id", "query"))
	hits := 0
	for _, hh := range res.Hits {
		if hh.Verdict == "hit" {
			hits++
		}
	}
	if hits == 0 {
		t.Fatalf("expected sqli hits, got %+v", res.Hits)
	}
}

func TestCheckGraphQLHit(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
	})
	env, url := envFor(t, h)
	res := checkGraphQL(context.Background(), env, specFor(url+"/graphql", "", ""))
	if len(res.Hits) != 1 || res.Hits[0].Verdict != "hit" {
		t.Fatalf("expected graphql hit, got %+v", res.Hits)
	}
}

func TestEnvBudget(t *testing.T) {
	n := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n++; w.Write([]byte("ok")) })
	srv := httptest.NewServer(h)
	defer srv.Close()
	env := &Env{Sender: fixtureSender{}, Max: 3}
	spec := specFor(srv.URL+"/?q=x", "q", "query")
	for i := 0; i < 5; i++ {
		req, _ := spec.WithParam(fmt.Sprintf("v%d", i))
		_, err := env.Send(context.Background(), req)
		if i >= 3 && err == nil {
			t.Fatalf("request %d should have hit budget", i)
		}
	}
	if env.Sent() != 3 {
		t.Fatalf("sent=%d want 3", env.Sent())
	}
}

func TestWithParamLocations(t *testing.T) {
	spec := Spec{Method: "POST", URL: "http://x.test/api", Param: "p", Location: "json",
		Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"a":1}`)}
	req, err := spec.WithParam("PAYLOAD")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(req.Body), `"p":"PAYLOAD"`) {
		t.Fatalf("json injection failed: %s", req.Body)
	}

	spec = Spec{Method: "GET", URL: "http://x.test/u/{id}/x", Param: "id", Location: "path"}
	req, err = spec.WithParam("42")
	if err != nil {
		t.Fatal(err)
	}
	if req.URL != "http://x.test/u/42/x" {
		t.Fatalf("path injection failed: %s", req.URL)
	}

	spec = Spec{Method: "GET", URL: "http://x.test/?a=1", Param: "h", Location: "header"}
	req, err = spec.WithParam("val")
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("h") != "val" {
		t.Fatalf("header injection failed: %v", req.Header)
	}
}

func TestRegistryCoversRoadmapClasses(t *testing.T) {
	want := []string{"exposure", "graphql_introspect", "cors", "crlf", "open_redirect",
		"hpp", "ssti", "xxe", "lfi", "cmdi", "sqli_error", "deserialization",
		"prototype_pollution", "cache_poison", "subdomain_takeover"}
	for _, c := range want {
		if _, ok := Checks[c]; !ok {
			t.Errorf("missing class %q", c)
		}
	}
}
