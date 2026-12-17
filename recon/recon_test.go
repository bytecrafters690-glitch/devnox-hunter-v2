package recon

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseSubfinder(t *testing.T) {
	out := []byte(`{"host":"www.example.com","source":"crtsh"}
{"host":"API.example.com.","source":"subfinder"}
not json
{"host":"","source":"x"}
{"host":"mail.example.com"}
`)
	recs := parseSubfinder(out)
	if len(recs) != 3 {
		t.Fatalf("want 3 records, got %d: %+v", len(recs), recs)
	}
	if recs[1].Domain != "api.example.com" {
		t.Fatalf("case/trailing-dot normalization failed: %q", recs[1].Domain)
	}
	if len(recs[1].Source) != 1 || recs[1].Source[0] != "subfinder" {
		t.Fatalf("source not captured: %+v", recs[1])
	}
}

func TestParseDnsx(t *testing.T) {
	out := []byte(`{"host":"www.example.com","a":["93.184.216.34"],"aaaa":["2606:2800:220:1:248:1893:25c8:1946"],"status_code":"NOERROR"}
{"host":"mail.example.com","a":["10.0.0.5","10.0.0.5","bad"],"status_code":"NOERROR"}
{"host":"nx.example.com","a":[],"status_code":"NXDOMAIN"}
`)
	recs := parseDnsx(out)
	if len(recs) != 3 {
		t.Fatalf("want 3, got %d", len(recs))
	}
	if recs[0].IPv4[0] != "93.184.216.34" || len(recs[0].IPv6) != 1 {
		t.Fatalf("bad resolve record: %+v", recs[0])
	}
	if len(recs[1].IPv4) != 1 {
		t.Fatalf("dedupe failed: %+v", recs[1])
	}
}

func TestParseNaabu(t *testing.T) {
	out := []byte(`{"ip":"93.184.216.34","port":443,"host":"example.com","timestamp":"2026-01-01"}
{"ip":"93.184.216.34","port":80}
{"ip":"93.184.216.34","port":443}
{"host":"no-ip","port":22}
`)
	recs := parseNaabu(out)
	if len(recs) != 2 {
		t.Fatalf("want 2 deduped ports, got %d: %+v", len(recs), recs)
	}
	if recs[0].Port != 443 && recs[1].Port != 443 {
		t.Fatal("port 443 missing")
	}
}

func TestParseHttpx(t *testing.T) {
	out := []byte(`{"url":"https://example.com","host":"example.com","status_code":200,"title":"Example","tech":["Nginx","PHP"],"content_length":1256,"webserver":"nginx","a":["93.184.216.34"],"favicon":{"hash":"-12345"}}
{"url":"http://10.0.0.5:8080","input":"10.0.0.5:8080","status_code":301}
`)
	recs := parseHttpx(out)
	if len(recs) != 2 {
		t.Fatalf("want 2, got %d", len(recs))
	}
	r := recs[0]
	if r.StatusCode != 200 || r.Title != "Example" || r.WebServer != "nginx" {
		t.Fatalf("fields lost: %+v", r)
	}
	if len(r.Technologies) != 2 || r.FaviconMMH3 != "-12345" || len(r.IPs) != 1 {
		t.Fatalf("tech/favicon/ip lost: %+v", r)
	}
}

func TestParseKatanaAndParams(t *testing.T) {
	out := []byte(`{"request":{"method":"GET","endpoint":"https://ex.com/search?q=test&id=7"},"response":{"status_code":200}}
{"endpoint":"https://ex.com/static/app.js"}
{"request":{"endpoint":""}}
`)
	recs := parseKatana(out)
	if len(recs) != 2 {
		t.Fatalf("want 2, got %d", len(recs))
	}
	if len(recs[0].Params) != 2 {
		t.Fatalf("params not extracted: %+v", recs[0].Params)
	}
	keys := map[string]bool{}
	for _, p := range recs[0].Params {
		keys[p["key"].(string)] = true
	}
	if !keys["q"] || !keys["id"] {
		t.Fatalf("param keys wrong: %+v", recs[0].Params)
	}
	if recs[1].Method != "GET" {
		t.Fatalf("default method: %+v", recs[1])
	}
}

func TestParseNuclei(t *testing.T) {
	out := []byte(`{"template-id":"cve-2021-1234","info":{"name":"Test CVE","severity":"high"},"type":"http","host":"https://ex.com","matcher-name":"x"}
{"template-id":"tech-detect","host":"https://ex.com","info":{"severity":"info"}}
`)
	recs := parseNuclei(out)
	if len(recs) != 2 {
		t.Fatalf("want 2, got %d", len(recs))
	}
	if recs[0].Name != "Test CVE" || recs[0].Severity != "high" || recs[0].TemplateID != "cve-2021-1234" {
		t.Fatalf("match fields lost: %+v", recs[0])
	}
}

// fakeExec serves canned JSONL per binary and records invocations.
func fakeExec(t *testing.T, calls map[string]int) ExecFunc {
	return func(ctx context.Context, name string, args []string, env []string, dir string) ([]byte, error) {
		calls[name]++
		switch name {
		case "subfinder":
			return []byte(`{"host":"a.example.com","source":"crtsh"}` + "\n" + `{"host":"b.example.com","source":"subfinder"}` + "\n"), nil
		case "dnsx":
			return []byte(`{"host":"a.example.com","a":["1.2.3.4"],"aaaa":[]}` + "\n" +
				`{"host":"example.com","a":["5.6.7.8"],"aaaa":[]}` + "\n"), nil
		case "naabu":
			return []byte(`{"ip":"1.2.3.4","port":443}` + "\n" + `{"ip":"1.2.3.4","port":80}` + "\n"), nil
		case "httpx":
			return []byte(`{"url":"https://a.example.com","host":"a.example.com","status_code":200,"title":"A","tech":["nginx"],"a":["1.2.3.4"],"content_length":100}` + "\n"), nil
		case "katana":
			return []byte(`{"request":{"method":"GET","endpoint":"https://a.example.com/x?debug=1"}}` + "\n"), nil
		case "paramspider":
			return []byte("https://a.example.com/old?x=1&y=2\nnoise line\nhttps://a.example.com/x?debug=1\n"), nil
		case "nuclei":
			return []byte(`{"template-id":"t1","host":"https://a.example.com","info":{"severity":"low","name":"T"}}` + "\n"), nil
		}
		return nil, fmt.Errorf("unexpected binary %q", name)
	}
}

func TestPipelineEndToEnd(t *testing.T) {
	calls := map[string]int{}
	r := &Runner{Exec: fakeExec(t, calls)}
	res, err := r.Run(context.Background(), []string{"example.com"}, Options{NucleiTags: "cve"})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Subdomains) != 2 {
		t.Fatalf("subdomains: %+v", res.Subdomains)
	}
	if len(res.Resolves) != 2 || len(res.Ports) != 2 || len(res.Hosts) != 1 {
		t.Fatalf("stage outputs wrong: %+v", res)
	}
	if len(res.Endpoints) != 2 {
		t.Fatalf("endpoints: katana + paramspider URL expected, got %+v", res.Endpoints)
	}
	var mined *EndpointRecord
	for i := range res.Endpoints {
		if len(res.Endpoints[i].Params) == 2 {
			mined = &res.Endpoints[i]
		}
	}
	if mined == nil {
		t.Fatalf("paramspider params not extracted: %+v", res.Endpoints)
	}
	if len(res.Matches) != 1 {
		t.Fatalf("nuclei matches: %+v", res.Matches)
	}
	for _, name := range []string{"subfinder", "dnsx", "naabu", "httpx", "katana", "paramspider", "nuclei"} {
		if calls[name] != 1 {
			t.Fatalf("stage %s ran %d times", name, calls[name])
		}
	}
	for _, st := range res.Stages {
		if st.Status != "completed" {
			t.Fatalf("stage %s status %s err %s", st.Name, st.Status, st.Error)
		}
	}
}

func TestPipelineNoDomains(t *testing.T) {
	r := &Runner{Exec: fakeExec(t, map[string]int{})}
	if _, err := r.Run(context.Background(), nil, Options{}); err == nil {
		t.Fatal("expected error for empty domain list")
	}
}

func TestPipelineStageFailureIsolated(t *testing.T) {
	calls := map[string]int{}
	execFn := func(ctx context.Context, name string, args []string, env []string, dir string) ([]byte, error) {
		calls[name]++
		if name == "subfinder" {
			return nil, fmt.Errorf("binary missing")
		}
		// Downstream stages still run on root-domain input even with no subs.
		switch name {
		case "dnsx":
			return []byte(`{"host":"example.com","a":["5.6.7.8"]}` + "\n"), nil
		case "naabu":
			return []byte(`{"ip":"5.6.7.8","port":443}` + "\n"), nil
		case "httpx":
			return []byte(`{"url":"https://example.com","status_code":200}` + "\n"), nil
		case "katana":
			return nil, nil
		}
		return nil, nil
	}
	r := &Runner{Exec: execFn}
	res, err := r.Run(context.Background(), []string{"example.com"}, Options{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Subdomains) != 0 {
		t.Fatal("unexpected subdomains")
	}
	var sub StageStat
	for _, st := range res.Stages {
		if st.Name == "subfinder" {
			sub = st
		}
	}
	if sub.Status != "failed" {
		t.Fatalf("subfinder stage should be failed: %+v", sub)
	}
	if len(res.Hosts) != 1 {
		t.Fatalf("pipeline did not continue past failed stage: %+v", res.Stages)
	}
}

func TestProxyEnv(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8798", "/tmp/ca.pem")
	joined := strings.Join(env, ",")
	for _, want := range []string{"HTTP_PROXY=http://127.0.0.1:8798", "HTTPS_PROXY=http://127.0.0.1:8798", "http_proxy=", "https_proxy=", "ALL_PROXY=", "SSL_CERT_FILE=/tmp/ca.pem", "REQUESTS_CA_BUNDLE=/tmp/ca.pem", "NODE_EXTRA_CA_CERTS=/tmp/ca.pem"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("proxy env missing %q in %v", want, env)
		}
	}
	if proxyEnv("", "") != nil {
		t.Fatal("empty proxy+ca should yield nil env")
	}
}

func TestRealExecTimeout(t *testing.T) {
	// Guard against a stage hanging forever: context must kill the child.
	execFn := func(ctx context.Context, name string, args []string, env []string, dir string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r := &Runner{Exec: execFn}
	start := time.Now()
	res, err := r.Run(context.Background(), []string{"example.com"}, Options{StageTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// Every stage must fail fast on its own deadline; the pipeline itself
	// completes (stage failures are isolated, not fatal).
	if time.Since(start) > 5*time.Second {
		t.Fatal("stages did not respect their deadlines")
	}
	for _, st := range res.Stages {
		if st.Status != "failed" {
			t.Fatalf("stage %s should have failed, got %s", st.Name, st.Status)
		}
	}
}
