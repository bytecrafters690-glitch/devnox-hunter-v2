package advtool

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain lets the test binary double as a stand-in tool executable: when the
// helper variable is set the process prints a marker and exits before any test
// runs, so TestConfiguredBinaryPathIsExecuted can prove which file was spawned.
func TestMain(m *testing.M) {
	if os.Getenv("ADVTOOL_EXEC_HELPER") == "1" {
		fmt.Println("advtool-exec-helper")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRegistryDefaults(t *testing.T) {
	tools := Tools()
	if len(tools) != 15 {
		t.Fatalf("expected 15 tools, got %d", len(tools))
	}
	seen := map[string]bool{}
	required := []string{
		"nuclei_templates", "osv_scanner", "seclists", "kiterunner", "jwt_tool", "testssl",
		"masscan", "hydra", "ghidra", "metasploit", "routersploit", "sliver", "empire", "starkiller", "browser",
	}
	for _, id := range required {
		tool, ok := Find(id)
		if !ok {
			t.Fatalf("tool %s is not registered", id)
		}
		if !tool.DefaultEnabled {
			t.Errorf("tool %s must be enabled by default", id)
		}
		if len(tool.Operations) == 0 {
			t.Errorf("tool %s has no operations", id)
		}
		if seen[id] {
			t.Errorf("duplicate tool id %s", id)
		}
		seen[id] = true
	}
	if err := json.Unmarshal(mustJSON(t, Tools()), &[]Tool{}); err != nil {
		t.Fatalf("registry must serialize: %v", err)
	}
}

func TestSensitiveOperationsRequireAuthorization(t *testing.T) {
	// Read-only metadata operations may carry a sensitive noun: they only read
	// existing state and never create, task or change anything.
	readOnlyMetadata := map[string]bool{
		"empire/listeners": true,
		"empire/agent":     true,
		"sliver/session":   true,
	}
	for _, tool := range Tools() {
		for _, op := range tool.Operations {
			for _, banned := range []string{"exploit", "payload", "listener", "stager", "session", "implant"} {
				key := tool.ID + "/" + op.ID
				if strings.Contains(strings.ToLower(op.ID), banned) && !readOnlyMetadata[key] {
					if !op.RequiresAuthorization {
						t.Errorf("%s/%s must require authorization", tool.ID, op.ID)
					}
					if !op.AgentAllowed {
						t.Errorf("%s/%s must be dispatchable by an agent (the dispatch layer authorizes it under autonomy)", tool.ID, op.ID)
					}
				}
			}
		}
	}
	for _, key := range []string{"attack", "custom_module"} {
		hydra, _ := Find("hydra")
		op, ok := hydra.FindOperation(key)
		if !ok {
			t.Fatalf("hydra has no %s operation", key)
		}
		if !op.AgentAllowed {
			t.Errorf("hydra %s must be dispatchable by an agent", key)
		}
		if !op.RequiresAuthorization {
			t.Errorf("hydra %s must require authorization", key)
		}
	}
}

func TestPlanRejectsUnsafeInput(t *testing.T) {
	env := PlanEnv{WorkDir: t.TempDir(), TempDir: t.TempDir()}
	cases := []struct {
		tool, op string
		in       string
	}{
		{"masscan", "scan", `{"target":"127.0.0.1 -p1-1000","ports":"80"}`},
		{"masscan", "scan", `{"target":"127.0.0.1","ports":"0"}`},
		{"jwt_tool", "decode", `{"token":"not-a-jwt"}`},
		{"hydra", "attack", `{"target":"10.0.0.5","service":"ssh","userlist":"a.txt","passlist":"b.txt"}`},
		{"testssl", "scan", `{"target":"http://user:pass@example.com"}`},
	}
	for _, c := range cases {
		tool, _ := Find(c.tool)
		if _, err := Plan(tool, c.op, json.RawMessage(c.in), env); err == nil {
			t.Errorf("%s/%s accepted invalid input %s", c.tool, c.op, c.in)
		}
	}
}

func TestPlanGhidraConfinesPath(t *testing.T) {
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "sample.bin"), []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool, _ := Find("ghidra")
	env := PlanEnv{WorkDir: work, TempDir: t.TempDir(), Assets: map[string]string{"ghidra_script": t.TempDir()}}
	if _, err := Plan(tool, "analyze", json.RawMessage(`{"path":"../escape.bin"}`), env); err == nil {
		t.Fatal("path traversal must be rejected")
	}
	inv, err := Plan(tool, "analyze", json.RawMessage(`{"path":"sample.bin"}`), env)
	if err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if inv.Parser != "ghidra" {
		t.Fatalf("unexpected parser %q", inv.Parser)
	}
}

func TestParseNucleiJSONL(t *testing.T) {
	out := `{"template-id":"CVE-2024-0001","info":{"name":"Example","severity":"high"},"type":"http","host":"https://a.test","matched-at":"https://a.test/x","matcher-name":"word"}
not json
{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"type":"http","host":"https://a.test","matched-at":"https://a.test"}`
	p := Parse("nuclei", out, "", nil)
	if p.Summary["results"] != 2 {
		t.Fatalf("expected 2 results, got %v", p.Summary["results"])
	}
	if len(p.Observations) != 2 || p.Observations[0]["severity"] != "high" {
		t.Fatalf("unexpected observations: %+v", p.Observations)
	}
}

func TestParseMasscanXML(t *testing.T) {
	xmlOut := `<?xml version="1.0"?><nmaprun><host><address addr="203.0.113.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port></ports></host></nmaprun>`
	p := Parse("masscan", xmlOut, "", nil)
	if p.Summary["open_ports"] != 1 {
		t.Fatalf("expected one open port, got %v", p.Summary)
	}
	if p.Observations[0]["port"] != 443 {
		t.Fatalf("unexpected observation: %+v", p.Observations[0])
	}
}

func TestParseHydraRedactsPassword(t *testing.T) {
	artifact := []byte("[22][ssh] host: 10.0.0.5   login: admin   password: SuperSecret1\n")
	p := Parse("hydra", "", "", artifact)
	if len(p.Observations) != 1 {
		t.Fatalf("expected one credential, got %+v", p.Observations)
	}
	o := p.Observations[0]
	if o["password"] == "SuperSecret1" {
		t.Fatal("plaintext password must never be returned")
	}
	if o["username"] != "admin" {
		t.Fatalf("unexpected username %v", o["username"])
	}
}

func TestParseTestSSLArtifact(t *testing.T) {
	artifact := []byte(`[{"id":"SSLv3","severity":"CRITICAL","finding":"SSLv3 offered","ip":"10.0.0.1","port":"443"},{"id":"cert_chain","severity":"OK","finding":"chain ok"}]`)
	p := Parse("testssl", "", "", artifact)
	if p.Summary["entries"] != 2 {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 || p.Observations[0]["severity"] != "critical" {
		t.Fatalf("unexpected observations %+v", p.Observations)
	}
}

func TestParseKiterunnerLogLines(t *testing.T) {
	out := `{"level":"info","url":"https://api.test/admin","status":200,"method":"GET","length":123}
{"level":"warn","message":"progress"}
GET 403 https://api.test/internal`
	p := Parse("kiterunner", out, "", nil)
	if len(p.Observations) != 2 {
		t.Fatalf("expected two hits, got %+v", p.Observations)
	}
}

func TestParseGhidraMarker(t *testing.T) {
	out := "INFO some log\nARTEX_SUMMARY_JSON:{\"functions\":12,\"executable_blocks\":1}\n"
	p := Parse("ghidra", out, "", nil)
	if p.Summary["functions"] != float64(12) {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
}

func TestPlanMetasploitOperations(t *testing.T) {
	tool, _ := Find("metasploit")
	env := PlanEnv{WorkDir: t.TempDir(), TempDir: t.TempDir()}

	inv, err := Plan(tool, "search", json.RawMessage(`{"query":"smb ms17"}`), env)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if inv.Parser != "metasploit" || len(inv.Argv) != 5 || inv.Argv[4] != "search smb ms17; exit" {
		t.Fatalf("unexpected search invocation %+v", inv)
	}

	inv, err = Plan(tool, "module_info", json.RawMessage(`{"module":"auxiliary/scanner/http/http_version"}`), env)
	if err != nil {
		t.Fatalf("module_info: %v", err)
	}
	if inv.Parser != "metasploit_info" || len(inv.Argv) != 5 || inv.Argv[4] != "info auxiliary/scanner/http/http_version; exit" {
		t.Fatalf("unexpected module_info invocation %+v", inv)
	}

	for _, in := range []string{
		`{}`,
		`{"module":"-x"}`,
		`{"module":"aux/../x"}`,
		`{"module":"aux scanner"}`,
		`{"module":"aux;exit"}`,
		`{"module":"aux\\scanner"}`,
	} {
		if _, err := Plan(tool, "module_info", json.RawMessage(in), env); err == nil {
			t.Errorf("module_info accepted invalid input %s", in)
		}
	}
	if _, err := Plan(tool, "search", json.RawMessage(`{"query":"-h"}`), env); err == nil {
		t.Error("search accepted a leading dash")
	}
}

func TestParseMetasploitSearchTable(t *testing.T) {
	out := `
Matching Modules
================

   #  Name                                    Disclosure Date  Rank    Check  Description
   -  ----                                    ---------------  ----    -----  -----------
   0  auxiliary/gather/snmp_scanner                            normal  No     SNMP Scanner
   1  auxiliary/scanner/http/http_version     2004-01-01       normal  Yes    HTTP Version Detection
`
	p := Parse("metasploit", out, "", nil)
	if p.Summary["matches"] != 2 {
		t.Fatalf("expected 2 matches, got %+v", p.Summary)
	}
	first := p.Observations[0]
	if first["module"] != "auxiliary/gather/snmp_scanner" || first["rank"] != "normal" ||
		first["check"] != "no" || first["description"] != "SNMP Scanner" {
		t.Fatalf("unexpected first row %+v", first)
	}
	if _, ok := first["disclosure_date"]; ok {
		t.Fatal("an empty disclosure date must not be fabricated")
	}
	second := p.Observations[1]
	if second["disclosure_date"] != "2004-01-01" || second["check"] != "yes" {
		t.Fatalf("unexpected second row %+v", second)
	}
}

func TestParseMetasploitModuleInfo(t *testing.T) {
	out := `
       Name: HTTP Version Detection
     Module: auxiliary/scanner/http/http_version
    License: Metasploit Framework License (BSD)
       Rank: Normal
  Disclosed: 2004-01-01

Provided by:
  hdm <hdm@metasploit.com>
  MC <mc@metasploit.com>

Check supported:
  No

Basic options:
  Name     Current Setting  Required  Description
  ----     ---------------  --------  -----------
  Proxies                   no        A proxy chain of format type:host:port
  RHOSTS                    yes       The target host(s)
  RPORT    80               yes       The target port (TCP)
  SSL      false            no        Negotiate SSL/TLS for outgoing connections
  THREADS  1                yes       The number of concurrent threads

Description:
  This module queries the status of the site.

References:
  https://github.com/rapid7/metasploit-framework
`
	p := Parse("metasploit_info", out, "", nil)
	if p.Summary["module"] != "auxiliary/scanner/http/http_version" || p.Summary["name"] != "HTTP Version Detection" {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if p.Summary["check_supported"] != false || p.Summary["option_count"] != 5 || p.Summary["reference_count"] != 1 {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 {
		t.Fatalf("expected one metadata observation, got %+v", p.Observations)
	}
	o := p.Observations[0]
	if o["disclosed"] != "2004-01-01" || o["check_supported"] != false {
		t.Fatalf("unexpected observation %+v", o)
	}
	opts, ok := o["options"].([]map[string]any)
	if !ok || len(opts) != 5 {
		t.Fatalf("unexpected options %+v", o["options"])
	}
	if opts[0]["name"] != "Proxies" || opts[0]["current_setting"] != "" || opts[0]["required"] != false {
		t.Fatalf("unexpected first option %+v", opts[0])
	}
	if opts[2]["name"] != "RPORT" || opts[2]["current_setting"] != "80" || opts[2]["required"] != true {
		t.Fatalf("unexpected RPORT option %+v", opts[2])
	}
	if o["description"] != "This module queries the status of the site." {
		t.Fatalf("unexpected description %v", o["description"])
	}
	if p.Note == "" || !strings.Contains(p.Note, "no module was executed") {
		t.Fatalf("the note must state nothing was executed, got %q", p.Note)
	}
}

func TestParseMetasploitModuleInfoUnrecognized(t *testing.T) {
	p := Parse("metasploit_info", "[-] Failed to load module: made_up/module\n", "", nil)
	if len(p.Summary) != 0 || len(p.Observations) != 0 {
		t.Fatalf("unrecognized output must yield an empty result, got %+v", p)
	}
}

func TestPlanRouterSploitOperations(t *testing.T) {
	tool, _ := Find("routersploit")
	env := PlanEnv{WorkDir: t.TempDir(), TempDir: t.TempDir()}

	inv, err := Plan(tool, "search", json.RawMessage(`{"query":"linksys rce"}`), env)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if inv.Parser != "routersploit_search" || len(inv.Argv) != 4 ||
		inv.Argv[2] != "search" || inv.Argv[3] != "linksys rce" {
		t.Fatalf("unexpected search invocation %+v", inv)
	}

	inv, err = Plan(tool, "module_info", json.RawMessage(`{"module":"exploits/routers/linksys/wrt100_300_dos"}`), env)
	if err != nil {
		t.Fatalf("module_info: %v", err)
	}
	if inv.Parser != "routersploit_info" || len(inv.Argv) != 4 ||
		inv.Argv[2] != "info" || inv.Argv[3] != "exploits/routers/linksys/wrt100_300_dos" {
		t.Fatalf("unexpected module_info invocation %+v", inv)
	}

	for _, in := range []string{
		`{}`,
		`{"module":"../x"}`,
		`{"module":"exploits"}`,
		`{"module":"exploits/routers/x;run"}`,
		`{"module":"exploits/routers/a b"}`,
		`{"module":"exploits//x"}`,
	} {
		if _, err := Plan(tool, "module_info", json.RawMessage(in), env); err == nil {
			t.Errorf("module_info accepted invalid input %s", in)
		}
	}
	for _, in := range []string{`{}`, `{"query":"-m"}`, `{"query":"bad;cmd"}`} {
		if _, err := Plan(tool, "search", json.RawMessage(in), env); err == nil {
			t.Errorf("search accepted invalid input %s", in)
		}
	}
}

func TestParseRouterSploitSearch(t *testing.T) {
	out := `{"query":"linksys rce","scanned":640,"match_count":1,"truncated":false,` +
		`"devices":{"routers":1},"matches":[{"module":"exploits/routers/linksys/x","name":"X",` +
		`"description":"d","devices":["routers"],"authors":["a"],"references":["cve-2019-1"]}]}`
	p := Parse("routersploit_search", out, "", nil)
	if p.Summary["matches"] != 1 || p.Summary["scanned"] != 640 {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 || p.Observations[0]["module"] != "exploits/routers/linksys/x" {
		t.Fatalf("unexpected observations %+v", p.Observations)
	}
	if !strings.Contains(p.Note, "no module was executed") {
		t.Fatalf("note must state nothing was executed, got %q", p.Note)
	}
}

func TestParseRouterSploitInfo(t *testing.T) {
	out := "stray log line\n" + `{"module":"exploits/routers/linksys/x","name":"X","description":"d",` +
		`"devices":["routers"],"authors":["a"],"references":["cve"],"options":["target","port"]}` + "\n"
	p := Parse("routersploit_info", out, "", nil)
	if p.Summary["module"] != "exploits/routers/linksys/x" || p.Summary["name"] != "X" {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 {
		t.Fatalf("expected one metadata observation, got %+v", p.Observations)
	}
	if !strings.Contains(p.Note, "nothing was executed") {
		t.Fatalf("unexpected note %q", p.Note)
	}
}

func TestParseRouterSploitInfoError(t *testing.T) {
	p := Parse("routersploit_info", `{"error":"module not found","module":"exploits/none"}`, "", nil)
	if p.Summary["error"] != "module not found" {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
}

// TestRouterSploitMetadataScript runs the read-only inventory helper against a
// tiny fake module tree. It is a real execution of the shipped script, not a
// fixture of its contract.
func TestRouterSploitMetadataScript(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
	}
	if err != nil {
		t.Skip("python is not available")
	}
	root := t.TempDir()
	modDir := filepath.Join(root, "exploits", "routers", "acme")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	module := `__info__ = {
    "name": "ACME Router RCE",
    "description": "Exploits the ACME web interface",
    "devices": ("routers", "acme"),
    "authors": ("researcher",),
    "references": ("CVE-2020-0001",),
}
`
	if err := os.WriteFile(filepath.Join(modDir, "acme_rce.py"), []byte(module), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(mode, arg string) string {
		t.Helper()
		cmd := exec.Command(python, filepath.Join("..", "scripts", "routersploit_metadata.py"), mode, arg)
		cmd.Env = append(os.Environ(), "ARTEX_ROUTERSPLOIT_MODULES="+root)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %s: %v", mode, arg, err)
		}
		return string(out)
	}

	search := Parse("routersploit_search", run("search", "acme rce"), "", nil)
	if search.Summary["matches"] != 1 {
		t.Fatalf("expected one match, got %+v", search.Summary)
	}
	if len(search.Observations) != 1 || search.Observations[0]["name"] != "ACME Router RCE" {
		t.Fatalf("unexpected observations %+v", search.Observations)
	}
	info := Parse("routersploit_info", run("info", "exploits/routers/acme/acme_rce"), "", nil)
	if info.Summary["name"] != "ACME Router RCE" {
		t.Fatalf("unexpected info %+v", info.Summary)
	}
	// A missing module exits 3 but still prints its JSON error document.
	cmd := exec.Command(python, filepath.Join("..", "scripts", "routersploit_metadata.py"), "info", "exploits/routers/acme/nope")
	cmd.Env = append(os.Environ(), "ARTEX_ROUTERSPLOIT_MODULES="+root)
	out, _ := cmd.Output()
	if missing := Parse("routersploit_info", string(out), "", nil); missing.Summary["error"] != "module not found" {
		t.Fatalf("missing module must be reported, got %+v", missing.Summary)
	}
}

func TestDecodeJWTNative(t *testing.T) {
	enc := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	token := enc(`{"alg":"HS256","typ":"JWT"}`) + "." + enc(`{"sub":"alice","exp":1999999999}`) + ".c2ln"
	d, err := DecodeJWT(token)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if d.Alg != "HS256" || d.ExpiresAt != 1999999999 {
		t.Fatalf("unexpected decode %+v", d)
	}
	if strings.Contains(d.Masked, "c2ln") {
		t.Fatal("signature must be masked")
	}
}

func TestRunnerJWTDecodeNoExec(t *testing.T) {
	r := &Runner{}
	res := r.Run(context.Background(), RunRequest{
		ToolID: "jwt_tool", Operation: "decode", Enabled: true,
		Input:  json.RawMessage(`{"token":"` + testToken(t) + `"}`),
		Config: map[string]string{"binary_path": "jwt_tool"},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if res.Summary["alg"] != "HS256" {
		t.Fatalf("unexpected summary %+v", res.Summary)
	}
}

func TestRunnerRefusals(t *testing.T) {
	r := &Runner{}
	disabled := r.Run(context.Background(), RunRequest{ToolID: "seclists", Operation: "list", Enabled: false})
	if disabled.Status != StatusRejected {
		t.Fatalf("disabled tool must be rejected, got %s", disabled.Status)
	}
	agentHydra := r.Run(context.Background(), RunRequest{ToolID: "hydra", Operation: "attack", Enabled: true, FromAgent: true})
	if agentHydra.Status != StatusRejected || !strings.Contains(agentHydra.Error, "authorization is required") {
		t.Fatalf("an unauthorized agent hydra run must be refused, got %s: %s", agentHydra.Status, agentHydra.Error)
	}
	priv := r.Run(context.Background(), RunRequest{
		ToolID: "masscan", Operation: "scan", Enabled: true,
		Input:  json.RawMessage(`{"target":"127.0.0.1","ports":"80"}`),
		Config: map[string]string{"binary_path": "/nonexistent/masscan"},
	})
	if priv.Status != StatusRejected && priv.Status != StatusFailed {
		t.Fatalf("masscan without privilege must not run, got %s", priv.Status)
	}
}

func TestRunnerNucleiInventory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "http", "cves"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "http", "cves", "a.yaml"), []byte("id: a\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "http", "b.yaml"), []byte("id: b\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "readme.md"), []byte("x"), 0o644)
	r := &Runner{}
	res := r.Run(context.Background(), RunRequest{
		ToolID: "nuclei_templates", Operation: "list", Enabled: true,
		Config: map[string]string{"templates_dir": dir},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if res.Summary["templates"] != 2 {
		t.Fatalf("expected 2 templates, got %+v", res.Summary)
	}
}

func TestRunnerNotInstalled(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "words.txt"), []byte("admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Runner{}
	res := r.Run(context.Background(), RunRequest{
		ToolID: "kiterunner", Operation: "brute", Enabled: true, WorkDir: dir,
		Input:  json.RawMessage(`{"target":"https://example.test","wordlist":"words.txt"}`),
		Config: map[string]string{"binary_path": ""},
	})
	if res.Status != StatusFailed || !strings.Contains(res.Error, "not found") {
		t.Fatalf("expected not-installed failure, got %s: %s", res.Status, res.Error)
	}
}

func TestConfiguredBinaryPathIsExecuted(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "words.txt"), []byte("admin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADVTOOL_EXEC_HELPER", "1")
	r := &Runner{}
	res := r.Run(context.Background(), RunRequest{
		ToolID: "jwt_tool", Operation: "crack", Enabled: true, WorkDir: dir,
		Input: json.RawMessage(`{"token":"` + testToken(t) + `","wordlist":"words.txt"}`),
		// The configured path must be the program that actually runs; it is the
		// test binary, which the TestMain helper turns into a marker-printing stub.
		Config: map[string]string{"binary_path": exe},
	})
	if res.Status != StatusCompleted {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if res.Binary != exe {
		t.Fatalf("configured binary was not resolved: %q", res.Binary)
	}
	if !strings.Contains(res.Stdout, "advtool-exec-helper") {
		t.Fatalf("configured executable did not run; stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
}

func TestCapabilityCatalog(t *testing.T) {
	for _, tool := range Tools() {
		caps := DescribeTool(tool, tool.DefaultConfig(), true)
		if len(caps) < len(tool.Operations) {
			t.Fatalf("%s: not every operation is described", tool.ID)
		}
		for _, c := range caps {
			if c.Implemented && c.Adapter == "" {
				t.Errorf("%s/%s is implemented but names no adapter", c.ToolID, c.Operation)
			}
			if !c.Implemented && c.State != CapUnsupported {
				t.Errorf("%s/%s is not implemented but reports state %s", c.ToolID, c.Operation, c.State)
			}
			if c.State == "" {
				t.Errorf("%s/%s has no state", c.ToolID, c.Operation)
			}
		}
	}
}

func TestCapabilityStates(t *testing.T) {
	jwt, _ := Find("jwt_tool")
	caps := DescribeTool(jwt, jwt.DefaultConfig(), true)
	byOp := map[string]Capability{}
	for _, c := range caps {
		byOp[c.Operation] = c
	}
	if byOp["decode"].State != CapReady {
		t.Errorf("jwt decode should be ready without a binary, got %s", byOp["decode"].State)
	}
	if byOp["crack"].State != CapRequiresConfiguration {
		t.Errorf("jwt crack without a binary should require configuration, got %s", byOp["crack"].State)
	}
	disabled := DescribeTool(jwt, jwt.DefaultConfig(), false)
	for _, c := range disabled {
		if c.State != CapDisabled {
			t.Errorf("%s should be disabled, got %s", c.Operation, c.State)
		}
	}

	hydra, _ := Find("hydra")
	for _, c := range DescribeTool(hydra, map[string]string{"binary_path": "/usr/bin/hydra"}, true) {
		if (c.Operation == "attack" || c.Operation == "custom_module") && c.State != CapRequiresAuthorization {
			t.Errorf("hydra %s must require authorization, got %s", c.Operation, c.State)
		}
		if c.Operation == "custom_module" && (!c.Implemented || c.Adapter != AdapterExec) {
			t.Errorf("hydra custom_module must be an implemented exec capability, got %+v", c)
		}
	}

	msf, _ := Find("metasploit")
	sawExploit := false
	for _, c := range DescribeTool(msf, map[string]string{"binary_path": "/usr/bin/msfconsole"}, true) {
		if c.Operation == "exploit" {
			sawExploit = true
			if !c.Implemented || c.State != CapRequiresAuthorization || !c.AgentAllowed {
				t.Errorf("metasploit exploit must be implemented, authorization-gated and agent-dispatchable, got %+v", c)
			}
		}
	}
	if !sawExploit {
		t.Error("metasploit exploit must be listed")
	}
}

func TestCapabilitySummary(t *testing.T) {
	jwt, _ := Find("jwt_tool")
	caps := DescribeTool(jwt, jwt.DefaultConfig(), true)
	s := SummarizeCapabilities(caps)
	if s.Total != len(caps) || s.Implemented+s.Unsupported != s.Total {
		t.Fatalf("summary does not add up: %+v", s)
	}
	if s.RequiresConfiguration != 1 {
		t.Fatalf("expected exactly the crack operation to require configuration, got %+v", s)
	}
}

func TestPlanHydraCustomModule(t *testing.T) {
	tool, _ := Find("hydra")
	work := t.TempDir()
	for _, name := range []string{"u.txt", "p.txt"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := PlanEnv{WorkDir: work, TempDir: t.TempDir()}
	inv, err := Plan(tool, "custom_module", json.RawMessage(`{"target":"10.0.0.5","module":"vnc","port":5900,"userlist":"u.txt","passlist":"p.txt"}`), env)
	if err != nil {
		t.Fatalf("custom_module: %v", err)
	}
	if inv.Parser != "hydra" || inv.Targets[0] != "10.0.0.5:5900" {
		t.Fatalf("unexpected invocation %+v", inv)
	}
	if got := inv.Argv[len(inv.Argv)-2]; got != "10.0.0.5" {
		t.Fatalf("unexpected host position: %v", inv.Argv)
	}
	if got := inv.Argv[len(inv.Argv)-1]; got != "vnc" {
		t.Fatalf("unexpected module position: %v", inv.Argv)
	}
	for _, in := range []string{
		`{"target":"10.0.0.5","module":"","userlist":"u.txt","passlist":"p.txt"}`,
		`{"target":"10.0.0.5","module":"-x","userlist":"u.txt","passlist":"p.txt"}`,
		`{"target":"10.0.0.5","module":"vnc;id","userlist":"u.txt","passlist":"p.txt"}`,
		`{"target":"10.0.0.5","module":"VNC","userlist":"u.txt","passlist":"p.txt"}`,
		`{"target":"10.0.0.5 -s 22","module":"vnc","userlist":"u.txt","passlist":"p.txt"}`,
	} {
		if _, err := Plan(tool, "custom_module", json.RawMessage(in), env); err == nil {
			t.Errorf("custom_module accepted invalid input %s", in)
		}
	}
}

func TestPlanMetasploitExploitScript(t *testing.T) {
	tool, _ := Find("metasploit")
	env := PlanEnv{WorkDir: t.TempDir(), TempDir: t.TempDir()}
	inv, err := Plan(tool, "exploit", json.RawMessage(`{"module":"exploit/linux/http/example","target":"10.0.0.5","payload":"cmd/unix/generic","options":{"RPORT":"443","VHOST":"app.example.com"}}`), env)
	if err != nil {
		t.Fatalf("exploit: %v", err)
	}
	if inv.Parser != "metasploit_exploit" || inv.Targets[0] != "10.0.0.5" {
		t.Fatalf("unexpected invocation %+v", inv)
	}
	want := "use exploit/linux/http/example; set RHOSTS 10.0.0.5; set PAYLOAD cmd/unix/generic; set RPORT 443; set VHOST app.example.com; exploit -j -z; sleep 5; sessions -l; exit -y"
	if len(inv.Argv) != 5 || inv.Argv[4] != want {
		t.Fatalf("unexpected script %q", inv.Argv[len(inv.Argv)-1])
	}
	for _, in := range []string{
		`{"module":"exploit/x","target":"10.0.0.5; exit"}`,
		`{"module":"exploit/x;exit","target":"10.0.0.5"}`,
		`{"module":"exploit/x","target":"10.0.0.5","payload":"cmd/unix/generic;exit"}`,
		`{"module":"exploit/x","target":"10.0.0.5","options":{"RPORT":"443; exit"}}`,
		`{"module":"exploit/x","target":"10.0.0.5","options":{"RHOSTS":"10.0.0.9"}}`,
		`{"module":"exploit/x","target":"10.0.0.5","options":{"rport":"443"}}`,
		`{"module":"exploit/x","target":"10.0.0.5","options":{"RPORT":443}}`,
	} {
		if _, err := Plan(tool, "exploit", json.RawMessage(in), env); err == nil {
			t.Errorf("exploit accepted unsafe input %s", in)
		}
	}
}

func TestPlanRouterSploitRun(t *testing.T) {
	tool, _ := Find("routersploit")
	env := PlanEnv{WorkDir: t.TempDir(), TempDir: t.TempDir()}
	inv, err := Plan(tool, "module_check", json.RawMessage(`{"module":"exploits/routers/linksys/example","target":"10.0.0.1","port":80,"options":{"ssl":"false"}}`), env)
	if err != nil {
		t.Fatalf("module_check: %v", err)
	}
	want := []string{"rsf", "--artex-check", "exploits/routers/linksys/example", "--target", "10.0.0.1", "--port", "80", "--set", "ssl false"}
	if strings.Join(inv.Argv, " ") != strings.Join(want, " ") {
		t.Fatalf("unexpected argv %v", inv.Argv)
	}
	if inv.Parser != "routersploit_check" || inv.Targets[0] != "10.0.0.1:80" {
		t.Fatalf("unexpected invocation %+v", inv)
	}
	inv, err = Plan(tool, "exploit", json.RawMessage(`{"module":"exploits/routers/linksys/example","target":"10.0.0.1"}`), env)
	if err != nil {
		t.Fatalf("exploit: %v", err)
	}
	if inv.Argv[1] != "--artex-exploit" || inv.Parser != "routersploit_exploit" {
		t.Fatalf("unexpected exploit invocation %+v", inv)
	}
	for _, in := range []string{
		`{"module":"exploits/../../etc","target":"10.0.0.1"}`,
		`{"module":"exploits/x;id","target":"10.0.0.1"}`,
		`{"module":"exploits/x","target":"10.0.0.1","port":0}`,
		`{"module":"exploits/x","target":"10.0.0.1","options":{"target":"10.0.0.9"}}`,
		`{"module":"exploits/x","target":"10.0.0.1","options":{"ssl":"a;b"}}`,
	} {
		if _, err := Plan(tool, "module_check", json.RawMessage(in), env); err == nil {
			t.Errorf("module_check accepted unsafe input %s", in)
		}
	}
}

func TestParseMetasploitExploitTranscript(t *testing.T) {
	opened := "[*] Started reverse TCP handler on 10.0.0.6:4444\n[+] 10.0.0.5:445 - Session 1 opened (10.0.0.6:4444 -> 10.0.0.5:49812) at 2026-11-26\n"
	p := Parse("metasploit_exploit", opened, "", nil)
	if p.Summary["outcome"] != "session_opened" || p.Summary["sessions_opened"] != 1 {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 || p.Observations[0]["session_id"] != "1" {
		t.Fatalf("unexpected observations %+v", p.Observations)
	}
	none := Parse("metasploit_exploit", "[*] Exploit completed, but no session was created.\n", "", nil)
	if none.Summary["outcome"] != "no_session" {
		t.Fatalf("unexpected summary %+v", none.Summary)
	}
}

func TestParseRouterSploitRunJSON(t *testing.T) {
	out := "some banner\nARTEX_JSON:{\"module\":\"m/x\",\"target\":\"10.0.0.1\",\"port\":80,\"outcome\":\"vulnerable\",\"vulnerable\":true,\"messages\":[\"Target is vulnerable\"]}\n"
	p := Parse("routersploit_check", out, "", nil)
	if p.Summary["outcome"] != "vulnerable" || p.Summary["vulnerable"] != true {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	if len(p.Observations) != 1 || p.Observations[0]["kind"] != "routersploit_check" {
		t.Fatalf("unexpected observations %+v", p.Observations)
	}
	exploit := Parse("routersploit_exploit", "ARTEX_JSON:{\"module\":\"m/x\",\"target\":\"10.0.0.1\",\"outcome\":\"executed\"}\n", "", nil)
	if exploit.Summary["outcome"] != "executed" || !strings.Contains(exploit.Note, "authorization") {
		t.Fatalf("unexpected exploit parse %+v", exploit)
	}
}

func TestParseSliverGenerateAndSessions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "imp1")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := Parse("sliver_generate", "[*] Build completed in 3s\n[*] Implant saved to "+path+"\n", "", nil)
	if p.Summary["saved"] != true || p.Summary["bytes"] != int64(3) || p.Summary["implant"] != path {
		t.Fatalf("unexpected summary %+v", p.Summary)
	}
	table := stripANSI(`ID         Name           Transport   Remote Address    Hostname       Username   Process (PID)                             Operating System   Locale   Last Message   Health
========== ============== =========== ================= ============== ========== ========================================= ================== ======== ============== =========
 a936947c   DEAF_RESPITE   mtls        127.0.0.1:53100   f3fc80596be5   root       /tmp/imp (219946)                         linux/amd64        C        11s ago        [ALIVE]
`)
	obs, detail := parseSliverSessionsTable(table)
	if detail != "" || len(obs) != 1 {
		t.Fatalf("unexpected table parse: %v %v", detail, obs)
	}
	row := obs[0]
	if row["id"] != "a936947c" || row["hostname"] != "f3fc80596be5" || row["transport"] != "mtls" {
		t.Fatalf("unexpected row %+v", row)
	}
	if no, detail := parseSliverSessionsTable("garbage\n"); no != nil || detail == "" {
		t.Fatalf("unexpected layout should be reported, got %v %v", no, detail)
	}
}

func testToken(t *testing.T) string {
	t.Helper()
	enc := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	return enc(`{"alg":"HS256","typ":"JWT"}`) + "." + enc(`{"sub":"bob"}`) + ".c2ln"
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
