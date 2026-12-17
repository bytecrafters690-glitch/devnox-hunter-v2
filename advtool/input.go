package advtool

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Invocation is a fully validated, shell-free command plan. Argv is executed
// without an interpreter, so a target or path can never become a second command.
type Invocation struct {
	Argv       []string
	Env        []string
	Dir        string
	Targets    []string // network targets the gate must approve
	Target     string   // human-readable target for the run row
	Parser     string   // selects the output adapter
	Artifact   string   // file the tool writes inside TempDir (optional)
	Delegate   string   // non-empty: handled by an existing DEVNOX HUNTER pipeline
	TimeoutSet bool
}

// PlanEnv is everything Plan may need from the runtime.
type PlanEnv struct {
	WorkDir string
	TempDir string
	Assets  map[string]string // asset key -> absolute directory
	Proxy   string
	Home    string
}

var (
	tagRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	ipv4Re     = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}(/([0-9]|[12][0-9]|3[0-2]))?$`)
	portsRe    = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$`)
	jwtRe      = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)
	msfQueryRe = regexp.MustCompile(`^[A-Za-z0-9 ._/-]{1,120}$`)
	// msfModuleRe matches a Metasploit module path such as
	// auxiliary/scanner/http/http_version. '..' is rejected separately.
	msfModuleRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+){0,6}$`)
	// rsfModuleRe matches a RouterSploit module path such as
	// exploits/routers/linksys/... ; RouterSploit paths use plain identifiers.
	rsfModuleRe = regexp.MustCompile(`^[A-Za-z0-9_]+(/[A-Za-z0-9_]+){1,6}$`)
	// hydraModuleRe matches a hydra service/module identifier (vnc, redis,
	// http-get, ...). Hydra's own option parser treats the trailing word as the
	// service name, so no dash prefix and no separators are allowed.
	hydraModuleRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	// msfPayloadRe matches a payload module path.
	msfPayloadRe = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,120}$`)
	// msfOptKeyRe / msfOptValRe bound the -x script options: the value can never
	// contain a quote, semicolon, backtick or newline that would start a second
	// msfconsole command.
	msfOptKeyRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
	msfOptValRe  = regexp.MustCompile(`^[A-Za-z0-9 .,_:/@+=#%-]{0,200}$`)
	rsfOptKeyRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	rsfOptValRe  = regexp.MustCompile(`^[A-Za-z0-9 .,_:/@+=#%-]{0,300}$`)
	sliverNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	wordlistRe   = regexp.MustCompile(`^[A-Za-z0-9 ._/-]{1,300}$`)
)

// InputError is a validation failure the API reports as 400.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func bad(format string, args ...any) error { return &InputError{Msg: fmt.Sprintf(format, args...)} }

// Plan validates the operation input and builds the invocation.
func Plan(t Tool, operation string, raw json.RawMessage, env PlanEnv) (*Invocation, error) {
	op, ok := t.FindOperation(operation)
	if !ok {
		return nil, bad("tool %s has no operation %q", t.ID, operation)
	}
	var in map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, bad("input must be a JSON object: %v", err)
		}
	}
	if in == nil {
		in = map[string]any{}
	}
	switch t.ID {
	case "browser":
		return planBrowser(in)
	case "nuclei_templates":
		return planNuclei(op.ID, in, env)
	case "osv_scanner":
		return planOSV(in)
	case "seclists":
		return planSecLists(op.ID, in, env)
	case "kiterunner":
		return planKiterunner(in, env)
	case "jwt_tool":
		return planJWT(op.ID, in, env)
	case "testssl":
		return planTestSSL(in, env)
	case "masscan":
		return planMasscan(in)
	case "hydra":
		if op.ID == "custom_module" {
			return planHydraWith(in, env, true)
		}
		return planHydra(in, env)
	case "ghidra":
		return planGhidra(in, env)
	case "metasploit":
		return planMetasploit(op.ID, in)
	case "routersploit":
		return planRouterSploit(op.ID, in, env)
	case "sliver":
		switch op.ID {
		case "config_status":
			return &Invocation{Parser: "sliver_config", Target: "local"}, nil
		case "server_start":
			return &Invocation{Parser: "sliver_server_start", Target: "local"}, nil
		case "session":
			return &Invocation{Parser: "sliver_sessions", Target: "local"}, nil
		case "implant_generate":
			return planSliverGenerate(in, env)
		}
		return &Invocation{Argv: []string{"sliver-client", "version"}, Parser: "generic", Target: "local"}, nil
	case "empire":
		switch op.ID {
		case "api_status":
			return &Invocation{Parser: "empire_api", Target: "api"}, nil
		case "health":
			return &Invocation{Parser: "empire_health", Target: "api"}, nil
		case "listeners":
			return &Invocation{Parser: "empire_listeners", Target: "api"}, nil
		case "modules":
			return &Invocation{Parser: "empire_modules", Target: "api"}, nil
		case "agent":
			return &Invocation{Parser: "empire_agents", Target: "api"}, nil
		}
		return &Invocation{Argv: []string{"empire-server", "--help"}, Parser: "generic", Target: "local"}, nil
	case "starkiller":
		if op.ID == "empire_sync" {
			return &Invocation{Parser: "starkiller_empire_sync", Target: "api"}, nil
		}
		return &Invocation{Parser: "asset_status", Target: "local"}, nil
	}
	return nil, bad("unsupported tool %q", t.ID)
}

func planBrowser(in map[string]any) (*Invocation, error) {
	allowed := map[string]bool{
		"target_url": true, "mode": true, "max_pages": true, "max_actions": true,
		"max_minutes": true, "action_delay_ms": true, "viewport_width": true,
		"viewport_height": true, "checks": true, "user_agent": true,
		"ignore_https_errors": true,
	}
	for key := range in {
		if !allowed[key] {
			return nil, bad("unknown browser input field %q", key)
		}
	}
	target, ok := in["target_url"].(string)
	if !ok {
		return nil, bad("target_url: is required")
	}
	if err := validateHTTPURL(target); err != nil {
		return nil, bad("target_url: %v", err)
	}
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return nil, bad("target_url: %v", err)
	}
	if raw, exists := in["mode"]; exists {
		value, ok := raw.(string)
		if !ok || (value != "headless" && value != "visible") {
			return nil, bad("mode must be headless or visible")
		}
	}
	for _, bound := range []struct {
		key      string
		min, max int
	}{
		{"max_pages", 1, 100}, {"max_actions", 1, 1000}, {"max_minutes", 1, 120},
		{"action_delay_ms", 0, 5000}, {"viewport_width", 320, 1920}, {"viewport_height", 240, 1080},
	} {
		if _, err := intIn(in[bound.key], bound.min, bound.max, 0); err != nil {
			return nil, bad("%s: %v", bound.key, err)
		}
	}
	checks, err := stringList(in["checks"], 0, 4)
	if err != nil {
		return nil, bad("checks: %v", err)
	}
	seen := map[string]bool{}
	for _, check := range checks {
		if !map[string]bool{"headers": true, "cookies": true, "forms": true, "reflection": true}[check] {
			return nil, bad("checks: unsupported check %q", check)
		}
		if seen[check] {
			return nil, bad("checks: duplicate check %q", check)
		}
		seen[check] = true
	}
	if _, err := optionalBoundedString(in["user_agent"], 512, "user_agent"); err != nil {
		return nil, err
	}
	if raw, exists := in["ignore_https_errors"]; exists && raw != nil {
		if _, ok := raw.(bool); !ok {
			return nil, bad("ignore_https_errors must be a boolean")
		}
	}
	return &Invocation{Delegate: "browser", Target: u.String(), Parser: "browser"}, nil
}

func optionalBoundedString(v any, max int, name string) (string, error) {
	if v == nil {
		return "", nil
	}
	value, ok := v.(string)
	if !ok {
		return "", bad("%s must be a string", name)
	}
	value = strings.TrimSpace(value)
	if len(value) > max || strings.ContainsAny(value, "\r\n\x00") {
		return "", bad("%s must be at most %d characters without control characters", name, max)
	}
	return value, nil
}

func planNuclei(operation string, in map[string]any, env PlanEnv) (*Invocation, error) {
	dir := env.Assets["templates"]
	if dir == "" {
		return nil, bad("the nuclei templates directory is not configured")
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, bad("nuclei templates directory %s is not readable", dir)
	}
	if operation == "list" {
		return &Invocation{Parser: "nuclei_inventory", Target: "local"}, nil
	}
	targets, err := stringList(in["targets"], 1, 20)
	if err != nil {
		return nil, bad("targets: %v", err)
	}
	for i, t := range targets {
		if err := validateHTTPURL(t); err != nil {
			return nil, bad("targets[%d]: %v", i, err)
		}
	}
	argv := []string{"nuclei", "-jsonl", "-silent", "-no-color", "-nc", "-duc", "-t", dir}
	if sev, ok := in["severity"]; ok && sev != nil {
		vals, err := stringList(sev, 0, 6)
		if err != nil {
			return nil, bad("severity: %v", err)
		}
		allowed := map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true}
		for _, v := range vals {
			if !allowed[v] {
				return nil, bad("severity %q is not valid", v)
			}
		}
		if len(vals) > 0 {
			argv = append(argv, "-severity", strings.Join(vals, ","))
		}
	}
	if tags, ok := in["tags"]; ok && tags != nil {
		vals, err := stringList(tags, 0, 10)
		if err != nil {
			return nil, bad("tags: %v", err)
		}
		for _, v := range vals {
			if !tagRe.MatchString(v) {
				return nil, bad("tag %q is not valid", v)
			}
		}
		if len(vals) > 0 {
			argv = append(argv, "-tags", strings.Join(vals, ","))
		}
	}
	rate, err := intIn(in["rate_limit"], 1, 500, 50)
	if err != nil {
		return nil, bad("rate_limit: %v", err)
	}
	timeout, err := intIn(in["timeout_seconds"], 1, 120, 10)
	if err != nil {
		return nil, bad("timeout_seconds: %v", err)
	}
	if env.TempDir == "" {
		return nil, bad("no temporary directory for the target list")
	}
	targetFile := filepath.Join(env.TempDir, "targets.txt")
	if err := os.WriteFile(targetFile, []byte(strings.Join(targets, "\n")+"\n"), 0600); err != nil {
		return nil, bad("write target list: %v", err)
	}
	argv = append(argv, "-l", targetFile, "-rl", strconv.Itoa(rate), "-timeout", strconv.Itoa(timeout), "-stats=false")
	if env.Proxy != "" {
		argv = append(argv, "-proxy", env.Proxy)
	}
	return &Invocation{
		Argv: argv, Targets: targets, Target: targets[0], Parser: "nuclei",
		Dir: env.WorkDir,
	}, nil
}

func planOSV(in map[string]any) (*Invocation, error) {
	var path string
	if v, ok := in["path"].(string); ok {
		path = strings.TrimSpace(v)
	}
	if path == "" {
		path = "."
	}
	if err := validateRelPath(path); err != nil {
		return nil, bad("path: %v", err)
	}
	if raw, ok := in["lockfiles"]; ok && raw != nil {
		vals, err := stringList(raw, 0, 50)
		if err != nil {
			return nil, bad("lockfiles: %v", err)
		}
		for _, lf := range vals {
			if err := validateRelPath(lf); err != nil {
				return nil, bad("lockfile %q: %v", lf, err)
			}
		}
	}
	return &Invocation{Delegate: "dependency_scan", Target: path, Parser: "osv"}, nil
}

func planSecLists(operation string, in map[string]any, env PlanEnv) (*Invocation, error) {
	if operation == "list" {
		return &Invocation{Parser: "seclists_list", Target: "local"}, nil
	}
	rel, _ := in["path"].(string)
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return nil, bad("path is required")
	}
	if !wordlistRe.MatchString(rel) || strings.Contains(rel, "..") {
		return nil, bad("path must be a clean relative wordlist path")
	}
	return &Invocation{Parser: "seclists_wordlist", Target: rel}, nil
}

func planKiterunner(in map[string]any, env PlanEnv) (*Invocation, error) {
	target, _ := in["target"].(string)
	if err := validateHTTPURL(target); err != nil {
		return nil, bad("target: %v", err)
	}
	wordlist, err := resolveListPath(in["wordlist"], env)
	if err != nil {
		return nil, bad("wordlist: %v", err)
	}
	conc, err := intIn(in["concurrency"], 1, 50, 5)
	if err != nil {
		return nil, bad("concurrency: %v", err)
	}
	timeout, err := intIn(in["timeout_seconds"], 1, 30, 5)
	if err != nil {
		return nil, bad("timeout_seconds: %v", err)
	}
	argv := []string{"kr", "brute", target, "-w", wordlist, "-o", "json", "-q", "-j", strconv.Itoa(conc), "-t", strconv.Itoa(timeout) + "s"}
	if env.Proxy != "" {
		argv = append(argv, "--proxy", env.Proxy)
	}
	return &Invocation{Argv: argv, Targets: []string{target}, Target: target, Parser: "kiterunner", Dir: env.WorkDir}, nil
}

func planJWT(operation string, in map[string]any, env PlanEnv) (*Invocation, error) {
	token, _ := in["token"].(string)
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, bad("token is required")
	}
	if len(token) > 8192 || strings.ContainsAny(token, " \t\r\n\"'`$;|&<>") || !jwtRe.MatchString(token) {
		return nil, bad("token must be a compact JWT (three base64url segments)")
	}
	if operation == "decode" {
		// Decoding is local by design: no subprocess, no network.
		return &Invocation{Target: "jwt", Parser: "jwt", Dir: env.WorkDir}, nil
	}
	wordlist, err := resolveListPath(in["wordlist"], env)
	if err != nil {
		return nil, bad("wordlist: %v", err)
	}
	return &Invocation{
		Argv: []string{"jwt_tool", token, "-C", "-d", wordlist}, Target: "jwt",
		Parser: "jwt_crack", Dir: env.WorkDir,
	}, nil
}

func planTestSSL(in map[string]any, env PlanEnv) (*Invocation, error) {
	target, _ := in["target"].(string)
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, bad("target is required")
	}
	scope := target
	if strings.Contains(target, "://") {
		if err := validateHTTPURL(target); err != nil {
			return nil, bad("target: %v", err)
		}
	} else if !hostRe.MatchString(target) {
		return nil, bad("target must be an http(s) URL or host:port")
	}
	if env.TempDir == "" {
		return nil, bad("no temporary directory for the JSON report")
	}
	jsonFile := filepath.Join(env.TempDir, "testssl.json")
	argv := []string{"testssl.sh", "--quiet", "--warnings", "batch", "--jsonfile", jsonFile, target}
	if env.Proxy != "" {
		argv = append(argv, "--proxy", env.Proxy)
	}
	return &Invocation{Argv: argv, Targets: []string{scope}, Target: target, Parser: "testssl", Artifact: jsonFile, Dir: env.WorkDir}, nil
}

func planMasscan(in map[string]any) (*Invocation, error) {
	target, _ := in["target"].(string)
	target = strings.TrimSpace(target)
	if target == "" || !ipv4Re.MatchString(target) {
		return nil, bad("target must be an IPv4 address or CIDR")
	}
	for _, part := range strings.Split(strings.SplitN(target, "/", 2)[0], ".") {
		n, _ := strconv.Atoi(part)
		if n > 255 {
			return nil, bad("target has an invalid IPv4 octet")
		}
	}
	ports, _ := in["ports"].(string)
	if ports == "" || !portsRe.MatchString(ports) {
		return nil, bad("ports must look like '80,443,8000-8100'")
	}
	for _, chunk := range strings.Split(ports, ",") {
		parts := strings.SplitN(chunk, "-", 2)
		for _, p := range parts {
			n, _ := strconv.Atoi(p)
			if n < 1 || n > 65535 {
				return nil, bad("port %s is out of range", p)
			}
		}
	}
	rate, err := intIn(in["rate"], 100, 10000, 1000)
	if err != nil {
		return nil, bad("rate: %v", err)
	}
	return &Invocation{
		Argv:    []string{"masscan", target, "-p" + ports, "--rate", strconv.Itoa(rate), "-oX", "-"},
		Targets: []string{target}, Target: target, Parser: "masscan",
	}, nil
}

func planHydra(in map[string]any, env PlanEnv) (*Invocation, error) {
	return planHydraWith(in, env, false)
}

// planHydraWith builds the same bounded hydra invocation for the fixed service
// allow-list and for a validated custom module name.
func planHydraWith(in map[string]any, env PlanEnv, custom bool) (*Invocation, error) {
	host, _ := in["target"].(string)
	host = strings.TrimSpace(host)
	if host == "" || !hostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return nil, bad("target must be a host name or IP address")
	}
	var service string
	if custom {
		service, _ = in["module"].(string)
		service = strings.TrimSpace(service)
		if !hydraModuleRe.MatchString(service) {
			return nil, bad("module must be a hydra service name such as vnc, redis or imap")
		}
	} else {
		service, _ = in["service"].(string)
		allowed := map[string]bool{"ssh": true, "ftp": true, "telnet": true, "smtp": true, "http-get": true, "https-get": true, "smb": true, "rdp": true, "mysql": true, "postgres": true, "ldap2": true}
		if !allowed[service] {
			return nil, bad("service %q is not supported", service)
		}
	}
	port, err := intIn(in["port"], 1, 65535, 0)
	if err != nil {
		return nil, bad("port: %v", err)
	}
	userlist, err := resolveListPath(in["userlist"], env)
	if err != nil {
		return nil, bad("userlist: %v", err)
	}
	passlist, err := resolveListPath(in["passlist"], env)
	if err != nil {
		return nil, bad("passlist: %v", err)
	}
	target := host
	if port > 0 {
		target = host + ":" + strconv.Itoa(port)
	} else {
		target = host
	}
	out := filepath.Join(env.TempDir, "hydra.txt")
	argv := []string{"hydra", "-L", userlist, "-P", passlist, "-t", "4", "-W", "3", "-f", "-o", out}
	if port > 0 {
		argv = append(argv, "-s", strconv.Itoa(port))
	}
	argv = append(argv, host, service)
	return &Invocation{Argv: argv, Targets: []string{target}, Target: target, Parser: "hydra", Artifact: out, Dir: env.WorkDir}, nil
}

func planGhidra(in map[string]any, env PlanEnv) (*Invocation, error) {
	rel, _ := in["path"].(string)
	if err := validateRelPath(rel); err != nil || strings.TrimSpace(rel) == "" {
		return nil, bad("path must be a file inside the task working directory")
	}
	abs, err := resolveInside(env.WorkDir, rel)
	if err != nil {
		return nil, bad("path: %v", err)
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, bad("path is not a readable regular file")
	}
	projectDir := filepath.Join(env.TempDir, "ghidra-project")
	if err := os.MkdirAll(projectDir, 0700); err != nil {
		return nil, bad("create project directory: %v", err)
	}
	scriptDir := env.Assets["ghidra_script"]
	if scriptDir == "" {
		return nil, bad("the bundled Ghidra script directory is unavailable")
	}
	argv := []string{
		"ghidra-analyze", projectDir, "artex", "-import", abs,
		"-scriptPath", scriptDir, "-postScript", "ArtexSummary.java",
		"-deleteProject",
	}
	if lang, _ := in["language"].(string); strings.TrimSpace(lang) != "" {
		if !regexp.MustCompile(`^[A-Za-z0-9:._-]{1,80}$`).MatchString(lang) {
			return nil, bad("language id is not valid")
		}
		argv = append(argv, "-processor", lang)
	}
	return &Invocation{Argv: argv, Target: rel, Parser: "ghidra", Dir: env.WorkDir}, nil
}

func planMetasploit(operation string, in map[string]any) (*Invocation, error) {
	switch operation {
	case "version":
		return &Invocation{Argv: []string{"msfconsole", "--version"}, Parser: "generic", Target: "local"}, nil
	case "module_info":
		m, _ := in["module"].(string)
		m = strings.TrimSpace(m)
		if m == "" || len(m) > 200 || !msfModuleRe.MatchString(m) || strings.HasPrefix(m, "-") || strings.Contains(m, "..") {
			return nil, bad("module path is empty or contains unsupported characters")
		}
		return &Invocation{
			Argv:   []string{"msfconsole", "-q", "-n", "-x", "info " + m + "; exit"},
			Parser: "metasploit_info", Target: "local",
		}, nil
	case "search":
		q, _ := in["query"].(string)
		q = strings.TrimSpace(q)
		if q == "" || !msfQueryRe.MatchString(q) || strings.HasPrefix(q, "-") {
			return nil, bad("query is empty or contains unsupported characters")
		}
		return &Invocation{
			Argv:   []string{"msfconsole", "-q", "-n", "-x", "search " + q + "; exit"},
			Parser: "metasploit", Target: "local",
		}, nil
	case "exploit":
		return planMetasploitExploit(in)
	}
	return nil, bad("unsupported operation")
}

// planMetasploitExploit builds one msfconsole -x script. Every interpolated
// value is validated against a whitelist first, so a target or option can never
// introduce a second msfconsole command.
func planMetasploitExploit(in map[string]any) (*Invocation, error) {
	m, _ := in["module"].(string)
	m = strings.TrimSpace(m)
	if m == "" || len(m) > 200 || !msfModuleRe.MatchString(m) || strings.HasPrefix(m, "-") || strings.Contains(m, "..") {
		return nil, bad("module path is empty or contains unsupported characters")
	}
	host, _ := in["target"].(string)
	host = strings.TrimSpace(host)
	if host == "" || !hostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return nil, bad("target must be a host name or IP address")
	}
	script := []string{"use " + m + "; set RHOSTS " + host}
	if payload, _ := in["payload"].(string); strings.TrimSpace(payload) != "" {
		payload = strings.TrimSpace(payload)
		if !msfPayloadRe.MatchString(payload) || strings.Contains(payload, "..") {
			return nil, bad("payload is not a valid module path")
		}
		script = append(script, "set PAYLOAD "+payload)
	}
	opts, err := optionMap(in["options"], msfOptKeyRe, msfOptValRe, map[string]bool{"RHOSTS": true, "RHOST": true, "PAYLOAD": true})
	if err != nil {
		return nil, bad("options: %v", err)
	}
	keys := sortedKeys(opts)
	for _, k := range keys {
		script = append(script, "set "+k+" "+opts[k])
	}
	script = append(script, "exploit -j -z", "sleep 5", "sessions -l", "exit -y")
	return &Invocation{
		Argv:    []string{"msfconsole", "-q", "-n", "-x", strings.Join(script, "; ")},
		Targets: []string{host}, Target: host, Parser: "metasploit_exploit",
	}, nil
}

// optionMap validates an optional {NAME: value} object. Keys are module option
// names; values are bounded strings that cannot break out of the script line.
func optionMap(v any, keyRe, valRe *regexp.Regexp, reserved map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("must be an object of option names to string values")
	}
	if len(obj) > 40 {
		return nil, errors.New("has more than 40 entries")
	}
	for k, raw := range obj {
		if !keyRe.MatchString(k) {
			return nil, fmt.Errorf("option name %q is not valid", k)
		}
		if reserved[strings.ToUpper(k)] {
			return nil, fmt.Errorf("option %q is set from the dedicated field", k)
		}
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("option %q must be a string", k)
		}
		if !valRe.MatchString(s) {
			return nil, fmt.Errorf("option %q contains unsupported characters", k)
		}
		out[k] = s
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// planRouterSploit dispatches the read-only inventory helper for discovery and
// a separate helper for check/exploit, because non-interactive rsf always runs
// the module: a check needs the framework's own check() entry point.
func planRouterSploit(operation string, in map[string]any, env PlanEnv) (*Invocation, error) {
	switch operation {
	case "version":
		return &Invocation{Argv: []string{"rsf", "--artex-version"}, Parser: "generic", Target: "local"}, nil
	case "search":
		q, _ := in["query"].(string)
		q = strings.TrimSpace(q)
		if q == "" || !msfQueryRe.MatchString(q) || strings.HasPrefix(q, "-") {
			return nil, bad("query is empty or contains unsupported characters")
		}
		return &Invocation{
			Argv:   []string{"rsf", "--artex-metadata", "search", q},
			Parser: "routersploit_search", Target: "local",
		}, nil
	case "module_info":
		m, _ := in["module"].(string)
		m = strings.TrimSpace(m)
		if m == "" || len(m) > 200 || !rsfModuleRe.MatchString(m) || strings.Contains(m, "..") {
			return nil, bad("module path is empty or contains unsupported characters")
		}
		return &Invocation{
			Argv:   []string{"rsf", "--artex-metadata", "info", m},
			Parser: "routersploit_info", Target: "local",
		}, nil
	case "module_check", "exploit":
		return planRouterSploitRun(operation, in, env)
	}
	return nil, bad("unsupported operation")
}

func planRouterSploitRun(operation string, in map[string]any, env PlanEnv) (*Invocation, error) {
	m, _ := in["module"].(string)
	m = strings.TrimSpace(m)
	if m == "" || len(m) > 200 || !rsfModuleRe.MatchString(m) || strings.Contains(m, "..") {
		return nil, bad("module path is empty or contains unsupported characters")
	}
	host, _ := in["target"].(string)
	host = strings.TrimSpace(host)
	if host == "" || !hostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return nil, bad("target must be a host name or IP address")
	}
	port, err := intIn(in["port"], 1, 65535, 0)
	if err != nil {
		return nil, bad("port: %v", err)
	}
	opts, err := optionMap(in["options"], rsfOptKeyRe, rsfOptValRe, map[string]bool{"TARGET": true, "RHOST": true, "RHOSTS": true})
	if err != nil {
		return nil, bad("options: %v", err)
	}
	flag := "--artex-check"
	parser := "routersploit_check"
	if operation == "exploit" {
		flag = "--artex-exploit"
		parser = "routersploit_exploit"
	}
	argv := []string{"rsf", flag, m, "--target", host}
	if port > 0 {
		argv = append(argv, "--port", strconv.Itoa(port))
	}
	for _, k := range sortedKeys(opts) {
		argv = append(argv, "--set", k+" "+opts[k])
	}
	target := host
	if port > 0 {
		target = host + ":" + strconv.Itoa(port)
	}
	return &Invocation{Argv: argv, Targets: []string{target}, Target: target, Parser: parser, Dir: env.WorkDir}, nil
}

// planSliverGenerate drives the bundled client console with an rc script against
// the managed server's operator configuration.
func planSliverGenerate(in map[string]any, env PlanEnv) (*Invocation, error) {
	if env.WorkDir == "" {
		return nil, bad("a task working directory is required for the implant output")
	}
	osName, _ := in["os"].(string)
	if !inSet(osName, "linux", "windows", "darwin") {
		return nil, bad("os must be linux, windows or darwin")
	}
	arch, _ := in["arch"].(string)
	if !inSet(arch, "amd64", "arm64", "386") {
		return nil, bad("arch must be amd64, arm64 or 386")
	}
	format, _ := in["format"].(string)
	if !inSet(format, "executable", "shared", "service", "shellcode") {
		return nil, bad("format must be executable, shared, service or shellcode")
	}
	server, _ := in["server"].(string)
	server = strings.TrimSpace(server)
	if err := validateHostPort(server); err != nil {
		return nil, bad("server: %v", err)
	}
	name, _ := in["name"].(string)
	name = strings.TrimSpace(name)
	if !sliverNameRe.MatchString(name) {
		return nil, bad("name must be a plain file name (letters, digits, '.', '_', '-')")
	}
	mtls := false
	if v, ok := in["mtls"].(bool); ok {
		mtls = v
	}
	cfgPath := sliverOperatorConfig()
	if fi, err := os.Stat(cfgPath); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("no managed Sliver server configuration is available; run sliver/server_start first")
	}
	rc := "generate --" + map[bool]string{true: "mtls", false: "http"}[mtls] + " " + server +
		" --os " + osName + " --arch " + arch + " --format " + format +
		" --save " + filepath.Join(env.WorkDir, name) + "\nexit\n"
	rcPath := filepath.Join(env.TempDir, "sliver-generate.rc")
	if err := os.WriteFile(rcPath, []byte(rc), 0600); err != nil {
		return nil, errors.New("write the Sliver rc script: " + err.Error())
	}
	return &Invocation{
		Argv:    []string{"sliver-client", "--config", cfgPath, "console", "--rc", rcPath},
		Targets: []string{server}, Target: name, Parser: "sliver_generate", Dir: env.WorkDir,
	}, nil
}

func inSet(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func validateHostPort(s string) error {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || host == "" || portStr == "" {
		return errors.New("must be host:port")
	}
	if !hostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return errors.New("host is not valid")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	return nil
}

// stringList reads a JSON array of strings with bounds.
func stringList(v any, min, max int) ([]string, error) {
	if v == nil {
		if min > 0 {
			return nil, errors.New("is required")
		}
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("must be an array of strings")
	}
	if len(arr) < min {
		return nil, fmt.Errorf("needs at least %d item(s)", min)
	}
	if len(arr) > max {
		return nil, fmt.Errorf("has more than %d items", max)
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok {
			return nil, errors.New("must contain only strings")
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, errors.New("must not contain empty values")
		}
		out = append(out, s)
	}
	return out, nil
}

// intIn reads an optional integer with bounds and a default.
func intIn(v any, min, max, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	var n int
	switch x := v.(type) {
	case float64:
		if x != float64(int(x)) {
			return 0, errors.New("must be an integer")
		}
		n = int(x)
	case int:
		n = x
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			return 0, errors.New("must be an integer")
		}
		n = int(i)
	default:
		return 0, errors.New("must be an integer")
	}
	if n < min || n > max {
		return 0, fmt.Errorf("must be between %d and %d", min, max)
	}
	return n, nil
}

func validateHTTPURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("is required")
	}
	if strings.HasPrefix(raw, "-") || strings.ContainsAny(raw, " \t\r\n\x00") {
		return errors.New("contains invalid characters")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an absolute http(s) URL")
	}
	if u.User != nil {
		return errors.New("must not embed credentials")
	}
	return nil
}

// validateRelPath rejects absolute paths, drive letters, traversal and NULs.
func validateRelPath(p string) error {
	if p == "" {
		return errors.New("is required")
	}
	if len(p) > 1024 {
		return errors.New("is too long")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("contains a NUL byte")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || (len(p) >= 2 && p[1] == ':') {
		return errors.New("must be relative")
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return errors.New("must not contain '..'")
		}
	}
	return nil
}

// resolveInside joins rel under root and refuses symlinks that escape it.
func resolveInside(root, rel string) (string, error) {
	if root == "" {
		return "", errors.New("no working directory")
	}
	if err := validateRelPath(rel); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", errors.New("working directory is not accessible")
	}
	abs := filepath.Join(realRoot, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", errors.New("path not found under the working directory")
	}
	r, err := filepath.Rel(realRoot, real)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", errors.New("path resolves outside the working directory")
	}
	return real, nil
}

// resolveListPath resolves a wordlist path. "seclists:<path>" reads from the
// installed SecLists directory; anything else is confined to the working
// directory.
func resolveListPath(v any, env PlanEnv) (string, error) {
	s, _ := v.(string)
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("is required")
	}
	if strings.HasPrefix(s, "seclists:") {
		root := env.Assets["seclists"]
		if root == "" {
			return "", errors.New("SecLists is not installed")
		}
		rel := strings.TrimPrefix(s, "seclists:")
		if err := validateRelPath(rel); err != nil {
			return "", err
		}
		abs, err := resolveInside(root, rel)
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	abs, err := resolveInside(env.WorkDir, s)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("is not a readable regular file")
	}
	return abs, nil
}

// --- native JWT decoding (the decode adapter's structured part) ---

// DecodedJWT is the token structure DEVNOX HUNTER decodes itself: no external process
// is needed and no network request is made.
type DecodedJWT struct {
	Header        map[string]any `json:"header"`
	Payload       map[string]any `json:"payload"`
	Signature     string         `json:"signature"`
	Alg           string         `json:"alg"`
	Typ           string         `json:"typ,omitempty"`
	ExpiresAt     int64          `json:"exp,omitempty"`
	IssuedAt      int64          `json:"iat,omitempty"`
	AlgorithmNone bool           `json:"alg_none"`
	Masked        string         `json:"token_masked"`
}

// DecodeJWT validates the compact form and decodes header/payload.
func DecodeJWT(token string) (*DecodedJWT, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !jwtRe.MatchString(token) {
		return nil, errors.New("not a compact JWT")
	}
	h, err := decodeSegment(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	p, err := decodeSegment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	d := &DecodedJWT{Header: h, Payload: p, Signature: maskSignature(parts[2])}
	if v, ok := h["alg"].(string); ok {
		d.Alg = v
		d.AlgorithmNone = strings.EqualFold(v, "none")
	}
	if v, ok := h["typ"].(string); ok {
		d.Typ = v
	}
	d.ExpiresAt = numericDate(p["exp"])
	d.IssuedAt = numericDate(p["iat"])
	d.Masked = maskToken(token)
	return d, nil
}

func decodeSegment(seg string) (map[string]any, error) {
	b, err := base64URLDecode(seg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("segment is not a JSON object")
	}
	return m, nil
}

func numericDate(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	}
	return 0
}

func maskToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "[redacted]"
	}
	return truncate(parts[0], 12) + "." + truncate(parts[1], 8) + ".[redacted]"
}

func maskSignature(sig string) string {
	if sig == "" {
		return ""
	}
	return "[redacted]"
}

// validateIPv4 is used by tests and the masscan wrapper.
func validateIPv4(s string) bool {
	ip := net.ParseIP(strings.SplitN(s, "/", 2)[0])
	return ip != nil && ip.To4() != nil
}
