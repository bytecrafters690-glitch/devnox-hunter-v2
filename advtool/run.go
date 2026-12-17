package advtool

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Status values of a run. They match the lifecycle used by the dashboard:
// queued/running are assigned by the store; these are the terminal states.
const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
	StatusRejected  = "rejected"
)

const (
	maxStdoutBytes   = 256 << 10
	maxStderrBytes   = 64 << 10
	maxArtifactBytes = 8 << 20
)

//go:embed ArtexSummary.java
var ghidraSummaryScript []byte

// RunRequest is one validated execution request.
type RunRequest struct {
	ToolID     string
	Operation  string
	Input      json.RawMessage
	WorkDir    string // task run directory; also the confinement root for local paths
	Config     map[string]string
	Enabled    bool
	FromAgent  bool // agent-dispatched: operations with AgentAllowed=false are refused
	Authorized bool // explicit authorization: the dashboard switch, or the autonomy policy for agent/campaign runs
	// Timeout overrides the operation's registry timeout when positive. It can
	// only shorten or extend within the caller's policy; zero uses the registry.
	Timeout time.Duration
}

// Result is the terminal outcome of a run.
type Result struct {
	ToolID       string           `json:"tool_id"`
	Operation    string           `json:"operation"`
	Status       string           `json:"status"`
	Target       string           `json:"target,omitempty"`
	Parser       string           `json:"parser,omitempty"`
	Binary       string           `json:"binary,omitempty"`
	Command      []string         `json:"command,omitempty"`
	ExitCode     int              `json:"exit_code,omitempty"`
	DurationMS   int64            `json:"duration_ms"`
	Stdout       string           `json:"stdout,omitempty"`
	Stderr       string           `json:"stderr,omitempty"`
	Summary      map[string]any   `json:"summary,omitempty"`
	Observations []map[string]any `json:"observations,omitempty"`
	Note         string           `json:"note,omitempty"`
	Error        string           `json:"error,omitempty"`
}

// DelegateFunc runs an operation through an existing DEVNOX HUNTER pipeline instead of
// a new process. OSV scanning delegates to the dependency-scan tool so there is
// exactly one implementation of lockfile resolution and CVSS scoring.
type DelegateFunc func(ctx context.Context, name, target string, input json.RawMessage) (map[string]any, error)

// Runner executes advanced tools under the platform's process rules: no shell,
// bounded output, hard timeout, cancellation, redaction and privilege checks.
type Runner struct {
	// Proxy returns the egress proxy address the tools should use ("" = direct).
	Proxy func() string
	// HomeDir is used for operator-managed client config lookups.
	HomeDir string
	// Delegate handles operations backed by an existing pipeline.
	Delegate DelegateFunc
}

func (r *Runner) proxy() string {
	if r.Proxy == nil {
		return ""
	}
	return r.Proxy()
}

func (r *Runner) home() string {
	if r.HomeDir != "" {
		return r.HomeDir
	}
	h, _ := os.UserHomeDir()
	return h
}

// Run validates and executes one operation. It always returns a Result whose
// Status is a terminal state; runtime problems are reported in Error, never
// panicked.
func (r *Runner) Run(ctx context.Context, req RunRequest) Result {
	start := time.Now()
	res := Result{ToolID: req.ToolID, Operation: req.Operation, Status: StatusFailed}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	t, ok := Find(req.ToolID)
	if !ok {
		res.Status, res.Error = StatusRejected, UnknownToolMessage(req.ToolID)
		return res
	}
	op, ok := t.FindOperation(req.Operation)
	if !ok {
		ops := make([]string, 0, len(t.Operations))
		for _, o := range t.Operations {
			ops = append(ops, o.ID)
		}
		res.Status, res.Error = StatusRejected, fmt.Sprintf("tool %s has no operation %q; valid operations: %s", t.ID, req.Operation, strings.Join(ops, ", "))
		return res
	}
	if !req.Enabled {
		res.Status, res.Error = StatusRejected, "the tool is disabled in the advanced-tool settings"
		return res
	}
	if req.FromAgent && !op.AgentAllowed {
		res.Status, res.Error = StatusRejected, "this operation is not dispatchable by an agent"
		return res
	}
	if op.RequiresAuthorization && !req.Authorized {
		res.Status, res.Error = StatusRejected, "explicit operator authorization is required for this operation"
		return res
	}
	if op.RequiresPrivilege && !hasRawSockets() {
		res.Status = StatusRejected
		res.Error = "privilege_required: this operation needs CAP_NET_RAW (or root), which DEVNOX HUNTER does not grant to tool processes"
		return res
	}
	cfg := req.Config
	if cfg == nil {
		cfg = t.DefaultConfig()
	}
	resolved := Resolve(t, cfg)
	res.Binary = resolved.BinaryPath
	if opUsesAssets(t, op) {
		if err := requiredAssetsReady(t, resolved); err != nil {
			res.Error = err.Error()
			return res
		}
	}

	timeout := op.Timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tempDir, err := makeTempDir(req.WorkDir)
	if err != nil {
		res.Error = "prepare working directory: " + err.Error()
		return res
	}
	defer os.RemoveAll(tempDir)

	assets, err := PlanAssets(t, cfg, tempDir)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	inv, err := Plan(t, op.ID, req.Input, PlanEnv{
		WorkDir: req.WorkDir, TempDir: tempDir, Assets: assets,
		Proxy: r.proxy(), Home: r.home(),
	})
	if err != nil {
		var ie *InputError
		if errors.As(err, &ie) {
			res.Error = "invalid input: " + ie.Msg
		} else {
			res.Error = err.Error()
		}
		return res
	}
	res.Target = inv.Target
	res.Parser = inv.Parser
	res.Command = maskedArgv(inv.Argv)

	if inv.Delegate != "" {
		return r.runDelegate(runCtx, req, inv, res)
	}
	if len(inv.Argv) == 0 {
		return r.introspect(runCtx, req, t, inv, resolved, cfg, res)
	}
	// The binary is only required when something is actually executed: several
	// operations (jwt decode, asset inventories) are handled in-process.
	if t.Binary != "" && resolved.BinaryPath == "" {
		res.Error = "the executable " + t.Binary + " was not found (checked PATH, the configured path and the image defaults)"
		return res
	}
	// The planner emits the tool's bare name as argv[0]. Pin it to the real
	// executable Resolve found so binary_path / ARTEX_*_BIN actually decide what
	// runs, instead of only feeding the health check.
	if t.Binary != "" && resolved.BinaryPath != "" && len(inv.Argv) > 0 {
		inv.Argv[0] = resolved.BinaryPath
		res.Command = maskedArgv(inv.Argv)
	}
	return r.exec(runCtx, t, op, inv, res)
}

// PlanAssets resolves the asset directories for Plan and materializes any
// bundled script a tool needs (currently the Ghidra summary script) below
// tempDir, so the same planning path works from the API precheck and at run time.
func PlanAssets(t Tool, cfg map[string]string, tempDir string) (map[string]string, error) {
	resolved := Resolve(t, cfg)
	assets := map[string]string{}
	for k, v := range resolved.Assets {
		assets[k] = v
	}
	if t.ID == "ghidra" {
		if tempDir == "" {
			return nil, errors.New("no temporary directory for the Ghidra script")
		}
		scriptDir := filepath.Join(tempDir, "ghidra-scripts")
		if err := os.MkdirAll(scriptDir, 0o700); err != nil {
			return nil, errors.New("prepare Ghidra script directory: " + err.Error())
		}
		if err := os.WriteFile(filepath.Join(scriptDir, "ArtexSummary.java"), ghidraSummaryScript, 0o600); err != nil {
			return nil, errors.New("write Ghidra script: " + err.Error())
		}
		assets["ghidra_script"] = scriptDir
	}
	return assets, nil
}

func requiredAssetsReady(t Tool, r Resolved) error {
	for _, a := range t.AssetDirs {
		if !a.Required {
			continue
		}
		p := r.Assets[a.Key]
		fi, err := os.Stat(p)
		if p == "" || err != nil || !fi.IsDir() {
			hint := a.ConfigKey
			if hint == "" {
				hint = a.Env
			}
			return fmt.Errorf("asset directory %q is unavailable (configure %s)", p, hint)
		}
	}
	return nil
}

func makeTempDir(workDir string) (string, error) {
	if workDir != "" {
		if fi, err := os.Stat(workDir); err == nil && fi.IsDir() {
			return os.MkdirTemp(workDir, ".artex-adv-")
		}
	}
	return os.MkdirTemp("", "artex-adv-")
}

func hasRawSockets() bool {
	if HasCapNetRaw() {
		return true
	}
	if euid := os.Geteuid(); euid == 0 {
		return true
	}
	return false
}

func (r *Runner) runDelegate(ctx context.Context, req RunRequest, inv *Invocation, res Result) Result {
	if r.Delegate == nil {
		res.Status = StatusRejected
		res.Error = "the delegated pipeline is not wired in this process"
		return res
	}
	env := req.Input
	if len(env) == 0 {
		env = json.RawMessage(`{}`)
	}
	summary, err := r.Delegate(ctx, inv.Delegate, inv.Target, env)
	if errors.Is(ctx.Err(), context.Canceled) {
		res.Status, res.Error = StatusCancelled, "cancelled"
		return res
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.Status, res.Error = StatusFailed, "the delegated pipeline exceeded its time limit"
		return res
	}
	if err != nil {
		res.Status, res.Error = StatusFailed, truncate(err.Error(), 2000)
		return res
	}
	res.Status = StatusCompleted
	res.Summary = summary
	if inv.Delegate == "browser" {
		res.Observations = browserDelegateObservations(summary)
		if status, _ := summary["status"].(string); status != "" && status != StatusCompleted {
			res.Status = status
			res.Error, _ = summary["error"].(string)
		}
		res.Note = "browser observations are candidates with session-bound artifacts; they are not verified findings"
	} else {
		res.Note = "executed through the existing dependency-scan pipeline; findings follow its scoring rules"
	}
	return res
}

func browserDelegateObservations(summary map[string]any) []map[string]any {
	raw, ok := summary["observations"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if observation, ok := item.(map[string]any); ok {
			out = append(out, observation)
		}
	}
	return out
}

func (r *Runner) exec(ctx context.Context, t Tool, op Operation, inv *Invocation, res Result) Result {
	cmd := exec.CommandContext(ctx, inv.Argv[0], inv.Argv[1:]...)
	configureProcess(cmd)
	cmd.Dir = inv.Dir
	cmd.Env = append(os.Environ(), inv.Env...)
	cmd.WaitDelay = 5 * time.Second
	out, errOut := newBoundedBuffer(maxStdoutBytes), newBoundedBuffer(maxStderrBytes)
	cmd.Stdout, cmd.Stderr = out, errOut

	start := time.Now()
	err := cmd.Run()
	res.DurationMS = time.Since(start).Milliseconds()
	res.Stdout = redactOutput(out.String())
	res.Stderr = redactOutput(errOut.String())
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}

	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Status = StatusFailed
		res.Error = fmt.Sprintf("execution exceeded its %s time limit and was stopped", op.Timeout)
		return res
	case errors.Is(ctx.Err(), context.Canceled):
		res.Status = StatusCancelled
		res.Error = "cancelled by the operator"
		return res
	}

	artifact, artifactTruncated := readArtifact(inv.Artifact)
	parsed := Parse(inv.Parser, out.String(), errOut.String(), artifact)
	res.Summary = parsed.Summary
	res.Observations = parsed.Observations
	res.Note = parsed.Note
	if artifactTruncated {
		res.Note = joinNote(res.Note, "the artifact exceeded the stored size limit")
	}

	tolerant := map[string]bool{
		"hydra": true, "testssl": true, "jwt": true, "jwt_crack": true,
		"routersploit_check": true, "routersploit_exploit": true,
	}
	if err != nil && !tolerant[inv.Parser] {
		res.Status = StatusFailed
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		res.Error = truncate(msg, 2000)
		return res
	}
	res.Status = StatusCompleted
	if err != nil {
		res.Note = joinNote(res.Note, fmt.Sprintf("the tool exited with code %d; the parsed output is retained", res.ExitCode))
	}
	if len(res.Observations) == 0 && len(res.Summary) == 0 {
		res.Note = joinNote(res.Note, "the tool produced no recognizable result")
	}
	return res
}

func readArtifact(path string) ([]byte, bool) {
	if path == "" {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	buf := make([]byte, maxArtifactBytes+1)
	n, _ := f.Read(buf)
	if n > maxArtifactBytes {
		return buf[:maxArtifactBytes], true
	}
	return buf[:n], false
}

// --- operations that only inspect local state (no subprocess) ---

func (r *Runner) introspect(ctx context.Context, req RunRequest, t Tool, inv *Invocation, resolved Resolved, cfg map[string]string, res Result) Result {
	switch inv.Parser {
	case "nuclei_inventory":
		return runNucleiInventory(resolved.Assets["templates"], res)
	case "seclists_list":
		return runSecListsList(resolved.Assets["root"], res)
	case "seclists_wordlist":
		return runSecListsWordlist(resolved.Assets["root"], inv.Target, res)
	case "sliver_config":
		return r.runSliverConfig(cfg, res)
	case "sliver_server_start":
		return r.runSliverServerStart(ctx, req.Input, cfg, res)
	case "sliver_sessions":
		return r.runSliverSessions(ctx, req.Input, cfg, res)
	case "empire_api":
		return r.runEmpireAPI(ctx, cfg, res)
	case "empire_health":
		return r.runEmpireHealth(ctx, cfg, res)
	case "empire_listeners":
		return r.runEmpireListeners(ctx, cfg, res)
	case "empire_modules":
		return r.runEmpireModules(ctx, cfg, res)
	case "empire_agents":
		return r.runEmpireAgents(ctx, cfg, res)
	case "starkiller_empire_sync":
		return r.runStarkillerEmpireSync(ctx, cfg, res)
	case "asset_status":
		return runStarkillerStatus(resolved.Assets["dist"], res)
	case "jwt":
		return runJWTDecode(req.Input, res)
	}
	res.Status = StatusRejected
	res.Error = "this operation has no local implementation"
	return res
}

func runNucleiInventory(dir string, res Result) Result {
	counts := map[string]int{}
	total, dirs := 0, 0
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != dir {
				dirs++
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		total++
		rel, relErr := filepath.Rel(dir, path)
		if relErr == nil {
			top := strings.SplitN(filepath.ToSlash(rel), "/", 2)[0]
			counts[top]++
			if len(counts) > 4096 {
				return fs.SkipAll
			}
		}
		return nil
	})
	if walkErr != nil {
		res.Error = "read templates directory: " + walkErr.Error()
		return res
	}
	top := topCounts(counts, 40)
	res.Status = StatusCompleted
	res.Summary = map[string]any{"templates": total, "directories": dirs, "by_top_directory": top}
	res.Note = "inventory only; no scan was run"
	return res
}

func topCounts(counts map[string]int, limit int) map[string]int {
	keys := make([]string, 0, len(counts))
	var other int
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return counts[keys[i]] > counts[keys[j]] })
	out := map[string]int{}
	for i, k := range keys {
		if i >= limit {
			other += counts[k]
			continue
		}
		out[k] = counts[k]
	}
	if other > 0 {
		out["other"] = other
	}
	return out
}

func runSecListsList(root string, res Result) Result {
	entries, err := os.ReadDir(root)
	if err != nil {
		res.Error = "read SecLists directory: " + err.Error()
		return res
	}
	type cat struct {
		Name  string `json:"name"`
		Files int    `json:"files"`
	}
	var cats []cat
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		n, _ := countFiles(filepath.Join(root, e.Name()), 50000)
		cats = append(cats, cat{Name: e.Name(), Files: n})
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].Name < cats[j].Name })
	if len(cats) > 40 {
		cats = cats[:40]
	}
	res.Status = StatusCompleted
	res.Summary = map[string]any{"root": root, "categories": cats}
	return res
}

func countFiles(root string, limit int) (int, error) {
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			n++
			if n >= limit {
				return fs.SkipAll
			}
		}
		return nil
	})
	return n, err
}

func runSecListsWordlist(root, rel string, res Result) Result {
	abs, err := resolveInside(root, rel)
	if err != nil {
		res.Error = "wordlist: " + err.Error()
		return res
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.Mode().IsRegular() {
		res.Error = "wordlist is not a readable regular file"
		return res
	}
	lines := 0
	f, err := os.Open(abs)
	if err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) != "" {
				lines++
			}
		}
		f.Close()
	}
	res.Status = StatusCompleted
	res.Summary = map[string]any{"path": rel, "bytes": fi.Size(), "entries": lines}
	res.Note = "resolved path only; the list content is not stored"
	return res
}

func (r *Runner) runSliverConfig(cfg map[string]string, res Result) Result {
	dir := strings.TrimSpace(cfg["config_dir"])
	source := "config"
	if dir == "" {
		dir = filepath.Join(r.home(), ".sliver-client")
		source = "default"
	}
	res.Status = StatusCompleted
	res.Summary = map[string]any{"config_dir": dir, "source": source}
	entries, err := os.ReadDir(dir)
	if err != nil {
		res.Summary["present"] = false
		res.Summary["error"] = "directory is not readable"
		res.Note = "no client configuration found; connect an operator-managed Sliver server before using the client"
		return res
	}
	var profiles []map[string]any
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		profiles = append(profiles, map[string]any{"name": e.Name(), "bytes": info.Size()})
		if len(profiles) >= 50 {
			break
		}
	}
	res.Summary["present"] = true
	res.Summary["profiles"] = profiles
	res.Note = "profile contents are never read; only names and sizes are reported"
	return res
}

func (r *Runner) runEmpireAPI(ctx context.Context, cfg map[string]string, res Result) Result {
	raw := strings.TrimSpace(cfg["api_url"])
	if raw == "" {
		res.Status = StatusCompleted
		res.Summary = map[string]any{"configured": false}
		res.Note = "no Empire API URL is configured; DEVNOX HUNTER never starts the Empire server"
		return res
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		res.Status = StatusRejected
		res.Error = "the configured Empire API URL must be an absolute http(s) URL without embedded credentials"
		return res
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		res.Status = StatusCompleted
		res.Summary = map[string]any{"configured": true, "reachable": false, "url": u.Redacted()}
		res.Note = "the API did not answer: " + truncate(err.Error(), 300)
		return res
	}
	defer resp.Body.Close()
	res.Status = StatusCompleted
	res.Summary = map[string]any{"configured": true, "reachable": true, "url": u.Redacted(), "http_status": resp.StatusCode}
	res.Note = "reachability check only; no credential is sent and no session or listener is created"
	return res
}

func runStarkillerStatus(dir string, res Result) Result {
	res.Status = StatusCompleted
	res.Summary = map[string]any{"dist_dir": dir}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		res.Summary["present"] = false
		res.Note = "the Starkiller build is missing; rebuild the image or point dist_dir at a built application"
		return res
	}
	files, _ := countFiles(dir, 50000)
	res.Summary["present"] = true
	res.Summary["files"] = files
	if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &pkg) == nil {
			res.Summary["name"] = pkg.Name
			res.Summary["version"] = pkg.Version
		}
	}
	res.Note = "static GUI build only; the Empire API it connects to is operator-managed"
	return res
}

func runJWTDecode(input json.RawMessage, res Result) Result {
	var in struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		res.Error = "invalid input"
		return res
	}
	d, err := DecodeJWT(strings.TrimSpace(in.Token))
	if err != nil {
		res.Error = "token: " + err.Error()
		return res
	}
	res.Status = StatusCompleted
	res.Summary = map[string]any{
		"alg": d.Alg, "typ": d.Typ, "alg_none": d.AlgorithmNone,
		"expires_at": d.ExpiresAt, "issued_at": d.IssuedAt,
		"header": d.Header, "payload": d.Payload,
		"signature": d.Signature, "token_masked": d.Masked,
	}
	res.Note = "decoded locally; the signature is not verified and the raw token is not stored"
	return res
}
