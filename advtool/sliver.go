package advtool

// Managed Sliver server support. The server is started as a daemon that is
// deliberately independent of the request context (a canceled run must not kill
// a server the operator asked to keep), so this file handles process start/stop
// explicitly instead of going through Runner.exec.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sliverStateDir       = "/tmp/devnox-sliver"
	sliverOperatorName   = "artex"
	sliverOperatorFile   = "artex-operator.cfg"
	sliverServerState    = "server-state.json"
	sliverDefaultPort    = 31337
	sliverStartupTimeout = 90 * time.Second
)

var sliverStartMu sync.Mutex

// sliverOperatorConfig is the client configuration the managed server writes
// once its certificate authority exists. It is readable only by the server user.
func sliverOperatorConfig() string {
	return filepath.Join(sliverStateDir, sliverOperatorFile)
}

// resolveSliverServer resolves the server binary independently of the client
// binary the tool resolves by default.
func resolveSliverServer(cfg map[string]string) string {
	if p := strings.TrimSpace(cfg["server_binary_path"]); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("ARTEX_SLIVER_SERVER_BIN")); p != "" {
		return p
	}
	if p, err := exec.LookPath("sliver-server"); err == nil {
		return p
	}
	if fi, err := os.Stat("/usr/local/bin/sliver-server"); err == nil && !fi.IsDir() {
		return "/usr/local/bin/sliver-server"
	}
	return ""
}

type sliverServerStateDoc struct {
	Bind      string    `json:"bind"`
	Port      int       `json:"port"`
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
}

func readSliverServerState() (sliverServerStateDoc, bool) {
	var doc sliverServerStateDoc
	b, err := os.ReadFile(filepath.Join(sliverStateDir, sliverServerState))
	if err != nil || json.Unmarshal(b, &doc) != nil {
		return doc, false
	}
	return doc, true
}

func writeSliverServerState(doc sliverServerStateDoc) {
	b, err := json.Marshal(doc)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(sliverStateDir, sliverServerState), b, 0600)
}

func clearSliverServerState() {
	_ = os.Remove(filepath.Join(sliverStateDir, sliverServerState))
}

func tcpReachable(address string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// runSliverServerStart starts (or adopts) the managed daemon and makes sure an
// operator client configuration exists for the follow-up session and implant
// operations.
func (r *Runner) runSliverServerStart(ctx context.Context, raw json.RawMessage, cfg map[string]string, res Result) Result {
	sliverStartMu.Lock()
	defer sliverStartMu.Unlock()

	var in map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			res.Status, res.Error = StatusRejected, "input must be a JSON object"
			return res
		}
	}
	if in == nil {
		in = map[string]any{}
	}
	bind := "127.0.0.1"
	if v, ok := in["bind"].(string); ok && strings.TrimSpace(v) != "" {
		bind = strings.TrimSpace(v)
	}
	if bind != "127.0.0.1" && bind != "0.0.0.0" {
		res.Status, res.Error = StatusRejected, "bind must be 127.0.0.1 or 0.0.0.0"
		return res
	}
	port, err := intIn(in["port"], 1, 65535, sliverDefaultPort)
	if err != nil {
		res.Status, res.Error = StatusRejected, "port: "+err.Error()
		return res
	}
	keep := true
	if v, ok := in["keep_running"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			res.Status, res.Error = StatusRejected, "keep_running must be a boolean"
			return res
		}
		keep = b
	}
	serverBin := resolveSliverServer(cfg)
	if serverBin == "" {
		res.Status, res.Error = StatusRejected, "the sliver-server executable was not found (checked PATH, server_binary_path and the image defaults)"
		return res
	}
	if err := os.MkdirAll(sliverStateDir, 0700); err != nil {
		res.Status, res.Error = StatusFailed, "prepare the Sliver state directory: "+err.Error()
		return res
	}
	address := net.JoinHostPort(bind, strconv.Itoa(port))

	if tcpReachable(address, time.Second) {
		cfgErr := ensureSliverOperatorConfig(ctx, serverBin, bind, port)
		res.Status = StatusCompleted
		res.Summary = map[string]any{
			"running": true, "adopted": true, "bind": bind, "port": port,
			"operator_config": sliverOperatorConfig(), "operator_config_ready": cfgErr == nil,
		}
		if cfgErr != nil {
			res.Summary["operator_config_error"] = truncate(cfgErr.Error(), 300)
		}
		res.Note = "a server is already listening on that address; no new process was started. Implant and session operations reuse the managed operator configuration."
		return res
	}

	logPath := filepath.Join(sliverStateDir, "daemon.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		res.Status, res.Error = StatusFailed, "open the server log: "+err.Error()
		return res
	}
	defer logFile.Close()

	cmd := exec.Command(serverBin, "daemon", "-l", bind, "-p", strconv.Itoa(port))
	configureProcess(cmd)
	cmd.Dir = sliverStateDir
	cmd.Env = append(os.Environ(), "SLIVER_ROOT_DIR="+sliverStateDir)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		res.Status, res.Error = StatusFailed, "start sliver-server: "+err.Error()
		return res
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	deadline := time.Now().Add(sliverStartupTimeout)
	up := false
	for time.Now().Before(deadline) {
		select {
		case werr := <-exited:
			res.Status, res.Error = StatusFailed, "sliver-server exited during startup: "+werrText(werr)
			res.Stderr = truncate(tailFile(logPath, 2000), 2000)
			return res
		default:
		}
		if tcpReachable(address, 500*time.Millisecond) {
			up = true
			break
		}
		select {
		case <-ctx.Done():
			stopSliverDaemon(cmd, exited)
			res.Status, res.Error = StatusFailed, "the server did not become ready before the run was cancelled"
			return res
		case <-time.After(500 * time.Millisecond):
		}
	}
	if !up {
		stopSliverDaemon(cmd, exited)
		res.Status, res.Error = StatusFailed, fmt.Sprintf("sliver-server did not accept connections on %s within %s", address, sliverStartupTimeout)
		res.Stderr = truncate(tailFile(logPath, 2000), 2000)
		return res
	}

	cfgErr := ensureSliverOperatorConfig(ctx, serverBin, bind, port)
	summ := map[string]any{
		"running": true, "started": true, "bind": bind, "port": port, "pid": cmd.Process.Pid,
		"operator_config": sliverOperatorConfig(), "operator_config_ready": cfgErr == nil,
	}
	if cfgErr != nil {
		summ["operator_config_error"] = truncate(cfgErr.Error(), 300)
	}
	if !keep {
		stopSliverDaemon(cmd, exited)
		clearSliverServerState()
		summ["running"] = false
		summ["stopped"] = true
		res.Status = StatusCompleted
		res.Summary = summ
		res.Note = "the server started cleanly and was stopped because keep_running was false"
		return res
	}
	writeSliverServerState(sliverServerStateDoc{Bind: bind, Port: port, PID: cmd.Process.Pid, StartedAt: time.Now().UTC()})
	res.Status = StatusCompleted
	res.Summary = summ
	res.Note = fmt.Sprintf("the daemon keeps running in the background and logs to %s; the operator configuration stays on disk with 0600 permissions for the session and implant operations", logPath)
	return res
}

func werrText(err error) string {
	if err == nil {
		return "process exited"
	}
	return truncate(err.Error(), 300)
}

// stopSliverDaemon terminates only the process this call started. The server is
// its own process-group leader, so the whole group is signalled; the caller's
// Wait goroutine is the only reaper.
func stopSliverDaemon(cmd *exec.Cmd, exited <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
		}
	}
}

// ensureSliverOperatorConfig runs the server's operator command when the client
// configuration does not exist yet. Generating it a second time is harmless but
// unnecessary, so an existing file is reused.
func ensureSliverOperatorConfig(ctx context.Context, serverBin, bind string, port int) error {
	cfgPath := sliverOperatorConfig()
	if fi, err := os.Stat(cfgPath); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, serverBin, "operator",
		"-l", bind, "-p", strconv.Itoa(port), "-n", sliverOperatorName, "-P", "all",
		"-o", "file", "-s", cfgPath)
	configureProcess(cmd)
	cmd.Dir = sliverStateDir
	cmd.Env = append(os.Environ(), "SLIVER_ROOT_DIR="+sliverStateDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New("generate the operator configuration: " + truncate(msg, 300))
	}
	if fi, err := os.Stat(cfgPath); err != nil || fi.Size() == 0 {
		return errors.New("the operator command finished but no configuration file was written")
	}
	return nil
}

// runSliverSessions lists session metadata with the managed operator config. It
// never opens, tasks, renames or kills a session.
func (r *Runner) runSliverSessions(ctx context.Context, raw json.RawMessage, cfg map[string]string, res Result) Result {
	var in map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &in)
	}
	server := ""
	if v, ok := in["server"].(string); ok {
		server = strings.TrimSpace(v)
	}
	if server == "" {
		if doc, ok := readSliverServerState(); ok {
			server = net.JoinHostPort(doc.Bind, strconv.Itoa(doc.Port))
		} else {
			server = net.JoinHostPort("127.0.0.1", strconv.Itoa(sliverDefaultPort))
		}
	}
	if err := validateHostPort(server); err != nil {
		res.Status, res.Error = StatusRejected, "server: "+err.Error()
		return res
	}
	cfgPath := sliverOperatorConfig()
	if fi, err := os.Stat(cfgPath); err != nil || !fi.Mode().IsRegular() {
		res.Status = StatusCompleted
		res.Summary = map[string]any{"configured": false, "server": server, "sessions": 0}
		res.Note = "no managed server configuration exists; run the start-server operation first"
		return res
	}
	client := strings.TrimSpace(cfg["binary_path"])
	if client == "" {
		if p, err := exec.LookPath("sliver-client"); err == nil {
			client = p
		} else if fi, err := os.Stat("/usr/local/bin/sliver-client"); err == nil && !fi.IsDir() {
			client = "/usr/local/bin/sliver-client"
		}
	}
	if client == "" {
		res.Status, res.Error = StatusRejected, "the sliver-client executable was not found"
		return res
	}
	dir, err := os.MkdirTemp("", "artex-sliver-")
	if err != nil {
		res.Status, res.Error = StatusFailed, "prepare a temporary directory: "+err.Error()
		return res
	}
	defer os.RemoveAll(dir)
	rcPath := filepath.Join(dir, "sessions.rc")
	if err := os.WriteFile(rcPath, []byte("sessions\nexit\n"), 0600); err != nil {
		res.Status, res.Error = StatusFailed, "write the client rc script: "+err.Error()
		return res
	}
	cmd := exec.CommandContext(ctx, client, "--config", cfgPath, "console", "--rc", rcPath)
	configureProcess(cmd)
	cmd.Env = append(os.Environ(), "COLUMNS=200", "NO_COLOR=1")
	cmd.WaitDelay = 5 * time.Second
	out, _ := cmd.Output()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Status, res.Error = StatusFailed, "the session query exceeded its time limit"
		return res
	case errors.Is(ctx.Err(), context.Canceled):
		res.Status, res.Error = StatusCancelled, "cancelled by the operator"
		return res
	}
	text := stripANSI(string(out))
	if strings.Contains(text, "No sessions") {
		res.Status = StatusCompleted
		res.Summary = map[string]any{"configured": true, "server": server, "sessions": 0}
		res.Note = "the server is reachable and reports no active sessions"
		return res
	}
	obs, detail := parseSliverSessionsTable(text)
	res.Status = StatusCompleted
	res.Summary = map[string]any{"configured": true, "server": server, "sessions": len(obs)}
	res.Observations = obs
	res.Note = joinNote("read-only session metadata; no session was opened, tasked, renamed or killed", detail)
	return res
}

var sliverColSplit = regexp.MustCompile(`\s{2,}`)

// parseSliverSessionsTable turns the client's fixed-width sessions table into
// observations. The client prints nothing else in this mode, but an unexpected
// layout yields zero rows plus a short excerpt instead of invented data.
func parseSliverSessionsTable(text string) ([]map[string]any, string) {
	lines := strings.Split(text, "\n")
	header := -1
	for i, line := range lines {
		if strings.Contains(line, "ID") && strings.Contains(line, "Hostname") {
			header = i
			break
		}
	}
	if header < 0 {
		excerpt := strings.TrimSpace(text)
		if len(excerpt) > 500 {
			excerpt = excerpt[:500] + "..."
		}
		if excerpt == "" {
			excerpt = "the client produced no output"
		}
		return nil, "the session table could not be recognized: " + excerpt
	}
	cols := sliverColSplit.Split(strings.TrimSpace(lines[header]), -1)
	norm := make([]string, len(cols))
	for i, c := range cols {
		norm[i] = strings.ToLower(strings.Join(strings.Fields(c), "_"))
	}
	var obs []map[string]any
	for _, line := range lines[header+1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "=") {
			continue
		}
		cells := sliverColSplit.Split(trimmed, -1)
		if len(cells) < 2 {
			continue
		}
		o := map[string]any{"kind": "sliver_session"}
		for i, c := range cells {
			if i >= len(norm) {
				break
			}
			key := norm[i]
			if key == "" || key == "id" && c == "" {
				continue
			}
			o[key] = strings.TrimSpace(c)
		}
		if _, ok := o["id"]; !ok {
			continue
		}
		obs = append(obs, o)
		if len(obs) >= maxObservations {
			break
		}
	}
	return obs, ""
}

func tailFile(path string, limit int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	off := fi.Size() - int64(limit)
	if off < 0 {
		off = 0
	}
	buf := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && len(buf) == 0 {
		return ""
	}
	return string(buf)
}
