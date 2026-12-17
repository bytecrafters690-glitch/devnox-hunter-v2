package depscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// RunResult is the raw result of one process run.
type RunResult struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool // stdout exceeded MaxOutputBytes
}

// Runner executes binary with args in dir. Tests inject a fake; production uses
// execRunner, which never goes through a shell.
type Runner func(ctx context.Context, dir, binary string, args []string) (RunResult, error)

// ScanRequest describes what to scan. Paths must already be validated by the
// caller (absolute, inside the run's working directory).
type ScanRequest struct {
	Dir                      string   // directory to scan recursively when Lockfiles is empty
	Lockfiles                []string // explicit lockfiles; when set, one invocation per file
	Offline                  bool     // use only the local vulnerability database
	DownloadOfflineDatabases bool
}

// Scanner is an OSV-Scanner adapter. Zero values fall back to the environment:
// Binary is ARTEX_OSV_SCANNER (or PATH lookup), Timeout is
// ARTEX_OSV_SCANNER_TIMEOUT (or DefaultTimeout), and SHA256 is
// ARTEX_OSV_SCANNER_SHA256 (optional integrity pin).
type Scanner struct {
	Binary  string
	Timeout time.Duration
	// SHA256 pins the scanner binary: when set, the file is hashed before it
	// is executed and a mismatch makes the scanner unavailable.
	SHA256 string
	Runner Runner
}

// NewScannerFromEnv builds a Scanner from ARTEX_OSV_SCANNER,
// ARTEX_OSV_SCANNER_TIMEOUT and ARTEX_OSV_SCANNER_SHA256. It does not touch
// the filesystem.
func NewScannerFromEnv() *Scanner {
	s := &Scanner{
		Binary: strings.TrimSpace(os.Getenv("ARTEX_OSV_SCANNER")),
		SHA256: strings.TrimSpace(os.Getenv("ARTEX_OSV_SCANNER_SHA256")),
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_OSV_SCANNER_TIMEOUT")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			s.Timeout = d
		}
	}
	return s
}

func (s *Scanner) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return DefaultTimeout
}

func (s *Scanner) runner() Runner {
	if s.Runner != nil {
		return s.Runner
	}
	return execRunner
}

// Resolve returns the absolute path of the scanner binary, verifying that it is
// a regular file. It never downloads anything.
func (s *Scanner) Resolve() (string, error) {
	p := strings.TrimSpace(s.Binary)
	if p == "" {
		found, err := exec.LookPath("osv-scanner")
		if err != nil {
			return "", fmt.Errorf("osv-scanner was not found on PATH; install it from an official release and set ARTEX_OSV_SCANNER to its path")
		}
		p = found
	}
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("osv-scanner binary %q: %w", p, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("osv-scanner path %q is a directory", p)
	}
	return p, nil
}

var versionPattern = regexp.MustCompile(`(?i)v?(\d+)\.(\d+)\.(\d+)`)

// Check resolves the binary, verifies its integrity when a digest is pinned,
// verifies its version by running --version, and rejects major versions this
// adapter does not know how to call.
func (s *Scanner) Check(ctx context.Context) (version string, major int, err error) {
	bin, err := s.Resolve()
	if err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(s.SHA256) != "" {
		if err := verifySHA256(bin, s.SHA256); err != nil {
			return "", 0, err
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rr, runErr := s.runner()(runCtx, "", bin, []string{"--version"})
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return "", 0, fmt.Errorf("osv-scanner --version timed out")
		}
		return "", 0, fmt.Errorf("osv-scanner --version could not be executed: %w", runErr)
	}
	if rr.ExitCode != 0 {
		return "", 0, fmt.Errorf("osv-scanner --version exited with code %d", rr.ExitCode)
	}
	text := string(rr.Stdout) + "\n" + string(rr.Stderr)
	m := versionPattern.FindStringSubmatch(text)
	if m == nil {
		return "", 0, fmt.Errorf("could not read a version from osv-scanner --version output")
	}
	majorInt := 0
	if _, err := fmt.Sscanf(m[1], "%d", &majorInt); err != nil {
		majorInt = 0
	}
	if majorInt != 1 && majorInt != 2 {
		return "", 0, fmt.Errorf("osv-scanner major version %d is not supported by this adapter (1.x and 2.x are)", majorInt)
	}
	return m[1] + "." + m[2] + "." + m[3], majorInt, nil
}

// verifySHA256 checks the binary against a pinned digest. The expected value
// may carry a "sha256:" prefix and is compared case-insensitively.
func verifySHA256(path, expected string) error {
	want := normalizeSHA256(expected)
	if want == "" {
		return fmt.Errorf("ARTEX_OSV_SCANNER_SHA256 must be 64 hexadecimal characters")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("osv-scanner binary %q: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash osv-scanner binary %q: %w", path, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("osv-scanner binary %q does not match ARTEX_OSV_SCANNER_SHA256 (expected %s, got %s)", path, want, got)
	}
	return nil
}

func normalizeSHA256(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return ""
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return ""
		}
	}
	return s
}

// Scan runs the scanner over the request and classifies the outcome. It never
// returns a "successful" status for a run that failed: exit codes other than 0
// and 1 are failures even when stdout looks like JSON.
func (s *Scanner) Scan(ctx context.Context, req ScanRequest) Outcome {
	started := time.Now()
	out := Outcome{Status: StatusFailed}

	bin, err := s.Resolve()
	if err != nil {
		out.Status = StatusScannerUnavailable
		out.Reason = err.Error()
		out.Duration = time.Since(started)
		return out
	}

	var targets []string
	if len(req.Lockfiles) > 0 {
		targets = append(targets, req.Lockfiles...)
	} else if strings.TrimSpace(req.Dir) != "" {
		targets = []string{req.Dir}
	} else {
		out.Reason = "no scan target: pass a directory or at least one lockfile"
		out.Duration = time.Since(started)
		return out
	}

	workDir := strings.TrimSpace(req.Dir)
	if workDir == "" {
		workDir = filepath.Dir(targets[0])
	}

	// Discovery is best-effort and local: it never runs the scanner and never
	// fails the scan. It makes "no recognized manifest" distinguishable from
	// "scanned clean".
	isDirScan := len(req.Lockfiles) == 0 && strings.TrimSpace(req.Dir) != ""
	discovered := false
	if isDirScan {
		if rep, derr := DiscoverManifests(req.Dir); derr == nil {
			out.Manifests = rep.Manifests
			out.ManifestsTruncated = rep.Truncated
			discovered = true
		}
	}

	version, major, err := s.Check(ctx)
	if err != nil {
		out.Status = StatusScannerUnavailable
		out.Reason = err.Error()
		out.Duration = time.Since(started)
		return out
	}
	out.ScannerVersion = version

	timeout := s.timeout()
	if per := timeout * time.Duration(len(targets)); per > 30*time.Minute {
		timeout = 30 * time.Minute
	} else {
		timeout = per
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lists [][]Vulnerability
	for _, target := range targets {
		if runCtx.Err() != nil {
			out.Requests = append(out.Requests, RequestOutcome{
				Target: target,
				Status: StatusTimeout,
				Reason: "the scan deadline expired before this target started",
			})
			continue
		}
		args := scanArgs(req, target, major)
		reqStart := time.Now()
		rr, runErr := s.runner()(runCtx, workDir, bin, args)
		dur := time.Since(reqStart)
		timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)

		ro, parsed := classifyRun(target, isDirScan, rr, runErr, timedOut)
		ro.Duration = dur
		out.Requests = append(out.Requests, ro)
		out.SkippedEntries += parsed.Skipped
		out.PackagesScanned += parsed.Packages
		if len(parsed.Vulnerabilities) > 0 {
			lists = append(lists, parsed.Vulnerabilities)
		}
	}

	out.Vulnerabilities = MergeVulnerabilities(lists...)
	out.Status, out.Partial = aggregateOutcome(out.Requests)
	if out.Status == StatusNoVulnerabilities && isDirScan && discovered &&
		out.PackagesScanned == 0 && len(out.Manifests) == 0 {
		out.Status = StatusUnsupported
		out.Reason = fmt.Sprintf("the scan completed but no recognized dependency manifest was found under %s", req.Dir)
	}
	if len(out.Vulnerabilities) == 0 && out.Status == StatusVulnerabilities {
		out.Status = StatusFailed
		out.Partial = false
		out.Reason = "the scanner reported vulnerabilities but the output listed none"
	}
	if out.Reason == "" {
		out.Reason = statusReason(out.Status, out.Requests)
	}
	out.Duration = time.Since(started)
	return out
}

// scanArgs builds the argv for one target. v2 renamed the subcommand and the
// offline flag; the version check decides which form is used.
func scanArgs(req ScanRequest, target string, major int) []string {
	var args []string
	if major >= 2 {
		args = append(args, "scan", "source")
	}
	if len(req.Lockfiles) > 0 {
		args = append(args, "--lockfile", target)
	} else {
		args = append(args, "-r", target)
	}
	args = append(args, "--format", "json")
	if req.Offline {
		if major >= 2 {
			args = append(args, "--offline-vulnerabilities")
		} else {
			args = append(args, "--offline")
		}
	}
	if req.DownloadOfflineDatabases {
		args = append(args, "--download-offline-databases")
	}
	return args
}

// classifyRun turns one process result into a request outcome and parsed
// vulnerabilities. Exit code 1 means "vulnerabilities found"; every other
// non-zero code is a failure. stderr is kept only for failure diagnosis. When
// an explicitly named file is not a manifest the scanner recognizes and the
// scanner reported zero packages, the request is unsupported rather than clean.
func classifyRun(target string, isDirScan bool, rr RunResult, runErr error, timedOut bool) (ro RequestOutcome, parsed ParsedOSV) {
	ro = RequestOutcome{Target: target, ExitCode: rr.ExitCode}
	defer func() {
		if ro.Status != StatusVulnerabilities && ro.Status != StatusNoVulnerabilities {
			ro.Stderr = sanitizeStderr(rr.Stderr)
		}
	}()
	if timedOut {
		ro.Status = StatusTimeout
		ro.Reason = "the scan timed out and the scanner process was terminated"
		return ro, parsed
	}
	if runErr != nil {
		if errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist) {
			ro.Status = StatusScannerUnavailable
		} else {
			ro.Status = StatusFailed
		}
		ro.Reason = "the scanner could not be started: " + runErr.Error()
		return ro, parsed
	}
	if rr.Truncated {
		ro.Status = StatusInvalidOutput
		ro.Reason = fmt.Sprintf("scanner output exceeded the %d byte cap and was truncated", MaxOutputBytes)
		return ro, parsed
	}
	if rr.ExitCode != 0 && rr.ExitCode != 1 {
		ro.Status = StatusFailed
		ro.Reason = fmt.Sprintf("osv-scanner exited with code %d", rr.ExitCode)
		return ro, parsed
	}

	parsed, err := ParseOSVJSON(rr.Stdout)
	if err != nil {
		ro.Status = StatusInvalidOutput
		ro.Reason = err.Error()
		return ro, parsed
	}
	ro.Packages = parsed.Packages
	ro.Vulnerabilities = len(parsed.Vulnerabilities)
	switch {
	case len(parsed.Vulnerabilities) > 0:
		ro.Status = StatusVulnerabilities
	case rr.ExitCode == 1:
		ro.Status = StatusFailed
		ro.Reason = "osv-scanner exited with code 1 (vulnerabilities reported) but its JSON listed none"
	case !isDirScan && parsed.Packages == 0 && !IsKnownManifestName(filepath.Base(target)):
		ro.Status = StatusUnsupported
		ro.Reason = fmt.Sprintf("%s is not a dependency manifest this scanner recognizes", filepath.Base(target))
	default:
		ro.Status = StatusNoVulnerabilities
	}
	return ro, parsed
}

// aggregateOutcome combines the request statuses. A run where some targets
// completed and others failed is incomplete, never a success; a run where no
// target completed keeps the most severe failure.
func aggregateOutcome(reqs []RequestOutcome) (Status, bool) {
	rank := map[Status]int{
		StatusInvalidOutput:      1,
		StatusFailed:             2,
		StatusTimeout:            3,
		StatusScannerUnavailable: 4,
	}
	worstFailure := StatusNoVulnerabilities
	failureRank := 0
	completed := false
	unsupported := false
	found := false
	for _, r := range reqs {
		switch r.Status {
		case StatusNoVulnerabilities:
			completed = true
		case StatusVulnerabilities:
			completed = true
			found = true
		case StatusUnsupported:
			unsupported = true
		default:
			if rk := rank[r.Status]; rk > failureRank {
				failureRank = rk
				worstFailure = r.Status
			}
		}
	}
	switch {
	case failureRank > 0 && (completed || unsupported):
		return StatusIncomplete, true
	case failureRank > 0:
		return worstFailure, false
	case completed && unsupported:
		return StatusIncomplete, true
	case unsupported:
		return StatusUnsupported, false
	case found:
		return StatusVulnerabilities, false
	default:
		return StatusNoVulnerabilities, false
	}
}

func statusReason(status Status, reqs []RequestOutcome) string {
	switch status {
	case StatusNoVulnerabilities:
		return "the scan completed and no known vulnerabilities were found"
	case StatusVulnerabilities:
		return "the scan completed and vulnerabilities were found"
	}
	// Unsupported and incomplete report the per-request reasons below.
	var parts []string
	for _, r := range reqs {
		if r.Status == StatusNoVulnerabilities || r.Status == StatusVulnerabilities {
			continue
		}
		if r.Reason != "" {
			parts = append(parts, r.Target+": "+r.Reason)
		}
	}
	if len(parts) == 0 {
		return string(status)
	}
	return strings.Join(parts, "; ")
}

// sanitizeStderr keeps a bounded, printable tail of stderr. It is returned only
// for failure diagnosis; successful runs never surface it.
func sanitizeStderr(b []byte) string {
	if len(b) > MaxScannerStderr {
		b = b[len(b)-MaxScannerStderr:]
	}
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\t':
			sb.WriteRune(r)
		case r == '\r':
			// drop
		case r < 0x20 || r == 0x7f:
			sb.WriteByte(' ')
		default:
			sb.WriteRune(r)
		}
	}
	return strings.TrimSpace(sb.String())
}

// capBuffer keeps at most limit bytes and records whether more arrived.
type capBuffer struct {
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if remaining := c.limit - c.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			c.buf.Write(p[:remaining])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *capBuffer) Bytes() []byte { return c.buf.Bytes() }

// execRunner is the production Runner: argv only, no shell, filtered
// environment, separate stdout/stderr, and a bounded wait after cancellation.
func execRunner(ctx context.Context, dir, binary string, args []string) (RunResult, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = safeEnv()
	cmd.WaitDelay = 10 * time.Second
	stdout := &capBuffer{limit: MaxOutputBytes}
	stderr := &capBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	rr := RunResult{}
	err := cmd.Run()
	rr.Stdout = stdout.Bytes()
	rr.Stderr = stderr.Bytes()
	rr.Truncated = stdout.truncated
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			rr.ExitCode = exitErr.ExitCode()
			return rr, nil
		}
		return rr, err
	}
	return rr, nil
}

// envKeep is the allowlist handed to the scanner. Credentials and unrelated
// secrets in the server environment are not inherited; proxies and certificate
// locations are kept because the scanner fetches its vulnerability database.
var envKeep = map[string]bool{
	"PATH": true, "HOME": true, "USERPROFILE": true,
	"TMPDIR": true, "TMP": true, "TEMP": true,
	"SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true,
	"APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
}

func safeEnv() []string {
	src := os.Environ()
	out := make([]string, 0, len(envKeep))
	for _, kv := range src {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if envKeep[strings.ToUpper(key)] {
			out = append(out, kv)
		}
	}
	return out
}
