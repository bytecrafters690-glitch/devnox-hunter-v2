package depscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const fakeVersionOutput = "osv-scanner version: 2.3.8\ncommit: abcdef\nbuilt at: today\n"

func fakeBinary(t *testing.T) string {
	t.Helper()
	name := "osv-scanner"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("fake binary"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return p
}

// runnerFor answers --version and delegates everything else.
func runnerFor(scan func(args []string) (RunResult, error)) Runner {
	return func(_ context.Context, _ string, _ string, args []string) (RunResult, error) {
		if len(args) == 1 && args[0] == "--version" {
			return RunResult{Stdout: []byte(fakeVersionOutput)}, nil
		}
		return scan(args)
	}
}

func testScanner(t *testing.T, scan func(args []string) (RunResult, error)) *Scanner {
	t.Helper()
	return &Scanner{Binary: fakeBinary(t), Runner: runnerFor(scan)}
}

func TestScanNoVulnerabilities(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: dir})
	if out.Status != StatusNoVulnerabilities {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusNoVulnerabilities)
	}
	if out.ScannerVersion != "2.3.8" {
		t.Fatalf("version: %q", out.ScannerVersion)
	}
	if len(out.Vulnerabilities) != 0 {
		t.Fatalf("unexpected vulnerabilities: %d", len(out.Vulnerabilities))
	}
	if len(out.Manifests) != 1 || out.Manifests[0].Path != "go.mod" || out.Manifests[0].Ecosystem != "Go" {
		t.Fatalf("manifests: %+v", out.Manifests)
	}
}

func TestScanUnsupportedWhenNoManifest(t *testing.T) {
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusUnsupported {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusUnsupported)
	}
	if !strings.Contains(out.Reason, "no recognized dependency manifest") {
		t.Fatalf("reason: %q", out.Reason)
	}
}

func TestScanExplicitUnknownLockfileIsUnsupported(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(p, []byte("not a manifest"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Lockfiles: []string{p}})
	if out.Status != StatusUnsupported {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusUnsupported)
	}
	if !strings.Contains(out.Reason, "notes.txt") {
		t.Fatalf("reason should name the file: %q", out.Reason)
	}
}

func TestScanVulnerabilities(t *testing.T) {
	fixture, err := os.ReadFile("testdata/osv_scan.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: fixture, ExitCode: 1}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusVulnerabilities {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusVulnerabilities)
	}
	if len(out.Vulnerabilities) != 3 {
		t.Fatalf("vulnerabilities: got %d, want 3", len(out.Vulnerabilities))
	}
	if out.PackagesScanned != 2 {
		t.Fatalf("packages: got %d, want 2", out.PackagesScanned)
	}
	if out.Partial {
		t.Fatal("a completed scan must not be partial")
	}
}

func TestScanUnexpectedExitCodeIsFailure(t *testing.T) {
	fixture, err := os.ReadFile("testdata/osv_scan.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		// Valid JSON must not turn a scanner crash into a successful scan.
		return RunResult{Stdout: fixture, Stderr: []byte("panic: boom"), ExitCode: 3}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusFailed {
		t.Fatalf("status: got %q, want %q", out.Status, StatusFailed)
	}
	if out.HasVulnerabilities() {
		t.Fatal("a failed run must not surface findings")
	}
	if len(out.Requests) != 1 || !strings.Contains(out.Requests[0].Stderr, "panic: boom") {
		t.Fatalf("stderr should be kept for diagnosis: %+v", out.Requests)
	}
}

func TestScanInvalidJSON(t *testing.T) {
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: []byte("panic: index out of range"), ExitCode: 1}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusInvalidOutput {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusInvalidOutput)
	}
}

func TestScanExitOneWithNoVulnerabilitiesIsFailure(t *testing.T) {
	s := testScanner(t, func(args []string) (RunResult, error) {
		return RunResult{Stdout: []byte(`{"results":[]}`), ExitCode: 1}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusFailed {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusFailed)
	}
}

func TestScanTimeout(t *testing.T) {
	s := testScanner(t, func(args []string) (RunResult, error) {
		// The production runner kills the process at the deadline and surfaces the
		// context error; Scan must classify that run as a timeout.
		return RunResult{}, context.DeadlineExceeded
	})
	// An already-expired deadline is deterministic on every platform. A short
	// timer raced with the Windows clock granularity: occasionally the context
	// had not expired yet when the runner returned.
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	out := s.Scan(ctx, ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusTimeout {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusTimeout)
	}
}

func TestScanBinaryUnavailable(t *testing.T) {
	s := &Scanner{
		Binary: filepath.Join(t.TempDir(), "does-not-exist"),
		Runner: func(context.Context, string, string, []string) (RunResult, error) {
			t.Fatal("runner must not be called for a missing binary")
			return RunResult{}, nil
		},
	}
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusScannerUnavailable {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusScannerUnavailable)
	}
}

func TestScanVersionFailureIsUnavailable(t *testing.T) {
	s := &Scanner{
		Binary: fakeBinary(t),
		Runner: func(_ context.Context, _ string, _ string, args []string) (RunResult, error) {
			if args[0] == "--version" {
				return RunResult{Stderr: []byte("unknown flag: --version"), ExitCode: 2}, nil
			}
			t.Fatal("scan must not run when the version cannot be verified")
			return RunResult{}, nil
		},
	}
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusScannerUnavailable {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusScannerUnavailable)
	}
}

func TestScanStartError(t *testing.T) {
	s := &Scanner{
		Binary: fakeBinary(t),
		Runner: func(_ context.Context, _ string, _ string, args []string) (RunResult, error) {
			if args[0] == "--version" {
				return RunResult{Stdout: []byte(fakeVersionOutput)}, nil
			}
			return RunResult{}, errors.New("permission denied")
		},
	}
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusFailed {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusFailed)
	}
}

func TestScanMultipleLockfiles(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "go.mod")
	b := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(a, []byte("module a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls []string
	s := testScanner(t, func(args []string) (RunResult, error) {
		var target string
		for i, a := range args {
			if a == "--lockfile" && i+1 < len(args) {
				target = args[i+1]
			}
		}
		calls = append(calls, target)
		switch target {
		case a:
			return RunResult{ExitCode: 1, Stdout: []byte(`{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"x","version":"1.0.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-1111-1111-1111","summary":"one","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}]}]}]}`)}, nil
		case b:
			return RunResult{ExitCode: 1, Stdout: []byte(`{"results":[{"source":{"path":"package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"y","version":"2.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"CVE-2024-2222","summary":"two","database_specific":{"severity":"LOW"}}]}]}]}`)}, nil
		}
		return RunResult{}, errors.New("unexpected target " + target)
	})

	out := s.Scan(context.Background(), ScanRequest{Lockfiles: []string{a, b}})
	if out.Status != StatusVulnerabilities {
		t.Fatalf("status: got %q (%s)", out.Status, out.Reason)
	}
	if len(calls) != 2 {
		t.Fatalf("invocations: got %d, want 2 (%v)", len(calls), calls)
	}
	if len(out.Requests) != 2 {
		t.Fatalf("requests: got %d", len(out.Requests))
	}
	if len(out.Vulnerabilities) != 2 {
		t.Fatalf("vulnerabilities: got %d, want 2", len(out.Vulnerabilities))
	}
}

func TestScanArgvShape(t *testing.T) {
	cases := []struct {
		version string
		want    []string // substrings that must all be present
		v2      bool
	}{
		{version: "osv-scanner version: 2.3.8\n", want: []string{"scan", "source", "--format", "json", "-r"}, v2: true},
		{version: "osv-scanner version: 1.9.0\n", want: []string{"--format", "json", "-r"}, v2: false},
	}
	for _, tc := range cases {
		var got []string
		s := &Scanner{
			Binary: fakeBinary(t),
			Runner: func(_ context.Context, _ string, _ string, args []string) (RunResult, error) {
				if args[0] == "--version" {
					return RunResult{Stdout: []byte(tc.version)}, nil
				}
				got = append([]string(nil), args...)
				return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
			},
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out := s.Scan(context.Background(), ScanRequest{Dir: dir})
		if out.Status != StatusNoVulnerabilities {
			t.Fatalf("%s: status %q (%s)", tc.version, out.Status, out.Reason)
		}
		joined := strings.Join(got, " ")
		for _, w := range tc.want {
			if !strings.Contains(joined, w) {
				t.Fatalf("%s: argv %v missing %q", tc.version, got, w)
			}
		}
		hasScan := false
		for _, a := range got {
			if a == "scan" {
				hasScan = true
			}
		}
		if hasScan != tc.v2 {
			t.Fatalf("%s: v2 subcommand present=%v, want %v (argv %v)", tc.version, hasScan, tc.v2, got)
		}
	}
}

func TestSafeEnvDropsSecrets(t *testing.T) {
	t.Setenv("ARTEX_TEST_SECRET_TOKEN", "super-secret")
	env := strings.Join(safeEnv(), "\n")
	if strings.Contains(env, "super-secret") {
		t.Fatal("scanner environment must not inherit unrelated secrets")
	}
}

func TestScanIncompleteWhenOneTargetFails(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "go.mod")
	b := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(a, []byte("module a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		var target string
		for i, a := range args {
			if a == "--lockfile" && i+1 < len(args) {
				target = args[i+1]
			}
		}
		if target == a {
			return RunResult{ExitCode: 3, Stderr: []byte("boom")}, nil
		}
		return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Lockfiles: []string{a, b}})
	if out.Status != StatusIncomplete {
		t.Fatalf("status: got %q (%s), want %q", out.Status, out.Reason, StatusIncomplete)
	}
	if !out.Partial {
		t.Fatal("an incomplete scan must be partial")
	}
	if len(out.Requests) != 2 || out.Requests[0].Status != StatusFailed || out.Requests[1].Status != StatusNoVulnerabilities {
		t.Fatalf("requests: %+v", out.Requests)
	}
	if !strings.Contains(out.Reason, "go.mod") {
		t.Fatalf("reason should name the failed target: %q", out.Reason)
	}
}

func TestScanIncompleteKeepsFindingsPartial(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "go.mod")
	b := filepath.Join(dir, "package-lock.json")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := testScanner(t, func(args []string) (RunResult, error) {
		for i, a := range args {
			if a == "--lockfile" && i+1 < len(args) && args[i+1] == b {
				return RunResult{ExitCode: 4}, nil
			}
		}
		return RunResult{ExitCode: 1, Stdout: []byte(`{"results":[{"source":{"path":"go.mod"},"packages":[{"package":{"name":"x","version":"1.0.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-x","summary":"x","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}]}]}`)}, nil
	})
	out := s.Scan(context.Background(), ScanRequest{Lockfiles: []string{a, b}})
	if out.Status != StatusIncomplete || !out.Partial {
		t.Fatalf("status %q partial=%v (%s)", out.Status, out.Partial, out.Reason)
	}
	if len(out.Vulnerabilities) != 1 {
		t.Fatalf("completed-target findings should still be listed: %d", len(out.Vulnerabilities))
	}
}

func TestScanSHA256Pinning(t *testing.T) {
	bin := fakeBinary(t)
	sum := sha256.Sum256([]byte("fake binary"))
	good := hex.EncodeToString(sum[:])

	t.Run("match", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x"), 0o644); err != nil {
			t.Fatal(err)
		}
		s := testScanner(t, func(args []string) (RunResult, error) {
			return RunResult{Stdout: []byte(`{"results":[]}`)}, nil
		})
		s.SHA256 = "sha256:" + strings.ToUpper(good)
		out := s.Scan(context.Background(), ScanRequest{Dir: dir})
		if out.Status != StatusNoVulnerabilities {
			t.Fatalf("status: %q (%s)", out.Status, out.Reason)
		}
	})

	t.Run("mismatch", func(t *testing.T) {
		called := false
		s := &Scanner{
			Binary: bin,
			SHA256: strings.Repeat("0", 64),
			Runner: func(context.Context, string, string, []string) (RunResult, error) {
				called = true
				return RunResult{}, nil
			},
		}
		out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
		if out.Status != StatusScannerUnavailable {
			t.Fatalf("status: %q (%s)", out.Status, out.Reason)
		}
		if called {
			t.Fatal("a binary failing integrity verification must not be executed")
		}
		if !strings.Contains(out.Reason, "does not match") {
			t.Fatalf("reason: %q", out.Reason)
		}
	})

	t.Run("invalid digest", func(t *testing.T) {
		s := &Scanner{Binary: bin, SHA256: "not-a-digest"}
		out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
		if out.Status != StatusScannerUnavailable || !strings.Contains(out.Reason, "64 hexadecimal") {
			t.Fatalf("status: %q (%s)", out.Status, out.Reason)
		}
	})
}

func TestScanUnsupportedMajorVersion(t *testing.T) {
	s := &Scanner{
		Binary: fakeBinary(t),
		Runner: func(context.Context, string, string, []string) (RunResult, error) {
			return RunResult{Stdout: []byte("osv-scanner version: 3.1.0\n")}, nil
		},
	}
	out := s.Scan(context.Background(), ScanRequest{Dir: t.TempDir()})
	if out.Status != StatusScannerUnavailable {
		t.Fatalf("status: %q (%s)", out.Status, out.Reason)
	}
	if !strings.Contains(out.Reason, "major version 3") {
		t.Fatalf("reason: %q", out.Reason)
	}
}
