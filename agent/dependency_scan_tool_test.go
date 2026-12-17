package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/depscan"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDependencyToolsSeededForWorkerAndPentest(t *testing.T) {
	byKey := map[string]ToolSeed{}
	for _, s := range BuiltinToolSeeds() {
		byKey[s.Key] = s
	}
	for _, key := range []string{"dependency_scan", "ingest_sarif"} {
		s, ok := byKey[key]
		if !ok {
			t.Fatalf("%s not seeded", key)
		}
		if strings.TrimSpace(s.Desc) == "" || len(s.Schema) == 0 {
			t.Errorf("%s seed has no description or schema", key)
		}
		has := map[string]bool{}
		for _, a := range s.Agents {
			has[a] = true
		}
		if !has["worker"] || !has["pentest"] {
			t.Errorf("%s agents = %v, want worker and pentest", key, s.Agents)
		}
	}
}

// depScanFixture lays out a run working directory under a data directory, like
// the server does, plus a file outside it that must never be reachable.
func depScanFixture(t *testing.T) (base, work, outside string) {
	t.Helper()
	base = t.TempDir()
	work = filepath.Join(base, "sessions", "s1")
	keys := filepath.Join(base, "keys")
	for _, d := range []string{work, filepath.Join(work, "sub"), keys} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "sub", "package-lock.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside = filepath.Join(keys, "jwt.key")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return base, work, outside
}

func TestResolveDepPathConfinesToWorkingDirectory(t *testing.T) {
	_, work, outside := depScanFixture(t)
	w, err := openWorkRoot(filepath.Dir(filepath.Dir(work)), work)
	if err != nil {
		t.Fatal(err)
	}

	okDir, err := resolveDepPath(w, ".", true)
	if err != nil || !filepath.IsAbs(okDir) {
		t.Fatalf("resolve \".\": %q %v", okDir, err)
	}
	okFile, err := resolveDepPath(w, filepath.Join("sub", "package-lock.json"), false)
	if err != nil || filepath.Base(okFile) != "package-lock.json" {
		t.Fatalf("resolve lockfile: %q %v", okFile, err)
	}

	bad := []struct {
		path    string
		wantDir bool
	}{
		{"../keys/jwt.key", false},
		{filepath.Join("..", "..", "keys", "jwt.key"), false},
		{outside, false},
		{"..", true},
		{"go.mod", true}, // a file where a directory is required
		{"sub", false},   // a directory where a regular file is required
		{"missing.json", false},
	}
	for _, c := range bad {
		if got, err := resolveDepPath(w, c.path, c.wantDir); err == nil {
			t.Errorf("resolve %q (dir=%v) = %q, want refusal", c.path, c.wantDir, got)
		}
	}

	// A symlink inside the working directory that leads outside it is refused.
	if err := os.Symlink(outside, filepath.Join(work, "lnout.json")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("symlinks unavailable, skipping link case: %v", err)
			return
		}
		t.Fatal(err)
	}
	if got, err := resolveDepPath(w, "lnout.json", false); err == nil {
		t.Errorf("symlink out of the working directory resolved to %q", got)
	}
}

func dependencyTestScanner(t *testing.T, scan func(args []string) (depscan.RunResult, error)) *depscan.Scanner {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "osv-scanner")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if err := os.WriteFile(bin, []byte("fake binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &depscan.Scanner{
		Binary: bin,
		Runner: func(_ context.Context, _, _ string, args []string) (depscan.RunResult, error) {
			if len(args) == 1 && args[0] == "--version" {
				return depscan.RunResult{Stdout: []byte("osv-scanner version: 2.3.8\n")}, nil
			}
			return scan(args)
		},
	}
}

func dependencyOutcome(t *testing.T, res actool.Result, err error) map[string]any {
	t.Helper()
	if err != nil {
		t.Fatalf("tool error: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool refused: %s", res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, res.Flatten())
	}
	return out
}

func TestDependencyScanToolReportsVulnerabilities(t *testing.T) {
	base, work, _ := depScanFixture(t)
	fixture, err := os.ReadFile(filepath.Join("..", "depscan", "testdata", "osv_scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		return depscan.RunResult{Stdout: fixture, ExitCode: 1}, nil
	}))

	res, err := ts.runDependencyScan(context.Background(), json.RawMessage(`{"path":".","record_findings":false}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "vulnerabilities_found" || out["scanner_version"] != "2.3.8" {
		t.Fatalf("status/version = %v/%v", out["status"], out["scanner_version"])
	}
	if out["vulnerabilities_found"] != float64(3) {
		t.Fatalf("vulnerabilities_found = %v, want 3", out["vulnerabilities_found"])
	}
	if _, recorded := out["recorded_findings"]; recorded {
		t.Fatalf("record_findings=false must not record anything: %v", out["recorded_findings"])
	}
	vulns, _ := out["vulnerabilities"].([]any)
	if len(vulns) != 3 {
		t.Fatalf("listed vulnerabilities = %d, want 3", len(vulns))
	}
	first, _ := vulns[0].(map[string]any)
	sev, _ := first["severity"].(map[string]any)
	if first["id"] != "GHSA-aaaa-bbbb-cccc" || sev["rating"] != "critical" || sev["cvss_score"] != 9.8 {
		t.Fatalf("first vulnerability = %v, want the critical one first", first)
	}
}

func TestDependencyScanToolFailureIsNotSuccess(t *testing.T) {
	base, work, _ := depScanFixture(t)
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		return depscan.RunResult{Stderr: []byte("panic: boom"), ExitCode: 3}, nil
	}))

	res, err := ts.runDependencyScan(context.Background(), json.RawMessage(`{"path":"."}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "failed" {
		t.Fatalf("status = %v, want failed", out["status"])
	}
	if out["recorded_findings"] != float64(0) {
		t.Fatalf("recorded_findings = %v, want 0", out["recorded_findings"])
	}
	if _, ok := out["record_note"]; !ok {
		t.Fatal("a failed scan must say nothing was recorded")
	}
}

func TestDependencyScanToolRefusesOutsidePath(t *testing.T) {
	base, work, outside := depScanFixture(t)
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		t.Fatal("the scanner must not run for a refused path")
		return depscan.RunResult{}, nil
	}))
	for _, raw := range []string{
		`{"lockfiles":["../keys/jwt.key"]}`,
		`{"path":"` + strings.ReplaceAll(outside, `\`, `\\`) + `"}`,
	} {
		res, err := ts.runDependencyScan(context.Background(), json.RawMessage(raw), &actool.ToolContext{WorkingDir: work})
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if !res.IsError {
			t.Errorf("%s was not refused: %s", raw, res.Flatten())
		}
	}
}

func TestIngestSARIFTool(t *testing.T) {
	base, work, _ := depScanFixture(t)
	fixture, err := os.ReadFile(filepath.Join("..", "depscan", "testdata", "sarif_scan.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "report.sarif"), fixture, 0o644); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{workBase: base}

	res, err := ts.runIngestSARIF(context.Background(), json.RawMessage(`{"path":"report.sarif","record_findings":false}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "imported" || out["vulnerabilities_found"] != float64(2) {
		t.Fatalf("status/found = %v/%v, want imported/2", out["status"], out["vulnerabilities_found"])
	}

	res, err = ts.runIngestSARIF(context.Background(), json.RawMessage(`{"path":"../report.sarif"}`), &actool.ToolContext{WorkingDir: work})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("path traversal was not refused: %s", res.Flatten())
	}
}

func TestDependencyFindingText(t *testing.T) {
	v := depscan.Vulnerability{
		ID:      "GHSA-aaaa-bbbb-cccc",
		CVEs:    []string{"CVE-2024-12345"},
		Summary: "Unbounded memory consumption",
		Severity: depscan.Severity{
			Rating: "critical", Score: 9.8, ScoreKnown: true,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
	}
	p := depscan.AffectedPackage{Name: "golang.org/x/text", Version: "0.3.0", Ecosystem: "Go", FixedVersions: []string{"1.2.4"}}

	name := depFindingName(v, p)
	if !strings.Contains(name, "golang.org/x/text@0.3.0") || !strings.Contains(name, "CVE-2024-12345") {
		t.Fatalf("finding name = %q", name)
	}
	summary := depFindingSummary(v, p)
	if !strings.Contains(summary, "CVSS 9.8") || !strings.Contains(summary, "critical") {
		t.Fatalf("summary = %q", summary)
	}
	ev := depFindingEvidence(v, p)
	for _, want := range []string{"GHSA-aaaa-bbbb-cccc", "CVE-2024-12345", "Fixed versions: 1.2.4", "CVSS vector"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence missing %q:\n%s", want, ev)
		}
	}

	unscored := depscan.Vulnerability{ID: "GHSA-bbbb-cccc-dddd", Sources: []string{"package-lock.json"}}
	if label := unscoredLabel(unscored, depscan.AffectedPackage{}); !strings.Contains(label, "severity unknown") {
		t.Fatalf("unscored label = %q", label)
	}
	if scanCompleted(depscan.StatusFailed) || !scanCompleted(depscan.StatusVulnerabilities) {
		t.Fatal("scanCompleted must only accept the two completed statuses")
	}
}

func TestDependencyScanToolUnsupportedEmptyTree(t *testing.T) {
	base, work, _ := depScanFixture(t)
	if err := os.Remove(filepath.Join(work, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(work, "sub", "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		return depscan.RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	}))
	res, err := ts.runDependencyScan(context.Background(), json.RawMessage(`{"path":"."}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "unsupported" {
		t.Fatalf("status = %v (%v), want unsupported", out["status"], out["status_reason"])
	}
	if out["recorded_findings"] != float64(0) {
		t.Fatalf("recorded_findings = %v, want 0", out["recorded_findings"])
	}
	if _, ok := out["record_note"]; !ok {
		t.Fatal("an unsupported scan must say nothing was recorded")
	}
}

func TestDependencyScanToolListsDiscoveredManifests(t *testing.T) {
	base, work, _ := depScanFixture(t)
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		return depscan.RunResult{Stdout: []byte(`{"results":[]}`)}, nil
	}))
	res, err := ts.runDependencyScan(context.Background(), json.RawMessage(`{"path":"."}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "no_vulnerabilities" {
		t.Fatalf("status = %v (%v)", out["status"], out["status_reason"])
	}
	mans, _ := out["manifests"].([]any)
	if len(mans) != 2 {
		t.Fatalf("manifests = %v, want go.mod and sub/package-lock.json", out["manifests"])
	}
	paths := map[string]bool{}
	for _, m := range mans {
		paths[m.(map[string]any)["path"].(string)] = true
	}
	if !paths["go.mod"] || !paths["sub/package-lock.json"] {
		t.Fatalf("manifest paths = %v", paths)
	}
}

func TestDependencyScanToolIncompleteNotRecorded(t *testing.T) {
	base, work, _ := depScanFixture(t)
	ts := &ToolSet{workBase: base}
	ts.SetDependencyScanner(dependencyTestScanner(t, func(args []string) (depscan.RunResult, error) {
		var target string
		for i, a := range args {
			if a == "--lockfile" && i+1 < len(args) {
				target = args[i+1]
			}
		}
		if strings.HasSuffix(target, "go.mod") {
			return depscan.RunResult{ExitCode: 1, Stdout: []byte(`{"results":[{"source":{"path":"go.mod"},"packages":[{"package":{"name":"x","version":"1.0.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-x","summary":"x","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}]}]}`)}, nil
		}
		return depscan.RunResult{ExitCode: 3, Stderr: []byte("failed")}, nil
	}))
	res, err := ts.runDependencyScan(context.Background(), json.RawMessage(`{"lockfiles":["go.mod","sub/package-lock.json"]}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "incomplete" || out["partial"] != true {
		t.Fatalf("status = %v partial=%v (%v)", out["status"], out["partial"], out["status_reason"])
	}
	if out["vulnerabilities_found"] != float64(1) {
		t.Fatalf("vulnerabilities_found = %v, want 1", out["vulnerabilities_found"])
	}
	if out["recorded_findings"] != float64(0) {
		t.Fatalf("recorded_findings = %v, want 0", out["recorded_findings"])
	}
}
