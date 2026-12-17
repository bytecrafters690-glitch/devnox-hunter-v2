package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/secretscan"
	actool "github.com/Autumn-27/norma/tool"
)

// secretFixture builds a working directory under a data directory plus a file
// outside it that the scan must never reach.
func secretFixture(t *testing.T) (base, work, outside string) {
	t.Helper()
	base = t.TempDir()
	work = filepath.Join(base, "sessions", "s1")
	for _, d := range []string{filepath.Join(work, "config"), filepath.Join(base, "keys")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outside = filepath.Join(base, "keys", "id_rsa")
	if err := os.WriteFile(outside, []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return base, work, outside
}

func secretValue(seed uint32) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	s := seed
	for i := 0; i < 40; i++ {
		s = s*1664525 + 1013904223
		b.WriteByte(alphabet[int(s>>16)%len(alphabet)])
	}
	return b.String()
}

func TestSecretScanSeededForWorkerAndPentest(t *testing.T) {
	byKey := map[string]ToolSeed{}
	for _, s := range BuiltinToolSeeds() {
		byKey[s.Key] = s
	}
	s, ok := byKey["secret_scan"]
	if !ok {
		t.Fatal("secret_scan is not seeded")
	}
	if strings.TrimSpace(s.Desc) == "" || len(s.Schema) == 0 {
		t.Fatal("secret_scan seed has no description or schema")
	}
	has := map[string]bool{}
	for _, a := range s.Agents {
		has[a] = true
	}
	if !has["worker"] || !has["pentest"] {
		t.Fatalf("secret_scan agents = %v, want worker and pentest", s.Agents)
	}
}

func TestSecretScanToolReportsRedactedFindings(t *testing.T) {
	base, work, _ := secretFixture(t)
	secret := secretValue(1)
	file := filepath.Join(work, "config", "app.env")
	if err := os.WriteFile(file, []byte("AWS_SECRET_ACCESS_KEY="+secret+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ts := &ToolSet{workBase: base}
	res, err := ts.runSecretScan(context.Background(), json.RawMessage(`{"path":"config","record_findings":false}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "secrets_found" {
		t.Fatalf("status = %v, want secrets_found", out["status"])
	}
	if out["findings_found"] != float64(1) {
		t.Fatalf("findings_found = %v, want 1", out["findings_found"])
	}
	if _, recorded := out["recorded_findings"]; recorded {
		t.Fatalf("record_findings=false must not record: %v", out["recorded_findings"])
	}
	findings, _ := out["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("listed findings = %d, want 1", len(findings))
	}
	f, _ := findings[0].(map[string]any)
	if f["rule_id"] != "ghost.aws.1" {
		t.Errorf("rule_id = %v, want ghost.aws.1", f["rule_id"])
	}
	if f["file"] != "config/app.env" {
		t.Errorf("file = %v, want config/app.env (relative to the working directory)", f["file"])
	}
	if f["severity"] != "high" {
		t.Errorf("severity = %v, want high", f["severity"])
	}
	redacted, _ := f["redacted"].(string)
	if redacted == "" || strings.Contains(redacted, secret) {
		t.Errorf("redacted = %q must hide the value", redacted)
	}
	blob := res.Flatten()
	if strings.Contains(blob, secret) {
		t.Fatal("the tool result contains the raw secret")
	}
	if !strings.Contains(blob, secret[:4]) {
		t.Errorf("the declared head of the value should remain visible: %s", blob)
	}
}

func TestSecretScanToolCleanTree(t *testing.T) {
	base, work, _ := secretFixture(t)
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{workBase: base}
	res, err := ts.runSecretScan(context.Background(), json.RawMessage(`{"record_findings":false}`), &actool.ToolContext{WorkingDir: work})
	out := dependencyOutcome(t, res, err)
	if out["status"] != "no_secrets" || out["findings_found"] != float64(0) {
		t.Fatalf("status/findings = %v/%v, want no_secrets/0", out["status"], out["findings_found"])
	}
}

func TestSecretScanToolRefusesOutsidePath(t *testing.T) {
	base, work, outside := secretFixture(t)
	ts := &ToolSet{workBase: base}
	for _, p := range []string{"../keys", outside} {
		raw, _ := json.Marshal(map[string]any{"path": p, "record_findings": false})
		res, err := ts.runSecretScan(context.Background(), raw, &actool.ToolContext{WorkingDir: work})
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if !res.IsError {
			t.Errorf("%s was not refused: %s", p, res.Flatten())
		}
	}
}

func TestSecretFindingTextNeverCarriesTheValue(t *testing.T) {
	raw := "Qq7" + secretValue(9)
	f := secretscan.Finding{
		RuleID:      "ghost.aws.1",
		RuleName:    "AWS Secret Access Key",
		Description: "AWS secret access key variable declaration.",
		Tags:        []string{"api", "aws"},
		File:        "config/app.env",
		Line:        4,
		Column:      23,
		Redacted:    raw[:4] + "…" + raw[len(raw)-4:],
		SecretHash:  strings.Repeat("ab", 32),
		Entropy:     4.78,
		Confidence:  0.9,
		Severity:    "high",
		Evidence:    "AWS_SECRET_ACCESS_KEY=" + raw[:4] + "…" + raw[len(raw)-4:],
	}
	texts := []string{
		secretFindingName(f, "config/app.env"),
		secretFindingSummary(f, "config/app.env"),
		secretFindingEvidence(f, "config/app.env"),
	}
	for i, txt := range texts {
		if strings.Contains(txt, raw) {
			t.Errorf("text %d contains the raw value: %s", i, txt)
		}
	}
	if !strings.Contains(texts[0], "AWS Secret Access Key") || !strings.Contains(texts[0], "config/app.env:4") {
		t.Errorf("name = %q, want rule and location", texts[0])
	}
	if !strings.Contains(texts[2], f.SecretHash) {
		t.Error("evidence should carry the salted value hash for correlation")
	}
}
