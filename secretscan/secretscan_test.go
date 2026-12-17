package secretscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// token builds a deterministic high-entropy alphanumeric string. Rules such as
// ghost.aws.1 end with \b, so a token must not start or end with a symbol.
func token(n int, seed uint32) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	s := seed
	for i := 0; i < n; i++ {
		s = s*1664525 + 1013904223
		b.WriteByte(alphabet[int(s>>16)%len(alphabet)])
	}
	return b.String()
}

// b64token builds a body for PEM-shaped input, where no word boundary applies.
func b64token(n int, seed uint32) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	s := seed
	for i := 0; i < n; i++ {
		s = s*1664525 + 1013904223
		b.WriteByte(alphabet[int(s>>16)%len(alphabet)])
	}
	return b.String()
}

func mustCorpus(t *testing.T) *Corpus {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func byRule(fs []Finding, id string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestCorpusLoads(t *testing.T) {
	c := mustCorpus(t)
	if len(c.Rules) != RuleCount {
		t.Fatalf("corpus has %d rules, RuleCount says %d", len(c.Rules), RuleCount)
	}
	if c.Upstream.License != "Apache-2.0" {
		t.Errorf("license = %q, want Apache-2.0", c.Upstream.License)
	}
	if c.Upstream.Commit != "20d3fa3691e53ee034e9e209fccaa5e9df7916eb" {
		t.Errorf("commit = %q", c.Upstream.Commit)
	}
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		if r.re == nil {
			t.Errorf("%s: not compiled", r.ID)
		}
		if !strings.Contains(r.Source, c.Upstream.Commit) || !strings.Contains(r.Source, "pkg/rules/") {
			t.Errorf("%s: source %q does not name the pinned upstream file", r.ID, r.Source)
		}
		if len(r.Redact) != 2 {
			t.Errorf("%s: redact = %v, want [head tail]", r.ID, r.Redact)
		}
	}
	if !seen["ghost.aws.1"] || !seen["ghost.cert.1"] || !seen["ghost.ssh.1"] {
		t.Fatal("expected AWS and private-key rules in the corpus")
	}
}

// A private key header carries literal spaces; a conversion that strips them
// makes the rule dead. These four rules are the reason the conversion preserves
// spaces in patterns that do not opt into (?x).
func TestPrivateKeyRulesMatchPEMHeaders(t *testing.T) {
	c := mustCorpus(t)
	body := b64token(200, 7)
	for _, tc := range []struct{ name, data, rule string }{
		{"pkcs8", "-----BEGIN PRIVATE KEY-----" + body + "-----END PRIVATE KEY-----", "ghost.cert.1"},
		{"rsa", "-----BEGIN RSA PRIVATE KEY-----" + body + "-----END RSA PRIVATE KEY-----", "ghost.cert.1"},
		{"openssh", "-----BEGIN OPENSSH PRIVATE KEY-----" + body + "-----END OPENSSH PRIVATE KEY-----", "ghost.ssh.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := byRule(c.ScanBytes("id_rsa", []byte(tc.data)), tc.rule)
			if len(got) != 1 {
				t.Fatalf("%s: %d findings, want 1", tc.rule, len(got))
			}
			if got[0].Severity != "critical" {
				t.Errorf("severity = %q, want critical", got[0].Severity)
			}
			if strings.Contains(got[0].Redacted, body) {
				t.Error("redacted value contains the key body")
			}
		})
	}
}

func TestFindsAWSKeyAndRedacts(t *testing.T) {
	c := mustCorpus(t)
	secret := token(40, 1)
	input := "line one\nexport AWS_SECRET_ACCESS_KEY=\"" + secret + "\"\nline three\n"
	fs := c.ScanBytes("deploy.env", []byte(input))
	got := byRule(fs, "ghost.aws.1")
	if len(got) != 1 {
		t.Fatalf("%d AWS findings, want 1 (all: %+v)", len(got), fs)
	}
	f := got[0]
	if f.File != "deploy.env" || f.Line != 2 {
		t.Errorf("location = %s:%d, want deploy.env:2", f.File, f.Line)
	}
	wantCol := strings.Index(input, secret) - strings.Index(input, "export") + 1
	if f.Column != wantCol {
		t.Errorf("column = %d, want %d", f.Column, wantCol)
	}
	if f.Redacted == secret || strings.Contains(f.Redacted, secret) {
		t.Errorf("redacted %q reveals the secret", f.Redacted)
	}
	if !strings.HasPrefix(f.Redacted, secret[:4]) || !strings.HasSuffix(f.Redacted, secret[len(secret)-4:]) {
		t.Errorf("redacted %q does not keep the declared [4,4] head/tail", f.Redacted)
	}
	sum := sha256.Sum256([]byte("artex-secret:" + secret))
	if want := hex.EncodeToString(sum[:]); f.SecretHash != want {
		t.Errorf("secret hash = %s, want %s", f.SecretHash, want)
	}
	if strings.Contains(f.Evidence, secret) {
		t.Errorf("evidence leaks the secret: %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, f.Redacted) {
		t.Errorf("evidence %q does not show the redacted value", f.Evidence)
	}
	if f.Severity != "high" || f.Confidence != 0.9 {
		t.Errorf("severity/confidence = %s/%v, want high/0.9", f.Severity, f.Confidence)
	}
	if f.Entropy < 4.1 {
		t.Errorf("entropy = %v, want >= the rule threshold 4.1", f.Entropy)
	}
}

func TestEntropyGateRejectsLowEntropyValue(t *testing.T) {
	c := mustCorpus(t)
	low := "password = " + strings.Repeat("a", 32)
	if fs := byRule(c.ScanBytes("a.conf", []byte(low)), "ghost.generic.3"); len(fs) != 0 {
		t.Fatalf("low-entropy value passed the 3.5 gate: %+v", fs)
	}
	high := "password = " + token(32, 3)
	fs := byRule(c.ScanBytes("b.conf", []byte(high)), "ghost.generic.3")
	if len(fs) != 1 {
		t.Fatalf("%d findings for a high-entropy password, want 1", len(fs))
	}
	if fs[0].Severity != "low" {
		t.Errorf("generic rule severity = %q, want low", fs[0].Severity)
	}
}

func TestDedupSameRuleAndSecret(t *testing.T) {
	c := mustCorpus(t)
	secret := token(40, 11)
	input := "AWS_SECRET_ACCESS_KEY=" + secret + "\nAWS_SECRET_ACCESS_KEY=" + secret + "\n" +
		"AWS_SECRET_ACCESS_KEY=" + token(40, 12) + "\n"
	fs := byRule(c.ScanBytes("dup.env", []byte(input)), "ghost.aws.1")
	if len(fs) != 2 {
		t.Fatalf("%d findings, want 2 (one per distinct secret)", len(fs))
	}
	if fs[0].SecretHash == fs[1].SecretHash {
		t.Fatal("the two findings describe the same secret")
	}
}

func TestScanDirSkipsBinaryLargeAndVendorDirs(t *testing.T) {
	dir := t.TempDir()
	secret := token(40, 21)
	must := func(rel string, data []byte) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(filepath.Join("config", "app.env"), []byte("AWS_SECRET_ACCESS_KEY="+secret+"\n"))
	must(filepath.Join("node_modules", "pkg", "index.js"), []byte("AWS_SECRET_ACCESS_KEY="+token(40, 22)+"\n"))
	must(filepath.Join("blob.bin"), append([]byte("AWS_SECRET_ACCESS_KEY="+token(40, 23)), 0, 1, 2))
	must(filepath.Join("huge.txt"), []byte(strings.Repeat("AWS_SECRET_ACCESS_KEY="+token(40, 24)+"\n", 60)))

	c := mustCorpus(t)
	rep, err := c.ScanDir(context.Background(), dir, Options{MaxFileBytes: 1024})
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("%d findings, want only config/app.env: %+v", len(rep.Findings), rep.Findings)
	}
	if got := rep.Findings[0].File; got != filepath.Join("config", "app.env") {
		t.Errorf("file = %q, want config/app.env relative to the scan root", got)
	}
	if rep.Skipped["binary_content"] == 0 {
		t.Errorf("binary_content skip not counted: %+v", rep.Skipped)
	}
	if rep.Skipped["file_too_large"] == 0 {
		t.Errorf("file_too_large skip not counted: %+v", rep.Skipped)
	}
	if strings.Contains(mustJSON(t, rep), secret) {
		t.Error("the report contains the raw secret")
	}
}

func TestScanDirRelativePathsRespectSymlinkFreeWalk(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one.env"), []byte("AWS_SECRET_ACCESS_KEY="+token(40, 31)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := mustCorpus(t).ScanDir(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("no findings in the only candidate file")
	}
	if rep.FilesScanned != 1 || rep.FilesSkipped != 0 {
		t.Errorf("files scanned/skipped = %d/%d, want 1/0", rep.FilesScanned, rep.FilesSkipped)
	}
	if rep.Findings[0].File != "one.env" {
		t.Errorf("file = %q, want one.env", rep.Findings[0].File)
	}
}

func TestScanDirCancelledContext(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := mustCorpus(t).ScanDir(ctx, dir, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestMaxFindingsCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 4; i++ {
		name := filepath.Join(dir, "f"+string(rune('a'+i))+".env")
		if err := os.WriteFile(name, []byte("AWS_SECRET_ACCESS_KEY="+token(40, uint32(100+i))+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := mustCorpus(t).ScanDir(context.Background(), dir, Options{MaxFindings: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("%d findings, want the MaxFindings cap of 2", len(rep.Findings))
	}
	if !rep.Truncated {
		t.Error("report is not marked truncated although the finding cap stopped the walk")
	}
}

func TestSeverityTable(t *testing.T) {
	cases := []struct {
		rule Rule
		want string
	}{
		{Rule{ID: "ghost.cert.9", Tags: []string{"cert"}}, "critical"},
		{Rule{ID: "ghost.ssh.9", Tags: []string{"ssh"}}, "critical"},
		{Rule{ID: "ghost.generic.9", Tags: []string{"generic"}}, "low"},
		{Rule{ID: "ghost.x.1", Name: "Stripe Webhook Secret"}, "medium"},
		{Rule{ID: "ghost.openai.2", Name: "OpenAI Admin API Key"}, "critical"},
		{Rule{ID: "ghost.aws.1", Name: "AWS Secret Access Key"}, "high"},
	}
	for _, tc := range cases {
		if got := RuleSeverity(tc.rule); got != tc.want {
			t.Errorf("%s: severity = %q, want %q", tc.rule.ID, got, tc.want)
		}
	}
}

func TestScanFileRejectsNonRegular(t *testing.T) {
	c := mustCorpus(t)
	dir := t.TempDir()
	if _, err := c.ScanFile(dir, "dir", Options{}); err == nil {
		t.Fatal("scanning a directory as a file did not fail")
	}
}

func TestEvidenceMasksCoLocatedSecrets(t *testing.T) {
	c := mustCorpus(t)
	aws := token(40, 51)
	pat := token(36, 52)
	input := "AWS_SECRET_ACCESS_KEY=" + aws + " GITHUB_TOKEN=ghp_" + pat + "\n"
	fs := c.ScanBytes("both.env", []byte(input))
	awsFindings := byRule(fs, "ghost.aws.1")
	ghFindings := byRule(fs, "ghost.github.1")
	if len(awsFindings) != 1 || len(ghFindings) != 1 {
		t.Fatalf("findings = %d aws, %d github, want 1 each (%+v)", len(awsFindings), len(ghFindings), fs)
	}
	if strings.Contains(awsFindings[0].Evidence, pat) {
		t.Errorf("the AWS excerpt leaks the GitHub token: %q", awsFindings[0].Evidence)
	}
	if strings.Contains(ghFindings[0].Evidence, aws) {
		t.Errorf("the GitHub excerpt leaks the AWS key: %q", ghFindings[0].Evidence)
	}
	if !strings.Contains(awsFindings[0].Evidence, awsFindings[0].Redacted) {
		t.Errorf("the AWS excerpt does not show its own redacted value: %q", awsFindings[0].Evidence)
	}
}

func TestNoRawSecretInJSON(t *testing.T) {
	c := mustCorpus(t)
	secret := token(40, 41)
	sum := sha256.Sum256([]byte(secret))
	fs := c.ScanBytes("x.env", []byte("AWS_SECRET_ACCESS_KEY="+secret))
	blob := mustJSON(t, fs)
	if strings.Contains(blob, secret) {
		t.Fatal("JSON findings contain the raw secret")
	}
	if strings.Contains(blob, hex.EncodeToString(sum[:])) {
		t.Error("the finding carries an unsalted hash of the secret")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
