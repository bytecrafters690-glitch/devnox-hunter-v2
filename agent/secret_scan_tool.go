package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secretscan"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// secretScanMaxRecorded caps findings written by one scan.
	secretScanMaxRecorded = 200
	// secretScanMaxListed caps the findings echoed in the tool result.
	secretScanMaxListed = 200
)

// SetSecretScanner overrides the compiled rule corpus. Tests inject a corpus;
// nil loads the embedded rules once per process.
func (t *ToolSet) SetSecretScanner(c *secretscan.Corpus) { t.secretScanner = c }

func (t *ToolSet) secretCorpus() (*secretscan.Corpus, error) {
	if t.secretScanner != nil {
		return t.secretScanner, nil
	}
	return secretscan.Load()
}

// secretScan looks for credentials in the project the run checked out. It
// reports every match in redacted form only: the raw value is never returned,
// logged or recorded, and a finding keeps a salted hash for de-duplication.
func (t *ToolSet) secretScan() actool.CoreTool {
	const name = "secret_scan"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Scan a checked-out project for hard-coded credentials with a vendored, reviewed rule corpus (AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, SendGrid, npm, PyPI, Telegram, PostgreSQL, MySQL, Twilio, Mailgun, PEM private keys, SSH keys and generic secret/password/JWT assignments).\n" +
			"path is a directory relative to your working directory (default \".\"), scanned recursively. Paths outside the working directory, and symlinks leading out of it, are refused. Vendor and VCS directories (.git, node_modules, .venv, …) are skipped; files over 2 MiB, binary files and non-regular files are skipped and counted.\n" +
			"The raw secret is NEVER returned or recorded. Every hit carries the rule id, file, line, column, a redacted rendering (declared head/tail characters only), a salted SHA-256 of the value, the Shannon entropy, a confidence and the matching line with the value replaced.\n" +
			"Only values meeting the rule's entropy threshold are reported, and a generic rule's hit is dropped when a specific rule already matched the same span. Findings are recorded (vulnclass secret) with record_findings (default true); re-running the same scan in the same task does not duplicate them. At most " + strconv.Itoa(secretScanMaxRecorded) + " findings are recorded per call.\n" +
			"status is one of: no_secrets (scan completed, nothing found) or secrets_found (scan completed, findings returned and recorded). A scan error (for example a path that does not exist or is outside the working directory) is returned as an error, not as a clean result.\n" +
			"Returns: {status, path, rule_count, files_scanned, files_skipped, skipped, findings_found, severity_counts, findings:[...], recorded_findings, existing_findings, finding_errors, truncated}",
		Schema: obj(map[string]any{
			"path":            str("directory to scan recursively, relative to your working directory; default \".\""),
			"record_findings": map[string]any{"type": "boolean", "description": "record redacted hits as DEVNOX HUNTER findings (vulnclass secret); default true"},
			"intent_id":       idp("optional: the current intent id, linked to the recorded findings"),
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runSecretScan(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runSecretScan(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		Path           string          `json:"path"`
		RecordFindings *bool           `json:"record_findings"`
		IntentID       json.RawMessage `json:"intent_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	p := strings.TrimSpace(a.Path)
	if p == "" {
		p = "."
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	w, err := openWorkRoot(t.workBase, dir)
	if err != nil {
		return actool.Errorf("secret_scan: " + err.Error()), nil
	}
	abs, err := resolveDepPath(w, p, true)
	if err != nil {
		return actool.Errorf("secret_scan: " + err.Error()), nil
	}
	relDir, err := filepath.Rel(w.dir, abs)
	if err != nil {
		return actool.Errorf("secret_scan: " + err.Error()), nil
	}

	corpus, err := t.secretCorpus()
	if err != nil {
		return actool.Errorf("secret_scan: the rule corpus is unavailable: " + err.Error()), nil
	}
	rep, err := corpus.ScanDir(ctx, abs, secretscan.Options{})
	if err != nil {
		return actool.Errorf("secret_scan: " + err.Error()), nil
	}

	findings := rep.Findings
	if len(findings) > secretScanMaxListed {
		findings = findings[:secretScanMaxListed]
	}
	counts := map[string]int{}
	listed := make([]map[string]any, 0, len(findings))
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	for _, f := range findings {
		listed = append(listed, map[string]any{
			"rule_id":     f.RuleID,
			"rule_name":   f.RuleName,
			"file":        relScanFile(relDir, f.File),
			"line":        f.Line,
			"column":      f.Column,
			"severity":    f.Severity,
			"confidence":  f.Confidence,
			"entropy":     f.Entropy,
			"redacted":    f.Redacted,
			"secret_hash": f.SecretHash,
			"evidence":    f.Evidence,
		})
	}
	status := "no_secrets"
	if len(rep.Findings) > 0 {
		status = "secrets_found"
	}
	out := map[string]any{
		"status":           status,
		"path":             p,
		"rule_count":       len(corpus.Rules),
		"files_scanned":    rep.FilesScanned,
		"files_skipped":    rep.FilesSkipped,
		"findings_found":   len(rep.Findings),
		"severity_counts":  counts,
		"findings":         listed,
		"truncated":        rep.Truncated || len(rep.Findings) > secretScanMaxListed,
		"redaction_notice": "every value is redacted at scan time; the raw secret is not available to this tool, the model, the log or the database",
	}
	if len(rep.Skipped) > 0 {
		out["skipped"] = rep.Skipped
	}
	if len(rep.Errors) > 0 {
		out["scan_errors"] = rep.Errors
	}

	record := a.RecordFindings == nil || *a.RecordFindings
	if record && len(rep.Findings) > 0 {
		recorded, existing, errs := t.recordSecretFindings(ctx, rep.Findings, relDir, pid(a.IntentID))
		out["recorded_findings"] = recorded
		out["existing_findings"] = existing
		if len(errs) > 0 {
			out["finding_errors"] = errs
		}
	}
	return jsonResult(out)
}

// relScanFile names a hit by its path under the working directory, whatever
// subdirectory was scanned.
func relScanFile(relDir, file string) string {
	if relDir == "." || relDir == "" {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(filepath.Join(relDir, file))
}

// recordSecretFindings writes one finding per redacted hit. Only the redacted
// rendering, the salted hash and the location reach the database.
func (t *ToolSet) recordSecretFindings(ctx context.Context, fs []secretscan.Finding, relDir string, intentID int64) (recorded, existing int, errs []string) {
	names, err := t.findingNames()
	if err != nil {
		return 0, 0, []string{"list existing findings: " + err.Error()}
	}
	for _, f := range fs {
		file := relScanFile(relDir, f.File)
		name := secretFindingName(f, file)
		if names[name] {
			existing++
			continue
		}
		if recorded >= secretScanMaxRecorded {
			errs = append(errs, fmt.Sprintf("finding cap of %d reached; remaining hits were not recorded", secretScanMaxRecorded))
			return recorded, existing, errs
		}
		input := db.RecordFindingInput{
			TaskID:    t.taskID,
			IntentID:  intentID,
			VulnClass: "secret",
			Name:      name,
			Severity:  f.Severity,
			Summary:   secretFindingSummary(f, file),
			Evidence:  secretFindingEvidence(f, file),
			Worker:    t.worker,
			Dedup:     true, // a repeated scan returns the existing finding
		}
		var rec *db.RecordedFinding
		var rerr error
		if t.findingRecorder != nil {
			rec, rerr = t.findingRecorder.Record(ctx, input, nil)
		} else {
			rec, rerr = t.ts.RecordFinding(ctx, input)
		}
		if rerr != nil {
			errs = append(errs, name+": "+rerr.Error())
			continue
		}
		names[name] = true
		if rec != nil && rec.Deduplicated {
			existing++
			continue
		}
		recorded++
		t.writes.Findings++
		if t.notifyFinding != nil {
			iid := intentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, input.Summary)
		} else if t.notify != nil {
			t.notify()
		}
	}
	return recorded, existing, errs
}

func secretFindingName(f secretscan.Finding, file string) string {
	name := fmt.Sprintf("Exposed credential: %s in %s:%d", f.RuleName, file, f.Line)
	return truncateRunes(name, 200)
}

func secretFindingSummary(f secretscan.Finding, file string) string {
	return truncateRunes(fmt.Sprintf("%s (%s) found in %s:%d — redacted value %s, entropy %.2f, confidence %.2f, severity %s",
		f.RuleName, f.RuleID, file, f.Line, f.Redacted, f.Entropy, f.Confidence, f.Severity), 1000)
}

func secretFindingEvidence(f secretscan.Finding, file string) string {
	var b strings.Builder
	b.WriteString("Local secret scan\n")
	fmt.Fprintf(&b, "Rule: %s (%s)\n", f.RuleName, f.RuleID)
	if f.Description != "" {
		fmt.Fprintf(&b, "Description: %s\n", f.Description)
	}
	fmt.Fprintf(&b, "Location: %s:%d:%d\n", file, f.Line, f.Column)
	fmt.Fprintf(&b, "Redacted value: %s\n", f.Redacted)
	fmt.Fprintf(&b, "Value hash: sha256(\"artex-secret:\"+value) = %s\n", f.SecretHash)
	fmt.Fprintf(&b, "Entropy: %.2f bits/char, confidence %.2f, severity %s\n", f.Entropy, f.Confidence, f.Severity)
	if len(f.Tags) > 0 {
		fmt.Fprintf(&b, "Tags: %s\n", strings.Join(f.Tags, ", "))
	}
	if f.Source != "" {
		fmt.Fprintf(&b, "Rule source: %s\n", f.Source)
	}
	if f.Evidence != "" {
		fmt.Fprintf(&b, "Line (secret replaced): %s\n", f.Evidence)
	}
	b.WriteString("The raw secret is withheld: redact it from the file and rotate the credential.")
	return b.String()
}
