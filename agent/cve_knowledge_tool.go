package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/cvekb"
	actool "github.com/Autumn-27/norma/tool"
)

// cve_lookup is the read-only face of the curated CVE corpus. It answers from
// recorded facts (asset fingerprints, dependency findings) and returns the
// entry's safe verification template as inputs to verify_finding. It sends no
// traffic, records nothing and changes no state.
const cveLookupToolName = "cve_lookup"

// cveIntelLookup, when wired by the server, adds NVD/KEV/EPSS/Exploit-DB
// context (CVSS, known-exploited flag, exploitation probability, public exploit
// counts) to cve_lookup results. It is read-only.
var cveIntelLookup func(ctx context.Context, cves []string) map[string]any

// SetCVEIntelLookup installs the threat-intel enricher. nil = curated facts only.
func SetCVEIntelLookup(fn func(ctx context.Context, cves []string) map[string]any) {
	cveIntelLookup = fn
}

// cveAutomatch, when wired by the server, evaluates the task's recorded
// product/version fingerprints against the affected ranges NVD publishes and
// returns the same payload as /api/tasks/{id}/cve-intel. Read-only.
var cveAutomatch func(ctx context.Context, taskID int64) (map[string]any, error)

// SetCVEAutomatch installs the automated NVD matcher. nil = curated facts only.
func SetCVEAutomatch(fn func(ctx context.Context, taskID int64) (map[string]any, error)) {
	cveAutomatch = fn
}

// SetCVELoader injects the recorded-input source used by cve_lookup. Production
// leaves it nil (the asset store is used); tests use it without PostgreSQL.
func (t *ToolSet) SetCVELoader(fn func(taskID int64) ([]cvekb.Asset, []cvekb.Finding, error)) {
	t.cveLoader = fn
}

func (t *ToolSet) cveInput(taskID int64) ([]cvekb.Asset, []cvekb.Finding, error) {
	if t.cveLoader != nil {
		return t.cveLoader(taskID)
	}
	if t.as == nil {
		return nil, nil, errNoAssetStore
	}
	return t.as.CVEMatchInput(taskID)
}

func (t *ToolSet) cveLookup() actool.CoreTool {
	return readTool(cveLookupToolName,
		"Look up curated, reviewed knowledge for known CVEs that may apply to this task's recorded assets and dependency findings. The corpus is compiled into the platform (no downloads, no automatic updates, no exploit code): each entry names the product, the affected version ranges (or the advisory's fixed-build list), the official references, remediation, and either a safe non-destructive check or the reason no automated check is offered. Matching is deterministic: an asset technology/service/app/page signal names the product (with the adjacent version when present), and a recorded dependency finding that names the CVE counts as evidence. status is affected (version in range or a finding names the CVE), review (product present, version needs a human/advisory comparison), or not_affected (excluded unless include_not_affected). The `check` block is a template for verify_finding (probe, path, proof marker or OOB payload); it is only executable when the asset gives a URL. requires_approval means the check reads a system file or needs an out-of-band callback: ask the operator, then pass approve_intrusive/approve_oob yourself only with their approval. Manual-only entries (RCE/DoS classes) carry no payload: verify the version and deployment shape. A match is a lead, not a finding; a verdict comes only from verify_finding. The result also carries nvd_matches: automated NVD CPE version-range evaluation over this task's recorded assets and CVE-naming findings, independent of the curated corpus. Read-only.",
		obj(map[string]any{
			"cve":                  str("only this CVE id (for example CVE-2021-41773)"),
			"product":              str("only entries whose product matches this name or alias (for example log4j)"),
			"limit":                intp("maximum matches (default 20, capped at 50)"),
			"include_not_affected": boolp("also report assets whose version is outside the affected ranges (default false)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVE                string `json:"cve"`
				Product            string `json:"product"`
				Limit              int    `json:"limit"`
				IncludeNotAffected bool   `json:"include_not_affected"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("cve_lookup runs inside a task: it matches this task's recorded assets and findings"), nil
			}
			assets, findings, err := t.cveInput(t.taskID)
			if err != nil {
				if errors.Is(err, errNoAssetStore) {
					return actool.Errorf("cve_lookup is unavailable: " + err.Error()), nil
				}
				return actool.Errorf(fmt.Sprintf("cannot read the recorded facts for task %d: %v", t.taskID, err)), nil
			}
			corpus, err := cvekb.Load()
			if err != nil {
				// The embedded corpus is validated at build time; this would mean
				// a broken release, so say so plainly instead of returning no matches.
				return actool.Errorf("the curated CVE corpus failed to load: " + err.Error()), nil
			}
			res := cvekb.Lookup(corpus, assets, findings, cvekb.Filters{
				CVE:                a.CVE,
				Product:            a.Product,
				Limit:              a.Limit,
				IncludeNotAffected: a.IncludeNotAffected,
			})
			out := map[string]any{
				"corpus": map[string]any{
					"version": corpus.Version,
					"sha256":  cvekb.SHA256(),
					"entries": len(corpus.Entries),
				},
				"count":   len(res.Matches),
				"matches": res.Matches,
				"note": "status=affected means the recorded version is in range or a recorded finding names the CVE; it is a lead, not a finding. " +
					"To verify, pass the check.verify_finding object to verify_finding (add finding_id and a baseline if needed); intrusive/oob checks still need approve_intrusive/approve_oob after operator approval. " +
					"Manual-only entries intentionally carry no payload. No curated entry matched does NOT mean the target is clean.",
			}
			if res.Truncated {
				out["truncated"] = true
			}
			out["assets_seen"] = len(assets)
			out["findings_seen"] = len(findings)
			if cveIntelLookup != nil {
				cves := make([]string, 0, len(res.Matches))
				for _, m := range res.Matches {
					cves = append(cves, m.CVE)
				}
				if intel := cveIntelLookup(ctx, cves); len(intel) > 0 {
					out["intel"] = intel
					out["intel_note"] = "CVSS comes from NVD, kev marks CISA known-exploited entries, epss is the exploitation probability, exploits counts public Exploit-DB references. These enrich the lead; they do not verify it."
				}
			}
			if cveAutomatch != nil {
				if auto, aerr := cveAutomatch(ctx, t.taskID); aerr == nil && auto != nil {
					out["nvd_matches"] = auto["matches"]
					out["nvd_assets_seen"] = auto["assets_seen"]
					out["nvd_findings_recorded"] = auto["findings_recorded"]
					out["nvd_note"] = "Automated NVD checks over the task's recorded assets and findings. nvd_matches is independent of the curated corpus: each entry compares a recorded product/version with the affected ranges NVD publishes (status=affected is a deterministic lead, status=review needs a version or a human comparison). No exploit was downloaded or executed."
				}
			}
			if leads := t.knowledgeLeads(); leads != nil {
				out["local_vulnerability_leads"] = leads
			}
			return jsonResult(out)
		})
}
