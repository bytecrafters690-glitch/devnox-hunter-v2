package agent

// Payload authoring loop tools (Step 8). Payloads are data rows in
// payload_library, never inline strings: payload_select picks deterministically
// by (class, tech, param_type); payload_author persists agent-authored rows at
// confidence 0.3 (verify_hint mandatory); payload_outcome feeds hit/miss back so
// effective confidence promotes proven payloads and decays misses;
// exploit_package turns a verified finding + its stored verification exchanges
// into a re-runnable exploits/ package inside the run's work directory.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) payloadSelect() actool.CoreTool {
	const name = "payload_select"
	return t.readExpTool(name,
		"Deterministically select payloads from the task-shared payload library for a vulnerability class. Matching tiers, best first: exact class+tech+param_type, then class+tech, then class+param_type, then class-only; ties break on effective confidence (stored confidence promoted by hits, decayed by misses). Returns payload rows with id, payload, encoding, requires, mutates, oob, verify_hint, expected_signal, confidence, source (seed|authored), hit/miss counts. Use the returned payload_id with payload_outcome after the attempt resolves. If nothing matches, author one with payload_author instead of improvising inline.",
		obj(map[string]any{
			"class":      str("vulnerability class, e.g. sqli, xss, ssrf, xxe, lfi, cmdi, ssti, open_redirect, crlf, auth_bypass, jwt, graphql, mass_assignment, hpp"),
			"tech":       str("optional target technology hint, comma-separated, e.g. mysql,jinja2,php"),
			"param_type": str("optional parameter kind, e.g. query, body, header, path"),
			"limit":      map[string]any{"type": "integer", "description": "max rows to return (default 5, max 20)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Class     string `json:"class"`
				Tech      string `json:"tech"`
				ParamType string `json:"param_type"`
				Limit     int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid payload_select input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Class) == "" {
				return actool.Errorf("class is required"), nil
			}
			rows, err := t.ts.SelectPayloads(ctx, db.PayloadSelectInput{
				Class: a.Class, Tech: a.Tech, ParamType: a.ParamType, Limit: a.Limit,
			})
			if err != nil {
				return actool.Errorf("payload_select failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(rows))
			for _, p := range rows {
				out = append(out, payloadJSON(p))
			}
			return jsonResult(map[string]any{
				"class": a.Class, "count": len(out), "payloads": out,
				"note": "rows are ordered best-tier first; empty result means author one with payload_author",
			})
		})
}

func (t *ToolSet) payloadAuthor() actool.CoreTool {
	const name = "payload_author"
	return t.writeExpTool(name,
		"Author and persist a new payload into the shared payload library when payload_select has no adequate row. Authored payloads start at confidence 0.3, source='authored', and are promoted only by recorded hits (payload_outcome). You MUST state the vulnerability class, the minimal payload form, the expected signal, and a verify_hint describing how to confirm it works (baseline vs attack comparison, marker, OOB callback, etc.). Do not invent CVE ids; mark unverified assumptions in expected_signal. Mutating payloads (writes, account changes) must set mutates=true.",
		obj(map[string]any{
			"class":           str("vulnerability class"),
			"tech":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "technologies this payload targets, e.g. [\"mysql\"]"},
			"param_type":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "parameter kinds, e.g. [\"query\"]"},
			"payload":         str("the minimal payload string"),
			"encoding":        str("encoding applied before sending: raw|url|base64|double_url|unicode (default raw)"),
			"requires":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "preconditions, e.g. [\"oob\",\"json\"]"},
			"mutates":         map[string]any{"type": "boolean", "description": "true if the payload changes target state"},
			"oob":             map[string]any{"type": "boolean", "description": "true if confirmation needs an OOB callback"},
			"verify_hint":     str("REQUIRED: how to confirm this payload works (comparison, marker, callback)"),
			"expected_signal": str("the observable signal that means success"),
		}, "class", "payload", "verify_hint"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Class          string   `json:"class"`
				Tech           []string `json:"tech"`
				ParamType      []string `json:"param_type"`
				Payload        string   `json:"payload"`
				Encoding       string   `json:"encoding"`
				Requires       []string `json:"requires"`
				Mutates        bool     `json:"mutates"`
				OOB            bool     `json:"oob"`
				VerifyHint     string   `json:"verify_hint"`
				ExpectedSignal string   `json:"expected_signal"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid payload_author input: " + err.Error()), nil
			}
			var taskID *int64
			if t.taskID > 0 {
				id := t.taskID
				taskID = &id
			}
			p, err := t.ts.InsertAuthoredPayload(ctx, db.PayloadAuthorInput{
				Class: a.Class, Tech: a.Tech, ParamType: a.ParamType, Payload: a.Payload,
				Encoding: a.Encoding, Requires: a.Requires, Mutates: a.Mutates, OOB: a.OOB,
				VerifyHint: a.VerifyHint, ExpectedSignal: a.ExpectedSignal,
				Author: t.worker, TaskID: taskID,
			})
			if err != nil {
				return actool.Errorf("payload_author failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"payload": payloadJSON(p),
				"note":    "authored at confidence 0.3; call payload_outcome with hit or miss once the attempt resolves",
			})
		})
}

func (t *ToolSet) payloadOutcome() actool.CoreTool {
	const name = "payload_outcome"
	return t.writeExpTool(name,
		"Record whether a payload_library row worked: outcome 'hit' when the payload produced its expected signal (verified finding, confirmed diff divergence attributable to it, OOB callback), 'miss' when it was tried and produced nothing. Hits promote the payload's effective confidence; misses decay it. Call once per payload attempt, with the payload_id returned by payload_select or payload_author.",
		obj(map[string]any{
			"payload_id": map[string]any{"type": "integer", "description": "payload_library id"},
			"outcome":    map[string]any{"type": "string", "enum": []string{"hit", "miss"}, "description": "hit = expected signal observed; miss = tried, nothing"},
		}, "payload_id", "outcome"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PayloadID int64  `json:"payload_id"`
				Outcome   string `json:"outcome"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid payload_outcome input: " + err.Error()), nil
			}
			if a.PayloadID <= 0 {
				return actool.Errorf("payload_id is required"), nil
			}
			if a.Outcome != "hit" && a.Outcome != "miss" {
				return actool.Errorf("outcome must be hit or miss"), nil
			}
			p, err := t.ts.RecordPayloadOutcome(ctx, a.PayloadID, a.Outcome == "hit")
			if err != nil {
				return actool.Errorf("payload_outcome failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"payload": payloadJSON(p),
				"note":    "hit_count/miss_count and confidence updated; effective confidence = confidence +0.10*hits -0.05*misses",
			})
		})
}

// exploitPackage turns a finding plus its latest stored verification exchanges
// into a re-runnable package under the run's working directory:
// exploits/finding-<id>/{README.md,finding.json,request.json,body.bin,reproduce.sh}.
func (t *ToolSet) exploitPackage() actool.CoreTool {
	const name = "exploit_package"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Package a finding into a re-runnable exploit directory inside your working directory: exploits/finding-<id>/ containing README.md (summary, severity, verification state and reasoning), finding.json (the stored finding row), the verification exchanges as request.json (+ body file when a request body exists), and reproduce.sh — a curl script replaying the test request captured by the latest verification run (credential headers are already redacted in stored evidence; re-supply live credentials via env vars). Use after verify_finding confirms a finding, or to hand a candidate to the verifier. Returns the written paths.",
		Schema: obj(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "findings.id to package"},
		}, "finding_id"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runExploitPackage(ctx, in, tc)
			})(ctx, in)
		},
	})
}

type storedExchange struct {
	Side    string `json:"side"`
	Request struct {
		Method string            `json:"method"`
		URL    string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Body   string            `json:"body"`
	} `json:"request"`
	Response struct {
		Status int `json:"status"`
	} `json:"response"`
}

func (t *ToolSet) runExploitPackage(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid exploit_package input: " + err.Error()), nil
	}
	if a.FindingID <= 0 {
		return actool.Errorf("finding_id is required"), nil
	}
	f, err := t.ts.Finding(a.FindingID)
	if err != nil {
		return actool.Errorf("exploit_package: finding lookup failed: " + err.Error()), nil
	}
	if f == nil {
		return actool.Errorf(fmt.Sprintf("finding %d not found", a.FindingID)), nil
	}
	vers, err := t.ts.ListVerifications(ctx, a.FindingID)
	if err != nil {
		return actool.Errorf("exploit_package: verification lookup failed: " + err.Error()), nil
	}

	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	w, err := openWorkRoot(t.workBase, dir)
	if err != nil {
		return actool.Errorf("exploit_package: " + err.Error()), nil
	}
	rel := filepath.Join("exploits", fmt.Sprintf("finding-%d", a.FindingID))

	// finding.json — the full stored row.
	fjson, _ := json.MarshalIndent(f, "", "  ")
	files := map[string][]byte{
		filepath.Join(rel, "finding.json"): fjson,
	}

	// README.md — human-readable package doc.
	files[filepath.Join(rel, "README.md")] = []byte(exploitReadme(f, vers))

	// Verification exchanges → request.json + reproduce.sh.
	var exchanges []storedExchange
	if len(vers) > 0 {
		_ = json.Unmarshal(vers[0].Evidence, &exchanges)
	}
	req := pickTestExchange(exchanges)
	if req != nil {
		raw, _ := json.MarshalIndent(req, "", "  ")
		files[filepath.Join(rel, "request.json")] = raw
		files[filepath.Join(rel, "reproduce.sh")] = []byte(exploitReproduceSh(req))
		if req.Request.Body != "" {
			files[filepath.Join(rel, "body.bin")] = []byte(req.Request.Body)
		}
	}

	written := make([]string, 0, len(files))
	for name, data := range files {
		if err := w.writeFile(name, data); err != nil {
			return actool.Errorf(fmt.Sprintf("exploit_package: write %s: %v", name, err)), nil
		}
		written = append(written, name)
	}
	sort.Strings(written)
	out := map[string]any{
		"finding_id": a.FindingID,
		"dir":        rel,
		"files":      written,
		"has_replay": req != nil,
		"note":       "reproduce.sh replays the stored verification test request; credential headers are redacted in evidence — export live values via env before running outside the platform",
	}
	return jsonResult(out)
}

func pickTestExchange(ex []storedExchange) *storedExchange {
	for i := range ex {
		if ex[i].Side == "test" {
			return &ex[i]
		}
	}
	if len(ex) > 0 {
		return &ex[0]
	}
	return nil
}

func exploitReadme(f *db.DBFinding, vers []*db.FindingVerificationRun) string {
	var b strings.Builder
	name := f.Name
	if name == "" {
		name = f.VulnClass
	}
	fmt.Fprintf(&b, "# %s\n\n", name)
	fmt.Fprintf(&b, "- **Class:** %s\n- **Severity:** %s\n- **Status:** %s\n- **PoE level:** %d\n- **Verification:** %s\n",
		f.VulnClass, f.Severity, f.Status, f.PoELevel, f.VerificationStatus)
	if f.TaskID != nil {
		fmt.Fprintf(&b, "- **Task:** %d\n", *f.TaskID)
	}
	if f.Summary != "" {
		fmt.Fprintf(&b, "\n## Summary\n\n%s\n", f.Summary)
	}
	if f.Evidence != "" {
		fmt.Fprintf(&b, "\n## Evidence\n\n%s\n", f.Evidence)
	}
	if len(vers) > 0 {
		v := vers[0]
		fmt.Fprintf(&b, "\n## Latest verification (id %d)\n\n- state: %s\n- probe: %s\n- poe: %d\n- confidence: %.2f\n", v.ID, v.State, v.Probe, v.POE, v.Confidence)
		if v.Reasoning != "" {
			fmt.Fprintf(&b, "\n%s\n", v.Reasoning)
		}
	}
	if f.Report != "" {
		fmt.Fprintf(&b, "\n## Report\n\n%s\n", f.Report)
	}
	return b.String()
}

func exploitReproduceSh(ex *storedExchange) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Replays the verification test request stored for this finding.\n")
	b.WriteString("# Credential-bearing headers are redacted in stored evidence; export live\n")
	b.WriteString("# values before running outside the platform: export COOKIE=... AUTH=...\n")
	b.WriteString("set -eu\ncd \"$(dirname \"$0\")\"\n\n")
	method := strings.ToUpper(ex.Request.Method)
	if method == "" {
		method = "GET"
	}
	b.WriteString("METHOD=" + shellQuote(method) + "\n")
	b.WriteString("URL=" + shellQuote(ex.Request.URL) + "\n\n")
	b.WriteString("ARGS=\n")
	keys := make([]string, 0, len(ex.Request.Headers))
	for k := range ex.Request.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "authorization" {
			continue // redacted placeholders — operator supplies live values
		}
		fmt.Fprintf(&b, "ARGS=\"$ARGS -H %s\"\n", shellQuote(k+": "+ex.Request.Headers[k]))
	}
	if ex.Request.Body != "" {
		b.WriteString("ARGS=\"$ARGS --data-binary @body.bin\"\n")
	}
	b.WriteString("\neval \"curl -sS -i -X \\\"$METHOD\\\" \\$ARGS \\\"$URL\\\"\"\n")
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func payloadJSON(p *db.PayloadEntry) map[string]any {
	return map[string]any{
		"id":              p.ID,
		"class":           p.Class,
		"tech":            p.Tech,
		"param_type":      p.ParamType,
		"payload":         p.Payload,
		"encoding":        p.Encoding,
		"requires":        p.Requires,
		"mutates":         p.Mutates,
		"oob":             p.OOB,
		"verify_hint":     p.VerifyHint,
		"expected_signal": p.ExpectedSignal,
		"confidence":      p.Confidence,
		"effective_confidence": p.EffectiveConfidence(),
		"author":          p.Author,
		"source":          p.Source,
		"hit_count":       p.HitCount,
		"miss_count":      p.MissCount,
	}
}

