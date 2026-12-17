package agent

// identity_diff — the differential identity-matrix tool (Step 7). It replays
// one request template across caller-supplied identities (anonymous first,
// then named principals with their own Cookie/Authorization headers), scores
// pairwise divergence after volatile-field normalization, and persists the
// run to diff_runs. Divergence between identities on the same resource is the
// deterministic signal for IDOR/BOLA, mass assignment, forced browsing and
// auth bypass — the agent interprets the score, the engine measures it.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/diff"
	actool "github.com/Autumn-27/norma/tool"
)

const identityDiffToolName = "identity_diff"

// identityDiff builds the tool. Every request goes through the same gated
// sender verify_finding uses (target gate + pinned dialer + egress proxy).
func (t *ToolSet) identityDiff() actool.CoreTool {
	return t.writeExpTool(identityDiffToolName,
		"Replay one request across multiple identities and score how differently each identity's response looks. Use for IDOR/BOLA, mass assignment, forced browsing and auth-bypass checks: supply the SAME url (and optional body) plus an identities list — put the anonymous/unauthenticated identity FIRST (empty headers), then each authenticated principal with its own Cookie/Authorization headers obtained earlier (login flow, http_sequence, browser session). The engine normalizes volatile fields (csrf tokens, timestamps, nonces, request ids, hashes) before comparing status, body length, normalized-body similarity, kept headers and timing; the result is a confidence score plus per-pair signals stored as a diff_runs row. High divergence between identities that should see the same thing (or between anonymous and a low-priv user on a protected resource) is the candidate signal — verify with verify_finding before reporting. Read-only against the target: it only re-sends the request you name, once per identity.",
		obj(map[string]any{
			"label":    str("short label for this matrix, e.g. 'GET /api/orders/123 across roles'"),
			"method":   str("HTTP method (default GET)"),
			"url":      str("absolute target URL — must be in the task's declared scope"),
			"headers":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "base headers applied to every identity"},
			"body":     str("optional request body sent verbatim to every identity"),
			"identities": map[string]any{
				"type": "array", "minItems": 2, "maxItems": 8,
				"items": obj(map[string]any{
					"name":    str("identity label, e.g. anon, userA, userB, admin"),
					"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "per-identity headers; Cookie carries the session"},
				}, "name"),
				"description": "anonymous identity FIRST (no headers), then authenticated principals",
			},
		}, "url", "identities"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Label      string `json:"label"`
				Method     string `json:"method"`
				URL        string `json:"url"`
				Headers    map[string]string `json:"headers"`
				Body       string `json:"body"`
				Identities []struct {
					Name    string            `json:"name"`
					Headers map[string]string `json:"headers"`
				} `json:"identities"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid identity_diff input: " + err.Error()), nil
			}
			if a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			if len(a.Identities) < 2 {
				return actool.Errorf("identities needs at least 2 entries (e.g. anon + one authenticated principal)"), nil
			}
			ids := make([]diff.Identity, 0, len(a.Identities))
			seen := map[string]bool{}
			for _, id := range a.Identities {
				name := id.Name
				if name == "" {
					name = fmt.Sprintf("identity-%d", len(ids)+1)
				}
				if seen[name] {
					return actool.Errorf("duplicate identity name: " + name), nil
				}
				seen[name] = true
				ids = append(ids, diff.Identity{Name: name, Headers: id.Headers})
			}

			sender := VerificationSender(t.verifyProxy, t.verifyCACert)
			res, err := (&diff.Runner{Sender: sender}).Run(ctx, diff.Request{
				Method: a.Method, URL: a.URL, Header: a.Headers, Body: a.Body,
			}, ids)
			if err != nil {
				return actool.Errorf("identity_diff failed: " + err.Error()), nil
			}

			// Persist the run — diff_runs is the audit trail for matrix results.
			reqJSON, _ := json.Marshal(diff.Request{Method: a.Method, URL: a.URL, Header: a.Headers, Body: a.Body})
			idsJSON, _ := json.Marshal(ids)
			resJSON, _ := json.Marshal(res)
			runID, err := t.ts.RecordDiffRun(ctx, db.DiffRunInput{
				Label: a.Label, Request: reqJSON, Identities: idsJSON, Result: resJSON,
				Confidence: res.Confidence, Verdict: res.Verdict,
			})
			if err != nil {
				return actool.Errorf("the matrix ran but the run could not be stored: " + err.Error()), nil
			}

			out := map[string]any{
				"diff_run_id": runID,
				"verdict":     res.Verdict,
				"confidence":  res.Confidence,
				"cells":       res.Cells,
				"pairs":       res.Pairs,
				"note":        "confidence is max pairwise divergence after volatile normalization; divergent/partial pairs are candidates for verify_finding, not findings themselves",
			}
			return jsonResult(out)
		})
}
