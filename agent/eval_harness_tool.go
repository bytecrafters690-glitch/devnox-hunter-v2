package agent

// eval_harness — Step 15. Cost-free replay of the known-bug corpus through the
// real probe checks plus DB-backed replay fixtures. Every run is persisted to
// eval_runs so regressions are auditable (CI gate = `go test ./replay`).

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/replay"
	actool "github.com/Autumn-27/norma/tool"
)

const evalHarnessToolName = "eval_harness"

func (t *ToolSet) evalHarness() actool.CoreTool {
	return t.writeExpTool(evalHarnessToolName,
		"Eval harness + replay. action=run executes the built-in known-bug corpus through the real deterministic probe checks (no network — fixture Sender replays scripted responses) and persists an eval_runs row with per-case pass/fail. action=fixtures lists stored replay_fixtures; action=record stores one; action=runs lists past eval_runs. Use action=run after changing probe checks, prompts, or models to detect regressions before shipping. Read-only except record/run which only write eval tables; never sends network traffic.",
		obj(map[string]any{
			"action":         str("run | fixtures | record | runs (required)"),
			"kind":           str("record action: request_response | probe_case | diff_case"),
			"name":           str("record action: fixture name"),
			"request":        str("record action: request JSON {method,url,headers,body}"),
			"response":       str("record action: response JSON {status,headers,body}"),
			"expected":       str("record action: expected JSON assertion"),
			"corpus_version": str("record action: corpus tag (default v1)"),
			"limit":          intp("fixtures/runs action: max rows (default 50)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action        string `json:"action"`
				Kind          string `json:"kind"`
				Name          string `json:"name"`
				Request       string `json:"request"`
				Response      string `json:"response"`
				Expected      string `json:"expected"`
				CorpusVersion string `json:"corpus_version"`
				Limit         int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid eval_harness input: " + err.Error()), nil
			}
			store := t.ts
			if store == nil {
				return actool.Errorf("exploration store not available"), nil
			}
			switch a.Action {
			case "run":
				// Persist the run row first so failures are still recorded.
				runID, err := store.StartEvalRun(ctx, replay.CorpusVersion, "", "")
				if err != nil {
					return actool.Errorf("start eval run: " + err.Error()), nil
				}
				results := replay.Run(ctx, replay.Corpus())
				passed, failed := replay.Score(results)
				resultsJSON, _ := json.Marshal(results)
				if err := store.FinishEvalRun(ctx, runID, passed, failed, resultsJSON); err != nil {
					return actool.Errorf("finish eval run: " + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"status":    "completed",
					"eval_run":  runID,
					"corpus":    replay.CorpusVersion,
					"passed":    passed,
					"failed":    failed,
					"total":     passed + failed,
					"results":   results,
				})
			case "fixtures":
				limit := a.Limit
				if limit <= 0 {
					limit = 50
				}
				fixtures, err := store.ListReplayFixtures(ctx, "", "", limit)
				if err != nil {
					return actool.Errorf("list fixtures: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"status": "ok", "fixtures": fixtures, "count": len(fixtures)})
			case "record":
				if a.Kind == "" || a.Name == "" || a.Request == "" {
					return actool.Errorf("kind, name and request are required"), nil
				}
				var reqJSON, respJSON, expJSON json.RawMessage
				if !json.Valid([]byte(a.Request)) {
					return actool.Errorf("request is not valid JSON"), nil
				}
				reqJSON = json.RawMessage(a.Request)
				if a.Response != "" {
					if !json.Valid([]byte(a.Response)) {
						return actool.Errorf("response is not valid JSON"), nil
					}
					respJSON = json.RawMessage(a.Response)
				}
				if a.Expected != "" {
					if !json.Valid([]byte(a.Expected)) {
						return actool.Errorf("expected is not valid JSON"), nil
					}
					expJSON = json.RawMessage(a.Expected)
				}
				id, err := store.InsertReplayFixture(ctx, a.Kind, a.Name, reqJSON, respJSON, expJSON, a.CorpusVersion)
				if err != nil {
					return actool.Errorf("insert fixture: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"status": "recorded", "fixture_id": id})
			case "runs":
				limit := a.Limit
				if limit <= 0 {
					limit = 20
				}
				runs, err := store.ListEvalRuns(ctx, limit)
				if err != nil {
					return actool.Errorf("list eval runs: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"status": "ok", "runs": runs, "count": len(runs)})
			default:
				return actool.Errorf("unknown action " + a.Action + " (run|fixtures|record|runs)"), nil
			}
		})
}
