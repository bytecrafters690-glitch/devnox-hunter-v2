package agent

// postmortem — Step 16. Eval-gated learner: extracts rsi_lessons, backfills
// payload_library exemplars for confirmed classes, writes check hints.
// Merge happens ONLY when the eval corpus shows no new failures.

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/postmortem"
	actool "github.com/Autumn-27/norma/tool"
)

const postmortemToolName = "postmortem"

func (t *ToolSet) postmortemTool() actool.CoreTool {
	return t.writeExpTool(postmortemToolName,
		"Postmortem learner. action=run executes one learner pass for this task: runs the eval corpus (replay, no network), and ONLY IF there is no regression vs the previous eval run, extracts rsi_lessons from findings/retests, backfills payload_library exemplars for confirmed vuln classes with zero coverage, and writes 'check' lessons per confirmed class. A regression blocks the merge entirely (status=blocked_regression). action=list shows past postmortem_runs. Run after a task completes or before shipping prompt/model changes. Read-only except run which writes lesson/payload/postmortem rows; never sends network traffic.",
		obj(map[string]any{
			"action": str("run | list (required)"),
			"limit":  intp("list action: max rows (default 20)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action string `json:"action"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid postmortem input: " + err.Error()), nil
			}
			store := t.ts
			if store == nil {
				return actool.Errorf("exploration store not available"), nil
			}
			switch a.Action {
			case "run":
				res, err := postmortem.Run(ctx, store.DB(), t.taskID)
				if err != nil {
					return actool.Errorf("postmortem run: " + err.Error()), nil
				}
				return jsonResult(res)
			case "list":
				limit := a.Limit
				if limit <= 0 {
					limit = 20
				}
				runs, err := store.DB().ListPostmortemRuns(ctx, t.taskID, limit)
				if err != nil {
					return actool.Errorf("list postmortem runs: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"status": "ok", "runs": runs, "count": len(runs)})
			default:
				return actool.Errorf("unknown action " + a.Action + " (run|list)"), nil
			}
		})
}
