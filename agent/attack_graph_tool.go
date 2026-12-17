package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/attackgraph"
	actool "github.com/Autumn-27/norma/tool"
)

// errNoAssetStore is returned when neither a loader nor an asset store exists.
var errNoAssetStore = errors.New("the asset store is not configured for this agent")

// attack_graph is a read-only analytics tool. It derives, from recorded rows
// only, which findings sit on attack paths from an exposed asset to a valuable
// one. It never sends traffic, never records a finding and never changes a
// verification state: the model reads the ranking, it cannot create one.
const attackGraphToolName = "attack_graph"

// SetAttackGraphLoader injects the recorded-input source used by attack_graph
// and fix_plan. Production uses the asset store; tests use it to exercise the
// tools without PostgreSQL.
func (t *ToolSet) SetAttackGraphLoader(fn func(taskID int64) (*attackgraph.Input, error)) {
	t.attackGraphLoader = fn
}

// graphInput reads the recorded facts for one task through the injected loader
// or the asset store. Both analytics tools share this read-only source.
func (t *ToolSet) graphInput(taskID int64) (*attackgraph.Input, error) {
	if t.attackGraphLoader != nil {
		return t.attackGraphLoader(taskID)
	}
	if t.as == nil {
		return nil, errNoAssetStore
	}
	return t.as.AttackGraphInput(taskID)
}

func (t *ToolSet) attackGraph() actool.CoreTool {
	return readTool(attackGraphToolName,
		"Explain which findings form the most important attack paths in a task. The graph is derived only from recorded facts: asset containment (root domain → subdomain → service → endpoint), DNS/IP bindings, the domain of stored task credentials, and each finding's asset binding. Paths are weighted deterministically and ranked by contextual risk (target impact × confidence ÷ traversal cost). Raw finding severity/CVSS is shown separately and is never multiplied into that score. A finding counts as a compromise only when its verification is `verified` (or its latest retest reproduced it); an unverified finding produces a `hypothesis` path that never means compromise. Findings disposed as false_positive/duplicate/ignored, verified false positives, and findings whose latest retest reported `fixed` are excluded with a reason. Reachability without any finding is reported as reachable-but-not-compromised. Read-only: no traffic is sent, no finding/credential/evidence is written.",
		obj(map[string]any{
			"task_id":          idp("task to analyze; required outside a task, defaults to the current task inside one"),
			"max_paths":        intp("maximum attack paths to return (default 10, capped at 50)"),
			"max_hops":         intp("maximum steps per path (default 16, capped at 24)"),
			"include_excluded": boolp("list the findings excluded from the graph and why (default true)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID          int64 `json:"task_id"`
				MaxPaths        int   `json:"max_paths"`
				MaxHops         int   `json:"max_hops"`
				IncludeExcluded *bool `json:"include_excluded"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID := a.TaskID
			if taskID <= 0 {
				taskID = t.taskID
			}
			if taskID <= 0 {
				return actool.Errorf("attack_graph needs a task: pass task_id, or call it from inside a task"), nil
			}
			input, err := t.graphInput(taskID)
			if err != nil {
				if errors.Is(err, errNoAssetStore) {
					return actool.Errorf("attack_graph is unavailable: " + err.Error()), nil
				}
				return actool.Errorf(fmt.Sprintf("cannot read the attack-graph facts for task %d: %v", taskID, err)), nil
			}
			limits := attackgraph.DefaultLimits()
			if a.MaxPaths > 0 {
				limits.MaxPaths = a.MaxPaths
				if limits.MaxPaths > 50 {
					limits.MaxPaths = 50
				}
			} else {
				limits.MaxPaths = 10
			}
			if a.MaxHops > 0 {
				limits.MaxHops = a.MaxHops
				if limits.MaxHops > 24 {
					limits.MaxHops = 24
				}
			}
			limits.TopFindings = 10
			res := attackgraph.Build(*input, limits)
			if a.IncludeExcluded != nil && !*a.IncludeExcluded {
				res.Excluded = nil
			} else if len(res.Excluded) > 25 {
				dropped := len(res.Excluded) - 25
				res.Excluded = res.Excluded[:25]
				res.Notes = append(res.Notes, fmt.Sprintf("%d more excluded finding(s) are not listed", dropped))
			}
			if len(res.ImpactAssets) > 50 {
				res.ImpactAssets = res.ImpactAssets[:50]
			}
			return jsonResult(res)
		})
}
