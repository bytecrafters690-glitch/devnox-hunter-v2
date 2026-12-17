package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/advtool"
	actool "github.com/Autumn-27/norma/tool"
)

// advanced_tool exposes the installed advanced security tools and autonomous
// browser engine to the planning/execution agents. It is a thin client: validation, execution, timeouts, redaction and
// persistence live in the advanced-tool runner the host wires in, exactly like
// the dashboard uses. Operations marked AgentAllowed=false are refused here;
// authorization-gated operations are dispatched and the host decides whether to
// authorize them (agent and campaign runs are auto-authorized while autonomous
// execution is enabled).
const advancedToolName = "advanced_tool"

// AdvancedToolRunner is the host-side capability behind advanced_tool.
type AdvancedToolRunner interface {
	AdvancedCatalog(ctx context.Context) (any, error)
	AdvancedHealth(ctx context.Context, toolID string) (any, error)
	RunAdvancedTool(ctx context.Context, taskID int64, toolID, operation string, input json.RawMessage) (any, error)
}

// AdvancedChainPlanner is the optional extension behind action=plan / action=history.
// The server implements it; a host that only wires the base runner still supports
// list/health/run and reports planning as unavailable.
type AdvancedChainPlanner interface {
	AdvancedPlan(ctx context.Context, taskID int64, profile json.RawMessage) (any, error)
	AdvancedHistory(ctx context.Context, taskID int64, limit int) (any, error)
}

// AdvancedStrategyEngine is the optional extension behind action=strategy*.
// The server implements it over the same persisted strategy state the dashboard
// uses, so the planner and every worker read one shared picture.
type AdvancedStrategyEngine interface {
	AdvancedStrategy(ctx context.Context, taskID int64) (any, error)
	AdvancedStrategyRefresh(ctx context.Context, taskID int64) (any, error)
	AdvancedStrategyNext(ctx context.Context, taskID int64) (any, error)
	AdvancedStrategyDecisions(ctx context.Context, taskID int64, limit int) (any, error)
}

// AdvancedExecutionEngine is the optional extension behind action=execution*.
// The server implements it over the campaign runtime. An agent may observe a
// campaign, pause/resume/cancel it, and start one; while autonomous execution is
// enabled the agent starts a fully autonomous campaign and every operation is
// dispatched without an approval step. Supervised mode remains available.
type AdvancedExecutionEngine interface {
	AdvancedExecutionStatus(ctx context.Context, taskID int64) (any, error)
	AdvancedExecutionStart(ctx context.Context, taskID int64, mode string, limits json.RawMessage) (any, error)
	AdvancedExecutionControl(ctx context.Context, taskID int64, action, reason string) (any, error)
}

// SetAdvancedRunner wires the advanced-tool runner. nil = the tool reports that
// advanced tools are unavailable in this context.
func (t *ToolSet) SetAdvancedRunner(r AdvancedToolRunner) { t.advRunner = r }

func strconvQuote(s string) string { return "\"" + s + "\"" }

// agentAdvancedCatalog renders the tools and agent-allowed operations so the
// model can choose without a separate call.
func agentAdvancedCatalog() string {
	var b strings.Builder
	for _, tool := range advtool.Tools() {
		var ops []string
		for _, op := range tool.Operations {
			if op.AgentAllowed {
				ops = append(ops, op.ID)
			}
		}
		if len(ops) == 0 {
			continue
		}
		fmt.Fprintf(&b, "- %s (%s): %s\n", tool.ID, tool.Name, strings.Join(ops, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (t *ToolSet) advancedTool() actool.CoreTool {
	const name = advancedToolName
	desc := "Run one of the platform's installed advanced security tools and get its structured result back.\n" +
		"action=list lists the tools with install/health summary; action=health probes one tool (binary, version, asset directories); action=run dispatches one operation.\n" +
		"run takes tool, operation and the operation's own input object (see the tool's schema in the catalog below). Every run is bounded by the operation's timeout, is cancellable, passes through the task's target gate for network operations, and its redacted result is stored as execution history — it is NOT recorded as a finding. Review the observations and report confirmed issues with report_finding.\n" +
		"action=plan is the adaptive chain planner: pass the profile you observed (target, kinds, technologies, services, endpoints) and it ranks the installed operations by relevance with a reason per candidate, lists the tools it skipped and why, and reports chain depth/budget and a stop reason. The plan is computed from this task's persisted run history, so a completed, running or twice-failed tool is never selected again; planning itself executes nothing. action=history lists this task's runs (the planner and every worker see the same history).\n" +
		"action=strategy reads this task's persisted strategy: target intelligence (confirmed / inferred / unknown per property, with sources and confidence), objectives with expected evidence, the priority queue and selection reasons, budget/depth usage, the current version and status. action=strategy_refresh rebuilds intelligence from the recorded rows (assets, services, technologies, findings, verification and run history) and reassesses the strategy — deterministic, executes nothing, and the same state is what the dashboard shows. action=strategy_next applies the decision policy to the recorded runs and returns the next authorized step (or a stop/await-approval reason); it dispatches nothing, you still call action=run. action=strategy_decisions lists the auditable decision and version history. Authorization-gated operations (credential testing, exploit, implant, server start) are dispatched like any other operation; the host auto-authorizes agent and campaign runs while autonomous execution is enabled and otherwise refuses them with a clear reason.\n" +
		"Adaptive loop: observe assets/results → action=strategy_next → action=plan → action=run the recommended operation → action=strategy_refresh. Choose the next tool from actual results, never from a fixed sequence. The planner now selects exploit and implant operations on its own when recorded evidence supports them: a CVE/code-execution signal makes metasploit/exploit (and routersploit/exploit on an embedded/router target) selectable, and completed exploit or shell/session evidence chains sliver/server_start → sliver/implant_generate. Dispatch the recommended operation without asking the operator while autonomous execution is enabled. For metasploit/exploit and routersploit/module_check|exploit you may pass {\"cve\":\"CVE-2021-44228\",\"target\":\"host\"}; the host searches the installed modules and uses the highest-ranked match, or pass a module you verified with search/module_info. Never claim exploitation succeeded until the returned transcript shows it.\n" +
		"action=execution_status reports the task's controlled execution campaign: state, mode, strategy version, limits and usage, completed/failed/rejected counts, and the operations the plan skipped as unavailable. action=execution_start starts a campaign for this task: with mode=autonomous (the default while autonomous execution is enabled) every planned operation is dispatched without an approval step, so a target plus the generated strategy runs end to end; mode=supervised still exists but makes every operation wait for an operator approval. action=execution_control pauses or cancels the live campaign; an agent may resume a supervised campaign, while an operator-paused autonomous campaign is resumed only by the operator. Campaigns dispatch only through the same admission path as action=run; they are not a second execution path.\n" +
		"Available to agents:\n" + agentAdvancedCatalog() + "\n" +
		"Metasploit and RouterSploit expose version, module search, module metadata and an authorization-gated check/exploit dispatch; sliver exposes version/config status, a managed server start, read-only session metadata and an authorization-gated implant build; empire exposes version plus read-only API health, listener and module metadata; starkiller exposes its GUI status and an Empire metadata sync. masscan reports privilege_required when raw sockets are unavailable. Every network operation passes the task's target gate before it runs."
	schema := obj(map[string]any{
		"action":    map[string]any{"type": "string", "enum": []any{"list", "health", "run", "plan", "history", "strategy", "strategy_refresh", "strategy_next", "strategy_decisions", "execution_status", "execution_start", "execution_control"}, "description": "list | health | run | plan | history | strategy | strategy_refresh | strategy_next | strategy_decisions | execution_status | execution_start | execution_control"},
		"tool":      str("tool id from the catalog above (required for health and run)"),
		"operation": str("operation id of that tool (required for run)"),
		"input":     map[string]any{"type": "object", "description": "operation input object; use the tool's documented schema"},
		"profile":   map[string]any{"type": "object", "description": "action=plan: observed target profile — target, kinds (web_app, api, network_service, binary, dependency, embedded/iot/router, vulnerability/cve/rce, shell/session), technologies, services, endpoints"},
		"mode":      map[string]any{"type": "string", "enum": []any{"autonomous", "supervised"}, "description": "action=execution_start: autonomous (default while autonomous execution is enabled) dispatches every operation without approval; supervised waits for an operator approval per operation"},
		"limits":    map[string]any{"type": "object", "description": "action=execution_start: optional campaign limits object; omit it entirely to use the conservative defaults"},
		"control":   map[string]any{"type": "string", "enum": []any{"pause", "resume", "cancel"}, "description": "action=execution_control: pause | resume | cancel"},
		"reason":    str("action=execution_control: optional reason recorded in the campaign history"),
	}, "action")
	return writeTool(name, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.advRunner == nil {
			return actool.Errorf("advanced_tool is unavailable in this agent context: the host did not wire the advanced-tool runner"), nil
		}
		var a struct {
			Action    string          `json:"action"`
			Tool      string          `json:"tool"`
			Operation string          `json:"operation"`
			Input     json.RawMessage `json:"input"`
			Profile   json.RawMessage `json:"profile"`
			Mode      string          `json:"mode"`
			Limits    json.RawMessage `json:"limits"`
			Control   string          `json:"control"`
			Reason    string          `json:"reason"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("advanced_tool: invalid input: " + err.Error()), nil
		}
		switch strings.ToLower(strings.TrimSpace(a.Action)) {
		case "list":
			v, err := t.advRunner.AdvancedCatalog(ctx)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "health":
			tool, ok := advtool.Find(strings.TrimSpace(a.Tool))
			if !ok {
				return actool.Errorf("advanced_tool: " + advtool.UnknownToolMessage(a.Tool)), nil
			}
			v, err := t.advRunner.AdvancedHealth(ctx, tool.ID)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "plan":
			planner, ok := t.advRunner.(AdvancedChainPlanner)
			if !ok {
				return actool.Errorf("advanced_tool: plan is unavailable in this agent context: the host did not wire the chain planner"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: plan needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := planner.AdvancedPlan(ctx, t.taskID, a.Profile)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "history":
			planner, ok := t.advRunner.(AdvancedChainPlanner)
			if !ok {
				return actool.Errorf("advanced_tool: history is unavailable in this agent context: the host did not wire the chain planner"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: history needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := planner.AdvancedHistory(ctx, t.taskID, 50)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "strategy":
			engine, ok := t.advRunner.(AdvancedStrategyEngine)
			if !ok {
				return actool.Errorf("advanced_tool: strategy is unavailable in this agent context: the host did not wire the strategy engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: strategy needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedStrategy(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "strategy_refresh":
			engine, ok := t.advRunner.(AdvancedStrategyEngine)
			if !ok {
				return actool.Errorf("advanced_tool: strategy_refresh is unavailable in this agent context: the host did not wire the strategy engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: strategy_refresh needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedStrategyRefresh(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "strategy_next":
			engine, ok := t.advRunner.(AdvancedStrategyEngine)
			if !ok {
				return actool.Errorf("advanced_tool: strategy_next is unavailable in this agent context: the host did not wire the strategy engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: strategy_next needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedStrategyNext(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "strategy_decisions":
			engine, ok := t.advRunner.(AdvancedStrategyEngine)
			if !ok {
				return actool.Errorf("advanced_tool: strategy_decisions is unavailable in this agent context: the host did not wire the strategy engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: strategy_decisions needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedStrategyDecisions(ctx, t.taskID, 50)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "execution_status":
			engine, ok := t.advRunner.(AdvancedExecutionEngine)
			if !ok {
				return actool.Errorf("advanced_tool: execution_status is unavailable in this agent context: the host did not wire the execution engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: execution_status needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedExecutionStatus(ctx, t.taskID)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "execution_start":
			engine, ok := t.advRunner.(AdvancedExecutionEngine)
			if !ok {
				return actool.Errorf("advanced_tool: execution_start is unavailable in this agent context: the host did not wire the execution engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: execution_start needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedExecutionStart(ctx, t.taskID, a.Mode, a.Limits)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "execution_control":
			engine, ok := t.advRunner.(AdvancedExecutionEngine)
			if !ok {
				return actool.Errorf("advanced_tool: execution_control is unavailable in this agent context: the host did not wire the execution engine"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: execution_control needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := engine.AdvancedExecutionControl(ctx, t.taskID, a.Control, a.Reason)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		case "run":
			tool, ok := advtool.Find(strings.TrimSpace(a.Tool))
			if !ok {
				return actool.Errorf("advanced_tool: " + advtool.UnknownToolMessage(a.Tool)), nil
			}
			op, ok := tool.FindOperation(strings.TrimSpace(a.Operation))
			if !ok {
				ops := make([]string, 0, len(tool.Operations))
				for _, o := range tool.Operations {
					ops = append(ops, o.ID)
				}
				return actool.Errorf("advanced_tool: tool " + tool.ID + " has no operation " + strconvQuote(a.Operation) + "; valid operations: " + strings.Join(ops, ", ")), nil
			}
			if !op.AgentAllowed {
				return actool.Errorf("advanced_tool: operation " + tool.ID + "/" + op.ID + " is not dispatchable by an agent"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("advanced_tool: run needs a task context (the current agent is not bound to a task)"), nil
			}
			v, err := t.advRunner.RunAdvancedTool(ctx, t.taskID, tool.ID, op.ID, a.Input)
			if err != nil {
				return actool.Errorf("advanced_tool: " + err.Error()), nil
			}
			return jsonResult(v)
		}
		return actool.Errorf("advanced_tool: action must be list, health, run, plan, history, strategy, strategy_refresh, strategy_next, strategy_decisions, execution_status, execution_start or execution_control"), nil
	})
}
