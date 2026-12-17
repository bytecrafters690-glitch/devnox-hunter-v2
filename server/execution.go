package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/strategy"
)

// Controlled autonomous execution runtime (Milestone C).
//
// This file only orchestrates: it loads a strategy, asks the pure strategy
// package what may happen next, resolves the recorded environment, and hands an
// eligible operation to admitAdvancedRun — the same admission path the dashboard
// and the agent use. It never runs a tool itself and has no second execution
// path. Every safety control (target gate, scope, tool enablement, authorization,
// deduplication, cancellation) is applied by that admission path again.

const (
	executionCycleGuard    = 500 // hard stop for a misbehaving loop
	executionWaitPoll      = 2 * time.Second
	executionDuplicateWait = 5 * time.Minute
)

// executionLoop is one live campaign goroutine. relaunch is set when a resume or
// approval asked for a loop while this one was still finishing its last cycle;
// the goroutine relaunches itself on exit so the campaign can never be left
// live in the database without a loop.
type executionLoop struct {
	cancel   context.CancelFunc
	done     chan struct{}
	relaunch bool
}

// executionApproval is an operator approval for exactly one dispatch. It is held
// in memory only and removed once consumed; it is never persisted.
type executionApproval struct {
	ToolID    string
	Operation string
	Input     json.RawMessage
}

type executionRuntime struct {
	s *Server

	mu      sync.Mutex
	loops   map[int64]*executionLoop
	approve map[int64]executionApproval
	hints   map[int64]map[string]json.RawMessage // operator-supplied inputs, memory only
}

func newExecutionRuntime(s *Server) *executionRuntime {
	return &executionRuntime{
		s: s, loops: map[int64]*executionLoop{}, approve: map[int64]executionApproval{},
		hints: map[int64]map[string]json.RawMessage{},
	}
}

func (s *Server) exec() *executionRuntime {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	if s.execRuntime == nil {
		s.execRuntime = newExecutionRuntime(s)
	}
	return s.execRuntime
}

// --- start / control ---

// execStartRequest is the validated input of a campaign start.
type execStartRequest struct {
	Mode string
	// Authorize is the operator's explicit acknowledgement that the campaign may
	// dispatch operations. Nothing starts without it.
	Authorize bool
	Limits    strategy.ExecutionLimits
	Reason    string
	Inputs    map[string]json.RawMessage
	Actor     string
}

// startExecutionCampaign is the only way a campaign begins. It requires an
// explicit authorization flag, an existing active strategy, a non-terminal task
// and no other live campaign for the task.
func (s *Server) startExecutionCampaign(ctx context.Context, t *Task, req execStartRequest) (*db.ExecutionCampaign, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("the database is not available")
	}
	if !s.rt().AutonomousExecution {
		return nil, errors.New("autonomous execution is disabled by configuration (DEVNOX_AUTONOMOUS_EXECUTION=false)")
	}
	if !strategy.ValidExecMode(req.Mode) {
		return nil, fmt.Errorf("mode must be %q or %q", strategy.ModeSupervised, strategy.ModeAutonomous)
	}
	if !req.Authorize {
		return nil, errors.New("starting an execution campaign requires explicit authorization (authorize=true)")
	}
	if err := strategy.ValidateExecutionLimits(req.Limits); err != nil {
		return nil, err
	}
	if isTerminalStatus(t.Status) {
		return nil, errors.New("the task is in a terminal state")
	}
	if t.Paused || s.engine.IsPaused(t.ID) {
		return nil, errors.New("the task is paused; resume the task before starting execution")
	}
	// The strategy must already exist: starting a campaign is not a way to
	// generate one behind the operator's back.
	latest, _, err := s.latestStrategy(ctx, taskIDInt(t))
	if errors.Is(err, db.ErrStrategyNotFound) {
		return nil, errors.New("no strategy exists for this task; generate one first")
	}
	if err != nil {
		return nil, err
	}
	if latest.Status != strategy.StatusActive {
		return nil, fmt.Errorf("the strategy is %s; resume it before starting execution", latest.Status)
	}

	c, err := s.m.pg.CreateExecutionCampaign(ctx, db.ExecutionCampaignCreate{
		TaskID: taskIDInt(t), Mode: req.Mode, Limits: execDBLimits(req.Limits),
		AuthorizedBy: req.Actor, CreatedBy: req.Actor,
	})
	if err != nil {
		return nil, err
	}
	rt := s.exec()
	rt.mu.Lock()
	if len(req.Inputs) > 0 {
		rt.hints[c.ID] = req.Inputs
	}
	rt.mu.Unlock()

	if ok, err := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignCreated},
		db.CampaignRunning, "", "", ""); err != nil || !ok {
		// Starting failed after the row exists: settle it as failed rather than
		// leaving a campaign that will never run.
		_, _ = s.m.pg.TransitionExecutionCampaign(context.Background(), c.ID,
			[]string{db.CampaignCreated}, db.CampaignFailed, "the campaign could not be started", "", "")
		if err == nil {
			err = errors.New("the campaign could not be started")
		}
		return nil, err
	}
	s.execEvent(ctx, c, strategy.EventCampaignStarted, "", "", "started",
		firstLine(req.Reason, 300), map[string]any{"mode": req.Mode, "limits": req.Limits})
	s.execEvent(ctx, c, strategy.EventModeSelected, "", "", req.Mode,
		"execution mode selected by the operator", map[string]any{"mode": req.Mode})
	s.launchExecutionLoop(c.ID)
	updated, err := s.m.pg.GetExecutionCampaign(ctx, c.ID)
	if err != nil {
		return c, nil
	}
	return updated, nil
}

// launchExecutionLoop starts one goroutine per campaign. At most one goroutine
// runs per campaign: a launch while the previous one is still unwinding sets
// relaunch, and that goroutine starts the next one on exit. The database partial
// unique index still makes a second live campaign impossible.
func (s *Server) launchExecutionLoop(campaignID int64) {
	rt := s.exec()
	rt.mu.Lock()
	if live := rt.loops[campaignID]; live != nil {
		live.relaunch = true
		rt.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	loop := &executionLoop{cancel: cancel, done: make(chan struct{})}
	rt.loops[campaignID] = loop
	rt.mu.Unlock()
	go func() {
		defer close(loop.done)
		s.runExecutionLoop(ctx, campaignID)
		rt.mu.Lock()
		if rt.loops[campaignID] == loop {
			delete(rt.loops, campaignID)
		}
		relaunch := loop.relaunch
		rt.mu.Unlock()
		cancel()
		if relaunch {
			s.launchExecutionLoop(campaignID)
		}
	}()
}

func (s *Server) stopExecutionLoop(campaignID int64) {
	rt := s.exec()
	rt.mu.Lock()
	loop := rt.loops[campaignID]
	rt.mu.Unlock()
	if loop != nil {
		loop.cancel()
	}
}

func (s *Server) forgetExecutionHints(campaignID int64) {
	rt := s.exec()
	rt.mu.Lock()
	delete(rt.hints, campaignID)
	delete(rt.approve, campaignID)
	rt.mu.Unlock()
}

// pauseExecutionCampaign pauses a live campaign. It does not kill an in-flight
// run: the loop stops deciding and the run finishes and is recorded.
func (s *Server) pauseExecutionCampaign(ctx context.Context, c *db.ExecutionCampaign, reason string) error {
	from := []string{db.CampaignCreated, db.CampaignReady, db.CampaignRunning, db.CampaignWaitingApproval}
	ok, err := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, from, db.CampaignPaused, firstLine(reason, 300), "", "")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the campaign is %s and cannot be paused", c.State)
	}
	s.execEvent(ctx, c, strategy.EventCampaignPaused, "", "", "paused", firstLine(reason, 300), nil)
	s.stopExecutionLoop(c.ID)
	return nil
}

// resumeExecutionCampaign relaunches the loop from paused. The next Decide call
// revalidates everything; resume is not an authorization.
func (s *Server) resumeExecutionCampaign(ctx context.Context, c *db.ExecutionCampaign, actor string) error {
	ok, err := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignPaused}, db.CampaignReady, "", "", "")
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the campaign is %s and cannot be resumed", c.State)
	}
	s.execEvent(ctx, c, strategy.EventCampaignResumed, "", "", "resumed", "operator resumed the campaign", map[string]any{"actor": actor})
	s.launchExecutionLoop(c.ID)
	return nil
}

// cancelExecutionCampaign stops future dispatch and asks the in-flight run to
// cancel through the existing per-run cancel path.
func (s *Server) cancelExecutionCampaign(ctx context.Context, c *db.ExecutionCampaign, reason, actor string) error {
	if db.CampaignTerminal(c.State) {
		return fmt.Errorf("the campaign is already %s", c.State)
	}
	if c.CurrentRunID != nil {
		s.advJobs().cancelRun(*c.CurrentRunID)
		if _, err := s.m.pg.CancelToolRun(context.Background(), *c.CurrentRunID); err != nil {
			log.Printf("[execution] campaign %d: cancel run %d: %v", c.ID, *c.CurrentRunID, err)
		}
	}
	note := firstLine(firstNonEmptyExec(reason, "the operator cancelled the campaign"), 300)
	ok, _, err := s.m.pg.TransitionExecutionCampaignWithEvent(ctx, c.ID, nil, db.CampaignCancelled, note, "", "",
		s.execEventRow(c, strategy.EventCampaignCancelled, "", "", "cancelled", note, map[string]any{"actor": actor}))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the campaign state changed before it could be cancelled")
	}
	s.stopExecutionLoop(c.ID)
	s.forgetExecutionHints(c.ID)
	return nil
}

func firstNonEmptyExec(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// --- supervised approval ---

// approveExecution records an operator decision for the pending operation. It
// never dispatches by itself; the loop consumes the approval once, after which
// the normal admission path runs the operation.
func (s *Server) approveExecution(ctx context.Context, c *db.ExecutionCampaign, toolID, operation string, approve bool, input json.RawMessage, reason, actor string) error {
	if c.State != db.CampaignWaitingApproval {
		return fmt.Errorf("the campaign is %s; there is no pending decision to approve", c.State)
	}
	var pending struct {
		ToolID    string `json:"tool_id"`
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal(c.PendingDecision, &pending); err != nil || pending.ToolID == "" {
		return errors.New("the pending decision could not be read")
	}
	if toolID != "" && (toolID != pending.ToolID || operation != pending.Operation) {
		return errors.New("the approval does not match the pending decision")
	}
	if !approve {
		ok, err := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignWaitingApproval},
			db.CampaignRunning, "", "", "")
		if err != nil || !ok {
			if err == nil {
				err = errors.New("the campaign state changed before the rejection was recorded")
			}
			return err
		}
		// One rejected candidate is one synthetic rejection; the loop re-decides.
		s.execEvent(ctx, c, strategy.EventApprovalRejected, pending.ToolID, pending.Operation, "rejected",
			firstLine(firstNonEmptyExec(reason, "the operator rejected the pending operation"), 300),
			map[string]any{"actor": actor})
		s.execRejection(ctx, c, pending.ToolID, pending.Operation, "the operator rejected this operation", map[string]any{"actor": actor})
		if err := s.m.pg.SetCampaignDecision(ctx, c.ID, c.StrategyVersion, c.LastDecision, nil); err != nil {
			log.Printf("[execution] campaign %d: clear pending decision: %v", c.ID, err)
		}
		s.launchExecutionLoop(c.ID)
		return nil
	}
	rt := s.exec()
	ap := executionApproval{ToolID: pending.ToolID, Operation: pending.Operation, Input: input}
	rt.mu.Lock()
	rt.approve[c.ID] = ap
	rt.mu.Unlock()
	ok, err := s.m.pg.TransitionExecutionCampaign(ctx, c.ID, []string{db.CampaignWaitingApproval}, db.CampaignReady, "", "", "")
	if err != nil || !ok {
		// The transition lost a race (an operator paused/cancelled, or a second
		// approval won). Discard exactly the approval this call stored so it can
		// never be consumed by a later loop.
		rt.mu.Lock()
		if cur, exists := rt.approve[c.ID]; exists && cur.ToolID == ap.ToolID &&
			cur.Operation == ap.Operation && bytes.Equal(cur.Input, ap.Input) {
			delete(rt.approve, c.ID)
		}
		rt.mu.Unlock()
		if err == nil {
			err = errors.New("the campaign state changed before the approval was recorded")
		}
		return err
	}
	s.execEvent(ctx, c, strategy.EventApprovalGranted, pending.ToolID, pending.Operation, "approved",
		firstLine(firstNonEmptyExec(reason, "the operator approved the pending operation"), 300),
		map[string]any{"actor": actor, "input_supplied": len(input) > 0})
	s.launchExecutionLoop(c.ID)
	return nil
}

func (s *Server) takeExecutionApproval(campaignID int64, toolID, operation string) (executionApproval, bool) {
	rt := s.exec()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	ap, ok := rt.approve[campaignID]
	if !ok || ap.ToolID != toolID || ap.Operation != operation {
		return executionApproval{}, false
	}
	delete(rt.approve, campaignID)
	return ap, true
}

func (s *Server) executionHint(campaignID int64, toolID, operation string) json.RawMessage {
	rt := s.exec()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.hints[campaignID][toolID+"/"+operation]
}

// --- main loop ---

func (s *Server) runExecutionLoop(ctx context.Context, campaignID int64) {
	cycles := 0
	for {
		cycles++
		if cycles > executionCycleGuard {
			s.execFail(campaignID, "the execution loop exceeded its cycle guard and was stopped")
			return
		}
		c, err := s.m.pg.GetExecutionCampaign(context.Background(), campaignID)
		if err != nil {
			log.Printf("[execution] campaign %d: load: %v", campaignID, err)
			return
		}
		if db.CampaignTerminal(c.State) || c.State == db.CampaignPaused ||
			c.State == db.CampaignWaitingApproval || c.State == db.CampaignStopping {
			return
		}
		if c.State == db.CampaignCreated || c.State == db.CampaignReady {
			ok, err := s.m.pg.TransitionExecutionCampaign(context.Background(), c.ID,
				[]string{db.CampaignCreated, db.CampaignReady}, db.CampaignRunning, "", "", "")
			if err != nil || !ok {
				return
			}
			c.State = db.CampaignRunning
		}

		if ctx.Err() != nil {
			s.execTerminate(context.Background(), c, db.CampaignCancelled, strategy.EventCampaignCancelled,
				"the campaign was stopped", "", "")
			return
		}
		now := time.Now().UTC()
		if strategy.DurationExceeded(c.StartedAt, now, c.Limits.MaxDurationMinutes) {
			s.execTerminate(context.Background(), c, db.CampaignBudgetExhausted, strategy.EventBudgetExhausted,
				fmt.Sprintf("the campaign wall-clock limit (%d minutes) was reached", c.Limits.MaxDurationMinutes),
				strategy.StopLimitDuration, "")
			return
		}
		t, ok := s.m.Task(strconv.FormatInt(c.TaskID, 10))
		if !ok {
			s.execTerminate(context.Background(), c, db.CampaignFailed, strategy.EventCampaignFailed,
				"the task no longer exists", "", "")
			return
		}
		if t.Paused || s.engine.IsPaused(t.ID) {
			s.execTransitionPause(c, "the task is paused; resume the task and the campaign to continue")
			return
		}
		if isTerminalStatus(t.Status) {
			s.execTerminate(context.Background(), c, db.CampaignCompleted, strategy.EventCampaignCompleted,
				"the task reached a terminal state", "", "")
			return
		}

		latest, st, err := s.latestStrategy(context.Background(), c.TaskID)
		if errors.Is(err, db.ErrStrategyNotFound) {
			s.execTerminate(context.Background(), c, db.CampaignFailed, strategy.EventCampaignFailed,
				"the strategy disappeared while the campaign was running", "", "")
			return
		}
		if err != nil {
			s.execTransitionPause(c, "the strategy could not be read: "+err.Error())
			return
		}
		if latest.Version != c.StrategyVersion {
			if err := s.m.pg.SetCampaignStrategyVersion(context.Background(), c.ID, latest.Version); err != nil {
				log.Printf("[execution] campaign %d: set version %d: %v", c.ID, latest.Version, err)
			}
			c.StrategyVersion = latest.Version
		}
		if st.Status == strategy.StatusCancelled {
			s.execTerminate(context.Background(), c, db.CampaignCancelled, strategy.EventCampaignCancelled,
				"the strategy was cancelled", "", "")
			return
		}

		in, err := s.strategyInput(context.Background(), t, now, nil)
		if err != nil {
			s.execTransitionPause(c, "target intelligence could not be read: "+err.Error())
			return
		}
		runs := append(append([]strategy.RunInput{}, in.Runs...), s.executionSynthetics(context.Background(), c)...)
		decision := strategy.Decide(st, runs, now)
		_, outcome := strategy.DecisionEvent(decision)
		dctx := s.loadStrategyContext(context.Background(), c.TaskID, &in)
		s.execEvent(context.Background(), c, strategy.EventDecisionGenerated, decision.ToolID, decision.Operation, outcome,
			firstLine(decision.Reason, 300), map[string]any{
				"action": decision.Action, "budget_left": decision.BudgetLeft, "depth_left": decision.DepthLeft,
				"executions":     decision.Executions,
				"context_digest": strategy.ContextDigest(dctx),
				"explanation":    strategy.ExplainDecision(st, decision, dctx, now),
			})
		if decision.Action == "run" {
			s.execEvent(context.Background(), c, strategy.EventOperationSelected, decision.ToolID, decision.Operation,
				"selected", firstLine(decision.Reason, 300), nil)
		}

		switch decision.Action {
		case "paused":
			s.execTransitionPause(c, firstNonEmptyExec(decision.Reason, "the strategy is paused"))
			return
		case "stop":
			limit := strategy.DecisionStopLimit(decision)
			to := db.CampaignCompleted
			eventKind := strategy.EventCampaignCompleted
			if st.Status == strategy.StatusCancelled {
				to, eventKind = db.CampaignCancelled, strategy.EventCampaignCancelled
			} else if limit != "" {
				to, eventKind = db.CampaignBudgetExhausted, strategy.EventBudgetExhausted
			}
			s.execTerminate(context.Background(), c, to, eventKind, decision.Reason, limit, "")
			return
		case "await_approval":
			// Operator-only operations stay operator-controlled in every mode:
			// approving them here would bypass the operator-only policy.
			s.execEvent(context.Background(), c, strategy.EventApprovalRequested, "",
				"", "operator_only", firstLine(decision.Reason, 300),
				map[string]any{"approvals": decision.Approvals})
			s.execTerminate(context.Background(), c, db.CampaignCompleted, strategy.EventCampaignCompleted,
				"no operation the engine may dispatch remains; operator-only operations must be run by an operator", "", "")
			return
		case "run":
			// Adaptive chaining governs continuing from one executed operation to
			// the next. With it disabled, the loop stops after the first operation
			// rather than deciding again on fresh evidence.
			if !s.rt().AdaptiveChaining && decision.Executions > 0 {
				s.execTerminate(context.Background(), c, db.CampaignCompleted, strategy.EventCampaignCompleted,
					"adaptive chaining is disabled (DEVNOX_ADAPTIVE_CHAINING=false); the campaign stopped after the first operation", "", "")
				return
			}
			if done := s.execDispatchDecision(ctx, c, t, st, in, decision); done {
				return
			}
			continue
		default:
			s.execTerminate(context.Background(), c, db.CampaignCompleted, strategy.EventCampaignCompleted,
				"the strategy produced no further action", "", "")
			return
		}
	}
}

// execDispatchDecision handles one "run" decision. It returns true when the loop
// must stop (pause, stop, waiting_approval, error) and false to continue.
func (s *Server) execDispatchDecision(ctx context.Context, c *db.ExecutionCampaign, t *Task, st strategy.Strategy, in strategy.Input, decision strategy.Decision) bool {
	sel, ok := findSelection(st, decision.ToolID, decision.Operation)
	if !ok {
		s.execFail(c.ID, "the decision named an operation that is not in the strategy plan")
		return true
	}
	input, inputWhy := strategy.DeriveInput(sel.ToolID, sel.Operation, s.execInputEnv(c, in, sel))
	env := s.execEligibility(ctx, t, c, sel, in, input, inputWhy)
	verdict := strategy.CheckEligibility(sel, env)
	// Supervised mode: the operator may supply a missing input (a token, a
	// credential, a wordlist) together with the approval, so it becomes a pending
	// decision rather than a refusal. Every other control still applies.
	if c.Mode == db.ExecutionModeSupervised && verdict.Code == strategy.CodeInputUnavailable {
		verdict = strategy.Verdict{Disposition: strategy.DispositionAllow, Code: strategy.CodeOK, Reason: verdict.Reason}
	}
	switch verdict.Disposition {
	case strategy.DispositionAllow:
	case strategy.DispositionReject:
		s.execRejection(ctx, c, sel.ToolID, sel.Operation, verdict.Reason, map[string]any{"code": verdict.Code})
		return false
	case strategy.DispositionPause:
		s.execTransitionPause(c, verdict.Reason)
		return true
	case strategy.DispositionWait:
		s.execEvent(ctx, c, strategy.EventDecisionGenerated, sel.ToolID, sel.Operation, "wait",
			firstLine(verdict.Reason, 300), map[string]any{"code": verdict.Code})
		select {
		case <-ctx.Done():
			s.execTerminate(context.Background(), c, db.CampaignCancelled, strategy.EventCampaignCancelled,
				"the campaign was stopped", "", "")
		case <-time.After(executionWaitPoll):
		}
		return false
	case strategy.DispositionStop:
		to, eventKind := db.CampaignBudgetExhausted, strategy.EventBudgetExhausted
		if verdict.Limit == strategy.StopLimitConsecutiveFailures {
			to, eventKind = db.CampaignFailed, strategy.EventCampaignFailed
		}
		s.execTerminate(context.Background(), c, to, eventKind, verdict.Reason, verdict.Limit, "")
		return true
	case strategy.DispositionOperatorOnly:
		s.execEvent(ctx, c, strategy.EventApprovalRequested, sel.ToolID, sel.Operation, "operator_only",
			firstLine(verdict.Reason, 300), nil)
		s.execTerminate(context.Background(), c, db.CampaignCompleted, strategy.EventCampaignCompleted,
			"the next operation is operator-only and must be run by an operator", "", "")
		return true
	}

	if c.Mode == db.ExecutionModeSupervised {
		ap, approved := s.takeExecutionApproval(c.ID, sel.ToolID, sel.Operation)
		if !approved {
			pending := map[string]any{
				"tool_id": sel.ToolID, "operation": sel.Operation, "reason": decision.Reason,
				"strategy_version": c.StrategyVersion,
			}
			if err := s.m.pg.SetCampaignDecision(context.Background(), c.ID, c.StrategyVersion, decision, pending); err != nil {
				log.Printf("[execution] campaign %d: store pending decision: %v", c.ID, err)
			}
			ok, err := s.m.pg.TransitionExecutionCampaign(context.Background(), c.ID,
				[]string{db.CampaignRunning}, db.CampaignWaitingApproval, "", "", "")
			if err != nil || !ok {
				return true
			}
			c.State = db.CampaignWaitingApproval
			s.execEvent(context.Background(), c, strategy.EventApprovalRequested, sel.ToolID, sel.Operation, "pending",
				firstLine(decision.Reason, 300), pending)
			return true
		}
		if len(ap.Input) > 0 {
			input = ap.Input
		}
		if len(input) == 0 && inputWhy != "" {
			s.execRejection(ctx, c, sel.ToolID, sel.Operation,
				"the operator approved without supplying the required input: "+inputWhy, nil)
			return false
		}
		// The approval supplies the material the first pass could not derive, so
		// every check that runs after the input check (budget, per-version,
		// depth, retries, repeat, tool state) must be evaluated again. Approving
		// an input never waives a campaign limit.
		env = s.execEligibility(ctx, t, c, sel, in, input, "")
		switch verdict = strategy.CheckEligibility(sel, env); verdict.Disposition {
		case strategy.DispositionAllow:
		case strategy.DispositionReject:
			s.execRejection(ctx, c, sel.ToolID, sel.Operation, verdict.Reason, map[string]any{"code": verdict.Code})
			return false
		case strategy.DispositionPause:
			s.execTransitionPause(c, verdict.Reason)
			return true
		case strategy.DispositionStop:
			to, eventKind := db.CampaignBudgetExhausted, strategy.EventBudgetExhausted
			if verdict.Limit == strategy.StopLimitConsecutiveFailures {
				to, eventKind = db.CampaignFailed, strategy.EventCampaignFailed
			}
			s.execTerminate(context.Background(), c, to, eventKind, verdict.Reason, verdict.Limit, "")
			return true
		default:
			s.execRejection(ctx, c, sel.ToolID, sel.Operation, verdict.Reason, map[string]any{"code": verdict.Code})
			return false
		}
	}

	// The eligibility work above can take seconds (health probe, gate). An
	// operator pause or cancel that landed meanwhile must stop this dispatch: the
	// loop re-reads the authoritative state one last time before admission.
	if ctx.Err() != nil {
		return true
	}
	if fresh, err := s.m.pg.GetExecutionCampaign(context.Background(), c.ID); err != nil {
		log.Printf("[execution] campaign %d: pre-dispatch state: %v", c.ID, err)
		return false
	} else if fresh.State != db.CampaignRunning {
		c.State = fresh.State
		return true
	}

	// Input can now be recorded without secrets: the admission call validates
	// the operation and the target gate applies to this exact input.
	run, created, effective, err := s.admitAdvancedRun(ctx, t, sel.ToolID, advancedRunInput{
		Operation: sel.Operation, Input: input,
		// A campaign only starts with autonomous execution enabled and an explicit
		// operator authorization, so its runs carry that authorization forward to
		// authorization-gated operations.
		Authorize: s.autonomousAdvancedAuthorized(),
	}, "campaign", "campaign")
	if err != nil {
		if strings.Contains(err.Error(), "TARGET_") {
			s.execRejection(ctx, c, sel.ToolID, sel.Operation, err.Error(), nil)
			s.execTransitionPause(c, "the target gate refused the operation: "+firstLine(err.Error(), 220))
			return true
		}
		s.execRejection(ctx, c, sel.ToolID, sel.Operation, err.Error(), nil)
		return false
	}
	if !created {
		s.execEvent(ctx, c, strategy.EventAdmissionAccepted, sel.ToolID, sel.Operation, "deduplicated",
			"an equivalent run already exists; the engine will not dispatch a duplicate", map[string]any{"run_id": run.ID})
		if run.Status == db.ToolRunQueued || run.Status == db.ToolRunRunning {
			if !s.execWaitForRun(ctx, c, run.ID) {
				s.execTerminate(context.Background(), c, db.CampaignCancelled, strategy.EventCampaignCancelled,
					"the campaign was stopped while waiting for a duplicate run", "", "")
				return true
			}
		}
		return false
	}

	c.Usage.Operations++
	c.Usage.PerVersion[strconv.Itoa(c.StrategyVersion)]++
	c.Usage.Attempts[sel.ToolID+"/"+sel.Operation]++
	if err := s.m.pg.SetCampaignUsage(context.Background(), c.ID, c.Usage); err != nil {
		log.Printf("[execution] campaign %d: usage: %v", c.ID, err)
	}
	if err := s.m.pg.SetCampaignCurrentRun(context.Background(), c.ID, &run.ID); err != nil {
		log.Printf("[execution] campaign %d: current run: %v", c.ID, err)
	}
	s.execEvent(context.Background(), c, strategy.EventAdmissionAccepted, sel.ToolID, sel.Operation, "accepted",
		"admitted through the existing advanced-tool admission path", map[string]any{"run_id": run.ID})
	s.execEvent(context.Background(), c, strategy.EventOperationDispatched, sel.ToolID, sel.Operation, "dispatched",
		firstLine(decision.Reason, 300), map[string]any{"run_id": run.ID, "strategy_version": c.StrategyVersion})

	res := s.executeCampaignRun(ctx, t, run, effective, time.Duration(c.Limits.OperationTimeoutSeconds)*time.Second)
	_ = s.m.pg.SetCampaignCurrentRun(context.Background(), c.ID, nil)

	status := res.Status
	if status == advtool.StatusCompleted {
		c.Usage.Completed++
		c.Usage.ConsecutiveFailures = 0
	} else {
		// A cancelled, failed, timed-out or rejected run is never counted as a
		// successful assessment and never clears the failure streak.
		c.Usage.Failed++
		c.Usage.ConsecutiveFailures++
	}
	outcome := status
	eventKind := strategy.EventOperationCompleted
	if status != advtool.StatusCompleted {
		eventKind = strategy.EventOperationFailed
	}
	// The counter and its outcome event commit together, so usage.completed can
	// never claim an operation whose completed event is missing.
	if _, err := s.m.pg.SetCampaignUsageWithEvent(context.Background(), c.ID, c.Usage,
		s.execEventRow(c, eventKind, sel.ToolID, sel.Operation, outcome,
			firstLine(firstNonEmptyExec(res.Note, res.Error), 300),
			map[string]any{"run_id": run.ID, "elapsed_ms": res.DurationMS})); err != nil {
		log.Printf("[execution] campaign %d: usage: %v", c.ID, err)
	}
	if status == advtool.StatusCompleted {
		s.execEvent(context.Background(), c, strategy.EventEvidenceUpdated, sel.ToolID, sel.Operation, "recorded",
			"run output is recorded as an observation; it is not a confirmed finding until the evidence workflow confirms it",
			map[string]any{"run_id": run.ID})
	}

	s.execSaveCheckpoint(context.Background(), c, fmt.Sprintf("cycle completed after run %d", run.ID))

	before := c.StrategyVersion
	s.reassessStrategyAfterRun(c.TaskID)
	if after, _, err := s.latestStrategy(context.Background(), c.TaskID); err == nil && after.Version > before {
		_ = s.m.pg.SetCampaignStrategyVersion(context.Background(), c.ID, after.Version)
		c.StrategyVersion = after.Version
		s.execEvent(context.Background(), c, strategy.EventStrategyReassessed, "", "", "new_version",
			"new evidence justified a new strategy version", map[string]any{"from": before, "to": after.Version})
	}

	if ctx.Err() != nil {
		s.execTerminate(context.Background(), c, db.CampaignCancelled, strategy.EventCampaignCancelled,
			"the campaign was stopped", "", "")
		return true
	}
	return false
}

// execWaitForRun polls an equivalent in-flight run until it ends or the campaign
// duration is exhausted. It never dispatches anything.
func (s *Server) execWaitForRun(ctx context.Context, c *db.ExecutionCampaign, runID int64) bool {
	deadline := time.Now().Add(executionDuplicateWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		run, err := s.m.pg.GetToolRun(context.Background(), runID)
		if err != nil {
			return true
		}
		if run.Status != db.ToolRunQueued && run.Status != db.ToolRunRunning {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(executionWaitPoll):
		}
	}
	s.execEvent(context.Background(), c, strategy.EventDecisionGenerated, "", "", "wait_timeout",
		"the equivalent run did not finish within the duplicate wait window", map[string]any{"run_id": runID})
	return true
}

// executeCampaignRun runs one admitted run synchronously through the existing
// runner and finishes it, the same way RunAdvancedTool does. It authorizes
// authorization-gated operations only when the runtime autonomy switches allow
// it, so a campaign can never exceed the current policy.
func (s *Server) executeCampaignRun(ctx context.Context, t *Task, run *db.ToolRun, input json.RawMessage, timeout time.Duration) advtool.Result {
	runCtx, cancel := context.WithCancel(s.ctx)
	if timeout > 0 {
		cancel()
		runCtx, cancel = context.WithTimeout(s.ctx, timeout)
	}
	defer cancel()
	s.advJobs().register(run.ID, cancel)
	defer s.advJobs().forget(run.ID)
	started, err := s.m.pg.StartToolRun(context.Background(), run.ID)
	if err != nil {
		return advtool.Result{ToolID: run.ToolID, Operation: run.Operation, Status: advtool.StatusFailed,
			Error: "the run could not be started: " + err.Error()}
	}
	if !started {
		return advtool.Result{ToolID: run.ToolID, Operation: run.Operation, Status: advtool.StatusCancelled,
			Error: "the run was already started or cancelled"}
	}
	// The runner bounds the run with the tool's own operation timeout; the
	// campaign deadline is a tighter bound on top of it, so attribute the stop to
	// the campaign limit the operator set rather than the tool's default.
	return s.performAdvancedRun(runCtx, t, run, input, s.autonomousAdvancedAuthorized(), false, func(res *advtool.Result) {
		if timeout > 0 && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.Status = advtool.StatusFailed
			res.Error = fmt.Sprintf("execution exceeded the campaign operation timeout of %s and was stopped", timeout)
		}
	})
}

// execInputEnv assembles the deterministic material the strategy layer may use
// to derive an operation input: observed services, the first recorded CVE, the
// default credential wordlists and any operator hint for this exact dispatch.
// Nothing here invents a target.
func (s *Server) execInputEnv(c *db.ExecutionCampaign, in strategy.Input, sel advtool.Selection) strategy.InputEnv {
	env := strategy.InputEnv{
		Target: in.Target, Workspace: true,
		Override: s.executionHint(c.ID, sel.ToolID, sel.Operation),
	}
	for _, a := range in.Assets {
		for _, v := range []string{a.ServiceType, a.ServiceName} {
			if v = strings.TrimSpace(v); v != "" {
				env.Services = append(env.Services, v)
			}
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(a.URL)), "https://") {
			env.Services = append(env.Services, "https")
		}
	}
	env.CVE = firstRecordedCVE(in.Findings)
	env.Userlist, env.Passlist = defaultCredentialLists()
	return env
}

var cveFindingRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// firstRecordedCVE returns the first CVE a recorded finding names (in its name
// or vulnerability class), so exploit operations can resolve their module from
// evidence instead of a manual hint.
func firstRecordedCVE(findings []strategy.FindingInput) string {
	for _, f := range findings {
		if m := cveFindingRe.FindString(f.Name); m != "" {
			return strings.ToUpper(m)
		}
		if m := cveFindingRe.FindString(f.VulnClass); m != "" {
			return strings.ToUpper(m)
		}
	}
	return ""
}

// defaultCredentialLists points automatic credential testing at the bundled
// SecLists shortlists when they are installed. Missing lists make the
// operation ineligible rather than falling back to a guessed wordlist.
func defaultCredentialLists() (userlist, passlist string) {
	const base = "/opt/seclists"
	first := func(rels ...string) string {
		for _, rel := range rels {
			fi, err := os.Stat(filepath.Join(base, rel))
			if err == nil && fi.Mode().IsRegular() {
				return "seclists:" + rel
			}
		}
		return ""
	}
	userlist = first("Usernames/top-usernames-shortlist.txt")
	passlist = first(
		"Passwords/Common-Credentials/10-million-password-list-top-100.txt",
		"Passwords/Common-Credentials/2025-199_most_used_passwords.txt",
		"Passwords/Common-Credentials/500-worst-passwords.txt",
		"Passwords/Common-Credentials/10k-most-common.txt",
	)
	return userlist, passlist
}

// --- eligibility ---

func findSelection(st strategy.Strategy, toolID, operation string) (advtool.Selection, bool) {
	for _, sel := range st.Plan.Selected {
		if sel.ToolID == toolID && sel.Operation == operation {
			return sel, true
		}
	}
	return advtool.Selection{}, false
}

func (s *Server) execEligibility(ctx context.Context, t *Task, c *db.ExecutionCampaign, sel advtool.Selection, in strategy.Input, input json.RawMessage, inputWhy string) strategy.EligibilityEnv {
	tool, ok := advtool.Find(sel.ToolID)
	if !ok {
		return strategy.EligibilityEnv{MaxOperations: c.Limits.MaxOperations, MaxPerVersion: c.Limits.MaxOperationsPerVersion,
			MaxBudget:      c.Limits.MaxBudget,
			InputAvailable: false, InputReason: "unknown tool " + sel.ToolID}
	}
	st := s.advState(ctx, sel.ToolID)
	health := advtool.CheckHealth(ctx, sel.ToolID, st.Config)

	scope := t.targetScope(operationGatePrecheckWait)
	gateCode, gateMsg := s.execTargetGate(ctx, t, sel.ToolID, input)

	completedForOp, failedForOp := s.execOperationCounts(ctx, c, sel.ToolID, sel.Operation)
	env := strategy.EligibilityEnv{
		Mode:       c.Mode,
		TaskExists: true, TaskActive: !isTerminalStatus(t.Status) && !t.Paused, TaskOwned: true,
		TargetAssigned:    strings.TrimSpace(in.Target) != "",
		InScope:           gateCode != intercept.TargetRuleBlocked,
		ScopeReason:       gateMsg,
		GateRequired:      scope.Enabled != nil && scope.Enabled(),
		GateAllowed:       gateCode == "",
		GateReason:        gateMsg,
		ToolEnabled:       st.Enabled,
		ToolHealthy:       health.Available,
		ToolReason:        health.Error,
		PrivilegeOK:       advtool.HasCapNetRaw(),
		EgressAllowed:     true,
		TotalOperations:   c.Usage.Operations,
		MaxOperations:     c.Limits.MaxOperations,
		OpsThisVersion:    c.Usage.PerVersion[strconv.Itoa(c.StrategyVersion)],
		MaxPerVersion:     c.Limits.MaxOperationsPerVersion,
		MaxBudget:         c.Limits.MaxBudget,
		DepthLeft:         execDepthLeft(c),
		CompletedForOp:    completedForOp,
		MaxRepeated:       c.Limits.MaxRepeatedOperations,
		FailedForOp:       failedForOp,
		MaxRetries:        c.Limits.MaxRetries,
		ConsecutiveFailed: c.Usage.ConsecutiveFailures,
		MaxConsecutive:    c.Limits.MaxConsecutiveFailures,
		InputAvailable:    inputWhy == "",
		InputReason:       inputWhy,
	}
	if tool.ID == "" {
		env.ToolEnabled = false
	}
	return env
}

// execDepthLeft is the campaign's own depth budget remaining. Decide computes
// the same figure from run history; eligibility enforces the campaign limit too.
func execDepthLeft(c *db.ExecutionCampaign) int {
	return c.Limits.MaxDepth - c.Usage.Operations
}

// execOperationCounts counts completed and failed runs of one operation for this
// campaign (since started_at). It never mutates anything.
func (s *Server) execOperationCounts(ctx context.Context, c *db.ExecutionCampaign, toolID, operation string) (completed, failed int) {
	runs, err := s.m.pg.ListToolRuns(ctx, c.TaskID, toolID, 200)
	if err != nil {
		return 0, 0
	}
	for _, r := range runs {
		if r.Operation != operation {
			continue
		}
		if c.StartedAt != nil && r.CreatedAt.Before(*c.StartedAt) {
			continue
		}
		switch r.Status {
		case db.ToolRunCompleted:
			completed++
		case db.ToolRunFailed, db.ToolRunRejected:
			failed++
		}
	}
	return completed, failed
}

// execTargetGate runs the task's target gate for every URL the operation will
// contact and returns the gate code for classification.
func (s *Server) execTargetGate(ctx context.Context, t *Task, toolID string, input json.RawMessage) (string, string) {
	for _, u := range advGateTargets(toolID, input) {
		gctx := intercept.WithTaskContext(ctx, t.ID, "campaign", nil)
		gctx = intercept.WithTargetScope(gctx, t.targetScope(operationGatePrecheckWait))
		res := intercept.GateRenderedURL(gctx, "advanced_tool:"+toolID, u)
		if res.Code != "" {
			return res.Code, guard.TargetBlockMessage(res)
		}
	}
	return "", ""
}

// executionSynthetics rebuilds the in-memory rejections from the append-only
// event log, so a resumed campaign does not retry an operation it already
// refused. They are inputs to Decide, never tool_run rows.
func (s *Server) executionSynthetics(ctx context.Context, c *db.ExecutionCampaign) []strategy.RunInput {
	events, err := s.m.pg.ListExecutionEvents(ctx, c.ID, 0, 500)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []strategy.RunInput
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Kind != strategy.EventAdmissionRejected || e.ToolID == "" || e.Operation == "" {
			continue
		}
		key := e.ToolID + "/" + e.Operation
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, strategy.SyntheticRejection(e.ToolID, e.Operation, e.Reason, e.CreatedAt))
	}
	return out
}

// execRejection records a refused candidate in the append-only event log. That
// event is also the durable source of the synthetic input: executionSynthetics
// rebuilds it on the next Decide call, so the loop skips this operation instead
// of proposing it again. No tool_run row is written for a refusal.
func (s *Server) execRejection(ctx context.Context, c *db.ExecutionCampaign, toolID, operation, reason string, detail any) {
	s.execEvent(ctx, c, strategy.EventAdmissionRejected, toolID, operation, "rejected",
		firstLine(reason, 300), detail)
}

// --- campaign helpers ---

// execEventRow builds the audit row without writing it, so a caller can commit
// it in the same transaction as the state change it describes.
func (s *Server) execEventRow(c *db.ExecutionCampaign, kind, toolID, operation, outcome, reason string, detail any) db.ExecutionEvent {
	var raw json.RawMessage
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil && len(b) <= 64<<10 {
			raw = b
		}
	}
	return db.ExecutionEvent{
		CampaignID: c.ID, TaskID: c.TaskID, Kind: kind, StrategyVersion: c.StrategyVersion,
		ToolID: toolID, Operation: operation, Outcome: outcome, Reason: firstLine(reason, 300), Detail: raw,
	}
}

func (s *Server) execEvent(ctx context.Context, c *db.ExecutionCampaign, kind, toolID, operation, outcome, reason string, detail any) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if _, err := s.m.pg.RecordExecutionEvent(ctx, s.execEventRow(c, kind, toolID, operation, outcome, reason, detail)); err != nil {
		log.Printf("[execution] campaign %d: record event %s: %v", c.ID, kind, err)
	}
}

func (s *Server) execSaveCheckpoint(ctx context.Context, c *db.ExecutionCampaign, note string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.SaveExecutionCheckpoint(ctx, db.ExecutionCheckpoint{
		CampaignID: c.ID, TaskID: c.TaskID, State: c.State, StrategyVersion: c.StrategyVersion,
		Usage: c.Usage, LastDecision: c.LastDecision, Note: note,
	}); err != nil {
		log.Printf("[execution] campaign %d: checkpoint: %v", c.ID, err)
	}
}

// execTransitionPause parks a campaign the loop can no longer drive. The
// compare-and-set only accepts the running state this loop actually owns: if an
// operator paused, resumed or cancelled meanwhile, their transition wins and the
// loop must not overwrite it with a stale reason.
func (s *Server) execTransitionPause(c *db.ExecutionCampaign, reason string) {
	ok, err := s.m.pg.TransitionExecutionCampaign(context.Background(), c.ID,
		[]string{db.CampaignRunning}, db.CampaignPaused, firstLine(reason, 300), "", "")
	if err != nil {
		log.Printf("[execution] campaign %d: pause: %v", c.ID, err)
		return
	}
	if !ok {
		return
	}
	s.execEvent(context.Background(), c, strategy.EventCampaignPaused, "", "", "paused", firstLine(reason, 300), nil)
	s.stopExecutionLoop(c.ID)
}

func (s *Server) execFail(campaignID int64, reason string) {
	c, err := s.m.pg.GetExecutionCampaign(context.Background(), campaignID)
	if err != nil {
		return
	}
	s.execTerminate(context.Background(), c, db.CampaignFailed, strategy.EventCampaignFailed, reason, "", "")
}

// execTerminate moves a live campaign into a terminal state with a reason. It is
// a compare-and-set: a terminal campaign is never rewritten.
func (s *Server) execTerminate(ctx context.Context, c *db.ExecutionCampaign, to, eventKind, reason, limit, lastError string) {
	// Only the running state this loop owns may be terminated. A campaign that an
	// operator paused or resumed in the meantime keeps the operator's transition;
	// a cancelled loop must never rewrite a resumed campaign. The terminal state
	// and its terminal event commit together, so the timeline can never disagree
	// with the campaign row.
	ok, _, err := s.m.pg.TransitionExecutionCampaignWithEvent(ctx, c.ID, []string{db.CampaignRunning}, to,
		firstLine(reason, 300), limit, lastError,
		s.execEventRow(c, eventKind, "", "", to, firstLine(reason, 300), map[string]any{"stop_limit": limit}))
	if err != nil {
		log.Printf("[execution] campaign %d: terminate %s: %v", c.ID, to, err)
		return
	}
	if !ok {
		return
	}
	c.State = to
	// Every terminal state drops the in-memory approval and input hints; a stale
	// approval must never survive the campaign it belonged to.
	if db.CampaignTerminal(to) {
		s.forgetExecutionHints(c.ID)
	} else {
		s.stopExecutionLoop(c.ID)
	}
	s.execSaveCheckpoint(ctx, c, "campaign "+to+": "+firstLine(reason, 200))
}

// --- limits conversion ---

func execDBLimits(l strategy.ExecutionLimits) db.ExecutionLimits {
	return db.ExecutionLimits{
		MaxOperations: l.MaxOperations, MaxOperationsPerVersion: l.MaxOperationsPerVersion,
		MaxParallel: l.MaxParallel, MaxDepth: l.MaxDepth, MaxDurationMinutes: l.MaxDurationMinutes,
		OperationTimeoutSeconds: l.OperationTimeoutSeconds, MaxRetries: l.MaxRetries,
		MaxConsecutiveFailures: l.MaxConsecutiveFailures, MaxRepeatedOperations: l.MaxRepeatedOperations,
		MaxBudget: l.MaxBudget,
	}
}

func execStrategyLimits(l db.ExecutionLimits) strategy.ExecutionLimits {
	return strategy.ExecutionLimits{
		MaxOperations: l.MaxOperations, MaxOperationsPerVersion: l.MaxOperationsPerVersion,
		MaxParallel: l.MaxParallel, MaxDepth: l.MaxDepth, MaxDurationMinutes: l.MaxDurationMinutes,
		OperationTimeoutSeconds: l.OperationTimeoutSeconds, MaxRetries: l.MaxRetries,
		MaxConsecutiveFailures: l.MaxConsecutiveFailures, MaxRepeatedOperations: l.MaxRepeatedOperations,
		MaxBudget: l.MaxBudget,
	}
}

// --- recovery ---

// recoverExecutionCampaigns runs once at startup, after FailInterruptedToolRuns.
// Interrupted campaigns become paused so an operator must resume them; nothing
// is dispatched here.
func (s *Server) recoverExecutionCampaigns(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	recovered, err := s.m.pg.RecoverExecutionCampaigns(ctx)
	if err != nil {
		log.Printf("[execution] recover campaigns: %v", err)
		return
	}
	for _, r := range recovered {
		c := r.Campaign
		detail := map[string]any{"previous_state": r.PreviousState}
		if c.CurrentRunID != nil {
			if run, err := s.m.pg.GetToolRun(ctx, *c.CurrentRunID); err == nil {
				detail["reconciled_run_id"] = run.ID
				detail["reconciled_status"] = run.Status
			}
		}
		s.execEvent(ctx, c, strategy.EventCampaignRecovered, "", "", c.State,
			firstLine(c.StopReason, 300), detail)
		log.Printf("[execution] campaign %d recovered from %s to %s", c.ID, r.PreviousState, c.State)
	}
}

// --- views ---

func (s *Server) executionCampaignView(c *db.ExecutionCampaign) map[string]any {
	// The tightest overall cap is what actually stops the campaign: the total
	// budget may be set below max_operations.
	overall := c.Limits.MaxOperations
	if c.Limits.MaxBudget > 0 && c.Limits.MaxBudget < overall {
		overall = c.Limits.MaxBudget
	}
	remaining := overall - c.Usage.Operations
	if remaining < 0 {
		remaining = 0
	}
	var elapsed int64
	if c.StartedAt != nil {
		end := time.Now().UTC()
		if c.EndedAt != nil {
			end = *c.EndedAt
		}
		elapsed = int64(end.Sub(*c.StartedAt).Seconds())
	}
	counts := map[string]int{"completed": c.Usage.Completed, "failed": c.Usage.Failed,
		"rejected": c.Usage.Rejected, "dispatched": c.Usage.Operations}
	if c.State == db.CampaignRunning {
		counts["running"] = 1
	}
	if c.State == db.CampaignWaitingApproval {
		counts["waiting_approval"] = 1
	}
	return map[string]any{
		"id": c.ID, "task_id": c.TaskID, "state": c.State, "mode": c.Mode,
		"strategy_version": c.StrategyVersion,
		"authorized_by":    c.AuthorizedBy, "authorized_at": c.AuthorizedAt,
		"limits": c.Limits, "usage": c.Usage, "remaining_operations": remaining,
		"pending_decision": c.PendingDecision, "last_decision": c.LastDecision,
		"current_run_id": c.CurrentRunID, "stop_reason": c.StopReason,
		"stop_limit": c.StopLimit, "last_error": c.LastError,
		"created_by": c.CreatedBy, "created_at": c.CreatedAt, "started_at": c.StartedAt,
		"ended_at": c.EndedAt, "updated_at": c.UpdatedAt, "elapsed_seconds": elapsed,
		"counts": counts,
	}
}

// executionEventView is the dashboard timeline row.
func executionEventView(e *db.ExecutionEvent) map[string]any {
	return map[string]any{
		"id": e.ID, "campaign_id": e.CampaignID, "kind": e.Kind, "tool_id": e.ToolID,
		"operation": e.Operation, "run_id": e.RunID, "outcome": e.Outcome,
		"reason": e.Reason, "detail": e.Detail, "strategy_version": e.StrategyVersion,
		"created_at": e.CreatedAt,
	}
}

// requirePG writes 503 and returns false when the database is unavailable.
func (s *Server) requireExecutionPG(w http.ResponseWriter) bool {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "the database is not available")
		return false
	}
	return true
}
