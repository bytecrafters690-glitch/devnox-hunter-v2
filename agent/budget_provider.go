package agent

import (
	"context"
	"errors"
	"fmt"
	"iter"

	"github.com/Autumn-27/norma/llm"
)

// ErrTaskBudgetExhausted marks a model call refused at the transport boundary
// because the task's token or turn budget is used up. The refusal is
// deterministic (the same request cannot be afforded either), so callers must
// not retry it.
var ErrTaskBudgetExhausted = errors.New("task LLM budget exhausted")

// TaskRemaining is the task-level budget left, without deducting the wrap-up
// reserve: the reserve exists so the forced wrap-up can still run, and only a
// zero remaining budget is a hard stop.
func (l *BudgetLedger) TaskRemaining() Budget {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.task.Remaining(l.spent)
}

// limited reports whether the task level caps at least one dimension.
func (l *BudgetLedger) limited() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.task.Tokens != Unlimited || l.task.Turns != Unlimited
}

// WithTaskBudget wraps p so that, before any transport, a call is refused once
// the task ledger has no tokens or turns left, and the output cap is clamped to
// the tokens left. The existing enforcement (budgetStop, BudgetWrapupBlocks,
// IntentMeter) works at round and tool boundaries; this is the last line that
// also covers calls the round-level checks cannot see (compaction, harness
// retries).
//
// Returns p unchanged when there is no ledger (no budget configured) or the
// task level is unlimited: an intent-only budget has no task-wide cap to apply.
func WithTaskBudget(p llm.Provider, l *BudgetLedger) llm.Provider {
	if p == nil || !l.limited() {
		return p
	}
	return &taskBudgetProvider{Provider: p, ledger: l}
}

type taskBudgetProvider struct {
	llm.Provider
	ledger *BudgetLedger
}

// check refuses an unaffordable call and clamps the request's output cap to the
// tokens left. Only a set MaxTokens is clamped: an unset cap means the provider
// default, which the next call's budget check still bounds.
func (p *taskBudgetProvider) check(req *llm.CompletionRequest) error {
	rem := p.ledger.TaskRemaining()
	if rem.Tokens == 0 || rem.Turns == 0 {
		var have string
		switch {
		case rem.Tokens == 0 && rem.Turns == 0:
			have = "no tokens and no turns left"
		case rem.Tokens == 0:
			have = "no tokens left"
		default:
			have = "no turns left"
		}
		return fmt.Errorf("%w: %s; the request was not sent", ErrTaskBudgetExhausted, have)
	}
	if rem.Tokens != Unlimited && req.MaxTokens > 0 && rem.Tokens < int64(req.MaxTokens) {
		req.MaxTokens = int(rem.Tokens)
	}
	return nil
}

func (p *taskBudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.check(&req); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return p.Provider.Complete(ctx, req)
}

func (p *taskBudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if err := p.check(&req); err != nil {
		return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, err) }
	}
	return p.Provider.Stream(ctx, req)
}
