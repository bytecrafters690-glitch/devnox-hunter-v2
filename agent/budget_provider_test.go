package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// recordingProvider keeps the last request it was handed and counts calls.
type recordingProvider struct {
	calls   int
	lastReq llm.CompletionRequest
}

func (p *recordingProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	p.lastReq = req
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		}
	}
}

func (p *recordingProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.lastReq = req
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func TestWithTaskBudgetPassthroughWithoutTaskCap(t *testing.T) {
	inner := &recordingProvider{}
	if got := WithTaskBudget(inner, nil); got != llm.Provider(inner) {
		t.Fatalf("nil ledger wrapped the provider: %T", got)
	}
	// A ledger exists only because the intent level is configured; the task
	// level is unlimited, so there is no task-wide cap to enforce.
	intentOnly := NewBudgetLedger(NewBudget(0, 0), NewBudget(1000, 5))
	if intentOnly == nil {
		t.Fatal("intent-only budget produced a nil ledger")
	}
	if got := WithTaskBudget(inner, intentOnly); got != llm.Provider(inner) {
		t.Fatalf("intent-only ledger wrapped the provider: %T", got)
	}
}

func TestTaskRemainingCountsCallsAndIgnoresReserve(t *testing.T) {
	l := NewBudgetLedger(NewBudget(1000, 3), NewBudget(0, 0))
	if rem := l.TaskRemaining(); rem != (Budget{1000, 3}) {
		t.Fatalf("fresh remaining = %+v, want 1000/3", rem)
	}
	l.Record(llm.Usage{InputTokens: 100, OutputTokens: 50})
	if rem := l.TaskRemaining(); rem != (Budget{850, 2}) {
		t.Fatalf("remaining after one call = %+v, want 850/2", rem)
	}
}

func TestTaskBudgetClampsOutputCap(t *testing.T) {
	inner := &recordingProvider{}
	l := NewBudgetLedger(NewBudget(1000, 5), NewBudget(0, 0))
	p := WithTaskBudget(inner, l)
	if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{MaxTokens: 8000}); err != nil {
		t.Fatalf("affordable call refused: %v", err)
	}
	if inner.calls != 1 || inner.lastReq.MaxTokens != 1000 {
		t.Fatalf("inner calls=%d MaxTokens=%d, want one call clamped to 1000", inner.calls, inner.lastReq.MaxTokens)
	}
}

func TestTaskBudgetKeepsSmallerOutputCap(t *testing.T) {
	inner := &recordingProvider{}
	l := NewBudgetLedger(NewBudget(100000, 5), NewBudget(0, 0))
	p := WithTaskBudget(inner, l)
	if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{MaxTokens: 800}); err != nil {
		t.Fatalf("affordable call refused: %v", err)
	}
	if inner.lastReq.MaxTokens != 800 {
		t.Fatalf("MaxTokens=%d, want the caller's smaller cap 800", inner.lastReq.MaxTokens)
	}
}

func TestTaskBudgetRefusesExhaustedTokens(t *testing.T) {
	inner := &recordingProvider{}
	l := NewBudgetLedger(NewBudget(1000, 5), NewBudget(0, 0))
	p := WithTaskBudget(inner, l)
	l.Record(llm.Usage{InputTokens: 900, OutputTokens: 100})

	_, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{MaxTokens: 500})
	if !errors.Is(err, ErrTaskBudgetExhausted) || inner.calls != 0 {
		t.Fatalf("err=%v inner calls=%d; want a sentinel refusal before transport", err, inner.calls)
	}
	if !strings.Contains(err.Error(), "no tokens left") {
		t.Fatalf("err=%q does not name the exhausted dimension", err)
	}

	var streamErr error
	for _, e := range p.Stream(t.Context(), llm.CompletionRequest{MaxTokens: 500}) {
		if e != nil {
			streamErr = e
			break
		}
	}
	if !errors.Is(streamErr, ErrTaskBudgetExhausted) || inner.calls != 0 {
		t.Fatalf("stream err=%v inner calls=%d; want a sentinel refusal", streamErr, inner.calls)
	}
}

func TestTaskBudgetRefusesExhaustedTurns(t *testing.T) {
	inner := &recordingProvider{}
	l := NewBudgetLedger(NewBudget(0, 1), NewBudget(0, 0))
	p := WithTaskBudget(inner, l)
	l.Record(llm.Usage{InputTokens: 10, OutputTokens: 5})

	_, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{MaxTokens: 500})
	if !errors.Is(err, ErrTaskBudgetExhausted) || !strings.Contains(err.Error(), "no turns left") || inner.calls != 0 {
		t.Fatalf("err=%v inner calls=%d; want a turns refusal naming the dimension", err, inner.calls)
	}
}

func TestTaskBudgetStreamClampsAndForwards(t *testing.T) {
	inner := &recordingProvider{}
	l := NewBudgetLedger(NewBudget(500, 5), NewBudget(0, 0))
	p := WithTaskBudget(inner, l)
	var events int
	for _, e := range p.Stream(t.Context(), llm.CompletionRequest{MaxTokens: 4000}) {
		if e != nil {
			t.Fatalf("affordable stream failed: %v", e)
		}
		events++
	}
	if inner.calls != 1 || inner.lastReq.MaxTokens != 500 || events != 2 {
		t.Fatalf("inner calls=%d MaxTokens=%d events=%d; want one clamped stream with two events",
			inner.calls, inner.lastReq.MaxTokens, events)
	}
}
