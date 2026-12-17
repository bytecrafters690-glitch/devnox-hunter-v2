package remediation

import (
	"testing"
	"time"
)

func TestRetestVocabulary(t *testing.T) {
	for _, k := range []string{"immediate", "delayed", "scheduled", "recurring", "manual"} {
		if !ValidScheduleKind(k) {
			t.Fatalf("schedule kind %q rejected", k)
		}
	}
	if ValidScheduleKind("whenever") {
		t.Fatal("unknown schedule kind accepted")
	}
	for _, s := range []RetestState{RetestStateScheduled, RetestStateReady, RetestStateRunning,
		RetestStateApproval, RetestStateCompleted, RetestStateCancelled, RetestStateExpired,
		RetestStateFailed, RetestStateBlocked} {
		if !ValidRetestState(string(s)) {
			t.Fatalf("state %q rejected", s)
		}
	}
	if RetestStateCompleted.Active() || !RetestStateRunning.Active() || !RetestStateScheduled.Active() {
		t.Fatal("active-state classification is wrong")
	}
	for _, o := range []RetestOutcome{RetestFixed, RetestStillVulnerable, RetestPartiallyFixed,
		RetestInconclusive, RetestBlocked, RetestFailed, RetestExpired, RetestCancelled} {
		if !ValidRetestOutcome(string(o)) {
			t.Fatalf("outcome %q rejected", o)
		}
	}
	if ValidRetestOutcome("probably_fixed") {
		t.Fatal("unknown outcome accepted")
	}
}

func TestRetestPlanValidation(t *testing.T) {
	base := func() RetestPlan {
		return RetestPlan{
			Probe:    "reflection",
			Baseline: &RetestRequest{Method: "GET", URL: "https://app.example.com/?q=1"},
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("a minimal plan should validate: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*RetestPlan)
	}{
		{"missing baseline", func(p *RetestPlan) { p.Baseline = nil }},
		{"non absolute url", func(p *RetestPlan) { p.Baseline.URL = "/relative" }},
		{"non http scheme", func(p *RetestPlan) { p.Baseline.URL = "file:///etc/passwd" }},
		{"unknown probe", func(p *RetestPlan) { p.Probe = "magic" }},
		{"bad parameter_in", func(p *RetestPlan) { p.ParameterIn = "cookie" }},
		{"negative bounds", func(p *RetestPlan) { p.MaxRequests = -1 }},
		{"unknown adapter", func(p *RetestPlan) { p.Adapter = "does_not_exist" }},
		{"passive adapter", func(p *RetestPlan) { p.Adapter = "passive_evidence" }},
		{"intrusive without approval", func(p *RetestPlan) { p.Adapter = "http_error_differential" }},
		{"bad test url", func(p *RetestPlan) { p.Test = &RetestRequest{URL: "nope"} }},
	}
	for _, c := range cases {
		p := base()
		c.mut(&p)
		if err := p.Validate(); err == nil {
			t.Fatalf("%s: invalid plan accepted", c.name)
		}
	}
	// An intrusive adapter with explicit approval is valid.
	p := base()
	p.Adapter = "http_error_differential"
	p.ApproveIntrusive = true
	if err := p.Validate(); err != nil {
		t.Fatalf("approved intrusive plan rejected: %v", err)
	}
}

func TestNormalizePlanBounds(t *testing.T) {
	p := NormalizePlan(RetestPlan{})
	if p.MaxRequests != 8 || p.TimeoutMS != 15000 {
		t.Fatalf("defaults not applied: %+v", p)
	}
	p = NormalizePlan(RetestPlan{MaxRequests: 1000, TimeoutMS: 10_000_000})
	if p.MaxRequests != 8 || p.TimeoutMS != 15000 {
		t.Fatalf("oversized bounds not clamped: %+v", p)
	}
	p = NormalizePlan(RetestPlan{MaxRequests: 4, TimeoutMS: 2000})
	if p.MaxRequests != 4 || p.TimeoutMS != 2000 {
		t.Fatalf("explicit bounds overwritten: %+v", p)
	}
}

func TestOutcomeFromComparison(t *testing.T) {
	cases := map[Outcome]RetestOutcome{
		OutcomeFullyFixed:       RetestFixed,
		OutcomePartiallyReduced: RetestPartiallyFixed,
		OutcomeNotFixed:         RetestStillVulnerable,
		OutcomeRegression:       RetestStillVulnerable,
		OutcomeUnverifiable:     RetestInconclusive,
	}
	for in, want := range cases {
		if got := OutcomeFromComparison(Comparison{Outcome: in}); got != want {
			t.Fatalf("comparison %s -> %s, want %s", in, got, want)
		}
	}
}

func TestOutcomeFromAfterRunNeverInventsAVerdict(t *testing.T) {
	cases := map[string]RetestOutcome{
		"requires_approval": RetestBlocked,
		"blocked":           RetestBlocked,
		"unsupported":       RetestBlocked,
		"failed":            RetestFailed,
		"inconclusive":      RetestInconclusive,
	}
	for in, want := range cases {
		got, ok := OutcomeFromAfterRun(in)
		if !ok || got != want {
			t.Fatalf("after-run %s -> %s/%v, want %s", in, got, ok, want)
		}
	}
	// A usable observation must flow through the comparison instead.
	for _, usable := range []string{"confirmed", "likely", "not_reproduced"} {
		if _, ok := OutcomeFromAfterRun(usable); ok {
			t.Fatalf("usable observation %q was short-circuited", usable)
		}
	}
}

func TestRetryRules(t *testing.T) {
	if !ShouldRetry(RetestFailed, 1, 3) || !ShouldRetry(RetestInconclusive, 2, 3) {
		t.Fatal("a failed or inconclusive attempt should retry below the cap")
	}
	if ShouldRetry(RetestFailed, 3, 3) {
		t.Fatal("attempts at the cap must not retry")
	}
	for _, o := range []RetestOutcome{RetestFixed, RetestStillVulnerable, RetestPartiallyFixed, RetestBlocked} {
		if ShouldRetry(o, 1, 5) {
			t.Fatalf("%s must not auto-retry", o)
		}
	}
	if ShouldRetry(RetestFailed, 3, 99) {
		t.Fatal("max attempts above the hard cap must be clamped to the hard cap")
	}
}

func TestBackoffGrowsAndCaps(t *testing.T) {
	prev := time.Duration(0)
	for i := 1; i <= 6; i++ {
		d := BackoffDuration(i)
		if d < prev {
			t.Fatalf("attempt %d backoff %s shrank from %s", i, d, prev)
		}
		prev = d
	}
	if BackoffDuration(10) > 30*time.Minute {
		t.Fatalf("backoff exceeded cap: %s", BackoffDuration(10))
	}
	if BackoffDuration(0) != BackoffDuration(1) {
		t.Fatal("attempt zero must be treated as the first attempt")
	}
}

func TestShouldReschedule(t *testing.T) {
	if !ShouldReschedule(RetestRecurring, time.Hour) {
		t.Fatal("a recurring job with an interval must reschedule")
	}
	if ShouldReschedule(RetestRecurring, 0) {
		t.Fatal("a recurring job without an interval must not spin")
	}
	for _, k := range []RetestScheduleKind{RetestImmediate, RetestDelayed, RetestScheduled, RetestManual} {
		if ShouldReschedule(k, time.Hour) {
			t.Fatalf("%s must end after its outcome", k)
		}
	}
}

func TestNextRun(t *testing.T) {
	now := time.Now().UTC()
	at := now.Add(2 * time.Hour).Truncate(time.Second)
	if got := NextRun(RetestScheduled, at, 0); !got.Equal(at) {
		t.Fatalf("scheduled run at %s, want %s", got, at)
	}
	if got := NextRun(RetestDelayed, time.Time{}, 5*time.Minute); got.Before(now.Add(4 * time.Minute)) {
		t.Fatalf("delayed run too early: %s", got)
	}
	if got := NextRun(RetestImmediate, time.Time{}, 0); got.Sub(now) > time.Second {
		t.Fatalf("immediate run should be due now: %s", got)
	}
}

func TestRecordStateForRetest(t *testing.T) {
	for state, want := range map[LifecycleState]struct {
		ready   bool
		pending bool
	}{
		LifeApplied:             {true, true},
		LifeInProgress:          {true, true},
		LifeVerificationPending: {true, false},
		LifeOpen:                {false, false},
		LifeRecommended:         {false, false},
		LifeResolved:            {false, false},
		LifeRiskAccepted:        {false, false},
	} {
		ready, pending, reason := RecordStateForRetest(state)
		if ready != want.ready || pending != want.pending {
			t.Fatalf("%s -> ready=%v pending=%v, want %+v", state, ready, pending, want)
		}
		if !ready && reason == "" {
			t.Fatalf("%s refused without a reason", state)
		}
	}
}
