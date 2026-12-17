// Milestone D.1: durable remediation retesting.
//
// A retest is an independent verification executed after a remediation. The
// decisions live here: what a schedule means, when a job may run again, how a
// verification result maps to a retest outcome, and which outcomes may retry.
// Persistence and execution live in db and server; nothing here sends a request
// or writes a row, and no code path here can resolve a finding.
package remediation

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/verification"
)

// RetestScheduleKind is how a job was asked to run.
type RetestScheduleKind string

const (
	RetestImmediate RetestScheduleKind = "immediate" // due as soon as the worker ticks
	RetestDelayed   RetestScheduleKind = "delayed"   // one run after a delay
	RetestScheduled RetestScheduleKind = "scheduled" // one run at an absolute time
	RetestRecurring RetestScheduleKind = "recurring" // a run every interval until cancelled
	RetestManual    RetestScheduleKind = "manual"    // never runs by itself; an operator dispatches it
)

// ValidScheduleKind reports whether k is a stored schedule kind.
func ValidScheduleKind(k string) bool {
	switch RetestScheduleKind(k) {
	case RetestImmediate, RetestDelayed, RetestScheduled, RetestRecurring, RetestManual:
		return true
	}
	return false
}

// RetestState is the job's own state. It is independent of the remediation
// lifecycle: a retest can be blocked or failed while the record is untouched.
type RetestState string

const (
	RetestStateScheduled RetestState = "scheduled"
	RetestStateReady     RetestState = "ready"
	RetestStateRunning   RetestState = "running"
	RetestStateApproval  RetestState = "awaiting_approval"
	RetestStateCompleted RetestState = "completed"
	RetestStateCancelled RetestState = "cancelled"
	RetestStateExpired   RetestState = "expired"
	RetestStateFailed    RetestState = "failed"
	RetestStateBlocked   RetestState = "blocked"
)

// ValidRetestState reports whether s is a stored job state.
func ValidRetestState(s string) bool {
	switch RetestState(s) {
	case RetestStateScheduled, RetestStateReady, RetestStateRunning, RetestStateApproval,
		RetestStateCompleted, RetestStateCancelled, RetestStateExpired, RetestStateFailed,
		RetestStateBlocked:
		return true
	}
	return false
}

// Active reports whether the job can still be claimed or resumed.
func (s RetestState) Active() bool {
	switch s {
	case RetestStateScheduled, RetestStateReady, RetestStateRunning, RetestStateApproval:
		return true
	}
	return false
}

// RetestOutcome is the evidence-based result of one execution.
type RetestOutcome string

const (
	RetestFixed           RetestOutcome = "fixed"
	RetestStillVulnerable RetestOutcome = "still_vulnerable"
	RetestPartiallyFixed  RetestOutcome = "partially_fixed"
	RetestInconclusive    RetestOutcome = "inconclusive"
	RetestBlocked         RetestOutcome = "blocked"
	RetestFailed          RetestOutcome = "failed"
	RetestExpired         RetestOutcome = "expired"
	RetestCancelled       RetestOutcome = "cancelled"
)

// ValidRetestOutcome reports whether o is a stored retest outcome.
func ValidRetestOutcome(o string) bool {
	switch RetestOutcome(o) {
	case RetestFixed, RetestStillVulnerable, RetestPartiallyFixed, RetestInconclusive,
		RetestBlocked, RetestFailed, RetestExpired, RetestCancelled:
		return true
	}
	return false
}

// RetestRequest is one stored request of a plan. Headers may carry credentials,
// which is why the whole plan is sealed at rest by its column.
type RetestRequest struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// RetestPlan is the reproducible check a job executes. It mirrors the inputs of
// the verification engine; the engine still owns the verdict.
type RetestPlan struct {
	Adapter          string         `json:"adapter,omitempty"`
	Probe            string         `json:"probe,omitempty"`
	VulnClass        string         `json:"vuln_class,omitempty"`
	Baseline         *RetestRequest `json:"baseline"`
	Test             *RetestRequest `json:"test,omitempty"`
	Parameter        string         `json:"parameter,omitempty"`
	ParameterIn      string         `json:"parameter_in,omitempty"`
	Header           string         `json:"header,omitempty"`
	Payload          string         `json:"payload,omitempty"`
	Marker           string         `json:"marker,omitempty"`
	ErrorSignatures  []string       `json:"error_signatures,omitempty"`
	RedirectHost     string         `json:"redirect_host,omitempty"`
	ProofContains    string         `json:"proof_contains,omitempty"`
	MinDelayMS       int            `json:"min_delay_ms,omitempty"`
	ApproveIntrusive bool           `json:"approve_intrusive,omitempty"`
	ApproveOOB       bool           `json:"approve_oob,omitempty"`
	TimeoutMS        int            `json:"timeout_ms,omitempty"`
	MaxRequests      int            `json:"max_requests,omitempty"`
}

// Validate checks the plan structurally: a control request with an absolute
// http(s) URL, a known probe when named, and a supported adapter when named.
// It never claims the check will confirm anything.
func (p RetestPlan) Validate() error {
	if p.Baseline == nil {
		return errors.New("a retest plan needs a baseline request: the engine will not test presence without a control")
	}
	if err := p.Baseline.Validate(); err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	if p.Test != nil {
		if err := p.Test.Validate(); err != nil {
			return fmt.Errorf("test: %w", err)
		}
	}
	if p.Probe != "" && !verification.ValidKind(verification.Kind(p.Probe)) {
		return fmt.Errorf("unknown probe %q", p.Probe)
	}
	if p.ParameterIn != "" {
		switch p.ParameterIn {
		case "query", "body", "header":
		default:
			return fmt.Errorf("parameter_in must be query, body or header (got %q)", p.ParameterIn)
		}
	}
	if p.MinDelayMS < 0 || p.TimeoutMS < 0 || p.MaxRequests < 0 {
		return errors.New("retest bounds must not be negative")
	}
	if p.Adapter != "" {
		a, ok := verification.AdapterByID(p.Adapter)
		if !ok {
			return fmt.Errorf("unknown adapter %q", p.Adapter)
		}
		if !a.Supported {
			return fmt.Errorf("adapter %s is declared unsupported: %s", a.ID, a.UnsupportedReason)
		}
		if a.RequiresAuthorization && !p.ApproveIntrusive {
			return fmt.Errorf("adapter %s changes the target and needs approve_intrusive=true", a.ID)
		}
		if a.Probe == "" {
			return fmt.Errorf("adapter %s is passive and cannot prove or disprove a fix", a.ID)
		}
	}
	return nil
}

// Validate rejects a request that is not an absolute http(s) URL.
func (r RetestRequest) Validate() error {
	u, err := url.Parse(strings.TrimSpace(r.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("url must be an absolute http(s) URL")
	}
	return nil
}

// MaxRetestAttempts bounds one job's automatic retries.
const MaxRetestAttempts = 5

// NormalizePlan fills the default request cap so a job cannot grow unbounded.
func NormalizePlan(p RetestPlan) RetestPlan {
	if p.MaxRequests <= 0 || p.MaxRequests > 16 {
		p.MaxRequests = 8
	}
	if p.TimeoutMS <= 0 || p.TimeoutMS > 60000 {
		p.TimeoutMS = 15000
	}
	return p
}

// OutcomeFromComparison maps the stored before/after verdict to a retest outcome.
func OutcomeFromComparison(c Comparison) RetestOutcome {
	switch c.Outcome {
	case OutcomeFullyFixed:
		return RetestFixed
	case OutcomePartiallyReduced:
		return RetestPartiallyFixed
	case OutcomeNotFixed, OutcomeRegression:
		return RetestStillVulnerable
	}
	return RetestInconclusive
}

// OutcomeFromAfterRun classifies an after-run that cannot feed a comparison.
// A refusal, an unsupported adapter or a failed probe is never "still vulnerable"
// or "fixed": it says the check did not produce a usable observation.
func OutcomeFromAfterRun(outcome string) (RetestOutcome, bool) {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "blocked", "requires_approval", "unsupported":
		return RetestBlocked, true
	case "failed":
		return RetestFailed, true
	case "inconclusive":
		return RetestInconclusive, true
	}
	return "", false
}

// BackoffDuration is the wait before the next automatic attempt (attempt is
// 1-based). It is deterministic so tests and operators can reason about it.
func BackoffDuration(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 30 * time.Second
	for i := 1; i < attempt && d < 30*time.Minute; i++ {
		d *= 4
	}
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	return d
}

// ShouldRetry reports whether an outcome deserves an automatic retry. A blocked
// check needs an operator decision (approval, scope, credentials), so it parks.
func ShouldRetry(o RetestOutcome, attempt, maxAttempts int) bool {
	if maxAttempts <= 0 || maxAttempts > MaxRetestAttempts {
		maxAttempts = 3
	}
	switch o {
	case RetestFailed, RetestInconclusive:
		return attempt < maxAttempts
	}
	return false
}

// ShouldReschedule reports whether a completed job starts another cycle. Only a
// recurring job does; every other kind ends after its outcome.
func ShouldReschedule(kind RetestScheduleKind, interval time.Duration) bool {
	return kind == RetestRecurring && interval > 0
}

// NextRun computes when a schedule first runs. now is truncated to the second so
// an immediate job does not race the tick.
func NextRun(kind RetestScheduleKind, at time.Time, delay time.Duration) time.Time {
	now := time.Now().UTC()
	switch kind {
	case RetestManual:
		return now
	case RetestScheduled:
		if at.IsZero() {
			return now
		}
		return at.UTC()
	case RetestDelayed:
		if delay <= 0 {
			delay = time.Minute
		}
		return now.Add(delay)
	}
	return now
}

// RecordStateForRetest is the remediation lifecycle state a job may run in.
// A fix in progress or awaiting verification can be retested; a resolved or
// accepted record must be reopened first, so bookkeeping cannot silently
// re-verify a decision.
func RecordStateForRetest(state LifecycleState) (ready bool, needsPending bool, reason string) {
	switch state {
	case LifeApplied, LifeInProgress:
		return true, true, ""
	case LifeVerificationPending:
		return true, false, ""
	}
	return false, false, fmt.Sprintf("the remediation record is %s; a retest applies only to a fix in progress or awaiting verification", state)
}
