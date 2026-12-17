package server

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/config"
)

// runtimeState is the validated DEVNOX runtime configuration plus its
// provenance. It is immutable after construction.
type runtimeState struct {
	cfg    config.Runtime
	report config.RuntimeReport
	gate   *runGate
	// set distinguishes an explicitly installed configuration from the zero
	// value of a Server literal. A literal keeps the built-in defaults so its
	// behaviour matches a normally constructed server.
	set bool
}

// WithRuntime installs the effective runtime configuration resolved by the
// binary (config file + DEVNOX_* environment variables). Embedders and tests
// that do not pass it keep the defaults, which enable every implemented feature
// with no extra throttling.
func WithRuntime(report config.RuntimeReport) Option {
	return func(s *Server) {
		s.runtime = runtimeState{cfg: report.Effective, report: report, gate: newRunGate(report.Effective), set: true}
	}
}

// rt returns the effective runtime configuration.
func (s *Server) rt() config.Runtime {
	if !s.runtime.set {
		return config.DefaultRuntime()
	}
	return s.runtime.cfg
}

// defaultRuntimeState builds the zero-configuration state used when no option
// supplies one (tests, embedders).
func defaultRuntimeState() runtimeState {
	rt := config.DefaultRuntime()
	return runtimeState{
		cfg: rt,
		report: config.RuntimeReport{
			Effective: rt, Sources: map[string]string{},
			Mandatory: config.MandatoryControls(),
		},
		gate: newRunGate(rt),
		set:  true,
	}
}

// getEffectiveRuntime serves the effective configuration with provenance and
// validation issues. It never includes secrets: the runtime settings hold none.
func (s *Server) getEffectiveRuntime(w http.ResponseWriter, r *http.Request) {
	report := s.runtime.report
	if !s.runtime.set {
		report = defaultRuntimeState().report
	}
	if report.Sources == nil {
		report.Sources = map[string]string{}
	}
	writeJSON(w, 200, report)
}

// verificationAllowed reports whether configuration permits a verification of
// the given strength.
func (s *Server) verificationAllowed(level string) bool {
	switch level {
	case "fixture":
		return true
	case "isolated":
		return s.rt().IsolatedProof && s.rt().VerificationAllows("isolated")
	case "intrusive":
		return s.rt().IntrusiveVerification && s.rt().VerificationAllows("intrusive")
	}
	return false
}

// runGate bounds advanced-tool execution: an optional concurrency semaphore and
// a minimum interval between run starts. Both are disabled by default.
type runGate struct {
	sem      chan struct{}
	interval time.Duration
	mu       sync.Mutex
	next     time.Time
}

func newRunGate(rt config.Runtime) *runGate {
	g := &runGate{interval: time.Duration(rt.ToolRateLimitMS) * time.Millisecond}
	if rt.ToolConcurrency > 0 {
		g.sem = make(chan struct{}, rt.ToolConcurrency)
	}
	return g
}

// acquire blocks until a run slot is free and the rate interval has elapsed.
// The returned release function must be called when the run finishes.
func (g *runGate) acquire(ctx context.Context) (func(), error) {
	release := func() {}
	if g == nil {
		return release, nil
	}
	if g.sem != nil {
		select {
		case g.sem <- struct{}{}:
			release = func() { <-g.sem }
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if g.interval > 0 {
		g.mu.Lock()
		now := time.Now()
		wait := g.next.Sub(now)
		if wait < 0 {
			wait = 0
		}
		g.next = now.Add(wait).Add(g.interval)
		g.mu.Unlock()
		if wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				release()
				return nil, ctx.Err()
			}
		}
	}
	return release, nil
}

// retryableTool reports whether a failed run may be retried automatically.
// Only idempotent scanners are retried; credential testing (hydra) and binary
// analysis (ghidra) are excluded because a retry repeats real side effects.
func retryableTool(toolID string) bool {
	switch toolID {
	case "nuclei_templates", "testssl", "kiterunner", "masscan", "osv_scanner":
		return true
	}
	return false
}

// planOptions applies the configured campaign budget and execution depth as the
// defaults for a plan; an explicit request (operator or caller) still wins.
func (s *Server) planOptions(budget, depth int) advtool.PlanOptions {
	rt := s.rt()
	opts := advtool.PlanOptions{Budget: budget, MaxDepth: depth, AllowAuthorized: s.autonomousAdvancedAuthorized()}
	if opts.Budget <= 0 {
		opts.Budget = rt.CampaignBudget
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = rt.ExecutionDepth
	}
	return opts
}

// autonomousAdvancedAuthorized reports whether agent and campaign dispatches may
// auto-authorize authorization-gated operations (exploit, implant, server start,
// credential testing). Both master switches must be on; the dashboard path is
// unaffected and keeps its per-run authorization switch.
func (s *Server) autonomousAdvancedAuthorized() bool {
	rt := s.rt()
	return rt.AutonomousExecution && rt.ToolExecution
}
