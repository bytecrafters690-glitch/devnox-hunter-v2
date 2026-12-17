package replay

// Runner executes corpus cases through the real probe checks and scores them.

import (
	"context"

	"github.com/Autumn-27/artex/probe"
)

// CaseResult is the outcome of one corpus case.
type CaseResult struct {
	Name     string `json:"name"`
	Class    string `json:"class"`
	Expect   string `json:"expect"`
	Pass     bool   `json:"pass"`
	Hits     int    `json:"hits"`
	Misses   int    `json:"misses"`
	Inconcl  int    `json:"inconclusive"`
	Errors   int    `json:"errors"`
	Requests int    `json:"requests"`
	Detail   string `json:"detail,omitempty"`
}

// Run executes every case and returns per-case results. Deterministic — the
// same corpus always produces the same verdicts (that is the CI gate).
func Run(ctx context.Context, cases []Case) []CaseResult {
	out := make([]CaseResult, 0, len(cases))
	for _, c := range cases {
		check, ok := probe.Checks[c.Class]
		if !ok {
			out = append(out, CaseResult{Name: c.Name, Class: c.Class, Expect: c.Expect, Detail: "unknown probe class"})
			continue
		}
		sender := &Sender{Select: c.Select}
		env := &probe.Env{Sender: sender, Max: 60}
		res := check(ctx, env, c.Spec)
		cr := CaseResult{Name: c.Name, Class: c.Class, Expect: c.Expect, Requests: env.Sent()}
		for _, h := range res.Hits {
			switch h.Verdict {
			case "hit":
				cr.Hits++
			case "miss":
				cr.Misses++
			case "inconclusive":
				cr.Inconcl++
			case "error":
				cr.Errors++
			}
		}
		gotHit := cr.Hits > 0
		wantHit := c.Expect == "hit"
		cr.Pass = gotHit == wantHit
		out = append(out, cr)
	}
	return out
}

// Score summarises a result set for eval_runs rows.
func Score(results []CaseResult) (passed, failed int) {
	for _, r := range results {
		if r.Pass {
			passed++
		} else {
			failed++
		}
	}
	return
}
