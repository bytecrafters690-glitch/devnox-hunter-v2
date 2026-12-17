// Package postmortem implements the Step-16 learner: after a task (or on
// demand), it extracts lessons into rsi_lessons, backfills payload_library
// exemplars for confirmed classes, and records check hints — but ONLY when the
// eval corpus shows no regression. A regression blocks the merge entirely.
package postmortem

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/replay"
)

// Result is one learner pass.
type Result struct {
	TaskID         int64  `json:"task_id"`
	Status         string `json:"status"` // merged | blocked_regression | no_findings | error
	EvalRunID      int64  `json:"eval_run_id,omitempty"`
	EvalPassed     int    `json:"eval_passed"`
	EvalFailed     int    `json:"eval_failed"`
	LessonsWritten int    `json:"lessons_written"`
	PayloadsAdded  int    `json:"payloads_added"`
	ChecksAdded    int    `json:"checks_added"`
	Detail         string `json:"detail,omitempty"`
}

// exemplarPayloads maps vuln classes to a safe generic exemplar used when a
// confirmed finding's class has zero payload_library coverage. These are
// detection probes, not exploits — verify_hint drives confirmation.
var exemplarPayloads = map[string]struct {
	Payload     string
	VerifyHint  string
	ExpectedSig string
}{
	"sqli":              {"' OR '1'='1", "error-based or boolean diff on quote injection", "sql syntax|mysql|postgresql|sqlite"},
	"xss":               {"<script>alert(1)</script>", "reflection of script tag in response body", "<script>alert"},
	"ssrf":              {"http://169.254.169.254/latest/meta-data/", "OOB callback or metadata response diff", "ami-id|instance-id|metadata"},
	"xxe":               {`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`, "file content (root:) in XML response", "root:x:0:0"},
	"lfi":               {"../../../../etc/passwd", "passwd content in response", "root:x:0:0"},
	"cmdi":              {";id", "uid= pattern in command output", `uid=\d+`},
	"ssti":              {"{{7*7}}", "expression evaluates to 49", "49"},
	"open_redirect":     {"https://example.com/", "3xx Location to external host", "location"},
	"crlf":              {"%0d%0aX-Injected:%20yes", "injected header in response", "x-injected"},
	"auth_bypass":       {"admin", "access to privileged resource without creds", "admin|dashboard"},
	"idor":              {"1", "object reference returns another user's data", "user|email|id"},
	"jwt":               {"alg:none", "token accepted without signature", "jwt|token|authenticated"},
	"mass_assignment":   {`{"role":"admin","is_admin":true}`, "privileged field accepted in write", "admin|role"},
	"hpp":               {"a=1&a=2", "duplicate params parsed unexpectedly", "hpp"},
	"cors":              {"Origin: https://evil.example", "ACAO reflects arbitrary origin", "access-control-allow-origin"},
	"graphql":           {`{"query":"{__schema{types{name}}}"}`, "introspection returns schema", "__schema"},
	"deserialization":   {"O:8:\"stdClass\":0:{}", "parser accepts serialized object marker", "stdClass|unserialize"},
	"prototype_pollution": {"__proto__[polluted]=yes", "pollution marker reflected", "polluted|__proto__"},
	"cache_poison":      {"X-Forwarded-Host: evil.example", "unkeyed header reflected in cached body", "evil.example"},
	"sqli_error":        {"'", "SQL error signature in response", "sql syntax|mysql|postgresql|sqlite"},
}

// Run executes one postmortem pass for a task. It always records a
// postmortem_runs audit row, merged or blocked.
func Run(ctx context.Context, d *db.DB, taskID int64) (*Result, error) {
	res := &Result{TaskID: taskID}

	// Gate 1: eval corpus must show no NEW failures vs the last recorded run.
	results := replay.Run(ctx, replay.Corpus())
	evalPassed, evalFailed := replay.Score(results)
	res.EvalPassed, res.EvalFailed = evalPassed, evalFailed

	runID, err := d.StartEvalRun(ctx, replay.CorpusVersion, "", "postmortem")
	if err != nil {
		return res, fmt.Errorf("start eval run: %w", err)
	}
	resultsJSON, _ := json.Marshal(results)
	_ = d.FinishEvalRun(ctx, runID, evalPassed, evalFailed, resultsJSON)
	res.EvalRunID = runID

	// Compare against the eval run before this one — the run we just recorded
	// is always "latest", so the baseline is the second-latest.
	prevFailed, err := d.SecondLatestEvalFailed(ctx)
	if err != nil {
		prevFailed = 0
	}
	if evalFailed > prevFailed {
		res.Status = "blocked_regression"
		res.Detail = fmt.Sprintf("eval regression: %d failed > previous %d — merge skipped", evalFailed, prevFailed)
		_, _ = d.InsertPostmortemRun(ctx, taskID, &runID, res.Status, evalPassed, evalFailed, 0, 0, 0, res.Detail)
		return res, nil
	}

	// Gate 2: lessons extraction (existing engine).
	lessons, err := d.ExtractLessonsForTask(ctx, taskID)
	if err != nil {
		res.Status = "error"
		res.Detail = "extract lessons: " + err.Error()
		_, _ = d.InsertPostmortemRun(ctx, taskID, &runID, res.Status, evalPassed, evalFailed, 0, 0, 0, res.Detail)
		return res, fmt.Errorf("extract lessons: %w", err)
	}
	res.LessonsWritten = lessons

	// Payload backfill: confirmed finding classes with zero library coverage.
	payloadsAdded, err := backfillPayloads(ctx, d, taskID)
	if err != nil {
		res.Status = "error"
		res.Detail = "payload backfill: " + err.Error()
		_, _ = d.InsertPostmortemRun(ctx, taskID, &runID, res.Status, evalPassed, evalFailed, lessons, 0, 0, res.Detail)
		return res, fmt.Errorf("payload backfill: %w", err)
	}
	res.PayloadsAdded = payloadsAdded

	// Check hints: one 'check' lesson per confirmed vuln class.
	checksAdded, err := writeCheckHints(ctx, d, taskID)
	if err != nil {
		res.Status = "error"
		res.Detail = "check hints: " + err.Error()
		_, _ = d.InsertPostmortemRun(ctx, taskID, &runID, res.Status, evalPassed, evalFailed, lessons, payloadsAdded, 0, res.Detail)
		return res, fmt.Errorf("check hints: %w", err)
	}
	res.ChecksAdded = checksAdded

	res.Status = "merged"
	res.Detail = fmt.Sprintf("eval %d/%d clean; lessons=%d payloads=%d checks=%d",
		evalPassed, evalPassed+evalFailed, lessons, payloadsAdded, checksAdded)
	_, _ = d.InsertPostmortemRun(ctx, taskID, &runID, res.Status, evalPassed, evalFailed, lessons, payloadsAdded, checksAdded, res.Detail)
	return res, nil
}

// backfillPayloads inserts exemplar payloads for confirmed finding classes
// that have zero payload_library rows. Returns count added.
func backfillPayloads(ctx context.Context, d *db.DB, taskID int64) (int, error) {
	classes, err := confirmedClasses(ctx, d, taskID)
	if err != nil {
		return 0, err
	}
	added := 0
	for _, class := range classes {
		ex, ok := exemplarPayloads[class]
		if !ok {
			continue
		}
		existing, err := d.ListPayloads(ctx, class, "", 1)
		if err != nil {
			return added, err
		}
		if len(existing) > 0 {
			continue
		}
		_, err = d.InsertAuthoredPayload(ctx, db.PayloadAuthorInput{
			Class:         class,
			Payload:       ex.Payload,
			VerifyHint:    ex.VerifyHint,
			ExpectedSignal: ex.ExpectedSig,
			Author:        "postmortem",
			TaskID:        &taskID,
		})
		if err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// writeCheckHints adds a 'check' lesson per confirmed class so future runs
// know which classes reproduced on this target shape.
func writeCheckHints(ctx context.Context, d *db.DB, taskID int64) (int, error) {
	classes, err := confirmedClasses(ctx, d, taskID)
	if err != nil {
		return 0, err
	}
	added := 0
	for _, class := range classes {
		cue := "class:" + class
		action := "Re-test " + class + " first on similar targets — it reproduced here"
		id, err := d.AddLesson(ctx, "check", cue, action, 0, 0)
		if err != nil {
			return added, err
		}
		if err := d.AddLessonEvidence(ctx, id, "task", taskID, "postmortem check hint"); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// confirmedClasses returns distinct vulnclass values of confirmed findings.
func confirmedClasses(ctx context.Context, d *db.DB, taskID int64) ([]string, error) {
	rows, err := d.QueryContext(ctx,
		`SELECT DISTINCT vulnclass FROM findings WHERE task_id=$1 AND vulnclass<>'' AND status IN ('confirmed','resolved','fixed')`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
