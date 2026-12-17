package db

// Replay fixtures + eval runs (Step 15).

import (
	"context"
	"database/sql"
	"encoding/json"
)

// ReplayFixture is a recorded request/response pair for cost-free replay.
type ReplayFixture struct {
	ID            int64           `json:"id"`
	TaskID        *int64          `json:"task_id,omitempty"`
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	Request       json.RawMessage `json:"request"`
	Response      json.RawMessage `json:"response,omitempty"`
	Expected      json.RawMessage `json:"expected,omitempty"`
	CorpusVersion string          `json:"corpus_version"`
	CreatedAt     string          `json:"created_at"`
}

// EvalRun is one harness execution over a corpus.
type EvalRun struct {
	ID            int64           `json:"id"`
	CorpusVersion string          `json:"corpus_version"`
	Model         string          `json:"model,omitempty"`
	PromptVersion string          `json:"prompt_version,omitempty"`
	Passed        int             `json:"passed"`
	Failed        int             `json:"failed"`
	Total         int             `json:"total"`
	Results       json.RawMessage `json:"results"`
	StartedAt     string          `json:"started_at"`
	FinishedAt    string          `json:"finished_at,omitempty"`
}

// InsertReplayFixture stores a fixture.
func (d *DB) InsertReplayFixture(ctx context.Context, taskID *int64, kind, name string, request, response, expected json.RawMessage, corpusVersion string) (int64, error) {
	if corpusVersion == "" {
		corpusVersion = "v1"
	}
	const q = `INSERT INTO replay_fixtures (task_id, kind, name, request, response, expected, corpus_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, taskID, kind, name, request, response, expected, corpusVersion).Scan(&id)
	return id, err
}

// ListReplayFixtures returns fixtures, optionally filtered by kind/version.
func (d *DB) ListReplayFixtures(ctx context.Context, kind, corpusVersion string, limit int) ([]*ReplayFixture, error) {
	if limit <= 0 {
		limit = 1000
	}
	q := `SELECT id, task_id, kind, name, request, COALESCE(response,'null'::jsonb), COALESCE(expected,'null'::jsonb), corpus_version, created_at
		FROM replay_fixtures WHERE 1=1`
	var args []any
	i := 1
	if kind != "" {
		q += ` AND kind = $` + itoa64(int64(i))
		args = append(args, kind)
		i++
	}
	if corpusVersion != "" {
		q += ` AND corpus_version = $` + itoa64(int64(i))
		args = append(args, corpusVersion)
		i++
	}
	q += ` ORDER BY id LIMIT $` + itoa64(int64(i))
	args = append(args, limit)
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ReplayFixture
	for rows.Next() {
		var f ReplayFixture
		var resp, exp json.RawMessage
		if err := rows.Scan(&f.ID, &f.TaskID, &f.Kind, &f.Name, &f.Request, &resp, &exp, &f.CorpusVersion, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.Response, f.Expected = resp, exp
		out = append(out, &f)
	}
	return out, rows.Err()
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// StartEvalRun opens an eval run record.
func (d *DB) StartEvalRun(ctx context.Context, corpusVersion, model, promptVersion string) (int64, error) {
	const q = `INSERT INTO eval_runs (corpus_version, model, prompt_version) VALUES ($1, $2, $3) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, corpusVersion, model, promptVersion).Scan(&id)
	return id, err
}

// FinishEvalRun closes an eval run with results.
func (d *DB) FinishEvalRun(ctx context.Context, id int64, passed, failed int, results json.RawMessage) error {
	const q = `UPDATE eval_runs SET passed=$2, failed=$3, total=$2+$3, results=$4, finished_at=NOW() WHERE id=$1`
	_, err := d.ExecContext(ctx, q, id, passed, failed, results)
	return err
}

// ListEvalRuns returns recent eval runs.
func (d *DB) ListEvalRuns(ctx context.Context, limit int) ([]*EvalRun, error) {
	if limit <= 0 {
		limit = 50
	}
	const q = `SELECT id, corpus_version, COALESCE(model,''), COALESCE(prompt_version,''), passed, failed, total, results,
		started_at::text, COALESCE(finished_at::text,'') FROM eval_runs ORDER BY id DESC LIMIT $1`
	rows, err := d.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EvalRun
	for rows.Next() {
		var r EvalRun
		if err := rows.Scan(&r.ID, &r.CorpusVersion, &r.Model, &r.PromptVersion, &r.Passed, &r.Failed, &r.Total, &r.Results, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// PostmortemRun is one learner pass audit row.
type PostmortemRun struct {
	ID             int64  `json:"id"`
	TaskID         int64  `json:"task_id"`
	EvalRunID      *int64 `json:"eval_run_id,omitempty"`
	Status         string `json:"status"`
	EvalPassed     int    `json:"eval_passed"`
	EvalFailed     int    `json:"eval_failed"`
	LessonsWritten int    `json:"lessons_written"`
	PayloadsAdded  int    `json:"payloads_added"`
	ChecksAdded    int    `json:"checks_added"`
	Detail         string `json:"detail,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// InsertPostmortemRun records a learner pass.
func (d *DB) InsertPostmortemRun(ctx context.Context, taskID int64, evalRunID *int64, status string, evalPassed, evalFailed, lessons, payloads, checks int, detail string) (int64, error) {
	const q = `INSERT INTO postmortem_runs (task_id, eval_run_id, status, eval_passed, eval_failed, lessons_written, payloads_added, checks_added, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`
	var id int64
	err := d.QueryRowContext(ctx, q, taskID, evalRunID, status, evalPassed, evalFailed, lessons, payloads, checks, detail).Scan(&id)
	return id, err
}

// ListPostmortemRuns returns learner passes for a task.
func (d *DB) ListPostmortemRuns(ctx context.Context, taskID int64, limit int) ([]*PostmortemRun, error) {
	if limit <= 0 {
		limit = 20
	}
	const q = `SELECT id, task_id, eval_run_id, status, eval_passed, eval_failed, lessons_written, payloads_added, checks_added, detail, created_at::text
		FROM postmortem_runs WHERE task_id=$1 ORDER BY id DESC LIMIT $2`
	rows, err := d.QueryContext(ctx, q, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PostmortemRun
	for rows.Next() {
		var r PostmortemRun
		if err := rows.Scan(&r.ID, &r.TaskID, &r.EvalRunID, &r.Status, &r.EvalPassed, &r.EvalFailed,
			&r.LessonsWritten, &r.PayloadsAdded, &r.ChecksAdded, &r.Detail, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// SecondLatestEvalFailed returns the failed count of the eval run before the
// most recent finished one (0 when fewer than two exist).
func (d *DB) SecondLatestEvalFailed(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COALESCE(failed,0) FROM eval_runs
		WHERE finished_at IS NOT NULL ORDER BY id DESC OFFSET 1 LIMIT 1`).Scan(&n)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return n, nil
}
