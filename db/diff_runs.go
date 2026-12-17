package db

import (
	"context"
	"encoding/json"
	"time"
)

// DiffRun is one differential identity-matrix execution (diff_runs).
type DiffRun struct {
	ID            int64           `json:"id"`
	ExplorationID int64           `json:"exploration_id"`
	TaskID        *int64          `json:"task_id,omitempty"`
	Label         string          `json:"label"`
	Request       json.RawMessage `json:"request"`
	Identities    json.RawMessage `json:"identities"`
	Result        json.RawMessage `json:"result"`
	Confidence    float64         `json:"confidence"`
	Verdict       string          `json:"verdict"`
	CreatedAt     time.Time       `json:"created_at"`
}

// DiffRunInput is what a caller records. Result is the marshalled diff.Result.
type DiffRunInput struct {
	Label      string
	Request    json.RawMessage
	Identities json.RawMessage
	Result     json.RawMessage
	Confidence float64
	Verdict    string
}

const maxDiffRunBlob = 1 << 20 // 1 MiB per JSONB column

func capDiffJSON(b json.RawMessage) json.RawMessage {
	if len(b) > maxDiffRunBlob {
		return b[:maxDiffRunBlob]
	}
	return b
}

// RecordDiffRun stores one matrix run against this exploration. task_id is
// resolved through tasks.exploration_id so callers only need the store.
func (s *ExplorationStore) RecordDiffRun(ctx context.Context, in DiffRunInput) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO diff_runs (exploration_id, task_id, label, request, identities, result, confidence, verdict)
		 SELECT $1, t.id, $2, $3, $4, $5, $6, $7
		 FROM explorations e LEFT JOIN tasks t ON t.exploration_id = e.id
		 WHERE e.id = $1
		 RETURNING id`,
		s.expID, in.Label, capDiffJSON(in.Request), capDiffJSON(in.Identities),
		capDiffJSON(in.Result), in.Confidence, in.Verdict).Scan(&id)
	return id, err
}

// ListDiffRuns returns runs for an exploration, newest first.
func (s *ExplorationStore) ListDiffRuns(ctx context.Context, limit int) ([]*DiffRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, exploration_id, task_id, label, request, identities, result, confidence, verdict, created_at
		 FROM diff_runs WHERE exploration_id = $1 ORDER BY id DESC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DiffRun
	for rows.Next() {
		var r DiffRun
		if err := rows.Scan(&r.ID, &r.ExplorationID, &r.TaskID, &r.Label, &r.Request, &r.Identities, &r.Result, &r.Confidence, &r.Verdict, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}
