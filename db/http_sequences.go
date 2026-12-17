package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Saved stateful HTTP sequences (Phase 9). The spec is stored sealed; the list
// query never reads it, and a get decrypts it for execution or for the redacted
// dashboard view assembled by the server. Run-time variables are not part of
// the row.
const (
	maxHTTPSequenceNameBytes = 200
	maxHTTPSequenceDescBytes = 2 << 10
	maxHTTPSequenceSpecBytes = 256 << 10
)

type HTTPSequence struct {
	ID          int64           `json:"id,string"`
	TaskID      int64           `json:"task_id,string"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Spec        json.RawMessage `json:"-"`
	Hosts       []string        `json:"hosts"`
	StepCount   int             `json:"step_count"`
	CreatedBy   string          `json:"created_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

type HTTPSequenceCreate struct {
	TaskID      int64
	Name        string
	Description string
	Spec        json.RawMessage
	Hosts       []string
	StepCount   int
	CreatedBy   string
}

var ErrHTTPSequenceNotFound = errors.New("http sequence does not exist")

func (d *DB) CreateHTTPSequence(ctx context.Context, in HTTPSequenceCreate) (*HTTPSequence, error) {
	if in.TaskID <= 0 {
		return nil, errors.New("http sequence: task_id is required")
	}
	if in.Name == "" || len(in.Name) > maxHTTPSequenceNameBytes {
		return nil, fmt.Errorf("http sequence: name must be 1-%d bytes", maxHTTPSequenceNameBytes)
	}
	if len(in.Description) > maxHTTPSequenceDescBytes {
		return nil, fmt.Errorf("http sequence: description exceeds %d bytes", maxHTTPSequenceDescBytes)
	}
	if len(in.Spec) == 0 || !json.Valid(in.Spec) {
		return nil, errors.New("http sequence: spec must be valid JSON")
	}
	if len(in.Spec) > maxHTTPSequenceSpecBytes {
		return nil, fmt.Errorf("http sequence: spec exceeds %d bytes", maxHTTPSequenceSpecBytes)
	}
	sealed, err := sealSecret(colHTTPSeqSpec, string(in.Spec))
	if err != nil {
		return nil, err
	}
	hosts := in.Hosts
	if hosts == nil {
		hosts = []string{}
	}
	rawHosts, err := json.Marshal(hosts)
	if err != nil {
		return nil, err
	}
	var id int64
	if err := d.QueryRowContext(ctx, `INSERT INTO http_sequences(task_id,name,description,spec,hosts,step_count,created_by)
VALUES($1,$2,$3,$4,$5::jsonb,$6,$7) RETURNING id`,
		in.TaskID, in.Name, in.Description, sealed, string(rawHosts), in.StepCount, in.CreatedBy).Scan(&id); err != nil {
		return nil, err
	}
	return d.GetHTTPSequence(ctx, in.TaskID, id)
}

const httpSequenceCols = `id, task_id, name, description, hosts::text, step_count, created_by, created_at, updated_at`

func scanHTTPSequence(row interface{ Scan(...any) error }) (*HTTPSequence, error) {
	s := &HTTPSequence{}
	var hosts string
	if err := row.Scan(&s.ID, &s.TaskID, &s.Name, &s.Description, &hosts, &s.StepCount, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(hosts), &s.Hosts); err != nil {
		return nil, err
	}
	if s.Hosts == nil {
		s.Hosts = []string{}
	}
	return s, nil
}

// ListHTTPSequences returns a task's saved sequences, newest first, without
// their sealed specs.
func (d *DB) ListHTTPSequences(ctx context.Context, taskID int64) ([]*HTTPSequence, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+httpSequenceCols+` FROM http_sequences
WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*HTTPSequence{}
	for rows.Next() {
		s, err := scanHTTPSequence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetHTTPSequence reads one sequence with its decrypted spec, scoped to its task.
func (d *DB) GetHTTPSequence(ctx context.Context, taskID, id int64) (*HTTPSequence, error) {
	s, err := scanHTTPSequence(d.QueryRowContext(ctx, `SELECT `+httpSequenceCols+` FROM http_sequences
WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrHTTPSequenceNotFound
	}
	if err != nil {
		return nil, err
	}
	var sealed string
	if err := d.QueryRowContext(ctx, `SELECT spec FROM http_sequences WHERE id=$1 AND task_id=$2`, id, taskID).Scan(&sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrHTTPSequenceNotFound
		}
		return nil, err
	}
	plain, err := openSecret(colHTTPSeqSpec, sealed)
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(plain)) {
		return nil, errors.New("http sequence: stored spec is not valid JSON")
	}
	s.Spec = json.RawMessage(plain)
	return s, nil
}

// DeleteHTTPSequence removes one saved sequence, scoped to its task. Callers do
// not need it for execution; it exists so a saved spec can be retired.
func (d *DB) DeleteHTTPSequence(ctx context.Context, taskID, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM http_sequences WHERE id=$1 AND task_id=$2`, id, taskID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrHTTPSequenceNotFound
	}
	return nil
}
