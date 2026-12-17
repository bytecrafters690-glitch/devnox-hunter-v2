package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Milestone D: append-only intelligence snapshots (migration 0016).
//
// One row per (task, digest). A snapshot is written only when the derived
// understanding digest is new, so re-observing the same facts does not grow the
// table or create a new strategy version. The understanding document is opaque
// to this layer: the strategy package builds it and the reader unmarshals it.

// ErrIntelSnapshotNotFound means the task has no snapshot yet.
var ErrIntelSnapshotNotFound = errors.New("intelligence snapshot does not exist")

// IntelSnapshot is one stored understanding snapshot.
type IntelSnapshot struct {
	ID            int64           `json:"id"`
	TaskID        int64           `json:"task_id"`
	Digest        string          `json:"digest"`
	Understanding json.RawMessage `json:"understanding"`
	Counts        json.RawMessage `json:"counts"`
	CreatedAt     time.Time       `json:"created_at"`
}

const intelSnapshotCols = `id, task_id, digest, understanding::text, counts::text, created_at`

func scanIntelSnapshot(row interface{ Scan(...any) error }) (*IntelSnapshot, error) {
	s := &IntelSnapshot{}
	var understanding, counts string
	if err := row.Scan(&s.ID, &s.TaskID, &s.Digest, &understanding, &counts, &s.CreatedAt); err != nil {
		return nil, err
	}
	s.Understanding = json.RawMessage(understanding)
	s.Counts = json.RawMessage(counts)
	return s, nil
}

// SaveIntelSnapshot appends a snapshot unless the digest already exists. The
// bool result reports whether a new row was written; an existing identical
// snapshot is returned unchanged (idempotent refresh).
func (d *DB) SaveIntelSnapshot(ctx context.Context, taskID int64, digest string, understanding, counts any) (*IntelSnapshot, bool, error) {
	if taskID <= 0 {
		return nil, false, errors.New("intel snapshot needs a task")
	}
	if digest == "" {
		return nil, false, errors.New("intel snapshot needs a digest")
	}
	body, err := json.Marshal(understanding)
	if err != nil {
		return nil, false, err
	}
	countsBody, err := json.Marshal(counts)
	if err != nil {
		return nil, false, err
	}
	row := d.QueryRowContext(ctx, `INSERT INTO intel_snapshots (task_id, digest, understanding, counts)
 VALUES ($1,$2,$3::jsonb,$4::jsonb)
 ON CONFLICT (task_id, digest) DO NOTHING
 RETURNING `+intelSnapshotCols,
		taskID, digest, string(body), string(countsBody))
	saved, err := scanIntelSnapshot(row)
	if err == nil {
		return saved, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	existing, err := d.intelSnapshotByDigest(ctx, taskID, digest)
	if err != nil {
		return nil, false, err
	}
	if existing == nil {
		return nil, false, fmt.Errorf("intel snapshot %s vanished during insert", digest)
	}
	return existing, false, nil
}

func (d *DB) intelSnapshotByDigest(ctx context.Context, taskID int64, digest string) (*IntelSnapshot, error) {
	row := d.QueryRowContext(ctx, `SELECT `+intelSnapshotCols+` FROM intel_snapshots
 WHERE task_id=$1 AND digest=$2`, taskID, digest)
	s, err := scanIntelSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// LatestIntelSnapshot returns the newest snapshot, or nil when none exists.
func (d *DB) LatestIntelSnapshot(ctx context.Context, taskID int64) (*IntelSnapshot, error) {
	row := d.QueryRowContext(ctx, `SELECT `+intelSnapshotCols+` FROM intel_snapshots
 WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID)
	s, err := scanIntelSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// PreviousIntelSnapshot returns the newest snapshot older than the latest one.
func (d *DB) PreviousIntelSnapshot(ctx context.Context, taskID int64) (*IntelSnapshot, error) {
	row := d.QueryRowContext(ctx, `SELECT `+intelSnapshotCols+` FROM intel_snapshots
 WHERE task_id=$1 ORDER BY id DESC OFFSET 1 LIMIT 1`, taskID)
	s, err := scanIntelSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// ListIntelSnapshots returns snapshots newest first.
func (d *DB) ListIntelSnapshots(ctx context.Context, taskID int64, limit int) ([]*IntelSnapshot, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT `+intelSnapshotCols+` FROM intel_snapshots
 WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*IntelSnapshot{}
	for rows.Next() {
		s, err := scanIntelSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
