package db

import (
	"context"
	"encoding/json"
	"time"
)

// OOB interaction kinds recorded by the collection sink. HTTP covers any
// callback the target makes over HTTP(S); dns/smtp rows arrive through the
// authenticated ingest endpoint when an external listener forwards them.
const (
	OOBKindHTTP = "http"
	OOBKindDNS  = "dns"
	OOBKindSMTP = "smtp"
)

// Bounds on one stored interaction. The sink is public (the target calls it),
// so detail is capped hard and old rows are pruned opportunistically.
const (
	maxOOBDetailBytes   = 8 << 10
	maxOOBSourceLength  = 256
	oobRetention        = 7 * 24 * time.Hour
	oobPruneEveryNCalls = 64
)

// OOBInteraction is one callback received by the collection endpoint.
type OOBInteraction struct {
	ID         int64           `json:"id"`
	Token      string          `json:"token"`
	Kind       string          `json:"kind"`
	Source     string          `json:"source"`
	Detail     json.RawMessage `json:"detail"`
	TaskID     *int64          `json:"task_id,omitempty"`
	ReceivedAt time.Time       `json:"received_at"`
}

// RecordOOBInteraction stores one callback. task_id stays NULL until
// BindOOBTokenTask attaches it — the sink cannot know which task owns a token.
func (d *DB) RecordOOBInteraction(ctx context.Context, token, kind, source string, detail json.RawMessage) error {
	if len(detail) > maxOOBDetailBytes {
		detail = detail[:maxOOBDetailBytes]
	}
	if len(source) > maxOOBSourceLength {
		source = source[:maxOOBSourceLength]
	}
	_, err := d.ExecContext(ctx,
		`INSERT INTO oob_interactions (token, kind, source, detail) VALUES ($1,$2,$3,$4)`,
		token, kind, source, detail)
	return err
}

// OOBTokenHit reports whether any interaction carrying token has been recorded.
// Tokens are single-use random values minted per verification run, so a bare
// token match is sufficient attribution; BindOOBTokenTask adds the task link.
func (d *DB) OOBTokenHit(ctx context.Context, token string) (bool, error) {
	var hit bool
	err := d.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM oob_interactions WHERE token = $1)`, token).Scan(&hit)
	return hit, err
}

// OOBInteractionsForToken lists callbacks for one token, newest first.
func (d *DB) OOBInteractionsForToken(ctx context.Context, token string, limit int) ([]*OOBInteraction, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx,
		`SELECT id, token, kind, source, detail, task_id, received_at
		 FROM oob_interactions WHERE token = $1 ORDER BY received_at DESC LIMIT $2`, token, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OOBInteraction
	for rows.Next() {
		var o OOBInteraction
		if err := rows.Scan(&o.ID, &o.Token, &o.Kind, &o.Source, &o.Detail, &o.TaskID, &o.ReceivedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

// OOBInteractionsForTask lists callbacks bound to a task, newest first.
func (d *DB) OOBInteractionsForTask(ctx context.Context, taskID int64, limit int) ([]*OOBInteraction, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx,
		`SELECT id, token, kind, source, detail, task_id, received_at
		 FROM oob_interactions WHERE task_id = $1 ORDER BY received_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OOBInteraction
	for rows.Next() {
		var o OOBInteraction
		if err := rows.Scan(&o.ID, &o.Token, &o.Kind, &o.Source, &o.Detail, &o.TaskID, &o.ReceivedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

// BindOOBTokenTask attaches the owning task to unbound interactions carrying
// token. Called by the verifying tool once its callback observes a hit.
func (d *DB) BindOOBTokenTask(ctx context.Context, token string, taskID int64) error {
	_, err := d.ExecContext(ctx,
		`UPDATE oob_interactions SET task_id = $2 WHERE token = $1 AND task_id IS NULL`, token, taskID)
	return err
}

var oobPruneCounter int64

// PruneOOBInteractions deletes rows older than the retention window. Called
// opportunistically from the sink so the public endpoint cannot grow the table
// without bound.
func (d *DB) PruneOOBInteractions(ctx context.Context) {
	if oobPruneCounter%oobPruneEveryNCalls != 0 {
		oobPruneCounter++
		return
	}
	oobPruneCounter++
	_, _ = d.ExecContext(ctx,
		`DELETE FROM oob_interactions WHERE received_at < now() - $1::interval`,
		oobRetention.String())
}
