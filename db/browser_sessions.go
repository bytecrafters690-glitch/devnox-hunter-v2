package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/browserengine"
)

var errBrowserSessionNotFound = errors.New("browser session not found")

const browserSessionCols = `id, task_id, owner_user_id, target_url, mode, status, phase,
current_url, current_title, config::text, summary::text, error, created_at, updated_at, started_at, finished_at`

func scanBrowserSession(row interface{ Scan(...any) error }) (browserengine.Session, error) {
	var session browserengine.Session
	var taskID, ownerID sql.NullInt64
	var config, summary sql.NullString
	var started, finished sql.NullTime
	if err := row.Scan(&session.ID, &taskID, &ownerID, &session.TargetURL, &session.Mode,
		&session.Status, &session.Phase, &session.CurrentURL, &session.CurrentTitle,
		&config, &summary, &session.Error, &session.CreatedAt, &session.UpdatedAt, &started, &finished); err != nil {
		return session, err
	}
	if taskID.Valid {
		session.TaskID = strconv.FormatInt(taskID.Int64, 10)
	}
	if ownerID.Valid {
		session.UserID = strconv.FormatInt(ownerID.Int64, 10)
	}
	if config.Valid && config.String != "" {
		if err := json.Unmarshal([]byte(config.String), &session.Config); err != nil {
			return session, fmt.Errorf("decode browser config: %w", err)
		}
	}
	if summary.Valid && summary.String != "" {
		if err := json.Unmarshal([]byte(summary.String), &session.Summary); err != nil {
			return session, fmt.Errorf("decode browser summary: %w", err)
		}
	}
	if started.Valid {
		value := started.Time
		session.StartedAt = &value
	}
	if finished.Valid {
		value := finished.Time
		session.FinishedAt = &value
	}
	return session, nil
}

func browserStoredConfig(cfg browserengine.Config) browserengine.Config {
	cfg.ArtifactDir = ""
	cfg.ExecutablePath = ""
	return cfg
}

func nullableBrowserID(value string) (any, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return nil, errors.New("invalid browser task or owner id")
	}
	return id, nil
}

func encodeBrowserJSON(value any) (string, error) {
	data, err := json.Marshal(value)
	return string(data), err
}

func (d *DB) CreateBrowserSession(ctx context.Context, session browserengine.Session) error {
	taskID, err := nullableBrowserID(session.TaskID)
	if err != nil || taskID == nil {
		return errors.New("browser session requires a valid task")
	}
	ownerID, err := nullableBrowserID(session.UserID)
	if err != nil || ownerID == nil {
		return errors.New("browser session requires a valid owner")
	}
	config, err := encodeBrowserJSON(browserStoredConfig(session.Config))
	if err != nil {
		return err
	}
	summary, err := encodeBrowserJSON(session.Summary)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO browser_sessions
(id, task_id, owner_user_id, target_url, mode, status, phase, current_url, current_title, config, summary, error, created_at, updated_at, started_at, finished_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12,$13,$14,$15,$16)`,
		session.ID, taskID, ownerID, session.TargetURL, session.Mode, session.Status, session.Phase,
		session.CurrentURL, session.CurrentTitle, config, summary, session.Error,
		session.CreatedAt, session.UpdatedAt, session.StartedAt, session.FinishedAt)
	if err != nil && strings.Contains(err.Error(), "uq_browser_sessions_active_task") {
		return errors.New("an active browser session already exists for this task")
	}
	return err
}

func (d *DB) UpdateBrowserSession(ctx context.Context, session browserengine.Session) error {
	config, err := encodeBrowserJSON(browserStoredConfig(session.Config))
	if err != nil {
		return err
	}
	summary, err := encodeBrowserJSON(session.Summary)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE browser_sessions SET mode=$2, status=$3, phase=$4,
current_url=$5, current_title=$6, config=$7::jsonb, summary=$8::jsonb, error=$9,
updated_at=$10, started_at=COALESCE(started_at,$11), finished_at=$12 WHERE id=$1`,
		session.ID, session.Mode, session.Status, session.Phase, session.CurrentURL,
		session.CurrentTitle, config, summary, session.Error, session.UpdatedAt,
		session.StartedAt, session.FinishedAt)
	return err
}

func (d *DB) GetBrowserSession(ctx context.Context, id string) (browserengine.Session, error) {
	session, err := scanBrowserSession(d.QueryRowContext(ctx, `SELECT `+browserSessionCols+` FROM browser_sessions WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return session, errBrowserSessionNotFound
	}
	return session, err
}

func (d *DB) ListBrowserSessions(ctx context.Context, filter browserengine.SessionFilter) ([]browserengine.Session, error) {
	query := `SELECT ` + browserSessionCols + ` FROM browser_sessions WHERE 1=1`
	args := make([]any, 0, 3)
	if filter.TaskID != "" {
		id, err := nullableBrowserID(filter.TaskID)
		if err != nil {
			return nil, err
		}
		args = append(args, id)
		query += fmt.Sprintf(" AND task_id=$%d", len(args))
	}
	if filter.UserID != "" {
		id, err := nullableBrowserID(filter.UserID)
		if err != nil {
			return nil, err
		}
		args = append(args, id)
		query += fmt.Sprintf(" AND owner_user_id=$%d", len(args))
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", len(args))
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sessions := make([]browserengine.Session, 0, limit)
	for rows.Next() {
		session, err := scanBrowserSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (d *DB) AddBrowserEvent(ctx context.Context, event browserengine.Event) error {
	_, err := d.ExecContext(ctx, `INSERT INTO browser_events(session_id, seq, type, level, phase, data, created_at)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7) ON CONFLICT (session_id, seq) DO NOTHING`,
		event.SessionID, event.Seq, event.Type, event.Level, event.Phase, string(event.Data), event.CreatedAt)
	return err
}

func (d *DB) ListBrowserEvents(ctx context.Context, sessionID string, after int64, limit int) ([]browserengine.Event, error) {
	if after < 0 {
		after = 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := d.QueryContext(ctx, `SELECT id, session_id, seq, type, level, phase, data::text, created_at
FROM browser_events WHERE session_id=$1 AND seq>$2 ORDER BY seq ASC LIMIT $3`, sessionID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]browserengine.Event, 0, limit)
	for rows.Next() {
		var event browserengine.Event
		var data sql.NullString
		if err := rows.Scan(&event.ID, &event.SessionID, &event.Seq, &event.Type, &event.Level,
			&event.Phase, &data, &event.CreatedAt); err != nil {
			return nil, err
		}
		if data.Valid {
			event.Data = json.RawMessage(data.String)
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (d *DB) MarkInterruptedBrowserSessions(ctx context.Context) (int64, error) {
	result, err := d.ExecContext(ctx, `UPDATE browser_sessions SET status='interrupted', phase='interrupted',
error=CASE WHEN error='' THEN 'server restarted during browser session' ELSE error END,
finished_at=now(), updated_at=now() WHERE status IN ('starting','running')`)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func IsBrowserSessionNotFound(err error) bool {
	return errors.Is(err, errBrowserSessionNotFound)
}

var _ browserengine.Repository = (*DB)(nil)
