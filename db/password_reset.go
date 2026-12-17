package db

import (
	"database/sql"
	"errors"
	"time"
)

// ErrPasswordResetInvalid is returned when a reset token is unknown, expired,
// or already used.
var ErrPasswordResetInvalid = errors.New("password reset link is invalid or has expired")

// CreatePasswordReset stores a hashed reset token for a user and invalidates any
// earlier unused tokens for that user, so only the newest link works.
func (d *DB) CreatePasswordReset(userID int64, tokenHash, requestedIP string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM password_resets WHERE user_id=$1 AND used_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO password_resets(user_id, token_hash, expires_at, requested_ip)
VALUES ($1,$2,now()+$3::interval,$4)`,
		userID, tokenHash, ttl.String(), requestedIP); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumePasswordReset atomically marks a live token used and returns its user id.
// A single UPDATE guarantees two concurrent submissions cannot both succeed.
func (d *DB) ConsumePasswordReset(tokenHash string) (int64, error) {
	var userID int64
	err := d.QueryRow(`
UPDATE password_resets SET used_at=now()
WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now()
RETURNING user_id`, tokenHash).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrPasswordResetInvalid
	}
	return userID, err
}

// PasswordResetValid reports whether a token is currently usable (exists,
// unexpired, unused) without consuming it.
func (d *DB) PasswordResetValid(tokenHash string) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM password_resets WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now())`, tokenHash).Scan(&ok)
	return ok, err
}
