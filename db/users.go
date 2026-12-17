package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Local application users. The legacy ARTEX administrator (id 1) authenticates
// with the global settings password, not users.password_hash; every other row is
// a registered member whose bcrypt hash lives here.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"

	StatusPending  = "pending"
	StatusActive   = "active"
	StatusDisabled = "disabled"

	// LegacyAdminUserID is the seeded ARTEX row and the identity request handlers
	// see for legacy (uid-less) tokens.
	LegacyAdminUserID = 1
)

// ErrUserNotFound is returned when a username/id lookup finds no row.
var ErrUserNotFound = errors.New("user not found")

// User is one local account. PasswordHash is never serialized; it is only
// populated by UserAuth and SetUserPassword callers.
type User struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Email              string     `json:"email"`
	Role               string     `json:"role"`
	Status             string     `json:"status"`
	TokenVersion       int64      `json:"-"`
	ActiveLLMProfileID *int64     `json:"active_llm_profile_id,omitempty"`
	Note               string     `json:"note,omitempty"`
	ApprovedAt         *time.Time `json:"approved_at,omitempty"`
	ApprovedBy         string     `json:"approved_by,omitempty"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	PasswordHash       string     `json:"-"`
}

const userCols = `id, username, COALESCE(display_name,''), COALESCE(email,''), role, status, token_version, active_llm_profile_id, COALESCE(note,''), approved_at, COALESCE(approved_by,''), last_login_at, created_at, COALESCE(password_hash,'')`

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var profile sql.NullInt64
	var approved, lastLogin sql.NullTime
	if err := sc.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.Status, &u.TokenVersion, &profile, &u.Note, &approved, &u.ApprovedBy, &lastLogin, &u.CreatedAt, &u.PasswordHash); err != nil {
		return nil, err
	}
	if profile.Valid {
		v := profile.Int64
		u.ActiveLLMProfileID = &v
	}
	if approved.Valid {
		t := approved.Time
		u.ApprovedAt = &t
	}
	if lastLogin.Valid {
		t := lastLogin.Time
		u.LastLoginAt = &t
	}
	return &u, nil
}

// CreateUser inserts a local account. The caller supplies an already bcrypt-hashed
// password (empty for the legacy admin only). Returns ErrUserExists on duplicates.
func (d *DB) CreateUser(username, displayName, email, passwordHash, role, status, note string) (*User, error) {
	if role != RoleAdmin && role != RoleMember {
		return nil, errors.New("invalid role")
	}
	if status != StatusPending && status != StatusActive && status != StatusDisabled {
		return nil, errors.New("invalid status")
	}
	u, err := scanUser(d.QueryRow(`
INSERT INTO users(username, display_name, email, password_hash, role, status, note)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING `+userCols, strings.TrimSpace(username), strings.TrimSpace(displayName), strings.TrimSpace(email), passwordHash, role, status, note))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUserExists
		}
		return nil, err
	}
	return u, nil
}

// ErrUserExists reports a duplicate username (unique index uq_users_username_lower).
var ErrUserExists = errors.New("username already exists")

// isUniqueViolation matches PostgreSQL SQLSTATE 23505 without importing the driver
// error type: both pgx and lib/pq render the code in the message.
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "23505")
}

// UserByID loads one account by id (nil when absent).
func (d *DB) UserByID(id int64) (*User, error) {
	u, err := scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

// UserByUsername loads one account case-insensitively (nil when absent).
func (d *DB) UserByUsername(username string) (*User, error) {
	u, err := scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

// UserByEmail loads one account by email, case-insensitively (nil when absent).
func (d *DB) UserByEmail(email string) (*User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, nil
	}
	u, err := scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE lower(email)=lower($1) AND email<>''`, email))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

// ListUsers returns every account, oldest first.
func (d *DB) ListUsers() ([]*User, error) {
	rows, err := d.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUserStatus sets a new status. Disabling or re-enabling bumps
// token_version so every outstanding session for the account dies immediately.
func (d *DB) UpdateUserStatus(id int64, status string) (*User, error) {
	if status != StatusPending && status != StatusActive && status != StatusDisabled {
		return nil, errors.New("invalid status")
	}
	u, err := scanUser(d.QueryRow(`
UPDATE users SET status=$2,
    token_version=token_version + CASE WHEN $2='active' THEN 0 ELSE 1 END,
    approved_at=CASE WHEN $2='active' AND approved_at IS NULL THEN now() ELSE approved_at END
WHERE id=$1
RETURNING `+userCols, id, status))
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	return u, err
}

// SetUserRole changes a role and bumps token_version so the new role takes effect
// on the next login (bounding stale-claim windows to the current session only).
func (d *DB) SetUserRole(id int64, role string) (*User, error) {
	if role != RoleAdmin && role != RoleMember {
		return nil, errors.New("invalid role")
	}
	u, err := scanUser(d.QueryRow(`
UPDATE users SET role=$2, token_version=token_version+1
WHERE id=$1
RETURNING `+userCols, id, role))
	if err == sql.ErrNoRows {
		return nil, ErrUserNotFound
	}
	return u, err
}

// SetUserPassword replaces the bcrypt hash and bumps token_version, invalidating
// every existing session for the account.
func (d *DB) SetUserPassword(id int64, hash string) error {
	res, err := d.Exec(`UPDATE users SET password_hash=$2, token_version=token_version+1 WHERE id=$1`, id, hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrUserNotFound
	}
	return nil
}

// CountActiveAdmins reports how many active administrators exist (last-admin guard).
// The legacy ARTEX row counts; registration cannot create admins.
func (d *DB) CountActiveAdmins() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND status='active'`).Scan(&n)
	return n, err
}

// TouchUserLogin records the successful login time.
func (d *DB) TouchUserLogin(id int64) error {
	_, err := d.Exec(`UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// UserSessionValid reports whether a member token still matches the account:
// active status and the same token_version it was signed with.
func (d *DB) UserSessionValid(id, tokenVersion int64) (*User, bool, error) {
	u, err := d.UserByID(id)
	if err != nil {
		return nil, false, err
	}
	if u == nil || u.Status != StatusActive || u.TokenVersion != tokenVersion {
		return u, false, nil
	}
	return u, true, nil
}

// SetUserActiveProfile makes profileID the user's personal active profile. The
// profile must belong to the user. Runs in one transaction so the per-owner
// single-default invariant (uq_llm_owner_one_default) is never violated.
func (d *DB) SetUserActiveProfile(userID, profileID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner sql.NullInt64
	if err := tx.QueryRow(`SELECT user_id FROM llm_profiles WHERE id=$1 FOR UPDATE`, profileID).Scan(&owner); err != nil {
		if err == sql.ErrNoRows {
			return ErrLLMProfileNotFound
		}
		return err
	}
	if !owner.Valid || owner.Int64 != userID {
		return ErrLLMProfileNotFound
	}
	if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=false WHERE user_id=$1 AND is_default AND id<>$2`, userID, profileID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, profileID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE users SET active_llm_profile_id=$2 WHERE id=$1`, userID, profileID); err != nil {
		return err
	}
	return tx.Commit()
}

// UserActiveProfile returns the user's personal active profile (api key included),
// or nil when none is configured.
func (d *DB) UserActiveProfile(userID int64) (*LLMProfile, error) {
	var p LLMProfile
	err := scanProfile(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE user_id=$1 AND is_default LIMIT 1`, userID), &p.APIKey, &p)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// ProfileOwner returns the owning user id (nil = global profile). Ownership is
// immutable after insert, so callers may cache the answer.
func (d *DB) ProfileOwner(id int64) (*int64, bool, error) {
	var owner sql.NullInt64
	if err := d.QueryRow(`SELECT user_id FROM llm_profiles WHERE id=$1`, id).Scan(&owner); err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !owner.Valid {
		return nil, true, nil
	}
	v := owner.Int64
	return &v, true, nil
}

// TaskOwner returns the owning user id of a live task (nil = legacy admin task).
// exists=false when the task is missing or deleted.
func (d *DB) TaskOwner(id int64) (owner *int64, exists bool, err error) {
	var o sql.NullInt64
	if err := d.QueryRow(`SELECT owner_user_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&o); err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, err
	}
	if o.Valid {
		v := o.Int64
		return &v, true, nil
	}
	return nil, true, nil
}

// ConversationOwner returns the owning user id of a conversation (nil = legacy
// admin conversation). exists=false when the row is missing.
func (d *DB) ConversationOwner(id int64) (owner *int64, exists bool, err error) {
	var o sql.NullInt64
	if err := d.QueryRow(`SELECT owner_user_id FROM conversations WHERE id=$1`, id).Scan(&o); err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, err
	}
	if o.Valid {
		v := o.Int64
		return &v, true, nil
	}
	return nil, true, nil
}

// OwnedTaskIDs lists the live task ids owned by a member (nil = legacy admin
// tasks, i.e. owner_user_id IS NULL).
func (d *DB) OwnedTaskIDs(ownerID *int64) (map[int64]bool, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if ownerID == nil {
		rows, err = d.Query(`SELECT id FROM tasks WHERE deleted_at IS NULL AND owner_user_id IS NULL`)
	} else {
		rows, err = d.Query(`SELECT id FROM tasks WHERE deleted_at IS NULL AND owner_user_id=$1`, *ownerID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
