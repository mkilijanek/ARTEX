package db

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Local accounts (issue #77, docs/design-analyst-accounts.md section 2). The users table holds the one
// administrator (the account that used to be the single ARTEX operator) and the analysts the administrator
// creates. A deleted account is a tombstone: its row and its name stay, so a name is never reused.

const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"

	// LegacyPasswordSetting is the settings key that held the operator's password hash before the users table.
	// It is still written for one release (downgrade safety, design decision 2), never read for authentication.
	LegacyPasswordSetting = "auth.password_hash"

	// AdminUsername is the name of the administrator: the name of the account that existed before.
	AdminUsername = "ARTEX"
)

var (
	ErrUserNotFound  = errors.New("user not found")
	ErrUserExists    = errors.New("user name already in use")
	ErrUserProtected = errors.New("the administrator account cannot be changed this way")
	ErrUserInvalid   = errors.New("invalid user")
	// ErrPasswordRace reports that the stored hash changed between the check and the write.
	ErrPasswordRace = errors.New("password changed concurrently")
)

var reUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidUsername reports whether name is acceptable as an account name.
func ValidUsername(name string) bool { return reUsername.MatchString(name) }

// User is one row of users. The password hash never leaves the process: json:"-".
type User struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	PasswordHash       string     `json:"-"`
	Role               string     `json:"role"`
	DisabledAt         *time.Time `json:"disabled_at"`
	DeletedAt          *time.Time `json:"deleted_at"`
	TokenVersion       int        `json:"-"`
	MustChangePassword bool       `json:"must_change_password"`
	PasswordChangedAt  *time.Time `json:"password_changed_at"`
	CreatedAt          time.Time  `json:"created_at"`
	CreatedBy          *int64     `json:"created_by"`
	LastLoginAt        *time.Time `json:"last_login_at"`
}

// Active reports whether the account may use the API.
func (u *User) Active() bool { return u != nil && u.DisabledAt == nil && u.DeletedAt == nil }

// Name is the name shown in the UI.
func (u *User) Name() string {
	if strings.TrimSpace(u.DisplayName) != "" {
		return u.DisplayName
	}
	return u.Username
}

const userCols = `id, username, display_name, password_hash, role, disabled_at, deleted_at, token_version,
	must_change_password, password_changed_at, created_at, created_by, last_login_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanUser(r rowScanner) (*User, error) {
	var u User
	var disabled, deleted, changed, last sql.NullTime
	var by sql.NullInt64
	if err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &disabled, &deleted, &u.TokenVersion,
		&u.MustChangePassword, &changed, &u.CreatedAt, &by, &last); err != nil {
		return nil, err
	}
	if disabled.Valid {
		t := disabled.Time
		u.DisabledAt = &t
	}
	if deleted.Valid {
		t := deleted.Time
		u.DeletedAt = &t
	}
	if changed.Valid {
		t := changed.Time
		u.PasswordChangedAt = &t
	}
	if last.Valid {
		t := last.Time
		u.LastLoginAt = &t
	}
	if by.Valid {
		v := by.Int64
		u.CreatedBy = &v
	}
	return &u, nil
}

// UserByID returns the row, ErrUserNotFound when there is none. One primary-key read: it runs on every request.
func (d *DB) UserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(d.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// UserByUsername looks a name up case-insensitively. Deleted rows are returned too (callers decide).
func (d *DB) UserByUsername(ctx context.Context, name string) (*User, error) {
	u, err := scanUser(d.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// AdminUser returns the administrator row, ErrUserNotFound when none exists yet (a fresh install).
func (d *DB) AdminUser(ctx context.Context) (*User, error) {
	u, err := scanUser(d.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE role='admin' AND deleted_at IS NULL`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// ListUsers returns every account, deleted ones included, oldest first.
func (d *DB) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY id`)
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

const upsertLegacyPassword = `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`

// CreateAdminIfAbsent inserts the administrator ARTEX with the given hash. The first-set-only guarantee of
// POST /api/auth/init rests on the partial unique index, not on a prior read: a concurrent or repeated call
// inserts nothing and returns false. The legacy password setting is written in the same transaction.
func (d *DB) CreateAdminIfAbsent(ctx context.Context, hash string) (*User, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	u, err := scanUser(tx.QueryRowContext(ctx, `
INSERT INTO users (username, display_name, password_hash, role, password_changed_at)
VALUES ($1, $1, $2, 'admin', now()) ON CONFLICT DO NOTHING RETURNING `+userCols, AdminUsername, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, upsertLegacyPassword, LegacyPasswordSetting, hash); err != nil {
		return nil, false, err
	}
	return u, true, tx.Commit()
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// CreateAnalyst inserts an analyst that must change the password at the first login. The name is checked by the
// table (format and case-insensitive uniqueness); a taken name, a deleted account's name included, is ErrUserExists.
func (d *DB) CreateAnalyst(ctx context.Context, username, displayName, hash string, createdBy int64) (*User, error) {
	if !ValidUsername(username) {
		return nil, ErrUserInvalid
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = username
	}
	u, err := scanUser(d.QueryRowContext(ctx, `
INSERT INTO users (username, display_name, password_hash, role, must_change_password, password_changed_at, created_by)
VALUES ($1, $2, $3, 'analyst', true, now(), $4) RETURNING `+userCols, username, displayName, hash, createdBy))
	if isUniqueViolation(err) {
		return nil, ErrUserExists
	}
	return u, err
}

// SetDisplayName changes the display name of any non-deleted account (the administrator's included).
func (d *DB) SetDisplayName(ctx context.Context, id int64, name string) (*User, error) {
	u, err := scanUser(d.QueryRowContext(ctx, `
UPDATE users SET display_name=$2 WHERE id=$1 AND deleted_at IS NULL RETURNING `+userCols, id, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// SetDisabled disables or re-enables an analyst. Disabling bumps token_version (every session ends) and, in the same
// transaction, clears the account's finding assignments (issue #78, design decision 3); the number is returned. Enabling
// does not bump it and restores no assignment. The administrator and a deleted account are refused. actorID is the
// administrator who acts (recorded in the assignment audit trail).
func (d *DB) SetDisabled(ctx context.Context, actorID, id int64, disabled bool) (*User, int64, error) {
	q := `UPDATE users SET disabled_at = NULL WHERE id=$1 AND role <> 'admin' AND deleted_at IS NULL RETURNING ` + userCols
	if disabled {
		q = `UPDATE users SET disabled_at = COALESCE(disabled_at, now()), token_version = token_version + 1
WHERE id=$1 AND role <> 'admin' AND deleted_at IS NULL RETURNING ` + userCols
	}
	return d.takeOutOfService(ctx, q, id, actorID, disabled, AssignReasonDisable)
}

// takeOutOfService runs the guarded account UPDATE and, when clear is set, unassigns the account's findings before the
// commit. The UPDATE takes the row lock first, so a concurrent AssignFinding (which reads the account FOR SHARE) either
// finished before it, and its assignment is cleared here, or waits and then sees an inactive account.
func (d *DB) takeOutOfService(ctx context.Context, q string, id, actorID int64, clear bool, reason string) (*User, int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	u, err := scanUser(tx.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, d.classifyRefusal(ctx, id)
	}
	if err != nil {
		return nil, 0, err
	}
	var n int64
	if clear {
		if n, err = clearAssignmentsTx(ctx, tx, id, actorID, reason); err != nil {
			return nil, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return u, n, nil
}

// classifyRefusal says why a guarded UPDATE touched no row.
func (d *DB) classifyRefusal(ctx context.Context, id int64) error {
	u, err := d.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if u.Role == RoleAdmin {
		return ErrUserProtected
	}
	return ErrUserNotFound // deleted
}

// ResetPassword sets a new hash chosen by the administrator for an analyst: must_change_password is set and
// token_version is bumped. The administrator's own row is refused (it changes its password with ChangeOwnPassword).
func (d *DB) ResetPassword(ctx context.Context, id int64, hash string) (*User, error) {
	u, err := scanUser(d.QueryRowContext(ctx, `
UPDATE users SET password_hash=$2, must_change_password=true, password_changed_at=now(), token_version=token_version+1
WHERE id=$1 AND role <> 'admin' AND deleted_at IS NULL RETURNING `+userCols, id, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, d.classifyRefusal(ctx, id)
	}
	return u, err
}

// ChangeOwnPassword replaces the hash of an account that proved knowledge of oldHash. The write is conditional on the
// stored hash still being oldHash, so two concurrent changes cannot both succeed. token_version is bumped and the new
// version returned: the caller issues a fresh token. For the administrator the legacy setting is written in the same
// transaction (one release of dual write).
func (d *DB) ChangeOwnPassword(ctx context.Context, id int64, oldHash, newHash string) (*User, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	u, err := scanUser(tx.QueryRowContext(ctx, `
UPDATE users SET password_hash=$3, must_change_password=false, password_changed_at=now(), token_version=token_version+1
WHERE id=$1 AND password_hash=$2 AND password_hash <> '' AND disabled_at IS NULL AND deleted_at IS NULL RETURNING `+userCols,
		id, oldHash, newHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPasswordRace
	}
	if err != nil {
		return nil, err
	}
	if u.Role == RoleAdmin {
		if _, err := tx.ExecContext(ctx, upsertLegacyPassword, LegacyPasswordSetting, newHash); err != nil {
			return nil, err
		}
	}
	return u, tx.Commit()
}

// DeleteUser tombstones an analyst: deleted_at is set, the hash is cleared, token_version is bumped, the row and the
// name are kept, and the account's finding assignments are cleared in the same transaction (the number is returned).
// The administrator is refused. Deleting an already deleted account is ErrUserNotFound.
func (d *DB) DeleteUser(ctx context.Context, actorID, id int64) (*User, int64, error) {
	return d.takeOutOfService(ctx, `
UPDATE users SET deleted_at=now(), password_hash='', must_change_password=false, token_version=token_version+1
WHERE id=$1 AND role <> 'admin' AND deleted_at IS NULL RETURNING `+userCols, id, actorID, true, AssignReasonDelete)
}

// TouchLastLogin records a successful login.
func (d *DB) TouchLastLogin(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// ForceAdminPassword is the operator's lock-out recovery and the test helper: it sets the administrator's hash,
// clears must_change_password, bumps token_version (every session ends) and writes the legacy setting. A database
// with no administrator row gets one.
func (d *DB) ForceAdminPassword(ctx context.Context, hash string) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(ctx, `
UPDATE users SET password_hash=$1, must_change_password=false, password_changed_at=now(), token_version=token_version+1
WHERE role='admin' AND deleted_at IS NULL`, hash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO users (username, display_name, password_hash, role, password_changed_at)
VALUES ($1, $1, $2, 'admin', now())`, AdminUsername, hash); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, upsertLegacyPassword, LegacyPasswordSetting, hash); err != nil {
		return err
	}
	return tx.Commit()
}

// UserDisplayNames maps lower(username) to the display name for the given subjects (comment authors). A subject
// without an account row is absent from the map; a read error returns what was found (the caller falls back to the
// subject, which is what the stored author already is).
func (d *DB) UserDisplayNames(ctx context.Context, subjects []string) map[string]string {
	out := map[string]string{}
	if len(subjects) == 0 {
		return out
	}
	lower := make([]string, 0, len(subjects))
	for _, s := range subjects {
		lower = append(lower, strings.ToLower(s))
	}
	rows, err := d.QueryContext(ctx, `SELECT lower(username), display_name FROM users WHERE lower(username) = ANY($1)`, lower)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil && strings.TrimSpace(v) != "" {
			out[k] = v
		}
	}
	return out
}
