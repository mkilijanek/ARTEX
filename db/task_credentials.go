package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// TaskCredential is a per-task test account (#3): either declared by the user at
// task creation (source=user, e.g. a program-provided alias account) or registered
// by the agent itself and recorded so it is not forgotten (source=agent).
//
// Passwords are stored in the local Postgres, plaintext — the same trust domain as
// captured traffic evidence, which already contains credentials by nature. The UI
// masks them by default; anything injected into agent context transits to the LLM
// provider, so only dedicated test accounts belong here.
type TaskCredential struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Domain    string    `json:"domain"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Source    string    `json:"source"` // "user" | "agent"
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskCredentialInput validates and normalizes one upsert. Empty username or
// domain is rejected; an empty password is allowed only for source=user (the
// "agent generates and records it later" mode from #3).
type TaskCredentialInput struct {
	Domain   string
	Username string
	Password string
	Source   string
	Note     string
}

var ErrTaskCredentialInvalid = errors.New("credential domain and username are required")

// ErrTaskCredentialProtected refuses an agent-recorded credential that would
// replace a populated operator-provided one (GHSA-m3vx).
var ErrTaskCredentialProtected = errors.New("cannot overwrite an operator-provided credential")

func (in TaskCredentialInput) normalize() (TaskCredentialInput, error) {
	in.Domain = strings.TrimSpace(in.Domain)
	in.Username = strings.TrimSpace(in.Username)
	in.Password = strings.TrimSpace(in.Password)
	in.Note = strings.TrimSpace(in.Note)
	if in.Source != "agent" {
		in.Source = "user"
	}
	if in.Domain == "" || in.Username == "" {
		return in, ErrTaskCredentialInvalid
	}
	if in.Password == "" && in.Source == "agent" {
		return in, errors.New("agent-recorded credentials need the password that was set")
	}
	return in, nil
}

// taskCredentialLockKeySQL is the two-int advisory lock key that serialises the
// credential writes of one task ($1 = task id, bigint), so the case-insensitive
// protection check below and the write it guards cannot interleave with another
// writer of the same task. Class 1413698116 = 0x54435244 ("TCRD"); the second key
// is a 32-bit hash of the full 64-bit id computed by PostgreSQL, so the id is
// never narrowed in Go and ids that differ only above bit 31 do not share a key.
const taskCredentialLockKeySQL = `1413698116, hashtext('task_credentials:' || $1::bigint::text)`

// credentialKeySQL is the canonical (domain, username) of a row, the form the
// protection check compares: domain lower-cased without a trailing dot, username
// lower-cased. The unique index stays exact; this only governs agent writes.
const credentialKeySQL = `lower(rtrim(domain, '.')) = lower(rtrim($2, '.')) AND lower(username) = lower($3)`

func credentialKey(domain, username string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), ".")) + "\x00" + strings.ToLower(strings.TrimSpace(username))
}

// UpsertTaskCredential inserts or updates the (task, domain, username) entry: an
// agent re-registering the same account overwrites the password in place instead
// of piling up a second row.
//
// An agent write (source=agent) may fill an empty-password operator placeholder or
// update an agent-recorded row, but never changes a populated operator-provided
// (source=user) row, and never adds a row next to one whose domain or username
// differs only in case or a trailing dot: ErrTaskCredentialProtected is returned
// (GHSA-m3vx). A case-variant agent write to an empty operator placeholder fills
// that placeholder under the operator's spelling. Operator writes are unchanged.
func (d *DB) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(`+taskCredentialLockKeySQL+`)`, taskID); err != nil {
		return TaskCredential{}, err
	}
	const cols = `id, task_id, domain, username, password, source, note, created_at, updated_at`
	var c TaskCredential
	scan := func(r *sql.Row) error {
		return r.Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	}
	if in.Source == "agent" {
		// The operator's rows for the same canonical account, populated ones first.
		var opID int64
		var opPassword string
		err := tx.QueryRow(`SELECT id, password FROM task_credentials
			WHERE task_id = $1 AND source = 'user' AND `+credentialKeySQL+`
			ORDER BY (password <> '') DESC, id LIMIT 1`, taskID, in.Domain, in.Username).Scan(&opID, &opPassword)
		switch {
		case err == nil && opPassword != "":
			return TaskCredential{}, ErrTaskCredentialProtected
		case err == nil:
			// Empty operator placeholder: fill it in place, keeping the operator's spelling.
			if err := scan(tx.QueryRow(`UPDATE task_credentials
				SET password = $2, source = 'agent',
				    note = CASE WHEN $3::text = '' THEN note ELSE $3::text END, updated_at = now()
				WHERE id = $1 RETURNING `+cols, opID, in.Password, in.Note)); err != nil {
				return TaskCredential{}, err
			}
			return c, tx.Commit()
		case !errors.Is(err, sql.ErrNoRows):
			return TaskCredential{}, err
		}
		// An agent row for the same canonical account under another spelling is updated in place.
		var agentID int64
		err = tx.QueryRow(`SELECT id FROM task_credentials
			WHERE task_id = $1 AND source = 'agent' AND `+credentialKeySQL+` ORDER BY id LIMIT 1`,
			taskID, in.Domain, in.Username).Scan(&agentID)
		if err == nil {
			if err := scan(tx.QueryRow(`UPDATE task_credentials
				SET password = $2, note = CASE WHEN $3::text = '' THEN note ELSE $3::text END, updated_at = now()
				WHERE id = $1 RETURNING `+cols, agentID, in.Password, in.Note)); err != nil {
				return TaskCredential{}, err
			}
			return c, tx.Commit()
		} else if !errors.Is(err, sql.ErrNoRows) {
			return TaskCredential{}, err
		}
	}
	err = scan(tx.QueryRow(`
		INSERT INTO task_credentials (task_id, domain, username, password, source, note)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (task_id, domain, username) DO UPDATE
		SET password = EXCLUDED.password,
		    source   = EXCLUDED.source,
		    note     = CASE WHEN EXCLUDED.note = '' THEN task_credentials.note ELSE EXCLUDED.note END,
		    updated_at = now()
		WHERE EXCLUDED.source <> 'agent'
		   OR task_credentials.source <> 'user'
		   OR task_credentials.password = ''
		RETURNING `+cols,
		taskID, in.Domain, in.Username, in.Password, in.Source, in.Note))
	if errors.Is(err, sql.ErrNoRows) && in.Source == "agent" {
		return TaskCredential{}, ErrTaskCredentialProtected
	}
	if err != nil {
		return TaskCredential{}, err
	}
	return c, tx.Commit()
}

// TaskCredentials lists a task's credentials, oldest first (the user-declared
// ones keep their position ahead of agent-discovered ones).
func (d *DB) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	rows, err := d.Query(`
		SELECT id, task_id, domain, username, password, source, note, created_at, updated_at
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredential
	for rows.Next() {
		var c TaskCredential
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteTaskCredential removes one entry; taskID scopes the delete so a stale
// request cannot cross tasks.
func (d *DB) DeleteTaskCredential(taskID, id int64) error {
	tag, err := d.Exec(`DELETE FROM task_credentials WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("credential not found")
	}
	return nil
}

// Thin wrappers on ExplorationStore: the ToolSet already holds the task's
// exploration store, so credential tools need no extra wiring.

func (s *ExplorationStore) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	return s.db.UpsertTaskCredential(taskID, in)
}

// TaskCredentials is the agent-facing list: where an operator row and an agent
// row name the same account up to case or a trailing dot (rows written before
// GHSA-m3vx was fixed), only the operator row is returned. The operator's own
// list (DB.TaskCredentials) shows every row.
func (s *ExplorationStore) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	list, err := s.db.TaskCredentials(taskID)
	if err != nil {
		return nil, err
	}
	operator := map[string]bool{}
	for _, c := range list {
		if c.Source == "user" {
			operator[credentialKey(c.Domain, c.Username)] = true
		}
	}
	out := list[:0:0]
	for _, c := range list {
		if c.Source != "user" && operator[credentialKey(c.Domain, c.Username)] {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}
