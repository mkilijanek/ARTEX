-- downgrade-safe: yes: additive (one table); the setting auth.password_hash is left in place, so an earlier release still finds its password
-- Local accounts (issue #77, docs/design-analyst-accounts.md section 2.2). Until now ARTEX had one operator whose password hash lives
-- in settings.auth.password_hash and whose name is the constant ARTEX. This migration adds the users table and seeds the existing
-- operator as the one administrator.
--
-- role: 'admin' or 'analyst'. The partial unique index users_single_admin allows exactly one admin that is not deleted: the existing
-- account is the global administrator, analysts are created by it.
-- username: 1 to 64 characters of [A-Za-z0-9._-], unique case-insensitively (users_username_lower_key), immutable. A deleted account
-- keeps its row (deleted_at, password_hash cleared) so its name is never reused: comments store the name as their author, and a
-- reused name would inherit another person's history. The administrator is ARTEX.
-- token_version: bumped to end every session of the account at once (disable, delete, password change or reset).
-- must_change_password: set when an administrator creates the account or resets the password.
-- created_by references the account that created the row (NULL for the seeded or first-run administrator).
--
-- The password setting is NOT removed and not rewritten here: a binary from before this migration keeps reading it. Change-password,
-- first-run setup and reset-password.sh write it as well for one release, so a downgrade brings back the current password.
-- When the setting is absent or empty (a fresh install) no row is inserted: POST /api/auth/init creates the administrator.
CREATE TABLE IF NOT EXISTS users (
    id                   BIGSERIAL PRIMARY KEY,
    username             TEXT        NOT NULL CHECK (username ~ '^[A-Za-z0-9._-]{1,64}$'),
    display_name         TEXT        NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 200),
    password_hash        TEXT        NOT NULL DEFAULT '',
    role                 TEXT        NOT NULL CHECK (role IN ('admin', 'analyst')),
    disabled_at          TIMESTAMPTZ,
    deleted_at           TIMESTAMPTZ,
    token_version        INT         NOT NULL DEFAULT 0,
    must_change_password BOOLEAN     NOT NULL DEFAULT false,
    password_changed_at  TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by           BIGINT      REFERENCES users(id),
    last_login_at        TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_key ON users (lower(username));
CREATE UNIQUE INDEX IF NOT EXISTS users_single_admin ON users (role) WHERE role = 'admin' AND deleted_at IS NULL;

INSERT INTO users (username, display_name, password_hash, role, password_changed_at)
SELECT 'ARTEX', 'ARTEX', value, 'admin', now()
FROM settings
WHERE key = 'auth.password_hash' AND value <> ''
ON CONFLICT DO NOTHING;
