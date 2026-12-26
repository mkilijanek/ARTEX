package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
)

// The migration connection checks for a vanished client (#393).
//
// A migration statement runs on the dedicated connection of withSchemaMigrationLock, inside a transaction, while that
// session holds the schema advisory lock. When the ARTEX process dies (SIGKILL, OOM kill, a crash), PostgreSQL by
// default only notices the closed socket when the backend next reads from or writes to it, so the orphaned backend
// keeps its transaction and the schema lock until its current statement ends: a lock wait up to lock_timeout, or the
// whole run time of a data statement. A restart waits on pg_advisory_lock all that time. The orphan never commits, so
// state stays correct; only the restart is delayed.
//
// client_connection_check_interval (PostgreSQL 14+, user-settable) makes the backend poll the socket while a statement
// runs and abort the statement once the peer has closed it. It is set for the session of the migration connection only,
// before the lock is taken, and reset before the connection goes back to the pool, so no other pooled session and no
// server, database or role setting is touched. It is best effort: a server that rejects it (older than 14, or a
// platform without POLLRDHUP, where only 0 is accepted) is logged and the start goes on unchanged. It detects a closed
// connection (FIN or RST), not a silent network partition; that is TCP keepalive's job.

// migrationConnCheckGUC is the parameter name. A variable so that a test can name a parameter the server lacks.
var migrationConnCheckGUC = "client_connection_check_interval"

// migrationConnCheckMs is the interval, in milliseconds, set on the migration connection. A variable so that a test
// can make the server reject the value.
var migrationConnCheckMs = 200

// connCheckOutcome is what applyMigrationConnCheck did.
type connCheckOutcome int

const (
	// connCheckApplied: the session now uses migrationConnCheckMs, and it is reset when the connection is released.
	connCheckApplied connCheckOutcome = iota + 1
	// connCheckKeptStricter: the session already had a non-zero interval no larger than migrationConnCheckMs (from the
	// server, database, role or connection string); it is kept.
	connCheckKeptStricter
	// connCheckUnsupported: the server has no such parameter (PostgreSQL before 14); nothing was sent.
	connCheckUnsupported
	// connCheckFailed: reading or setting the parameter failed; the session is unchanged.
	connCheckFailed
)

func (o connCheckOutcome) String() string {
	switch o {
	case connCheckApplied:
		return "applied"
	case connCheckKeptStricter:
		return "kept-stricter"
	case connCheckUnsupported:
		return "unsupported"
	case connCheckFailed:
		return "failed"
	}
	return "unknown"
}

// connCheckResult reports applyMigrationConnCheck. CurrentMs is the session's value before, -1 when it is unknown.
type connCheckResult struct {
	Outcome   connCheckOutcome
	CurrentMs int
	Err       error
}

// decideConnCheck says whether to set want ms on a session whose current value is current ms (0 = off). A non-zero
// current value at or below want is stricter or equal and is kept; a larger one is lowered to want.
func decideConnCheck(current, want int) (set bool) {
	return current <= 0 || current > want
}

// connCheckQueryer is the part of *sql.Conn that applyMigrationConnCheck uses.
type connCheckQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// applyMigrationConnCheck sets client_connection_check_interval on the session of conn, which must not be inside a
// transaction (a failed statement there would abort it). It never fails the caller: the outcome is returned and logged.
func applyMigrationConnCheck(ctx context.Context, conn connCheckQueryer) connCheckResult {
	res := applyConnCheck(ctx, conn, migrationConnCheckGUC, migrationConnCheckMs)
	switch res.Outcome {
	case connCheckKeptStricter:
		log.Printf("[migrate] %s: keeping the session's %dms (stricter than %dms)", migrationConnCheckGUC, res.CurrentMs, migrationConnCheckMs)
	case connCheckUnsupported:
		log.Printf("[migrate] %s: not supported by this server (PostgreSQL 14+ needed); a killed instance may hold the schema lock until its statement ends", migrationConnCheckGUC)
	case connCheckFailed:
		log.Printf("[migrate] %s: not set (%s); a killed instance may hold the schema lock until its statement ends", migrationConnCheckGUC, connCheckErrorSummary(res.Err))
	}
	return res
}

func applyConnCheck(ctx context.Context, conn connCheckQueryer, guc string, want int) connCheckResult {
	// pg_settings reports the value in the parameter's base unit, milliseconds.
	var setting string
	err := conn.QueryRowContext(ctx, `SELECT setting FROM pg_settings WHERE name = $1`, guc).Scan(&setting)
	if errors.Is(err, sql.ErrNoRows) {
		return connCheckResult{Outcome: connCheckUnsupported, CurrentMs: -1}
	}
	if err != nil {
		return connCheckResult{Outcome: connCheckFailed, CurrentMs: -1, Err: err}
	}
	current, err := strconv.Atoi(setting)
	if err != nil {
		return connCheckResult{Outcome: connCheckFailed, CurrentMs: -1, Err: fmt.Errorf("unexpected value %q", setting)}
	}
	if !decideConnCheck(current, want) {
		return connCheckResult{Outcome: connCheckKeptStricter, CurrentMs: current}
	}
	// is_local = false: the session, not a transaction. Reset by resetMigrationConnCheck.
	if _, err := conn.ExecContext(ctx, `SELECT set_config($1, $2, false)`, guc, strconv.Itoa(want)+"ms"); err != nil {
		return connCheckResult{Outcome: connCheckFailed, CurrentMs: current, Err: err}
	}
	return connCheckResult{Outcome: connCheckApplied, CurrentMs: current}
}

// withMigrationConnCheck applies the interval on conn and returns what withSchemaMigrationLock defers in place of
// conn.Close: the reset (only if the interval was applied), then Close. It is called before the lock, outside any
// transaction, so a killed instance's backend also stops waiting for the lock promptly; deferred first, its release
// runs after the unlock.
func withMigrationConnCheck(ctx context.Context, conn *sql.Conn) (release func()) {
	if applyMigrationConnCheck(ctx, conn).Outcome != connCheckApplied {
		return func() { conn.Close() }
	}
	return func() {
		resetMigrationConnCheck(conn)
		conn.Close()
	}
}

// resetMigrationConnCheck restores the session default (server, database, role or connection string) before conn goes
// back to the pool. If that fails, the connection is discarded instead, so no pooled session keeps the setting.
func resetMigrationConnCheck(conn *sql.Conn) {
	if _, err := conn.ExecContext(context.Background(), `SELECT set_config(name, reset_val, false) FROM pg_settings WHERE name = $1`, migrationConnCheckGUC); err != nil {
		log.Printf("[migrate] %s: reset failed (%s); discarding the connection", migrationConnCheckGUC, connCheckErrorSummary(err))
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// connCheckErrorSummary names the SQLSTATE and the server's message, nothing from the connection string.
func connCheckErrorSummary(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "SQLSTATE " + pgErr.Code + ": " + pgErr.Message
	}
	return err.Error()
}
