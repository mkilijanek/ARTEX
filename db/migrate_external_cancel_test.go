package db

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mkilijanek/artex/db/dbtest"
)

// A migration interrupted from OUTSIDE the migrating process (#393, the gap left by #587: self-cancellation, SQLSTATE
// 57014 raised by the migration's own session, is covered by TestUpgradeV089mFailedOrCancelledMigrationPublishesNothing).
//
// The runner (migrate.go) applies each pending migration in its own transaction together with its schema_migrations row,
// on the one connection that holds the session-level schema advisory lock. These tests interrupt that transaction in the
// four ways an operator or the platform can:
//
//   - cancel:            pg_cancel_backend from another session (SQLSTATE 57014);
//   - terminate:         pg_terminate_backend from another session (the connection is gone);
//   - statement_timeout: a database-level statement_timeout shorter than the migration (SQLSTATE 57014);
//   - sigkill:           SIGKILL of the migrating process (a child process of this test binary).
//
// Each interruption is placed deterministically, without a sleep: a second session holds a lock the migration needs, the
// test waits until the migrating backend is queued on it, interrupts, and only then releases the lock. After every
// interruption the database must be exactly as before the start: no ledger row of the interrupted migration, none of its
// tables, every ASM row and sequence unchanged, the schema lock free. Then the same binary starts on it, applies every
// pending migration once, and a further start changes nothing.

// migrationChildDSNEnv, when set, makes TestMain run one start of the migrator on that DSN instead of the tests (the
// child process of the sigkill case). migrationChildSetEnv names the migration set (see externalCancelSet).
const (
	migrationChildDSNEnv = "ARTEX_TEST_MIGRATION_CHILD_DSN"
	migrationChildSetEnv = "ARTEX_TEST_MIGRATION_CHILD_SET"
)

// externalCancelGateKey is the advisory lock the synthetic data migration waits on.
const externalCancelGateKey int64 = 7337741393

// externalCancelDataFile is a synthetic long data migration: it copies a table, rewrites every first_seen of existing
// rows, and then waits on externalCancelGateKey, so an interruption lands after all of its writes and before its ledger
// row. The bytes are the same in the interrupted starts and in the start that completes it.
const externalCancelDataFile = "5990_synthetic_external_cancel_data.sql"

const externalCancelDataSQL = `-- downgrade-safe: no: synthetic data migration of a test, never shipped
CREATE TABLE v393_observation_copy AS
    SELECT schedule_id, run_id, subject_kind, subject_key, kind, source FROM asm_observations;
UPDATE asm_assets SET first_seen = last_seen;
SELECT pg_advisory_xact_lock(7337741393);
`

// externalCancelSet is the migration set of a start: "embedded" (this binary) or "data" (this binary plus
// externalCancelDataFile).
func externalCancelSet(name string) (fs.FS, error) {
	switch name {
	case "embedded":
		return embeddedMigrations(), nil
	case "data":
		out := fstest.MapFS{}
		entries, err := fs.ReadDir(embeddedMigrations(), ".")
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			content, err := fs.ReadFile(embeddedMigrations(), e.Name())
			if err != nil {
				return nil, err
			}
			out[e.Name()] = &fstest.MapFile{Data: content}
		}
		out[externalCancelDataFile] = migrationFile(externalCancelDataSQL)
		return out, nil
	}
	return nil, fmt.Errorf("unknown migration set %q", name)
}

// runMigrationChild is the child process of the sigkill case: one start, nothing else. It is killed while it migrates.
func runMigrationChild(dsn, set string) int {
	log.SetOutput(io.Discard)
	fsys, err := externalCancelSet(set)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	d, err := openWithMigrations(dsn, fsys)
	if err != nil {
		fmt.Fprintln(os.Stderr, "child start failed:", dbtest.AtomicErrorSummary(err))
		return 1
	}
	d.Close()
	return 0
}

// externalGate is a lock held by a pinned session of the test until release.
type externalGate struct {
	what    string
	acquire func(ctx context.Context, conn *sql.Conn) error
}

func tableGate(table, mode string) externalGate {
	return externalGate{
		what: "LOCK TABLE " + table + " IN " + mode + " MODE",
		acquire: func(ctx context.Context, conn *sql.Conn) error {
			if _, err := conn.ExecContext(ctx, `BEGIN`); err != nil {
				return err
			}
			_, err := conn.ExecContext(ctx, `LOCK TABLE `+table+` IN `+mode+` MODE`)
			return err
		},
	}
}

func advisoryGate(key int64) externalGate {
	return externalGate{
		what: "pg_advisory_lock(" + strconv.FormatInt(key, 10) + ")",
		acquire: func(ctx context.Context, conn *sql.Conn) error {
			_, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key)
			return err
		},
	}
}

// hold takes the gate on its own connection and returns its release. Release closes that connection: the transaction
// or the session lock ends with it.
func (g externalGate) hold(t *testing.T, pool *sql.DB) (release func()) {
	t.Helper()
	ctx := context.Background()
	conn, err := pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.acquire(ctx, conn); err != nil {
		conn.Close()
		t.Fatalf("gate %s: %v", g.what, err)
	}
	released := false
	release = func() {
		if released {
			return
		}
		released = true
		// ErrBadConn from Raw makes database/sql close the session instead of pooling it with the transaction or
		// the lock still open.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		conn.Close()
	}
	t.Cleanup(release)
	return release
}

// blockedMigrator waits until the backend holding the schema lock in this database is queued on another lock, and
// returns its pid and the start of its current statement.
func blockedMigrator(t *testing.T, admin *sql.DB, deadline time.Duration) (pid int, query string) {
	t.Helper()
	stop := time.Now().Add(deadline)
	for {
		err := admin.QueryRow(`
SELECT l.pid, left(a.query, 200)
  FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
 WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
   AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
   AND ((l.classid::bigint << 32) | l.objid::bigint) = $1
   AND EXISTS (SELECT 1 FROM pg_locks w WHERE w.pid = l.pid AND NOT w.granted)`, schemaMigrationLockKey).Scan(&pid, &query)
		if err == nil {
			return pid, query
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("look for the migrating backend: %s", dbtest.AtomicErrorSummary(err))
		}
		if time.Now().After(stop) {
			t.Fatalf("no backend holding the schema lock was queued on the gate within %s", deadline)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// backendGone waits until pid has left pg_stat_activity and nothing holds or waits for the schema lock.
func backendGone(t *testing.T, admin *sql.DB, pid int, deadline time.Duration) {
	t.Helper()
	stop := time.Now().Add(deadline)
	for {
		var alive bool
		if err := admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)`, pid).Scan(&alive); err != nil {
			t.Fatal(err)
		}
		granted, waiting, err := dbtest.AtomicAdvisoryLocks(context.Background(), admin, schemaMigrationLockKey)
		if err != nil {
			t.Fatal(err)
		}
		if !alive && granted == 0 && waiting == 0 {
			return
		}
		if time.Now().After(stop) {
			t.Fatalf("backend %d alive=%v, schema lock granted=%d waiting=%d after %s", pid, alive, granted, waiting, deadline)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func holdsSchemaLock(t *testing.T, admin *sql.DB, pid int) bool {
	t.Helper()
	var held bool
	if err := admin.QueryRow(`
SELECT EXISTS (SELECT 1 FROM pg_locks l
 WHERE l.pid = $1 AND l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
   AND ((l.classid::bigint << 32) | l.objid::bigint) = $2)`, pid, schemaMigrationLockKey).Scan(&held); err != nil {
		t.Fatal(err)
	}
	return held
}

var externalCancelKinds = []string{"cancel", "terminate", "statement_timeout", "sigkill"}

// externalCancelCase is one interrupted start: the gate stops the migration file target (or its ledger row, when
// queryPrefix says so); query must start with queryPrefix.
type externalCancelCase struct {
	name        string
	gate        externalGate
	target      string // file name of the interrupted migration
	queryPrefix string // start of the statement the migrating backend is queued in
}

// interruptStart runs one start of set on tmp, stops it at c.gate, interrupts it the way kind says, releases the gate
// and returns once the migrating backend is gone and the schema lock is free.
func interruptStart(t *testing.T, tmp *dbtest.Temp, admin *sql.DB, setName string, c externalCancelCase, kind string) {
	t.Helper()
	fsys, err := externalCancelSet(setName)
	if err != nil {
		t.Fatal(err)
	}
	release := c.gate.hold(t, admin)
	defer release()

	const wait = 90 * time.Second
	checkQuery := func(query string) {
		t.Helper()
		if !strings.HasPrefix(query, c.queryPrefix) {
			t.Errorf("the migrating backend is queued in %q, want a statement starting with %q", query, c.queryPrefix)
		}
	}
	checkErr := func(err error, wantState string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: the start succeeded although its migration was interrupted", kind)
		}
		if !strings.Contains(err.Error(), c.target) {
			t.Errorf("%s: error %q does not name %s", kind, err, c.target)
		}
		if wantState != "" && !strings.Contains(dbtest.AtomicErrorSummary(err), "SQLSTATE "+wantState) {
			t.Errorf("%s: error %s, want SQLSTATE %s", kind, dbtest.AtomicErrorSummary(err), wantState)
		}
	}

	switch kind {
	case "cancel", "terminate":
		done := make(chan error, 1)
		go func() {
			d, err := openWithMigrations(tmp.DSN, fsys)
			if d != nil {
				d.Close()
			}
			done <- err
		}()
		pid, query := blockedMigrator(t, admin, wait)
		checkQuery(query)
		fn := map[string]string{"cancel": "pg_cancel_backend", "terminate": "pg_terminate_backend"}[kind]
		var ok bool
		if err := admin.QueryRow(`SELECT `+fn+`($1)`, pid).Scan(&ok); err != nil || !ok {
			t.Fatalf("%s(%d) = %v (%v)", fn, pid, ok, err)
		}
		var startErr error
		select {
		case startErr = <-done:
		case <-time.After(wait):
			t.Fatalf("%s: the start did not return within %s", kind, wait)
		}
		if kind == "cancel" {
			checkErr(startErr, "57014")
		} else {
			// The cause is SQLSTATE 57P01 or a broken connection, depending on which the driver sees first; what
			// matters is the state the database is left in, checked by the caller.
			checkErr(startErr, "")
		}
		release()
		backendGone(t, admin, pid, wait)

	case "statement_timeout":
		ident := `"` + strings.ReplaceAll(tmp.Name, `"`, `""`) + `"`
		if _, err := admin.Exec(`ALTER DATABASE ` + ident + ` SET statement_timeout = '2s'`); err != nil {
			t.Fatal(err)
		}
		reset := func() {
			if _, err := admin.Exec(`ALTER DATABASE ` + ident + ` RESET statement_timeout`); err != nil {
				t.Errorf("reset statement_timeout: %v", err)
			}
		}
		d, err := openWithMigrations(tmp.DSN, fsys)
		if d != nil {
			d.Close()
		}
		reset()
		checkErr(err, "57014")
		release()
		backendGone(t, admin, 0, wait)

	case "sigkill":
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^$")
		cmd.Env = append(os.Environ(), migrationChildDSNEnv+"="+tmp.DSN, migrationChildSetEnv+"="+setName)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid, query := blockedMigrator(t, admin, wait)
		checkQuery(query)
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		if cmd.ProcessState.ExitCode() != -1 {
			t.Fatalf("the child was not killed by the signal: exit %d\n%s", cmd.ProcessState.ExitCode(), out.String())
		}
		// PostgreSQL notices a vanished client when it next reads from or writes to the socket, or sooner when the
		// session sets client_connection_check_interval (the runner sets it once #666 is in: the orphan then ends
		// within about 0.1 s). Without it the orphaned backend stays queued on the gate with its transaction open and the
		// schema lock held, and a restart meanwhile waits on that lock. Either way it is a delay, not a correctness
		// problem: the transaction never commits. Record which case this run saw, assert nothing on it, then let the
		// orphan run on.
		killed := time.Now()
		time.Sleep(500 * time.Millisecond)
		t.Logf("sigkill: %dms after the kill, does the orphaned backend %d still hold the schema lock: %v",
			time.Since(killed).Milliseconds(), pid, holdsSchemaLock(t, admin, pid))
		release()
		// With the gate gone the orphan finishes the statement, finds the client gone and rolls the transaction back.
		backendGone(t, admin, pid, wait)
		t.Logf("sigkill: the orphaned backend ended %dms after the kill (gate released after ~500ms)", time.Since(killed).Milliseconds())

	default:
		t.Fatalf("unknown kind %q", kind)
	}
}

// requireInterruptedState checks the database after an interrupted start: the ledger is exactly applied, none of
// absentTables exists, the ASM tables are as before, and the schema lock is free.
func requireInterruptedState(t *testing.T, admin *sql.DB, what string, applied []int, absentTables []string, before *dbtest.Digests) {
	t.Helper()
	if got := ledgerVersions(readLedger(t, admin)); !sameInts(got, applied) {
		t.Errorf("%s: the ledger is %v, want %v", what, got, applied)
	}
	for _, table := range absentTables {
		if migrationTableExists(t, admin, table) {
			t.Errorf("%s: table %s exists: the interrupted migration left part of its work", what, table)
		}
	}
	requireV089mUnchanged(t, what, before, v089mDigests(t, admin))
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(context.Background(), admin, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("%s: schema lock granted=%d waiting=%d (%v), want it free", what, granted, waiting, err)
	}
}

// versionsBelow is the versions of fsys below limit, ascending.
func versionsBelow(t *testing.T, fsys fs.FS, limit int) []int {
	t.Helper()
	ms, err := loadMigrations(fsys)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, m := range ms {
		if m.version < limit {
			out = append(out, m.version)
		}
	}
	sort.Ints(out)
	return out
}

// requireCompletedLedger checks that a start after the interruptions recorded every migration of fsys once, and that a
// further start writes no ledger row and changes no ASM row.
func requireCompletedLedger(t *testing.T, tmp *dbtest.Temp, admin *sql.DB, fsys fs.FS) {
	t.Helper()
	ms, err := loadMigrations(fsys)
	if err != nil {
		t.Fatal(err)
	}
	all := make([]int, len(ms))
	for i, m := range ms {
		all[i] = m.version
	}
	first := readLedger(t, admin)
	if got := ledgerVersions(first); !sameInts(got, all) {
		t.Fatalf("after the completing start the ledger is %v, want %v", got, all)
	}
	digests := v089mDigests(t, admin)
	d, err := openWithMigrations(tmp.DSN, fsys)
	if err != nil {
		t.Fatalf("the start after the completing one failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	d.Close()
	if !sameLedgerRows(first, readLedger(t, admin)) {
		t.Errorf("a further start changed the ledger")
	}
	requireV089mUnchanged(t, "a further start", digests, v089mDigests(t, admin))
}

// The newest migrations (5024, 5025 and 5026: the upgrade from v0.8.9m) interrupted from outside, in each of the four
// ways, at four points: inside each file (the session is queued on a lock of the file's own DDL), and after the whole of
// 5026 has run, when only its ledger row is still to be written. In the 5025 cases 5024 commits in the same start before
// 5025 is interrupted, so the partial upgrade is also checked: an interruption keeps what committed before it and nothing
// of the interrupted file.
func TestUpgradeV089mExternallyCancelledMigrationLeavesNoPartialState(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mextcancel")
	seedV089mHistory(t, seed, "extcancel", true)
	admin := seed.DB
	before := v089mDigests(t, admin)
	embedded, err := externalCancelSet("embedded")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		externalCancelCase
		absent  []string
		upFirst int // when set, an uninterrupted start of the embedded set up to this version runs before the case
	}{
		{externalCancelCase{"inside 5024", tableGate("asm_api_operation_observations", "ACCESS EXCLUSIVE"),
			"5024_asm_api_response_declarations.sql", "-- downgrade-safe: yes: two new tables"},
			[]string{"asm_api_response_sets", "asm_api_response_declarations"}, 0},
		{externalCancelCase{"inside 5025", tableGate("asm_schedules", "ACCESS EXCLUSIVE"),
			"5025_asm_candidates.sql", "-- downgrade-safe: yes: three new tables"},
			[]string{"asm_candidate_assets", "asm_candidate_observations", "asm_candidate_runs"}, 0},
		{externalCancelCase{"inside 5026", tableGate("asm_runs", "ACCESS EXCLUSIVE"),
			"5026_asm_listed.sql", "-- downgrade-safe: yes: one new table"},
			// 5025 also references asm_runs, so it must have committed before this gate stops 5026.
			[]string{"asm_listed_addresses"}, 5025},
		// SHARE lets the preflight read the ledger and blocks only its INSERT: all of 5026 has run in the transaction.
		{externalCancelCase{"5026 before its ledger row", tableGate("schema_migrations", "SHARE"),
			"5026_asm_listed.sql", "INSERT INTO schema_migrations"},
			[]string{"asm_listed_addresses"}, 0},
	}
	for _, c := range cases {
		if c.upFirst != 0 {
			startMigrated(t, tmp, migrationsUpTo(t, c.upFirst))
			requireV089mUnchanged(t, fmt.Sprintf("the start up to %04d", c.upFirst), before, v089mDigests(t, admin))
		}
		applied := versionsBelow(t, embedded, versionOf(t, c.target))
		for _, kind := range externalCancelKinds {
			what := c.name + " / " + kind
			t.Run(what, func(t *testing.T) {
				interruptStart(t, tmp, admin, "embedded", c.externalCancelCase, kind)
				requireInterruptedState(t, admin, what, applied, c.absent, before)
			})
			if t.Failed() {
				return
			}
		}
	}

	// The same binary, uninterrupted, completes the upgrade on that database, and the history is intact.
	d, err := openWithMigrations(tmp.DSN, embedded)
	if err != nil {
		t.Fatalf("the start after the interruptions failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	d.Close()
	for _, c := range cases {
		for _, table := range c.absent {
			if !migrationTableExists(t, admin, table) {
				t.Errorf("table %s is missing after the completing start", table)
			}
		}
	}
	requireV089mUnchanged(t, "the completing start", before, v089mDigests(t, admin))
	requireCompletedLedger(t, tmp, admin, embedded)
}

// A long data migration (a copy of a table and a rewrite of every first_seen of existing rows) interrupted from
// outside, in each of the four ways, after all of its writes and before its ledger row: none of its writes survives,
// the history is as before, and the start that completes it applies it exactly once.
func TestUpgradeV089mExternallyCancelledDataMigrationIsAtomic(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mextdata")
	seedV089mHistory(t, seed, "extdata", true)
	admin := seed.DB
	if n := legacyCount(t, seed, `SELECT count(*) FROM asm_assets WHERE first_seen < last_seen`); n == 0 {
		t.Fatal("no asset has a first_seen older than its last_seen: the data migration would change nothing")
	}
	// The newer shipped migrations commit before the data migration; take the reference state after them.
	startMigrated(t, tmp, embeddedMigrations())
	before := v089mDigests(t, admin)
	set, err := externalCancelSet("data")
	if err != nil {
		t.Fatal(err)
	}
	c := externalCancelCase{"data migration", advisoryGate(externalCancelGateKey), externalCancelDataFile, "-- downgrade-safe: no: synthetic data migration"}
	applied := versionsBelow(t, set, 5990)
	for _, kind := range externalCancelKinds {
		t.Run(kind, func(t *testing.T) {
			interruptStart(t, tmp, admin, "data", c, kind)
			requireInterruptedState(t, admin, c.name+" / "+kind, applied, []string{"v393_observation_copy"}, before)
		})
		if t.Failed() {
			return
		}
	}

	d, err := openWithMigrations(tmp.DSN, set)
	if err != nil {
		t.Fatalf("the start after the interruptions failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	d.Close()
	observations := legacyCount(t, seed, `SELECT count(*) FROM asm_observations`)
	if n := legacyCount(t, seed, `SELECT count(*) FROM v393_observation_copy`); n != observations || n == 0 {
		t.Errorf("the copy holds %d rows, want the %d observations exactly once", n, observations)
	}
	if n := legacyCount(t, seed, `SELECT count(*) FROM asm_assets WHERE first_seen <> last_seen`); n != 0 {
		t.Errorf("%d assets keep a first_seen other than last_seen: the data migration did not complete", n)
	}
	requireCompletedLedger(t, tmp, admin, set)
}

// migrationsUpTo is the embedded set without the files newer than limit.
func migrationsUpTo(t *testing.T, limit int) fstest.MapFS {
	t.Helper()
	set := migrationSet(t, nil)
	for name := range set {
		if versionOf(t, name) > limit {
			delete(set, name)
		}
	}
	return set
}

func versionOf(t *testing.T, file string) int {
	t.Helper()
	v, err := strconv.Atoi(file[:4])
	if err != nil {
		t.Fatal(err)
	}
	return v
}
