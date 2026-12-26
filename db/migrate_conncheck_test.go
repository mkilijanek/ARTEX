package db

import (
	"context"
	"database/sql"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Tests of client_connection_check_interval on the migration connection (migrate_conncheck.go, #393).

// connCheckProbe is a migration that records the interval its own session sees.
var connCheckProbe = migrationFile(`CREATE TABLE conncheck_probe AS SELECT current_setting('client_connection_check_interval') AS v;`)

func TestMigrationConnCheckDecision(t *testing.T) {
	for _, tc := range []struct {
		current int
		set     bool
	}{
		{0, true},     // off: set
		{50, false},   // stricter: keep
		{200, false},  // equal: keep
		{201, true},   // looser: lower
		{10000, true}, // looser: lower
	} {
		if got := decideConnCheck(tc.current, 200); got != tc.set {
			t.Errorf("decideConnCheck(%d, 200) = %v, want %v", tc.current, got, tc.set)
		}
	}
	for o, want := range map[connCheckOutcome]string{connCheckApplied: "applied", connCheckKeptStricter: "kept-stricter",
		connCheckUnsupported: "unsupported", connCheckFailed: "failed", 0: "unknown"} {
		if o.String() != want {
			t.Errorf("outcome %d = %q, want %q", int(o), o.String(), want)
		}
	}
}

func withConnCheck(t *testing.T, guc string, ms int) {
	t.Helper()
	prevGUC, prevMs := migrationConnCheckGUC, migrationConnCheckMs
	migrationConnCheckGUC, migrationConnCheckMs = guc, ms
	t.Cleanup(func() { migrationConnCheckGUC, migrationConnCheckMs = prevGUC, prevMs })
}

func probeValue(t *testing.T, q *sql.DB) string {
	t.Helper()
	var v string
	if err := q.QueryRow(`SELECT v FROM conncheck_probe`).Scan(&v); err != nil {
		t.Fatalf("read conncheck_probe failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	return v
}

// requirePoolValue checks out every idle connection of d's pool at once, the former migration connection among them,
// and checks that each session reports want.
func requirePoolValue(t *testing.T, d *DB, want string) {
	t.Helper()
	ctx := context.Background()
	idle := d.Stats().Idle
	if idle == 0 {
		t.Fatal("the pool has no idle connection after Open")
	}
	conns := make([]*sql.Conn, 0, idle)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < idle; i++ {
		c, err := d.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for i, c := range conns {
		var v string
		if err := c.QueryRowContext(ctx, `SHOW client_connection_check_interval`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v != want {
			t.Errorf("pooled session %d of %d: client_connection_check_interval = %q, want %q", i+1, idle, v, want)
		}
	}
}

// The migration's session gets 200ms; after Open no pooled session keeps it, and nothing is logged.
func TestMigrationConnCheckAppliedOnMigrationConnectionOnly(t *testing.T) {
	logs := dbtest.CaptureLog(t)
	tmp := migrationTemp(t, "ccci_applied")
	d, err := openWithMigrations(tmp.DSN, syntheticSet(t, fstest.MapFS{"0003_conncheck_probe.sql": connCheckProbe}))
	if err != nil {
		t.Fatalf("start failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	defer d.Close()
	if v := probeValue(t, d.DB); v != "200ms" {
		t.Errorf("migration session: client_connection_check_interval = %q, want 200ms", v)
	}
	requirePoolValue(t, d, "0")
	if strings.Contains(logs(), "client_connection_check_interval") {
		t.Errorf("an applied interval is logged:\n%s", logs())
	}
}

// A database-level value is the session default: a stricter one is kept, a looser one is lowered for the migration
// session and restored before the connection goes back to the pool. The database setting itself is not changed.
func TestMigrationConnCheckPreservesStricterSetting(t *testing.T) {
	for _, tc := range []struct {
		name, dbValue, wantProbe, wantLog string
	}{
		{"stricter", "50ms", "50ms", "keeping the session's 50ms"},
		{"equal", "200ms", "200ms", "keeping the session's 200ms"},
		{"looser", "10s", "200ms", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := dbtest.CaptureLog(t)
			tmp := migrationTemp(t, "ccci_"+tc.name)
			tmp.Load(t, "database setting", `ALTER DATABASE "`+tmp.Name+`" SET client_connection_check_interval = '`+tc.dbValue+`'`)
			d, err := openWithMigrations(tmp.DSN, syntheticSet(t, fstest.MapFS{"0003_conncheck_probe.sql": connCheckProbe}))
			if err != nil {
				t.Fatalf("start failed (%s)", dbtest.AtomicErrorSummary(err))
			}
			defer d.Close()
			if v := probeValue(t, d.DB); v != tc.wantProbe {
				t.Errorf("migration session: client_connection_check_interval = %q, want %q", v, tc.wantProbe)
			}
			requirePoolValue(t, d, tc.dbValue)
			if tc.wantLog != "" && !strings.Contains(logs(), tc.wantLog) {
				t.Errorf("log lacks %q:\n%s", tc.wantLog, logs())
			}
			if tc.wantLog == "" && strings.Contains(logs(), "client_connection_check_interval") {
				t.Errorf("a lowered interval is logged:\n%s", logs())
			}
		})
	}
}

// A server without the parameter (PostgreSQL before 14), simulated by a name pg_settings lacks, and a server that
// rejects the value (a platform without POLLRDHUP accepts only 0; simulated by an out-of-range value, the same SQLSTATE
// 22023): the start logs it, applies every migration and leaves the session default in place.
func TestMigrationConnCheckUnsupportedOrRejectedIsLoggedAndStartGoesOn(t *testing.T) {
	for _, tc := range []struct {
		name, guc string
		ms        int
		wantLog   string
	}{
		{"unsupported", "artex_no_such_parameter", 200, "artex_no_such_parameter: not supported by this server"},
		{"rejected", "client_connection_check_interval", -5, "client_connection_check_interval: not set (SQLSTATE 22023"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := dbtest.CaptureLog(t)
			withConnCheck(t, tc.guc, tc.ms)
			tmp := migrationTemp(t, "ccci_"+tc.name)
			d, err := openWithMigrations(tmp.DSN, syntheticSet(t, fstest.MapFS{"0003_conncheck_probe.sql": connCheckProbe}))
			if err != nil {
				t.Fatalf("start failed (%s), want it to go on", dbtest.AtomicErrorSummary(err))
			}
			defer d.Close()
			if !strings.Contains(logs(), tc.wantLog) {
				t.Errorf("log lacks %q:\n%s", tc.wantLog, logs())
			}
			if got := ledgerVersions(readLedger(t, d.DB)); !sameInts(got, []int{1, 2, 3, 5000}) {
				t.Errorf("schema_migrations = %v, want [1 2 3 5000]", got)
			}
			if v := probeValue(t, d.DB); v != "0" {
				t.Errorf("migration session: client_connection_check_interval = %q, want the default 0", v)
			}
			requirePoolValue(t, d, "0")
		})
	}
}

// A failing migration still rolls back as a whole with the interval set: no table, no ledger row.
func TestMigrationConnCheckFailedMigrationStaysAtomic(t *testing.T) {
	dbtest.CaptureLog(t)
	tmp := migrationTemp(t, "ccci_atomic")
	_, err := openWithMigrations(tmp.DSN, syntheticSet(t, fstest.MapFS{"0003_half.sql": migrationFile(
		"CREATE TABLE conncheck_half AS SELECT current_setting('client_connection_check_interval') AS v;\nSELECT 1/0;")}))
	if err == nil {
		t.Fatal("a start with a failing migration succeeded")
	}
	q := tmp.Conn(t)
	if migrationTableExists(t, q, "conncheck_half") {
		t.Error("the failed migration's table exists")
	}
	if got := ledgerVersions(readLedger(t, q)); !sameInts(got, []int{1, 2, 5000}) {
		t.Errorf("schema_migrations = %v, want [1 2 5000]", got)
	}
}

// cutProxy forwards TCP connections to a PostgreSQL server. cut closes the listener and every connection at
// once, as the kernel does for a killed process: the server side gets a FIN.
type cutProxy struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func newCutProxy(t *testing.T, target string) *cutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, s)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(s, c); s.Close() }()
			go func() { _, _ = io.Copy(c, s); c.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close(); p.cut() })
	return p
}

func (p *cutProxy) cut() {
	// A dead process sends nothing more, not even a cancel request on a new connection (pgx sends one when a read
	// fails), so stop accepting first.
	p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// When the client vanishes in the middle of a long migration statement, the server aborts the statement and frees the
// schema lock within about the interval instead of at the statement's end, and the migration leaves nothing behind.
// Without the interval the orphaned backend holds the lock for the whole pg_sleep (measured in #393's PR body).
func TestMigrationConnCheckVanishedClientFreesSchemaLockPromptly(t *testing.T) {
	dbtest.CaptureLog(t)
	tmp := migrationTemp(t, "ccci_vanish")
	u, err := url.Parse(tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	proxy := newCutProxy(t, u.Host)
	u.Host = proxy.ln.Addr().String()
	const slow = "CREATE TABLE conncheck_slow(x int);\nSELECT pg_sleep(120);"
	fsys := syntheticSet(t, fstest.MapFS{"0003_slow.sql": migrationFile(slow)})
	done := make(chan error, 1)
	go func() {
		d, err := openWithMigrations(u.String(), fsys)
		if err == nil {
			d.Close()
		}
		done <- err
	}()
	q := tmp.Conn(t)
	ctx := context.Background()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		var n int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND state = 'active' AND query LIKE '%pg_sleep(120)%' AND pid <> pg_backend_pid()`, tmp.Name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the start ended before the slow migration ran: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow migration never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	start := time.Now()
	proxy.cut()
	// Free means no session holds the schema advisory lock any more.
	for {
		var held int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND objsubid = 1
AND database = (SELECT oid FROM pg_database WHERE datname = $2) AND ((classid::bigint << 32) | objid::bigint) = $1`, schemaMigrationLockKey, tmp.Name).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held == 0 {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("the schema lock is still held %s after the client vanished", time.Since(start).Round(time.Millisecond))
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("schema lock free %s after the client vanished", time.Since(start).Round(time.Millisecond))
	if err := <-done; err == nil {
		t.Fatal("the start whose connection was cut succeeded")
	}
	if migrationTableExists(t, q, "conncheck_slow") {
		t.Error("the interrupted migration's table exists")
	}
	if got := ledgerVersions(readLedger(t, q)); !sameInts(got, []int{1, 2, 5000}) {
		t.Errorf("schema_migrations = %v, want [1 2 5000]", got)
	}
	// The next start applies the migration once.
	startMigrated(t, tmp, syntheticSet(t, fstest.MapFS{"0003_slow.sql": migrationFile("CREATE TABLE conncheck_slow(x int);")}))
	if got := ledgerVersions(readLedger(t, q)); !sameInts(got, []int{1, 2, 3, 5000}) {
		t.Errorf("schema_migrations after the restart = %v, want [1 2 3 5000]", got)
	}
}

// A reset that fails discards the connection instead of returning it to the pool: its backend is gone and the next
// checkout is a new session with the default. A session stuck in an aborted transaction makes the reset fail (25P02).
func TestMigrationConnCheckFailedResetDiscardsConnection(t *testing.T) {
	logs := dbtest.CaptureLog(t)
	tmp := migrationTemp(t, "ccci_reset")
	pool, err := sql.Open("pgx", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	ctx := context.Background()
	conn, err := pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	release := withMigrationConnCheck(ctx, conn)
	for _, q := range []string{`BEGIN`, `SELECT 1/0`} {
		_, _ = conn.ExecContext(ctx, q)
	}
	release()
	if !strings.Contains(logs(), "reset failed (SQLSTATE 25P02") {
		t.Errorf("log lacks the failed reset:\n%s", logs())
	}
	var nextPid int
	var v string
	if err := pool.QueryRowContext(ctx, `SELECT pg_backend_pid(), current_setting('client_connection_check_interval')`).Scan(&nextPid, &v); err != nil {
		t.Fatal(err)
	}
	if nextPid == pid {
		t.Errorf("the connection whose reset failed went back to the pool (backend %d reused)", pid)
	}
	if v != "0" {
		t.Errorf("next pooled session: client_connection_check_interval = %q, want 0", v)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := pool.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("backend %d of the discarded connection is still alive", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
