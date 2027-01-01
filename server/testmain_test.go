package server

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
	"github.com/mkilijanek/artex/sandbox"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// Skill snapshots go to a temporary tree, not /var/lib/artex/skills.
	snap, err := os.MkdirTemp("", "artex-skill-snap-")
	if err != nil {
		panic(err)
	}
	sandbox.SkillSnapshotRoot = snap
	// The tests share one database: an import pass started by one test's server would import the legacy-looking runs
	// of another test's schedule. The import tests call it for their own schedules (asm_legacy_import_test.go).
	asmLegacyImportAtStart.Store(false)
	// The same holds for the Scheduler and the Notifier, which act on every schedule and channel in the database: a
	// test server whose context stays live would fire other tests' ASM schedules and claim their deliveries (#719).
	// The production default is kept for TestTimerLoopsStartByDefault.
	timerLoopsDefault = timerLoopsAtStart.Load()
	timerLoopsAtStart.Store(false)
	// The shared database holds evidence from other tests; give every test data directory the same key so public IDs
	// stay served (the missing-key path has its own tests in keyring_test.go).
	evidenceKeyTestSeed = []byte("artex-test-evidence-id-key-32byt")
	// Backlog B-1: with ARTEX_PG_DSN unset, db.DSN() would fall back to the config
	// file, which names the operator's own database. Tests must never use it.
	dbtest.MustIsolateFromConfigFile()
	// Own database per package (#80): with separate databases, packages stop
	// contending on shared tables and the advisory lock below stops
	// serializing go test ./... across packages.
	db.SuffixTestDatabase("server")
	dsn, _, err := db.DSN()
	// The LLM endpoint guard fails closed without a registered policy; tests that build a Server
	// without WithDatabaseEndpoints keep this registration of the test database's real endpoints.
	eps, _ := agent.DatabaseEndpoint(dsn)
	agent.SetLLMEgressPolicy(agent.ControlPlane{DBEndpoints: eps, DBCaptured: true}, nil)
	if err != nil {
		os.Exit(m.Run())
	}
	// Open the manager first: it creates the per-package database when it does not exist yet (a fresh cluster, as
	// in every CI run) and migrates it. Issue #416: the ping below used to run first, failed on a fresh cluster,
	// and skipped both the lock and the administrator seed, so the legacy token of signJWT was refused (401) until
	// some test's cleanup happened to seed the row.
	dir, err := os.MkdirTemp("", "artex-server-test-")
	if err != nil {
		panic(err)
	}
	mgr, err := NewManager(dir, "", dsn)
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		mgr.Close()
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		mgr.Close()
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	// The legacy token that signJWT issues is accepted for the administrator row only: seed it. The database is
	// reachable here, so a failed seed is a failure of the suite, not a silent skip.
	err = seedTestAdmin(mgr.pg)
	mgr.Close()
	_ = os.RemoveAll(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "server tests: seeding the test administrator:", err)
		os.Exit(1)
	}
	code := m.Run()
	// A test that turned the loops on must have stopped its server: a loop still running here ran on through the tests
	// after it.
	if sc, nt := liveTimerLoops(); code == 0 && sc+nt > 0 {
		fmt.Fprintf(os.Stderr, "server tests: %d scheduler and %d notifier loops still running after the tests (#719)\n", sc, nt)
		code = 1
	}
	os.Exit(code)
}

// testDSN resolves the connection string the way the binary's main does and hands it to
// NewManager; NewManager no longer reads the environment itself. Empty when none is configured,
// which NewManager reports as an error and the tests skip on.
func testDSN() string {
	dsn, _, _ := db.DSN()
	return dsn
}
