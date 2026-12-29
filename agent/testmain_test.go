//go:build unix

package agent

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
// legacyTestScope admits every address and the test domains the target-policy tests use.
func legacyTestScope(context.Context, int64) ([]string, []string, error) {
	return []string{"example", "com", "org", "net", "test", "invalid", "localhost", "x", "a", "lab", "internal", "local", "postgres"},
		[]string{"0.0.0.0/0", "::/0"}, nil
}

func TestMain(m *testing.M) {
	// The test binary also stands in for the `artex __toolfs` helper (see sandbox_tools_test.go).
	if os.Getenv("ARTEX_TEST_TOOLFS") == "1" {
		os.Exit(toolfsStandIn())
	}
	// Backlog B-1: with ARTEX_PG_DSN unset, db.DSN() would fall back to the config
	// file, which names the operator's own database. Tests must never use it.
	dbtest.MustIsolateFromConfigFile()
	// The target-policy tests run their fetches as task-bound runs (RunInfo.TaskID) with the sandbox off, which since
	// #794 also obey the task's authorised scope. They test the target rules, so by default every task has a scope
	// wide enough for their lab targets; the scope itself is tested in task_scope_test.go, which installs its own.
	SetTaskScopeLoader(legacyTestScope)
	// Own database per package (#80): with separate databases, packages stop
	// contending on shared tables and the advisory lock below stops
	// serializing go test ./... across packages.
	db.SuffixTestDatabase("agent")
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
