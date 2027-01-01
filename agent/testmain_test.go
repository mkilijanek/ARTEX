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

// legacyTestScope admits every address and the test domains the target-policy tests use; it is the scope setTestTargetPolicy gives a test that installs none of its own.
func legacyTestScope(context.Context, int64) ([]string, []string, error) {
	return []string{"example", "com", "org", "net", "test", "invalid", "localhost", "x", "a", "lab", "internal", "local", "postgres"},
		[]string{"0.0.0.0/0", "::/0"}, nil
}

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// The test binary also stands in for the `artex __toolfs` helper (see sandbox_tools_test.go).
	if os.Getenv("ARTEX_TEST_TOOLFS") == "1" {
		os.Exit(toolfsStandIn())
	}
	// Backlog B-1: with ARTEX_PG_DSN unset, db.DSN() would fall back to the config
	// file, which names the operator's own database. Tests must never use it.
	dbtest.MustIsolateFromConfigFile()
	// Own database per package (#80): with separate databases, packages stop
	// contending on shared tables and the advisory lock below stops
	// serializing go test ./... across packages.
	db.SuffixTestDatabase("agent")
	dsn, _, err := db.DSN()
	// The LLM endpoint guard fails closed without a registered policy (as cmd/artex registers it
	// through the server): register the test database's real endpoints.
	eps, _ := DatabaseEndpoint(dsn)
	SetLLMEgressPolicy(ControlPlane{DBEndpoints: eps, DBCaptured: true}, nil)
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
