package guard

import (
	"os"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// TestMain keeps the guard tests that reach PostgreSQL (xsub_exec_policy_test.go) off the operator's database
// (backlog B-1) and on their own per-package database (#80), as the other database-backed packages do.
func TestMain(m *testing.M) {
	dbtest.MustIsolateFromConfigFile()
	db.SuffixTestDatabase("guard")
	os.Exit(m.Run())
}
