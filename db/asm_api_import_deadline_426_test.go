package db

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
)

// apiExpiringCtx is a context whose deadline passes exactly when expire is called (no timer, so a slow runner cannot
// let it pass before the transaction reaches the stage under test).
type apiExpiringCtx struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newAPIExpiringCtx() *apiExpiringCtx {
	return &apiExpiringCtx{Context: context.Background(), done: make(chan struct{})}
}

func (c *apiExpiringCtx) expire()               { c.once.Do(func() { close(c.done) }) }
func (c *apiExpiringCtx) Done() <-chan struct{} { return c.done }
func (c *apiExpiringCtx) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// Issue #426 variant (a): a longer import deadline does not change the transaction. An ingest whose deadline passes in
// the middle of the transaction (after each stage of the fault injector, the last one before the retention prune and COMMIT) fails and
// leaves every asm_api_* table of the schedule exactly as before: nothing of a first import, and the previous revision
// untouched for a re-import.

// apiAllTableTotals counts the rows of the schedule in every asm_api_* table that has a schedule_id column, so a table
// added later is covered without editing a list.
func apiAllTableTotals(t *testing.T, d *DB, sid int64) map[string]int {
	t.Helper()
	rows, err := d.Query(`SELECT c.table_name FROM information_schema.columns c
JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = 'BASE TABLE'
WHERE c.table_schema = current_schema() AND c.table_name LIKE 'asm\_api\_%' AND c.column_name = 'schedule_id' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tables) < len(apiInventoryTables) {
		t.Fatalf("found %d asm_api_* tables with schedule_id, want at least %d", len(tables), len(apiInventoryTables))
	}
	out := map[string]int{}
	for _, tbl := range tables {
		out[tbl] = apiCount(t, d, tbl, sid)
	}
	return out
}

func TestAPIInventoryIngestDeadlineOverrunLeavesNothing(t *testing.T) {
	d := apiTestDB(t, "apiinvdeadline")
	sid := apiTestSchedule(t, d, "deadline")
	first := apiTestImportRevision(t, sid)
	second := apiTestImportRevision(t, sid)
	second.RevisionID = "imp-r2"
	extra := second.Parameters[0]
	extra.Identity.Location, extra.Identity.Name = "query", "extra"
	second.Parameters = append(second.Parameters, extra)

	overrun := func(label string, in APIRevisionInput) {
		t.Helper()
		before := apiAllTableTotals(t, d, sid)
		for _, stage := range []string{"after_inventory", "after_claims", "after_operation_claims", "before_commit"} {
			ctx := newAPIExpiringCtx()
			reached := false
			opt := apiIngestOptions{fault: func(s string) error {
				if s == stage {
					reached = true
					ctx.expire() // the deadline passes inside the transaction
				}
				return nil
			}}
			_, err := d.ingestAPIRevision(ctx, in, opt)
			ctx.expire()
			if !reached {
				t.Fatalf("%s %s: the stage was not reached", label, stage)
			}
			if err == nil || !(errors.Is(err, context.DeadlineExceeded) || errors.Is(err, sql.ErrTxDone)) {
				t.Fatalf("%s %s: %v, want the deadline", label, stage, err)
			}
			after := apiAllTableTotals(t, d, sid)
			for tbl, n := range after {
				if before[tbl] != n {
					t.Errorf("%s %s: %s has %d rows after the overrun, %d before", label, stage, tbl, n, before[tbl])
				}
			}
			var revs int
			if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1 AND revision_id = $2`, sid, in.RevisionID).Scan(&revs); err != nil || revs != 0 {
				t.Fatalf("%s %s: revision %s stored %d times (%v) after the overrun", label, stage, in.RevisionID, revs, err)
			}
		}
	}
	overrun("first import", first)
	if _, err := d.IngestAPIRevision(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	overrun("re-import", second)
	if res, err := d.IngestAPIRevision(context.Background(), second); err != nil || res.Replay || res.Seq != 2 {
		t.Fatalf("re-import after the overruns: %+v, %v", res, err)
	}
}
