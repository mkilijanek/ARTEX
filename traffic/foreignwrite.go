package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Writes by another build (#670 review F1, owner decision option A).
//
// A release without #656 (v0.8.9m and earlier) records request heads with the
// client's Proxy-Authorization into exchange_bodies and ex_fts and knows
// nothing of user_version or maintenance_state. After a downgrade such a build
// may record rows and delete them again; the rows are gone, but their bytes
// stay in free pages of index.sqlite. No row is left for the high-water catch-up
// (catchUpFrom) to find, and the SQLite header cannot tell such a write apart
// reliably, so the store itself records it: triggers in the schema, which every
// build that opens the file executes, set a flag in maintenance_state in the
// same transaction as the write.
//
// The trigger set:
//   - AFTER INSERT ON exchange_bodies: every path by which v0.8.9m stores a
//     head (record, RecordExternal, ImportArchive; INSERT OR REPLACE is an
//     insert) inserts here, in the same transaction as its ex_fts entry.
//     ex_fts is a virtual table and cannot carry a trigger; it is never written
//     without a body row.
//   - AFTER UPDATE OF req_head, resp_head ON exchange_bodies: v0.8.9m never
//     updates a head, but a build that did could dirty a row below the mark,
//     so this one asks for a full rescan.
//   - DELETE needs none: a delete adds no bytes, and the rows an older build
//     deletes were either written by it (already flagged) or by this build
//     (already clean).
//
// This build's own writes must not set the flag, or every start would
// compact. While this build holds the store, the owner marker is present and
// the triggers do nothing; a clean Close removes it. A crash leaves it, and the
// next start cannot know whether an older build wrote meanwhile (its writes
// would not have fired the trigger), so it counts as a foreign write: the cost
// of a crash is one conservative physical cleanup, never a missed one.
//
// reconcileForeignWrites runs in Open before anything is served or recorded.
// A set flag, a present marker (unclean shutdown), or a missing or altered
// trigger on an existing store invalidates the physical cleanup in one
// transaction with clearing the flag and taking the marker: user_version goes
// from indexPurged to mergePending (or from remediationNone to rewriting, so
// the first pass cannot conclude "not needed"), the reason is persisted
// (physical_invalidated) until a cleanup succeeds, and the triggers are
// recreated. The pending cleanup then runs like any other: automatically up to
// AutoCompactMaxBytes, otherwise in an administrator's maintenance window.
const (
	triggerForeignInsert = "artex_656_foreign_insert"
	triggerForeignUpdate = "artex_656_foreign_update"
	// stateForeignWrite is set by the triggers: "insert" or "update".
	stateForeignWrite = "foreign_write"
	// stateOwner is present while this build holds the store.
	stateOwner = "owner_session"
	// statePhysicalInvalidated holds why the physical cleanup was invalidated;
	// it is removed when a cleanup succeeds.
	statePhysicalInvalidated = "physical_invalidated"

	InvalidatedForeignWrite     = "foreign_write"
	InvalidatedUncleanShutdown  = "unclean_shutdown"
	InvalidatedTriggerMissing   = "trigger_missing"
	InvalidatedAdministratorReq = "administrator_request"
)

var foreignWriteTriggers = []struct{ name, sql string }{
	{triggerForeignInsert, `CREATE TRIGGER ` + triggerForeignInsert + ` AFTER INSERT ON exchange_bodies
WHEN NOT EXISTS (SELECT 1 FROM maintenance_state WHERE key IN ('` + stateOwner + `','` + stateForeignWrite + `'))
BEGIN INSERT INTO maintenance_state(key,value) VALUES('` + stateForeignWrite + `','insert'); END`},
	{triggerForeignUpdate, `CREATE TRIGGER ` + triggerForeignUpdate + ` AFTER UPDATE OF req_head, resp_head ON exchange_bodies
WHEN NOT EXISTS (SELECT 1 FROM maintenance_state WHERE key='` + stateOwner + `')
BEGIN INSERT OR REPLACE INTO maintenance_state(key,value) VALUES('` + stateForeignWrite + `','update'); END`},
}

// ErrCleanupNotReady is returned by StartPhysicalCleanup and
// ForcePhysicalCleanup while a remediation pass or catch-up is running or the
// logical sanitization has not completed.
var ErrCleanupNotReady = errors.New("logical sanitization has not completed; the physical cleanup follows it")

// reconcileForeignWrites; see the comment above. fresh is true for a store
// this Open created.
func (t *Traffic) reconcileForeignWrites(ctx context.Context, fresh bool) error {
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	flag, flagged, err := getState(ctx, tx, stateForeignWrite)
	if err != nil {
		return err
	}
	_, owned, err := getState(ctx, tx, stateOwner)
	if err != nil {
		return err
	}
	intact := true
	for _, tr := range foreignWriteTriggers {
		var got string
		err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?`, tr.name).Scan(&got)
		if errors.Is(err, sql.ErrNoRows) || err == nil && normalizeSQL(got) != normalizeSQL(tr.sql) {
			intact = false
			continue
		}
		if err != nil {
			return err
		}
	}
	reason := ""
	switch {
	case fresh:
	case !intact:
		reason = InvalidatedTriggerMissing
	case flagged:
		reason = InvalidatedForeignWrite
	case owned:
		reason = InvalidatedUncleanShutdown
	}
	if reason != "" {
		if err := invalidatePhysical(ctx, tx, reason); err != nil {
			return err
		}
		// Rows an older build updated, or wrote while the trigger was gone,
		// may sit below the high-water mark: without the mark the next pass
		// scans every row.
		if flag == "update" || !intact {
			if err := deleteState(ctx, tx, stateHighWater); err != nil {
				return err
			}
		}
	}
	if !intact {
		for _, tr := range foreignWriteTriggers {
			if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+tr.name); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, tr.sql); err != nil {
				return fmt.Errorf("create trigger %s: %w", tr.name, err)
			}
		}
	}
	if err := deleteState(ctx, tx, stateForeignWrite); err != nil {
		return err
	}
	if err := setState(ctx, tx, stateOwner, "1"); err != nil {
		return err
	}
	return tx.Commit()
}

// invalidatePhysical moves a store whose physical cleanup is done (or whose
// first pass could still conclude "not needed") back to pending, inside tx,
// and records why.
func invalidatePhysical(ctx context.Context, tx *sql.Tx, reason string) error {
	var version int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	next := version
	switch version {
	case indexPurged:
		next = mergePending
	case remediationNone:
		next = rewriting
	}
	if next != version {
		// PRAGMA takes no bound parameters; next is one of the constants.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version=%d`, next)); err != nil {
			return err
		}
	}
	return setState(ctx, tx, statePhysicalInvalidated, reason)
}

// releaseOwner removes the owner marker at a clean Close, so a write by any
// other build from now on sets the flag.
func (t *Traffic) releaseOwner() error {
	return deleteState(context.Background(), t.db, stateOwner)
}

func normalizeSQL(s string) string { return strings.Join(strings.Fields(s), " ") }

// ForcePhysicalCleanup is the administrator's explicit request to redo the
// physical cleanup although the store reports it done: it invalidates the
// physical state (reason administrator_request) and starts the cleanup like
// StartPhysicalCleanup, with the same disk-space check and recording pause.
// The state stays pending if the cleanup cannot start (busy, low disk).
func (t *Traffic) ForcePhysicalCleanup() error {
	if t.compacting.Load() {
		return ErrCleanupBusy
	}
	ctx := context.Background()
	t.wmu.Lock()
	err := func() error {
		var version int
		if err := t.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
			return err
		}
		if version != indexPurged && version != mergePending || !t.logicalComplete() {
			return ErrCleanupNotReady
		}
		tx, err := t.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // no-op once committed
		if err := invalidatePhysical(ctx, tx, InvalidatedAdministratorReq); err != nil {
			return err
		}
		return tx.Commit()
	}()
	t.wmu.Unlock()
	if err != nil {
		return err
	}
	return t.StartPhysicalCleanup()
}
