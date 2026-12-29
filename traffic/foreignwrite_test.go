package traffic

import (
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rawIndex(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func rawState(t *testing.T, dir, key string) (string, bool) {
	t.Helper()
	db := rawIndex(t, dir)
	defer db.Close()
	var v string
	err := db.QueryRow(`SELECT value FROM maintenance_state WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return v, true
}

// deleteLikeV089m deletes every exchange of host exactly as v0.8.9m's
// deleteWhere does (git show v0.8.9m:traffic/traffic.go): index entries, bodies,
// blob references, then the rows. No VACUUM, no secure_delete.
func deleteLikeV089m(t *testing.T, dir, host string) {
	t.Helper()
	db := rawIndex(t, dir)
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for _, q := range []string{
		`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE host=?)`,
		`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE host=?)`,
		`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE host=?)`,
		`DELETE FROM exchanges WHERE host=?`,
	} {
		if _, err := tx.Exec(q, host); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// fileHoldsSentinel reports whether index.sqlite or its WAL holds the bytes of
// the downgrade sentinel.
func fileHoldsSentinel(t *testing.T, dir string) bool {
	t.Helper()
	for _, name := range []string{"index.sqlite", "index.sqlite-wal"} {
		f, err := os.Open(filepath.Join(dir, "_index", name))
		if err != nil {
			continue
		}
		found, err := readerHoldsFold(f, []byte(strings.ToLower(downgradeSentinel)))
		f.Close()
		if err != nil || found {
			return true
		}
	}
	return false
}

// writeDeleteLikeV089m is the case-D downgrade: v0.8.9m records exchanges with a
// proxy credential and then deletes exactly those. It checks the trigger set
// the flag and that the bytes are in the file afterwards.
func writeDeleteLikeV089m(t *testing.T, dir, prefix string, wantFlag bool) {
	t.Helper()
	appendLikeV089m(t, dir, prefix, 2)
	if v, ok := rawState(t, dir, stateForeignWrite); ok != wantFlag || ok && v != "insert" {
		t.Fatalf("foreign-write flag after the old build's insert: %q %v, want set=%v", v, ok, wantFlag)
	}
	deleteLikeV089m(t, dir, "downgrade.example.com")
	db := rawIndex(t, dir)
	var n int
	db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ?`, "%"+downgradeSentinel+"%").Scan(&n)
	db.Close()
	if n != 0 {
		t.Fatalf("precondition: %d rows still hold the sentinel after the delete", n)
	}
	if !fileHoldsSentinel(t, dir) {
		t.Fatal("precondition: the deleted rows' bytes are not in the file, so this test would prove nothing")
	}
}

func waitCleanup(t *testing.T, tr *Traffic) MaintenanceStatus {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := tr.Maintenance()
		if st.PhysicalCleanup == StateDone || st.PhysicalCleanup == StateNotNeeded || time.Now().After(deadline) {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestForeignWriteDeleteInvalidatesPhysicalCleanup is the exact case D of the
// F1 residual: write -> delete by v0.8.9m -> re-upgrade. The physical cleanup
// is pending (never done) until a VACUUM removed the bytes from index.sqlite and
// its WAL. The store counts as large, so the cleanup waits for the
// administrator's maintenance-window action.
func TestForeignWriteDeleteInvalidatesPhysicalCleanup(t *testing.T) {
	defer func(v int64) { AutoCompactMaxBytes = v }(AutoCompactMaxBytes)
	dir := openRemediatedStore(t, 3)
	if _, ok := rawState(t, dir, stateOwner); ok {
		t.Fatal("a clean close left the owner marker")
	}
	writeDeleteLikeV089m(t, dir, "d", true)
	AutoCompactMaxBytes = 1
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	st := tr.Maintenance()
	if st.PhysicalCleanup != StatePending || st.PhysicalInvalidated != InvalidatedForeignWrite || st.PhysicalPendingReason != ReasonWindow {
		t.Fatalf("after re-upgrade: %+v, want physical pending (maintenance window), invalidated foreign_write", st)
	}
	if _, ok := rawState(t, dir, stateForeignWrite); ok {
		t.Fatal("flag not cleared after reconciliation")
	}
	if err := tr.StartPhysicalCleanup(); err != nil {
		t.Fatal(err)
	}
	st = waitCleanup(t, tr)
	if st.PhysicalCleanup != StateDone || st.PhysicalInvalidated != "" {
		t.Fatalf("after the cleanup: %+v", st)
	}
	if fileHoldsSentinel(t, dir) {
		t.Fatal("the deleted rows' bytes survived the cleanup")
	}
}

// TestForeignWriteRepeatedDowngrade: two downgrade cycles, each write-delete,
// each caught; small stores are compacted automatically.
func TestForeignWriteRepeatedDowngrade(t *testing.T) {
	dir := openRemediatedStore(t, 2)
	for i, prefix := range []string{"r1", "r2"} {
		writeDeleteLikeV089m(t, dir, prefix, true)
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		<-tr.remediated
		st := waitCleanup(t, tr)
		if st.PhysicalCleanup != StateDone || fileHoldsSentinel(t, dir) {
			t.Fatalf("cycle %d: %+v, bytes present %v", i, st, fileHoldsSentinel(t, dir))
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestForeignWriteTriggerMissing: a store whose trigger is gone cannot show a
// foreign write, so it is treated as one; the trigger is recreated and the whole
// store is scanned again.
func TestForeignWriteTriggerMissing(t *testing.T) {
	defer func(v int64) { AutoCompactMaxBytes = v }(AutoCompactMaxBytes)
	dir := openRemediatedStore(t, 2)
	db := rawIndex(t, dir)
	if _, err := db.Exec(`DROP TRIGGER ` + triggerForeignInsert); err != nil {
		t.Fatal(err)
	}
	db.Close()
	AutoCompactMaxBytes = 1
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	if st := tr.Maintenance(); st.PhysicalCleanup != StatePending || st.PhysicalInvalidated != InvalidatedTriggerMissing {
		t.Fatalf("missing trigger: %+v", st)
	}
	var n int
	tr.DB().QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name=?`, triggerForeignInsert).Scan(&n)
	if n != 1 {
		t.Fatal("trigger not recreated")
	}
	// The rescan ran over the whole store and set a fresh mark.
	if from, err := catchUpFrom(t.Context(), tr.DB()); err != nil || from != -1 {
		t.Fatalf("catchUpFrom after the full rescan = %d, %v", from, err)
	}
}

// TestUncleanShutdownIsConservative: a crash leaves the owner marker, which
// also keeps the trigger quiet for an older build that writes afterwards. The
// next start must count that as a foreign write.
func TestUncleanShutdownIsConservative(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	if _, ok := rawState(t, dir, stateOwner); !ok {
		t.Fatal("the owner marker is not set while this build holds the store")
	}
	// This build's own write does not set the flag.
	seedPreFix(t, tr, "own-1", "clean.example.com", "GET /o HTTP/1.1\nHost: clean.example.com\n", nil, nil, "", "")
	if _, ok := rawState(t, dir, stateForeignWrite); ok {
		t.Fatal("this build's own insert set the foreign-write flag")
	}
	// Crash: the database handle goes away without Close.
	tr.db.Close()
	// An older build writes and deletes; the marker silences the trigger.
	writeDeleteLikeV089m(t, dir, "c", false)
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr2.Close() })
	<-tr2.remediated
	st := waitCleanup(t, tr2)
	if st.PhysicalCleanup != StateDone || fileHoldsSentinel(t, dir) {
		t.Fatalf("after an unclean shutdown: %+v, bytes present %v", st, fileHoldsSentinel(t, dir))
	}
	if v, ok, _ := getState(t.Context(), tr2.DB(), stateLastCleanup); !ok || !strings.Contains(v, "automatic") {
		t.Fatalf("no cleanup ran after the unclean shutdown: %q", v)
	}
}

// TestForcePhysicalCleanup: the administrator's forced cleanup reruns the
// VACUUM on a store that reports it done or not needed.
func TestForcePhysicalCleanup(t *testing.T) {
	dir := openRemediatedStore(t, 2)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	if st := tr.Maintenance(); st.PhysicalCleanup != StateNotNeeded {
		t.Fatalf("precondition: %+v", st)
	}
	if err := tr.StartPhysicalCleanup(); !errors.Is(err, ErrCleanupNotPending) {
		t.Fatalf("StartPhysicalCleanup on a done store = %v", err)
	}
	if err := tr.ForcePhysicalCleanup(); err != nil {
		t.Fatal(err)
	}
	st := waitCleanup(t, tr)
	if st.PhysicalCleanup != StateDone || st.PhysicalInvalidated != "" || st.LastPhysicalCleanup == nil || st.LastPhysicalCleanup.Trigger != "admin" {
		t.Fatalf("after the forced cleanup: %+v", st)
	}
}

// TestFirstUpgradeWithoutTriggerIsNotNotNeeded: a store last written by a build
// without the triggers (the first upgrade from v0.8.9m) cannot prove that no
// credential was deleted before, so its physical cleanup is required even with
// no affected live row.
func TestFirstUpgradeWithoutTriggerIsNotNotNeeded(t *testing.T) {
	dir := t.TempDir()
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1700000000-0001',1700000000,'old.example.com','GET','/x','http://x/x',200,'text/plain',0,2,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES('1700000000-0001','GET /x HTTP/1.1','','HTTP 200','ok')`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	st := waitCleanup(t, tr)
	if st.PhysicalCleanup != StateDone || st.LastPhysicalCleanup == nil {
		t.Fatalf("first upgrade without the trigger: %+v, want a completed physical cleanup", st)
	}
}

// TestCleanupRefusedDuringCatchUp (#670 delta review F2): while a catch-up
// that has not yet scanned the rows of another build is running, neither the
// forced nor the ordinary administrator cleanup may start a VACUUM (which would
// report physical cleanup done with unscanned rows left); the state stays
// pending, and the pass finishes the job afterwards.
func TestCleanupRefusedDuringCatchUp(t *testing.T) {
	dir := openRemediatedStore(t, 2)
	appendLikeV089m(t, dir, "held", remediateSyncRows+20)
	release := make(chan struct{})
	started := make(chan struct{})
	remediationStartHook = func() {
		close(started)
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}
	t.Cleanup(func() { remediationStartHook = nil })
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-started
	if err := tr.ForcePhysicalCleanup(); !errors.Is(err, ErrCleanupNotReady) {
		t.Errorf("forced cleanup during the catch-up = %v, want ErrCleanupNotReady", err)
	}
	if err := tr.StartPhysicalCleanup(); !errors.Is(err, ErrCleanupNotReady) {
		t.Errorf("cleanup during the catch-up = %v, want ErrCleanupNotReady", err)
	}
	// A refused request changes nothing, not even the recorded reason.
	if st := tr.Maintenance(); st.PhysicalCleanup == StateDone || st.LogicalSanitization == StateDone || tr.compacting.Load() || st.PhysicalInvalidated != InvalidatedForeignWrite {
		t.Errorf("state during the refused cleanup: %+v", st)
	}
	close(release)
	<-tr.remediated
	assertDowngradeRowsClean(t, tr, dir, "held")
}

// TestCloseStopsProxyBeforeRelease (#670 delta review F3): Close stops the
// recording proxy before it releases the owner marker, so no exchange is
// recorded afterwards (which would set the foreign-write flag and cost one
// spurious cleanup at the next start).
func TestCloseStopsProxyBeforeRelease(t *testing.T) {
	tr, addr := startRecordingProxy(t)
	<-tr.remediated
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("the recording proxy still accepts connections after Close")
	}
	if _, ok := rawState(t, tr.dir, stateForeignWrite); ok {
		t.Fatal("foreign-write flag set by this build's own shutdown")
	}
}
