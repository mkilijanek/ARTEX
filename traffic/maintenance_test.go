package traffic

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Synthetic sentinels only (#656).

// TestPhysicalCleanupWaitsForMaintenanceWindow covers the owner's SQLite
// requirements: a store above AutoCompactMaxBytes is sanitized logically and in
// the index at once, but its physical cleanup stays pending (and is reported
// so) across restarts until an administrator starts it; low disk space keeps it
// pending; observations arriving while it holds the store are dropped and
// counted, never silently lost; and it is reported done only once the VACUUM
// has succeeded and the raw bytes are gone.
func TestPhysicalCleanupWaitsForMaintenanceWindow(t *testing.T) {
	dir := t.TempDir()
	terms := seedRawStore(t, dir, "window.example.com", 40, false)
	defer func(v int64) { AutoCompactMaxBytes = v }(AutoCompactMaxBytes)
	AutoCompactMaxBytes = 1 // every store counts as large

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	st := tr.Maintenance()
	if st.LogicalSanitization != StateDone || st.IndexSanitization != StateDone || st.PhysicalCleanup != StatePending || st.PhysicalPendingReason != ReasonWindow {
		t.Fatalf("large store after the pass: %+v", st)
	}
	if userVersion(t, tr) != mergePending || !tr.ftsReady.Load() {
		t.Fatalf("user_version %d, search ready %v", userVersion(t, tr), tr.ftsReady.Load())
	}
	if n := bodySearch(t, tr, synthProxyCred); n != 0 {
		t.Fatalf("credential searchable while physical cleanup is pending (%d rows)", n)
	}

	// A restart keeps it pending; nothing runs on its own.
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	defer tr.Close()
	if st := tr.Maintenance(); st.PhysicalCleanup != StatePending || st.PhysicalPendingReason != ReasonWindow {
		t.Fatalf("after restart: %+v", st)
	}

	// Low disk: refused, reported, still pending.
	freeBytes = func(string) (uint64, error) { return 1 << 20, nil }
	err = tr.StartPhysicalCleanup()
	if !errors.Is(err, ErrCleanupNoSpace) {
		t.Fatalf("low disk: %v", err)
	}
	if st := tr.Maintenance(); st.PhysicalCleanup != StatePending || st.PhysicalPendingReason != ReasonDisk || st.CompactNeedBytes == 0 || st.FreeBytes != 1<<20 {
		t.Fatalf("low disk status: %+v", st)
	}
	freeBytes = func(string) (uint64, error) { return 1 << 50, nil }
	defer func() { freeBytes = defaultFreeBytes }()

	// While the cleanup holds the store, observations are dropped and counted.
	tr.maint.Add(1)
	if st := tr.Maintenance(); st.Recording != RecordingPaused {
		t.Errorf("recording status during maintenance: %q", st.Recording)
	}
	before, _ := tr.Count()
	tr.record(newFlow("window.example.com", "GET", "/during", nil, []byte("ok")))
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://window.example.com/ext", Status: 200}); err == nil {
		t.Error("extension ingest during maintenance must report the exchange as not recorded")
	}
	tr.maint.Add(-1)
	if after, _ := tr.Count(); after != before {
		t.Errorf("an exchange was recorded during maintenance (%d -> %d)", before, after)
	}
	if st := tr.Maintenance(); st.DroppedObservations != 2 || st.Recording != RecordingActive {
		t.Errorf("dropped observations not reported: %+v", st)
	}

	// The administrator's maintenance window. While it holds the store the
	// status stays observable and says so.
	hold, held := make(chan struct{}), make(chan struct{})
	compactHook = func() { close(held); <-hold }
	defer func() { compactHook = nil }()
	// R6: the run is reserved before the 202: with the background goroutine
	// not yet started, a status read shows it running and a concurrent request
	// is refused.
	gate := make(chan struct{})
	cleanupStartHook = func() { <-gate }
	defer func() { cleanupStartHook = nil }()
	if err := tr.StartPhysicalCleanup(); err != nil {
		t.Fatal(err)
	}
	if st := tr.Maintenance(); st.PhysicalCleanup != StateRunning {
		t.Errorf("status right after the start: %+v", st)
	}
	// Built from memory: the logical state must still be the persisted one.
	tr.maintMu.Lock()
	tr.maintState.policy, tr.maintState.legacyFailed = "", 7 // stale mirror
	tr.maintMu.Unlock()
	if !errors.Is(tr.StartPhysicalCleanup(), ErrCleanupBusy) {
		t.Error("a concurrent start must be refused once one is reserved")
	}
	close(gate)
	<-held
	got := make(chan MaintenanceStatus, 1)
	go func() { got <- tr.Maintenance() }()
	select {
	case st := <-got:
		if st.PhysicalCleanup != StateRunning || st.Recording != RecordingPaused {
			t.Errorf("status during the cleanup: %+v", st)
		}
		if st.LogicalSanitization != StateDone || st.EvidencePolicy != EvidencePolicyVersion || st.LegacyFilesFailed != 0 {
			t.Errorf("logical state built from memory during the cleanup: %+v", st)
		}
	case <-time.After(2 * time.Second):
		t.Error("status is not observable while the cleanup holds the store")
	}
	if !errors.Is(tr.StartPhysicalCleanup(), ErrCleanupBusy) {
		t.Error("a second cleanup must be refused while one runs")
	}
	close(hold)
	deadline := time.Now().Add(30 * time.Second)
	for tr.Maintenance().PhysicalCleanup != StateDone {
		if time.Now().After(deadline) {
			t.Fatalf("physical cleanup did not finish: %+v", tr.Maintenance())
		}
		time.Sleep(20 * time.Millisecond)
	}
	st = tr.Maintenance()
	if st.LastPhysicalCleanup == nil || st.LastPhysicalCleanup.Trigger != "admin" || st.LastPhysicalCleanup.Error != "" {
		t.Fatalf("last cleanup not reported: %+v", st.LastPhysicalCleanup)
	}
	if !errors.Is(tr.StartPhysicalCleanup(), ErrCleanupNotPending) {
		t.Error("a completed cleanup must not be started again")
	}
	tr.record(newFlow("window.example.com", "GET", "/after", nil, []byte("ok")))
	if after, _ := tr.Count(); after != before+1 {
		t.Error("recording did not resume after the cleanup")
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoRawResidue(t, dir, terms)
}

// TestPhysicalCleanupNotNeededForCleanStore: a store that never held an
// affected row reports "not_needed", not "done".
func TestPhysicalCleanupNotNeededForCleanStore(t *testing.T) {
	tr, _ := openTraffic(t)
	<-tr.remediated
	st := tr.Maintenance()
	if st.LogicalSanitization != StateDone || st.IndexSanitization != StateDone || st.PhysicalCleanup != StateNotNeeded {
		t.Fatalf("clean store: %+v", st)
	}
}

// TestCompactIndexFailsWhenWALNotTruncated: a reader that outlasts busy_timeout
// keeps the TRUNCATE checkpoint from completing, which SQLite reports as a busy
// row rather than an error. The old WAL frames are then still on disk, so the
// physical cleanup must fail (and stay pending) instead of being reported done.
func TestCompactIndexFailsWhenWALNotTruncated(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	<-tr.remediated
	if _, err := tr.db.Exec(`INSERT INTO maintenance_state(key,value) VALUES('review-probe','x')`); err != nil {
		t.Fatal(err)
	}
	rtx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer rtx.Rollback() //nolint:errcheck // read-only
	var n int
	if err := rtx.QueryRow(`SELECT count(*) FROM maintenance_state`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	err = tr.compactIndex()
	if err == nil || !strings.Contains(err.Error(), "truncate WAL") {
		t.Fatalf("compactIndex with a reader holding the WAL: %v", err)
	}
}

// TestDeleteAllCompactionPausesRecordingObservably (#670 review R7): the VACUUM
// of DeleteAll pauses recording like the physical cleanup: exchanges are
// dropped and counted, the status says what holds the store, and the pause is
// reported afterwards.
func TestDeleteAllCompactionPausesRecordingObservably(t *testing.T) {
	tr, _ := openTraffic(t)
	<-tr.remediated
	tr.record(newFlow("all.example.com", "GET", "/before", nil, []byte("ok")))
	var during MaintenanceStatus
	compactHook = func() {
		during = tr.Maintenance()
		tr.record(newFlow("all.example.com", "GET", "/during", nil, []byte("ok")))
	}
	defer func() { compactHook = nil }()
	before := tr.Maintenance().DroppedObservations
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	if during.Recording != RecordingPaused || during.MaintenanceActivity != "delete_all_compaction" {
		t.Errorf("status during the DeleteAll VACUUM: %+v", during)
	}
	st := tr.Maintenance()
	if st.Recording != RecordingActive || st.DroppedObservations != before+1 {
		t.Errorf("after DeleteAll: %+v", st)
	}
	if p := st.LastRecordingPause; p == nil || p.Activity != "delete_all_compaction" || p.DroppedObservations != 1 || p.Error != "" {
		t.Errorf("pause not reported: %+v", p)
	}
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("an exchange was recorded during the VACUUM: %d", n)
	}
	tr.record(newFlow("all.example.com", "GET", "/after", nil, []byte("ok")))
	if n, _ := tr.Count(); n != 1 {
		t.Error("recording did not resume after DeleteAll")
	}
}
