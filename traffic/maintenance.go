package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/mkilijanek/artex/diskguard"
)

// Cleanup states of the #656 historical-data remediation of the SQLite store,
// as the owner asked them to be reported. They are derived from the persisted
// PRAGMA user_version and maintenance_state, never from what a run intended, so
// physical cleanup is never reported done while it is pending.
//
//   - logical sanitization: every stored request head is filtered (the stored
//     heads and legacy files are rewritten). user_version mergePending or
//     indexPurged.
//   - index sanitization: every full-text entry that held a credential is
//     rebuilt and the old ones are tombstoned, so body search is served again.
//     Reached together with logical sanitization.
//   - physical cleanup: the index is merged, the file rebuilt by VACUUM and the
//     WAL truncated, so the old bytes are no longer in the active files.
//     user_version indexPurged. "not_needed" when the store never held an
//     affected row.
//
// The VACUUM pauses recording for its whole run (about 50 s per GB of index
// measured) and needs free space of twice the index plus 1 GiB. It runs on its
// own only for an index of at most AutoCompactMaxBytes (64 MiB, a pause of a
// few seconds); a larger store stays "physical cleanup pending" with reason
// maintenance_window_required until an administrator starts it
// (StartPhysicalCleanup, POST /api/traffic/maintenance/physical-cleanup) in a
// maintenance window. While it runs, the proxy keeps forwarding traffic but
// does not record it: each exchange not recorded is counted, logged and
// reported (DroppedObservations), instead of holding every proxied request for
// the length of the VACUUM. An interrupted or failed VACUUM is rolled back by
// SQLite and stays pending; low disk space keeps it pending with reason
// insufficient_disk.
const (
	StatePending   = "pending"
	StateRunning   = "running"
	StateDone      = "done"
	StateNotNeeded = "not_needed"
	ReasonRunning  = "remediation_in_progress"
	ReasonWindow   = "maintenance_window_required"
	ReasonDisk     = "insufficient_disk"
	ReasonFailed   = "failed"
	// ReasonLegacyFailed: logical sanitization is pending because legacy
	// request.http files could not be rewritten; they are retried at each start.
	ReasonLegacyFailed = "legacy_files_failed"
	// ReasonPolicyChanged: the store was sanitized under an older evidence
	// policy and is being scanned again under the current one.
	ReasonPolicyChanged = "evidence_policy_changed"
	// ReasonUnremediatedRows: rows were added to a remediated store by a build
	// that does not filter them (a downgrade, then an upgrade) and are being
	// scanned (#670 review F1).
	ReasonUnremediatedRows = "unremediated_rows"
	RecordingActive        = "active"
	RecordingPaused        = "paused_for_maintenance"

	statePhysical    = "physical_cleanup"
	stateLastCleanup = "last_physical_cleanup"
)

// AutoCompactMaxBytes is the largest index the physical cleanup compacts on
// its own. A variable so tests can make a small store count as large.
var AutoCompactMaxBytes int64 = 64 << 20

// freeBytes probes free disk space; a variable so tests can simulate low disk.
var freeBytes = defaultFreeBytes

// compactHook, when set (tests only), runs while the physical cleanup holds the
// store, just before the VACUUM.
var compactHook func()

// cleanupStartHook, when set (tests only), runs at the start of the goroutine
// StartPhysicalCleanup launches, before it does anything.
var cleanupStartHook func()

var defaultFreeBytes = diskguard.FreeBytes

var (
	ErrCleanupNotPending = errors.New("physical cleanup is not pending")
	ErrCleanupBusy       = errors.New("physical cleanup is already running")
	ErrCleanupNoSpace    = errors.New("not enough free disk space for the physical cleanup")
)

// CleanupRun reports one physical cleanup (VACUUM) attempt.
type CleanupRun struct {
	Trigger             string    `json:"trigger"` // automatic or admin
	StartedAt           time.Time `json:"started_at"`
	DurationMS          int64     `json:"duration_ms"`
	RecordingPausedMS   int64     `json:"recording_paused_ms"`
	DroppedObservations int64     `json:"dropped_observations"`
	Error               string    `json:"error,omitempty"`
}

// RecordingPause reports one interval in which a VACUUM held the store and
// recording was paused.
type RecordingPause struct {
	Activity            string    `json:"activity"`
	StartedAt           time.Time `json:"started_at"`
	PausedMS            int64     `json:"paused_ms"`
	DroppedObservations int64     `json:"dropped_observations"`
	Error               string    `json:"error,omitempty"`
}

// MaintenanceStatus is the observable state of the store's #656 cleanup and of
// recording.
type MaintenanceStatus struct {
	LogicalSanitization  string `json:"logical_sanitization"`
	LogicalPendingReason string `json:"logical_pending_reason,omitempty"`
	// EvidencePolicy is the evidence policy the store was last sanitized
	// under ("" before the first complete pass).
	EvidencePolicy        string `json:"evidence_policy"`
	IndexSanitization     string `json:"index_sanitization"`
	PhysicalCleanup       string `json:"physical_cleanup"`
	PhysicalPendingReason string `json:"physical_pending_reason,omitempty"`
	// PhysicalInvalidated says why a physical cleanup reported done was put
	// back to pending (foreign_write, unclean_shutdown, trigger_missing,
	// administrator_request); cleared when a cleanup succeeds.
	PhysicalInvalidated string `json:"physical_invalidated,omitempty"`
	IndexBytes          int64  `json:"index_bytes"`
	CompactNeedBytes    uint64 `json:"compact_need_bytes,omitempty"`
	FreeBytes           uint64 `json:"free_bytes,omitempty"`
	AutoCompactMaxBytes int64  `json:"auto_compact_max_bytes"`
	Recording           string `json:"recording"`
	// MaintenanceActivity names what pauses recording while Recording is
	// paused: physical_cleanup or delete_all_compaction.
	MaintenanceActivity string `json:"maintenance_activity,omitempty"`
	// LastRecordingPause reports the last pause of recording by any VACUUM.
	LastRecordingPause   *RecordingPause `json:"last_recording_pause,omitempty"`
	DroppedObservations  int64           `json:"dropped_observations"`
	LegacyFilesRewritten int64           `json:"legacy_files_rewritten"`
	LegacyFilesFailed    int64           `json:"legacy_files_failed"`
	LastPhysicalCleanup  *CleanupRun     `json:"last_physical_cleanup,omitempty"`
	// Passthrough reports targets tunneled unrecorded (GHSA-gxx4-23m5-fg37).
	Passthrough *PassthroughStatus `json:"passthrough"`
}

// maintState is the in-memory part of MaintenanceStatus.
type maintState struct {
	remediating   bool
	pendingReason string
	need, free    uint64
	last          *CleanupRun
	legacyDone    int64
	// policy and legacyFailed mirror maintenance_state for the status built
	// from memory while the VACUUM holds the database.
	policy       string
	legacyFailed int64
	// catchUp is set from Open until the rows above the high-water mark have
	// been scanned (catchUpFrom).
	catchUp   bool
	activity  string
	lastPause *RecordingPause
}

// pauseRecording marks the store as held by a VACUUM: from now until the
// returned function runs, record() and RecordExternal drop and count each
// observation. The caller holds wmu around the VACUUM. The returned function
// ends the pause, logs and records how long it lasted and how many
// observations were not recorded.
func (t *Traffic) pauseRecording(activity string) func(error) {
	dropped := t.dropped.Load()
	start := time.Now()
	t.maintMu.Lock()
	t.maintState.activity = activity
	t.maintMu.Unlock()
	t.maint.Add(1)
	log.Printf("[traffic] %s: recording is paused until it ends", activity)
	return func(err error) {
		p := RecordingPause{Activity: activity, StartedAt: start.UTC(), PausedMS: time.Since(start).Milliseconds()}
		t.maint.Add(-1)
		p.DroppedObservations = t.dropped.Load() - dropped
		if err != nil {
			p.Error = err.Error()
		}
		t.maintMu.Lock()
		t.maintState.lastPause = &p
		t.maintMu.Unlock()
		log.Printf("[traffic] %s ended: recording was paused %d ms and %d observations were not recorded", activity, p.PausedMS, p.DroppedObservations)
	}
}

func (t *Traffic) indexPath() string { return filepath.Join(t.dir, "_index", "index.sqlite") }

// Maintenance returns the current cleanup and recording status.
func (t *Traffic) Maintenance() MaintenanceStatus {
	st := MaintenanceStatus{AutoCompactMaxBytes: AutoCompactMaxBytes, Recording: RecordingActive, DroppedObservations: t.dropped.Load(), Passthrough: t.passthroughStatus()}
	if fi, err := os.Stat(t.indexPath()); err == nil {
		st.IndexBytes = fi.Size()
	}
	t.maintMu.Lock()
	ms := t.maintState
	t.maintMu.Unlock()
	if t.maint.Load() > 0 {
		st.Recording = RecordingPaused
		st.MaintenanceActivity = ms.activity
	}
	st.LastRecordingPause = ms.lastPause
	st.LegacyFilesRewritten = ms.legacyDone
	if t.compacting.Load() {
		// The VACUUM may hold the database for minutes; the status is built
		// from memory so it stays observable meanwhile. A cleanup only starts
		// once logical and index sanitization are done.
		st.LogicalSanitization, st.IndexSanitization, st.PhysicalCleanup = StateDone, StateDone, StateRunning
		st.LastPhysicalCleanup = ms.last
		st.EvidencePolicy, st.LegacyFilesFailed = ms.policy, ms.legacyFailed
		t.logicalPending(&st, ms)
		return st
	}
	ctx := context.Background()
	st.PhysicalInvalidated, _, _ = getState(ctx, t.db, statePhysicalInvalidated)
	st.EvidencePolicy, _, _ = getState(ctx, t.db, statePolicy)
	st.LegacyFilesFailed, _ = legacyFailedCount(ctx, t.db)
	t.maintMu.Lock()
	t.maintState.policy, t.maintState.legacyFailed = st.EvidencePolicy, st.LegacyFilesFailed
	t.maintMu.Unlock()
	var version int
	_ = t.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version)
	switch version {
	case indexPurged:
		st.LogicalSanitization, st.IndexSanitization, st.PhysicalCleanup = StateDone, StateDone, StateDone
		if v, ok, _ := getState(ctx, t.db, statePhysical); ok && v == StateNotNeeded {
			st.PhysicalCleanup = StateNotNeeded
		}
		// The run is reported done once it has also recorded its outcome.
		if t.compacting.Load() {
			st.PhysicalCleanup = StateRunning
		}
	case mergePending:
		st.LogicalSanitization, st.IndexSanitization, st.PhysicalCleanup = StateDone, StateDone, StatePending
		st.PhysicalPendingReason = ms.pendingReason
		if t.compacting.Load() {
			st.PhysicalCleanup, st.PhysicalPendingReason = StateRunning, ""
		}
		if st.PhysicalPendingReason == ReasonDisk {
			st.CompactNeedBytes, st.FreeBytes = ms.need, ms.free
		}
	default:
		st.LogicalSanitization, st.IndexSanitization, st.PhysicalCleanup = StatePending, StatePending, StatePending
		st.PhysicalPendingReason = ReasonRunning
		if ms.remediating {
			st.LogicalSanitization = StateRunning
		}
	}
	if version == indexPurged || version == mergePending {
		t.logicalPending(&st, ms)
	}
	st.LastPhysicalCleanup = ms.last
	if st.LastPhysicalCleanup == nil {
		if v, ok, _ := getState(ctx, t.db, stateLastCleanup); ok {
			var run CleanupRun
			if json.Unmarshal([]byte(v), &run) == nil {
				st.LastPhysicalCleanup = &run
			}
		}
	}
	return st
}

// refreshMaintMirror copies the persisted evidence policy and legacy failure
// count into maintState, which Maintenance reads while a VACUUM runs.
func (t *Traffic) refreshMaintMirror() {
	ctx := context.Background()
	policy, _, _ := getState(ctx, t.db, statePolicy)
	failed, _ := legacyFailedCount(ctx, t.db)
	t.maintMu.Lock()
	t.maintState.policy, t.maintState.legacyFailed = policy, failed
	t.maintMu.Unlock()
}

// logicalPending lowers a completed logical state when it is not complete
// under the current policy: never "done" while a legacy file still holds the
// credential, while a rescan under a newer policy is outstanding, or while rows
// added by another build are not yet scanned.
func (t *Traffic) logicalPending(st *MaintenanceStatus, ms maintState) {
	switch {
	case st.EvidencePolicy != EvidencePolicyVersion:
		st.LogicalSanitization, st.IndexSanitization, st.LogicalPendingReason = StatePending, StatePending, ReasonPolicyChanged
		if ms.remediating {
			st.LogicalSanitization = StateRunning
		}
	case ms.catchUp:
		st.LogicalSanitization, st.IndexSanitization, st.LogicalPendingReason = StatePending, StatePending, ReasonUnremediatedRows
		if ms.remediating {
			st.LogicalSanitization = StateRunning
		}
	case st.LegacyFilesFailed > 0:
		st.LogicalSanitization, st.LogicalPendingReason = StatePending, ReasonLegacyFailed
		if ms.remediating {
			st.LogicalSanitization = StateRunning
		}
	}
}

func (t *Traffic) setPending(reason string, need, free uint64) {
	t.maintMu.Lock()
	t.maintState.pendingReason, t.maintState.need, t.maintState.free = reason, need, free
	t.maintMu.Unlock()
}

// compactionFits reports whether the file system holding the index has room for
// the VACUUM (twice the index size plus compactHeadroom). Where free space
// cannot be measured (Windows) it is assumed to fit; the VACUUM then fails
// cleanly if it does not, and the cleanup stays pending.
func (t *Traffic) compactionFits() (need, free uint64, fits bool) {
	st, err := os.Stat(t.indexPath())
	if err != nil {
		return 0, 0, true
	}
	need = 2*uint64(st.Size()) + compactHeadroom
	free, err = freeBytes(filepath.Dir(t.indexPath()))
	if err != nil {
		return need, 0, true
	}
	return need, free, free >= need
}

// autoCleanup is the end of a remediation pass that left the store at
// mergePending: the physical cleanup runs now if the index is small enough,
// otherwise it waits for an administrator.
func (t *Traffic) autoCleanup() {
	if fi, err := os.Stat(t.indexPath()); err == nil && fi.Size() > AutoCompactMaxBytes {
		t.setPending(ReasonWindow, 0, 0)
		log.Printf("[traffic] head remediation: physical cleanup pending: the index is %d MB, above the %d MB done automatically; an administrator starts it in a maintenance window (recording pauses about 50 s per GB)", fi.Size()>>20, AutoCompactMaxBytes>>20)
		return
	}
	_ = t.physicalCleanup("automatic")
}

// StartPhysicalCleanup starts the pending physical cleanup in the background
// (the administrator's maintenance-window action). It refuses when nothing is
// pending, when one is running, and when the disk lacks room.
func (t *Traffic) StartPhysicalCleanup() error {
	var version int
	if err := t.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version != mergePending {
		return ErrCleanupNotPending
	}
	if t.compacting.Load() {
		return ErrCleanupBusy
	}
	if !t.logicalComplete() {
		return ErrCleanupNotReady
	}
	// The run is reserved here, before the caller answers 202: a concurrent
	// request gets ErrCleanupBusy, and a status read right after shows running.
	if !t.compacting.CompareAndSwap(false, true) {
		return ErrCleanupBusy
	}
	if need, free, fits := t.compactionFits(); !fits {
		t.compacting.Store(false)
		t.setPending(ReasonDisk, need, free)
		return fmt.Errorf("%w: %d MB needed, %d MB free", ErrCleanupNoSpace, need>>20, free>>20)
	}
	t.reaping.Go(func() {
		if cleanupStartHook != nil {
			cleanupStartHook()
		}
		_ = t.reservedCleanup("admin")
	})
	return nil
}

// logicalComplete reports whether no remediation pass or catch-up is running
// or outstanding and every index entry is sanitized, so a VACUUM started now
// leaves no unscanned row behind it. The administrator's entry points
// (StartPhysicalCleanup, ForcePhysicalCleanup) refuse otherwise; the pass
// itself starts its cleanup only once it has finished (#670 review F2).
func (t *Traffic) logicalComplete() bool {
	t.maintMu.Lock()
	busy := t.maintState.remediating || t.maintState.catchUp
	t.maintMu.Unlock()
	return !busy && t.Maintenance().IndexSanitization == StateDone
}

// physicalCleanup runs the VACUUM once. While it holds wmu, recording is
// paused: record() and RecordExternal drop and count each observation instead
// of waiting. user_version becomes indexPurged only once compactIndex succeeded.
func (t *Traffic) physicalCleanup(trigger string) error {
	if !t.compacting.CompareAndSwap(false, true) {
		return ErrCleanupBusy
	}
	return t.reservedCleanup(trigger)
}

// reservedCleanup is physicalCleanup once compacting is reserved; it releases
// the reservation.
func (t *Traffic) reservedCleanup(trigger string) error {
	defer t.compacting.Store(false)
	if t.stopping() {
		return context.Canceled
	}
	need, free, fits := t.compactionFits()
	if !fits {
		t.setPending(ReasonDisk, need, free)
		log.Printf("[traffic] head remediation: physical cleanup pending: compacting the index needs %d MB free, %d MB available; retried at the next start", need>>20, free>>20)
		return ErrCleanupNoSpace
	}
	// The status is built from memory while the VACUUM holds the database:
	// take the persisted logical state now, before it does.
	t.refreshMaintMirror()
	run := CleanupRun{Trigger: trigger, StartedAt: time.Now().UTC()}
	dropped := t.dropped.Load()
	log.Printf("[traffic] head remediation: physical cleanup started (%s)", trigger)
	resume := t.pauseRecording("physical_cleanup")
	t.wmu.Lock()
	paused := time.Now()
	if compactHook != nil {
		compactHook()
	}
	err := t.compactIndex()
	if err == nil {
		_, err = t.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, indexPurged))
	}
	if err == nil {
		err = setState(context.Background(), t.db, statePhysical, StateDone)
	}
	if err == nil {
		err = deleteState(context.Background(), t.db, statePhysicalInvalidated)
	}
	run.RecordingPausedMS = time.Since(paused).Milliseconds()
	t.wmu.Unlock()
	resume(err)
	run.DurationMS = time.Since(run.StartedAt).Milliseconds()
	run.DroppedObservations = t.dropped.Load() - dropped
	if err != nil {
		run.Error = err.Error()
		t.setPending(ReasonFailed, 0, 0)
	} else {
		t.setPending("", 0, 0)
	}
	t.maintMu.Lock()
	t.maintState.last = &run
	t.maintMu.Unlock()
	if raw, mErr := json.Marshal(run); mErr == nil {
		_ = setState(context.Background(), t.db, stateLastCleanup, string(raw))
	}
	if err != nil {
		log.Printf("[traffic] head remediation: physical cleanup failed after %d ms; it stays pending (%d observations not recorded meanwhile): %v", run.DurationMS, run.DroppedObservations, err)
		return err
	}
	log.Printf("[traffic] head remediation: physical cleanup done in %d ms; recording was paused %d ms and %d observations were not recorded", run.DurationMS, run.RecordingPausedMS, run.DroppedObservations)
	return nil
}

// dropForMaintenance reports whether an observation must be dropped because
// the physical cleanup holds the store, and counts it.
func (t *Traffic) dropForMaintenance() bool {
	if t.maint.Load() == 0 {
		return false
	}
	t.dropped.Add(1)
	return true
}
