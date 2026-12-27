package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Historical-data remediation for #656.
//
// Before #656 the recording proxy stored the client's Proxy-Authorization and
// the other hop-by-hop headers in exchange_bodies.req_head and fed that head to
// the contentless trigram index ex_fts. Every read path now filters the head
// by the evidence policy (sanitizeRequestHead: proxy authentication material
// only; Connection, Transfer-Encoding and the like are evidence and stay), but the index itself cannot be filtered at read time:
// MATCH on a substring of the old credential still returns the row, so search
// is an oracle that recovers the credential one character at a time.
//
// remediateStoredHeads rewrites those derived records in place. req_head and
// ex_fts are a mutable store (DeleteHost removes rows), not hashed evidence, so
// rewriting them changes no recorded hash. Finding evidence snapshots are hashed
// and are not touched here; see httphead and db.FindingTrafficTx.
//
// The pass is:
//   - bounded: rows are processed in batches of remediateBatch, each in its own
//     transaction under wmu, and an index body is read through maxIndexBody;
//   - transactional: a batch's req_head updates and its index rewrites commit
//     together, so a row is never left with a clean head and a dirty index entry;
//   - idempotent and resumable: sanitizeRequestHead is idempotent, so a row that
//     an interrupted run already fixed is skipped by the next one, and
//     PRAGMA user_version records completion so later opens do not rescan.
//
// Legacy request.http files (exchanges.path != "") are rewritten in place,
// atomically, under the evidence policy (remediate_legacy.go, B3); an index
// entry for such a row, should one exist, is rebuilt from the filtered file.
const (
	// remediationNone is user_version of a store the pass has not yet run on.
	remediationNone = 0
	// mergePending is user_version once every stored head and index entry has
	// been rewritten but the index still has to be merged, so the segments that
	// held the old text are dropped from the file rather than merely shadowed
	// by delete tombstones. Search is served from then on.
	mergePending = 1
	// indexPurged is user_version once the pass is complete.
	indexPurged = 2
	// rewriting is user_version from the first batch that changes anything
	// until the pass completes, so a pass that is interrupted and then resumed
	// with nothing left to rewrite still merges the index.
	rewriting = 3
	// remediateBatch bounds one transaction (and so one hold of wmu).
	remediateBatch = 256
	// maxLegacyHead bounds how much of a legacy request.http file is read.
	maxLegacyHead = maxIndexBody
)

// RemediationStats reports what one remediation pass changed.
type RemediationStats struct {
	Scanned   int64 // request heads examined
	Rewritten int64 // req_head values rewritten
	Reindexed int64 // full-text index entries rebuilt
	Merged    bool  // the index was merged to drop the old segments
	// LegacyRewritten and LegacyFailed count legacy request.http files whose
	// head was rewritten, and those that could not be (left as they were).
	LegacyRewritten int64
	LegacyFailed    int64
}

const (
	// remediateSyncRows and remediateSyncBytes bound the store whose pass Open
	// runs inline, before the proxy starts: one batch, and a file small enough
	// that the scan and the VACUUM take well under a second.
	remediateSyncRows  = remediateBatch
	remediateSyncBytes = 64 << 20
	// remediateBackgroundBatch bounds one transaction of a background pass. Each
	// row costs about 11 ms (measured: index rebuild of a 4 KB entry), and
	// record() waits for wmu before the proxy replies, so a background batch
	// holds recording back for well under a second.
	remediateBackgroundBatch = 32
	// compactHeadroom is the free space beyond twice the index size that the
	// VACUUM must leave: it builds a full copy in a temporary file and writes it
	// back through the WAL.
	compactHeadroom = 1 << 30
)

// remediationStartHook, when set (tests only), runs at the start of the pass
// startRemediation launches, before it reads anything.
var remediationStartHook func()

// remediateRows is the batch size of this pass.
func (t *Traffic) remediateRows() int {
	if t.remediateBatchRows > 0 {
		return t.remediateBatchRows
	}
	return remediateBatch
}

// startRemediation runs remediateStoredHeads: inline when the store is complete
// or small, otherwise in the background, where each batch takes wmu like any
// other writer so recording goes on between batches. Close cancels it between
// batches and waits for it; the next start resumes it.
func (t *Traffic) startRemediation() {
	t.remediated = make(chan struct{})
	var version, rows int64
	_ = t.db.QueryRow(`PRAGMA user_version`).Scan(&version)
	_ = t.db.QueryRow(`SELECT (SELECT count(*) FROM (SELECT 1 FROM exchange_bodies LIMIT ?)) + (SELECT count(*) FROM (SELECT 1 FROM exchanges WHERE path != '' LIMIT ?))`,
		remediateSyncRows+1, remediateSyncRows+1).Scan(&rows)
	run := func(ctx context.Context) {
		defer close(t.remediated)
		t.maintMu.Lock()
		t.maintState.remediating = true
		t.maintMu.Unlock()
		if remediationStartHook != nil {
			remediationStartHook()
		}
		stats, err := t.remediateStoredHeads(ctx)
		t.maintMu.Lock()
		t.maintState.remediating = false
		t.maintState.legacyDone += stats.LegacyRewritten
		t.maintMu.Unlock()
		switch {
		case err != nil && ctx.Err() != nil:
			log.Printf("[traffic] removing proxy credentials from stored request heads stopped at shutdown; it resumes at the next start")
		case err != nil:
			log.Printf("[traffic] removing proxy credentials from stored request heads failed; full-text search stays disabled until it completes on a later start: %v", err)
		case stats.Rewritten > 0 || stats.Reindexed > 0:
			log.Printf("[traffic] removed proxy credentials from %d stored request heads and rebuilt %d full-text entries (#656)", stats.Rewritten, stats.Reindexed)
		}
	}
	var size int64
	if st, err := os.Stat(filepath.Join(t.dir, "_index", "index.sqlite")); err == nil {
		size = st.Size()
	}
	// A completed store runs inline only when nothing is to be redone: a policy
	// rescan or a legacy retry of a large store goes to the background too.
	upToDate := false
	if version == indexPurged || version == mergePending {
		// Rows above the high-water mark were written by something other than
		// this build (a downgrade to a pre-#656 release, then an upgrade): until
		// they are processed, logical sanitization is not reported done.
		from, err := catchUpFrom(context.Background(), t.db)
		if err != nil || from >= 0 {
			t.maintMu.Lock()
			t.maintState.catchUp = true
			t.maintMu.Unlock()
		}
		if version == indexPurged && err == nil {
			applied, _, _ := getState(context.Background(), t.db, statePolicy)
			failed, _ := legacyFailedCount(context.Background(), t.db)
			upToDate = applied == EvidencePolicyVersion && failed == 0
			if upToDate && from > 0 {
				// A short tail is processed inline, before anything is served.
				var tail int64
				_ = t.db.QueryRow(`SELECT count(*) FROM (SELECT 1 FROM exchange_bodies WHERE rowid > ? LIMIT ?)`, from, remediateSyncRows+1).Scan(&tail)
				upToDate = tail <= remediateSyncRows
			} else if from == 0 {
				upToDate = false
			}
		}
	}
	if upToDate || (rows <= remediateSyncRows && size <= remediateSyncBytes) {
		run(context.Background())
		return
	}
	log.Printf("[traffic] removing proxy credentials from stored request heads in the background (#656); body search is unavailable until it completes")
	t.remediateBatchRows = remediateBackgroundBatch
	ctx, cancel := context.WithCancel(context.Background())
	t.reaping.Go(func() {
		defer cancel()
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			select {
			case <-t.closed:
				cancel()
			case <-stop:
			}
		}()
		run(ctx)
	})
}

// remediateStoredHeads runs the #656 historical-data pass to completion. It is
// started by Open (startRemediation); on success it marks the full-text index
// searchable. The final compaction (VACUUM) holds wmu for its whole run, about
// 50 seconds per GB of index measured, and needs free disk space about the
// size of the index; it runs once, on affected stores only.
func (t *Traffic) remediateStoredHeads(ctx context.Context) (RemediationStats, error) {
	var stats RemediationStats
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return stats, err
	}
	defer conn.Close()
	var version int
	if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return stats, err
	}
	if version != remediationNone && version != mergePending && version != rewriting && version != indexPurged {
		return stats, fmt.Errorf("unknown traffic index user_version %d", version)
	}
	// A pass that completed under an older evidence policy (or under none
	// recorded) is run again, so a tightened policy reaches rows and index
	// entries already remediated; legacy files that failed to be rewritten
	// are retried on every start until none is left (#670 review R1, R3).
	applied, _, err := getState(ctx, conn, statePolicy)
	if err != nil {
		return stats, err
	}
	failedBefore, err := legacyFailedCount(ctx, conn)
	if err != nil {
		return stats, err
	}
	policyRescan := applied != EvidencePolicyVersion && (version == indexPurged || version == mergePending)
	// catchUp is where rows not yet seen by a completed pass start (-1: none).
	// A store this build completed has every row up to the high-water mark
	// clean; rows above it, or every row when the mark no longer names the row
	// it was set on, may have been written by a pre-#656 build (downgrade and
	// re-upgrade: those builds never touch user_version) and are scanned by the
	// same batches as the full pass (#670 review F1).
	catchUp := int64(-1)
	if (version == indexPurged || version == mergePending) && !policyRescan {
		if catchUp, err = catchUpFrom(ctx, conn); err != nil {
			return stats, err
		}
	}
	if version == indexPurged && !policyRescan && failedBefore == 0 && catchUp < 0 {
		// Every row is at or below a valid mark: Close may move it up.
		t.highWaterSet.Store(true)
		t.endCatchUp()
		t.ftsReady.Store(t.fts)
		return stats, nil
	}
	if (version == indexPurged || version == mergePending) && !policyRescan && catchUp < 0 {
		// Only a legacy-file retry: the index entries of those rows were fixed
		// before the files, so search stays served.
		t.ftsReady.Store(t.fts)
	}
	// secure_delete overwrites the freed bytes of the old heads and of the index
	// segments the merge discards, instead of leaving them in free pages. It is a
	// per-connection setting, so it is restored before conn returns to the pool.
	if _, err := conn.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
		return stats, err
	}
	defer conn.ExecContext(context.Background(), `PRAGMA secure_delete=OFF`) //nolint:errcheck // best effort on a pooled connection

	if version == indexPurged || version == mergePending {
		if policyRescan || failedBefore > 0 || catchUp >= 0 {
			switch {
			case policyRescan:
				if err := t.remediateBodies(ctx, conn, 0, &stats); err != nil {
					return stats, err
				}
			case catchUp >= 0:
				if err := t.remediateBodies(ctx, conn, catchUp, &stats); err != nil {
					return stats, err
				}
			}
			if policyRescan || failedBefore > 0 {
				if err := t.remediateLegacy(ctx, conn, &stats); err != nil {
					return stats, err
				}
			}
			if err := setState(ctx, conn, statePolicy, EvidencePolicyVersion); err != nil {
				return stats, err
			}
		}
		if err := t.setHighWater(ctx, conn); err != nil {
			return stats, err
		}
		if version == indexPurged && stats.Rewritten == 0 && stats.Reindexed == 0 {
			// Nothing changed in the store: the physical state stays as it was.
			t.ftsReady.Store(t.fts)
			return stats, nil
		}
		// Rows changed (markRewriting moved user_version to rewriting): the old
		// text has to be merged and compacted away again.
		if err := setUserVersion(ctx, conn, mergePending); err != nil {
			return stats, err
		}
	} else {
		if err := t.remediateBodies(ctx, conn, 0, &stats); err != nil {
			return stats, err
		}
		if err := t.remediateLegacy(ctx, conn, &stats); err != nil {
			return stats, err
		}
		if err := setState(ctx, conn, statePolicy, EvidencePolicyVersion); err != nil {
			return stats, err
		}
		if err := t.setHighWater(ctx, conn); err != nil {
			return stats, err
		}
		if version == remediationNone && stats.Rewritten == 0 && stats.Reindexed == 0 && !t.fileHoldsProxyCredential() {
			// Nothing was rewritten and no deleted pre-#656 head lingers in the
			// file, so there is no old text to merge away: an upgraded store with
			// no affected rows skips the full merge and the VACUUM.
			if err := setState(ctx, conn, statePhysical, StateNotNeeded); err != nil {
				return stats, err
			}
			if err := setUserVersion(ctx, conn, indexPurged); err != nil {
				return stats, err
			}
			t.ftsReady.Store(t.fts)
			return stats, nil
		}
		if err := setUserVersion(ctx, conn, mergePending); err != nil {
			return stats, err
		}
	}
	// Tombstones already keep MATCH from returning the old text, so search is
	// safe from here on even if the merge below fails and is retried next open.
	t.ftsReady.Store(t.fts)
	// A full merge and a VACUUM, once, and only on a store that held affected
	// rows. The merge drops the index segments that held the old text. The
	// VACUUM is what removes the old heads from the file: secure_delete only
	// clears space freed while it is on, but a pre-#656 head also survives as
	// stale bytes in the unused part of live pages (left there by earlier b-tree
	// splits, rebalances and deletions, which ran with secure_delete off) and in
	// pages freed before this pass. compactIndex rebuilds the file and truncates
	// the WAL; user_version is carried over by VACUUM.
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	// The VACUUM pauses recording; it runs here only for a small index and
	// otherwise waits for an administrator (maintenance.go). Either way the
	// state stays mergePending ("physical cleanup pending") until it succeeds.
	conn.ExecContext(context.Background(), `PRAGMA secure_delete=OFF`) //nolint:errcheck // best effort, as above
	conn.Close()
	t.autoCleanup()
	stats.Merged = t.fts && t.physicalDone()
	return stats, nil
}

// catchUpFrom returns the exchange_bodies rowid above which rows have not been
// seen by a completed pass of this build, or -1 when there are none. A
// pre-#656 build (a downgrade, then an upgrade again) records into the store
// without touching user_version or maintenance_state, so its rows, and the
// full-text entries it wrote for them, sit above the high-water mark. Such a
// build may also delete the newest rows and reuse their rowids (the tables have
// no AUTOINCREMENT): the mark therefore also names the id of the row it was set
// on, and when that row is gone or differs every row is scanned again (0). A
// store with no mark yet (completed by an earlier build of this change) is
// scanned in full once. In the steady state this is one primary-key lookup and
// one rowid range probe.
func catchUpFrom(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	v, ok, err := getState(ctx, q, stateHighWater)
	if err != nil {
		return -1, err
	}
	if !ok {
		return 0, nil
	}
	rowStr, id, _ := strings.Cut(v, " ")
	hw, err := strconv.ParseInt(rowStr, 10, 64)
	if err != nil || hw < 0 {
		return 0, nil
	}
	var cur sql.NullString
	var above bool
	if err := q.QueryRowContext(ctx, `SELECT (SELECT id FROM exchange_bodies WHERE rowid=?), EXISTS(SELECT 1 FROM exchange_bodies WHERE rowid>?)`, hw, hw).
		Scan(&cur, &above); err != nil {
		return -1, err
	}
	if hw > 0 && (!cur.Valid || cur.String != id) {
		return 0, nil
	}
	if above {
		return hw, nil
	}
	return -1, nil
}

// setHighWater records the newest exchange_bodies row as the high-water mark.
// It is called when a pass completes and, once one has, when the store is
// closed: while this build holds the store it is the only writer, and every
// head it writes is already filtered, so every row up to the newest is clean.
func (t *Traffic) setHighWater(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}) error {
	var rowid int64
	var id string
	err := q.QueryRowContext(ctx, `SELECT rowid, id FROM exchange_bodies ORDER BY rowid DESC LIMIT 1`).Scan(&rowid, &id)
	if errors.Is(err, sql.ErrNoRows) {
		rowid, id = 0, ""
	} else if err != nil {
		return err
	}
	if err := setState(ctx, q, stateHighWater, strconv.FormatInt(rowid, 10)+" "+id); err != nil {
		return err
	}
	t.highWaterSet.Store(true)
	t.endCatchUp()
	return nil
}

// endCatchUp clears the status flag startRemediation set for unseen rows.
func (t *Traffic) endCatchUp() {
	t.maintMu.Lock()
	t.maintState.catchUp = false
	t.maintMu.Unlock()
}

// physicalDone reports whether the physical cleanup has completed.
func (t *Traffic) physicalDone() bool {
	var v int
	return t.db.QueryRow(`PRAGMA user_version`).Scan(&v) == nil && v == indexPurged
}

// fileHoldsProxyCredential reports whether the index file or its WAL holds the
// bytes of a Proxy-Authorization header name in any case, live or not. Rows
// deleted before #656 (DeleteHost, task archiving) leave their heads in free
// pages and in the unused part of live pages, where no query reaches them but
// the file still holds them, so a store with no live affected row is compacted
// too when this finds one. It reads the files sequentially once, on the first
// open after the upgrade. A read error counts as found: compacting a clean
// store costs time, skipping a dirty one leaves the credential on disk.
func (t *Traffic) fileHoldsProxyCredential() bool {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	for _, pattern := range [][]byte{[]byte("proxy-authorization"), []byte("proxy-authentication-info")} {
		for _, name := range []string{base, base + "-wal"} {
			f, err := os.Open(name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return true
			}
			found, err := readerHoldsFold(f, pattern)
			f.Close()
			if err != nil || found {
				return true
			}
		}
	}
	return false
}

// readerHoldsFold reports whether r contains pattern (lowercase ASCII),
// matching ASCII letters case-insensitively. It reads in fixed chunks, keeping
// len(pattern)-1 bytes of overlap so a match across a chunk boundary is found.
func readerHoldsFold(r io.Reader, pattern []byte) (bool, error) {
	buf := make([]byte, 1<<20+len(pattern))
	keep := 0
	for {
		n, err := io.ReadFull(r, buf[keep:])
		window := buf[:keep+n]
		for i := range window {
			if c := window[i]; c >= 'A' && c <= 'Z' {
				window[i] = c + ('a' - 'A')
			}
		}
		if bytes.Contains(window, pattern) {
			return true, nil
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		keep = min(len(pattern)-1, len(window))
		copy(buf, window[len(window)-keep:])
	}
}

// markRewriting records, in the transaction of a batch that changes data, that
// the index will need a merge once the pass completes.
func markRewriting(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version=%d`, rewriting))
	return err
}

func setUserVersion(ctx context.Context, conn *sql.Conn, v int) error {
	// PRAGMA takes no bound parameters; v is one of the constants above.
	_, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version=%d`, v))
	return err
}

type headRow struct {
	bodyRowID int64
	head      string
	respHead  string
	exRowID   sql.NullInt64
}

// remediateBodies rewrites every exchange_bodies row above rowid after whose req_head still holds
// proxy authentication material (the evidence policy of httphead; other
// hop-by-hop headers stay as evidence), and rebuilds its index entry. Rows are
// walked by the body table's rowid; an UPDATE does not change it.
func (t *Traffic) remediateBodies(ctx context.Context, conn *sql.Conn, after int64, stats *RemediationStats) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, last, err := t.remediateBodyBatch(ctx, conn, after, stats)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		after = last
	}
}

func (t *Traffic) remediateBodyBatch(ctx context.Context, conn *sql.Conn, after int64, stats *RemediationStats) (int, int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	rows, err := tx.QueryContext(ctx, `SELECT b.rowid, b.req_head, b.resp_head, e.rowid FROM exchange_bodies b
LEFT JOIN exchanges e ON e.id=b.id WHERE b.rowid > ? ORDER BY b.rowid LIMIT ?`, after, t.remediateRows())
	if err != nil {
		return 0, 0, err
	}
	var batch []headRow
	for rows.Next() {
		var r headRow
		if err := rows.Scan(&r.bodyRowID, &r.head, &r.respHead, &r.exRowID); err != nil {
			rows.Close()
			return 0, 0, err
		}
		batch = append(batch, r)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, err
	}
	if len(batch) == 0 {
		return 0, after, nil
	}
	changed := false
	for _, r := range batch {
		stats.Scanned++
		clean := sanitizeStoredHead(r.head)
		cleanResp := sanitizeResponseHead(r.respHead)
		if clean == r.head && cleanResp == r.respHead {
			continue
		}
		if !changed {
			if err := markRewriting(ctx, tx); err != nil {
				return 0, 0, err
			}
			changed = true
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exchange_bodies SET req_head=?, resp_head=? WHERE rowid=?`, clean, cleanResp, r.bodyRowID); err != nil {
			return 0, 0, fmt.Errorf("rewrite request head: %w", err)
		}
		stats.Rewritten++
		// A body row without an index row is unreachable by search; it has no
		// ex_fts entry to rebuild.
		if !t.fts || !r.exRowID.Valid {
			continue
		}
		content, err := t.rebuildIndexText(ctx, tx, r.bodyRowID, clean)
		if err != nil {
			return 0, 0, err
		}
		if err := replaceIndexEntry(ctx, tx, r.exRowID.Int64, content); err != nil {
			return 0, 0, err
		}
		stats.Reindexed++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return len(batch), batch[len(batch)-1].bodyRowID, nil
}

// rebuildIndexText recreates the text record() and insertExchange() indexed for
// one exchange, with the filtered request head. A body that spilled to the blob
// store is read back from it (through maxIndexBody), so a large body stays
// searchable exactly as before. Only rows that came from ImportArchive differ:
// those were indexed from their inline previews, and are now indexed in full.
func (t *Traffic) rebuildIndexText(ctx context.Context, tx *sql.Tx, bodyRowID int64, reqHead string) (string, error) {
	var url, respCT, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT e.url, e.content_type, b.req_body, b.req_blob, b.resp_head, b.resp_body, b.resp_blob
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.rowid=?`, bodyRowID).
		Scan(&url, &respCT, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err != nil {
		return "", fmt.Errorf("read exchange for reindex: %w", err)
	}
	reqIndex := t.storedIndexText(reqBody, reqBlob, headContentType(reqHead))
	respIndex := t.storedIndexText(respBody, respBlob, respCT)
	return indexContent(url, reqHead, reqIndex, respHead, respIndex), nil
}

// storedIndexText is spill()'s index text for a body that is already stored.
func (t *Traffic) storedIndexText(inline []byte, blob sql.NullString, contentType string) string {
	body := inline
	if blob.Valid && blob.String != "" {
		if f, _, err := t.Blob(blob.String); err == nil {
			data, readErr := io.ReadAll(io.LimitReader(f, maxIndexBody))
			f.Close()
			if readErr == nil {
				body = data
			}
		}
	}
	if len(body) == 0 || isBinaryBody(contentType, body) {
		return ""
	}
	return string(clipBytes(body, maxIndexBody))
}

// headContentType returns the Content-Type of a stored request head, the value
// spill() was given when the request was recorded.
func headContentType(head string) string {
	lines := strings.Split(head, "\n")
	for _, line := range lines[min(1, len(lines)):] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Content-Type") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// replaceIndexEntry swaps one contentless index entry. The delete leaves a
// tombstone that hides the old text from MATCH at once; the merge in
// remediateStoredHeads then drops it from the file.
func replaceIndexEntry(ctx context.Context, tx *sql.Tx, rowID int64, content string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ex_fts WHERE rowid=?`, rowID); err != nil {
		return fmt.Errorf("delete full-text entry: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
		return fmt.Errorf("rewrite full-text entry: %w", err)
	}
	return nil
}

type legacyRow struct {
	rowID   int64
	url     string
	path    string
	hasBody bool
}

// remediateLegacy handles exchanges whose request still lives in the
// pre-SQLite tree. Each request.http is rewritten under the evidence policy
// (rewriteLegacyRequest, B3), and an index entry of such a row, if one exists,
// is rebuilt from the filtered file. The position is kept in maintenance_state,
// so an interrupted pass resumes at the next start.
func (t *Traffic) remediateLegacy(ctx context.Context, conn *sql.Conn, stats *RemediationStats) error {
	after, err := legacyCursor(ctx, conn)
	if err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, last, err := t.remediateLegacyBatch(ctx, conn, after, stats)
		if err != nil {
			return err
		}
		if n == 0 {
			// The pass is complete: its failure count replaces the previous
			// one (each failed file was retried in this pass).
			run, err := legacyFailedRun(ctx, conn)
			if err != nil {
				return err
			}
			if run > 0 {
				err = setState(ctx, conn, stateLegacyFailed, strconv.FormatInt(run, 10))
			} else {
				err = deleteState(ctx, conn, stateLegacyFailed)
			}
			if err != nil {
				return err
			}
			if err := deleteState(ctx, conn, stateLegacyFailedRun); err != nil {
				return err
			}
			return deleteState(ctx, conn, stateLegacyCursor)
		}
		after = last
	}
}

func (t *Traffic) remediateLegacyBatch(ctx context.Context, conn *sql.Conn, after int64, stats *RemediationStats) (int, int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	rows, err := tx.QueryContext(ctx, `SELECT e.rowid, e.url, e.path, EXISTS(SELECT 1 FROM exchange_bodies b WHERE b.id=e.id) FROM exchanges e
WHERE e.rowid > ? AND e.path != '' ORDER BY e.rowid LIMIT ?`, after, t.remediateRows())
	if err != nil {
		return 0, 0, err
	}
	var batch []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.rowID, &r.url, &r.path, &r.hasBody); err != nil {
			rows.Close()
			return 0, 0, err
		}
		batch = append(batch, r)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, err
	}
	if len(batch) == 0 {
		return 0, after, nil
	}
	changed := false
	mark := func() error {
		if changed {
			return nil
		}
		changed = true
		return markRewriting(ctx, tx)
	}
	for _, r := range batch {
		stats.Scanned++
		indexed := 0
		if t.fts && !r.hasBody {
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ex_fts WHERE rowid=?`, r.rowID).Scan(&indexed); err != nil {
				return 0, 0, err
			}
		}
		if indexed == 0 {
			continue
		}
		// The index is fixed from the file as it still is; the file itself is
		// rewritten only after this transaction commits (see below).
		req := t.readLegacyFile(r.path, "request.http")
		if req == "" {
			// An unreadable file cannot show what its index entry holds, so the
			// entry is dropped; the row stays reachable by metadata search.
			if err := mark(); err != nil {
				return 0, 0, err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM ex_fts WHERE rowid=?`, r.rowID); err != nil {
				return 0, 0, fmt.Errorf("delete full-text entry: %w", err)
			}
			stats.Reindexed++
			continue
		}
		clean := sanitizeRequestHead(req)
		resp := t.readLegacyFile(r.path, "response.http")
		cleanResp := sanitizeRequestHead(resp) // a legacy response file has a body: keep it
		// Whether the entry still holds a removed line is asked of the index:
		// that keeps a re-run a no-op.
		dirty, err := indexHoldsAny(ctx, tx, r.rowID, append(removedLines(req, clean), removedLines(resp, cleanResp)...))
		if err != nil {
			return 0, 0, err
		}
		if !dirty {
			continue
		}
		if err := mark(); err != nil {
			return 0, 0, err
		}
		if err := replaceIndexEntry(ctx, tx, r.rowID, strings.Join([]string{r.url, clean, cleanResp}, "\n")); err != nil {
			return 0, 0, err
		}
		stats.Reindexed++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	// Files are rewritten after the index commit. A crash before the commit
	// undoes the index changes and leaves the files dirty, so the next pass
	// redoes both; a crash after it leaves an index already clean and files
	// still dirty, which the next pass rewrites (the cursor is saved last). The
	// reverse order could leave a clean file whose index entry still holds the
	// credential, with nothing left in the file to find it by.
	var batchFailed int64
	for _, r := range batch {
		rewritten, err := t.rewriteLegacyRequest(r.path)
		switch {
		case err != nil:
			// The file stays as it is; every read path still filters it. The
			// failure is counted, persisted and reported (logical sanitization
			// stays pending), the pass moves on rather than stalling on one
			// unreadable file, and the file is retried at the next start.
			stats.LegacyFailed++
			batchFailed++
			log.Printf("[traffic] head remediation: legacy request file of row %d not rewritten: %v", r.rowID, err)
		case rewritten:
			stats.LegacyRewritten++
		}
	}
	// The failures of this batch are added to the running count before the
	// cursor moves past it: a crash in between redoes the batch and may count
	// a failure twice, never zero times.
	if batchFailed > 0 {
		run, err := legacyFailedRun(ctx, conn)
		if err != nil {
			return 0, 0, err
		}
		if err := setState(ctx, conn, stateLegacyFailedRun, strconv.FormatInt(run+batchFailed, 10)); err != nil {
			return 0, 0, err
		}
	}
	last := batch[len(batch)-1].rowID
	if err := setState(ctx, conn, stateLegacyCursor, strconv.FormatInt(last, 10)); err != nil {
		return 0, 0, err
	}
	return len(batch), last, nil
}

// removedLines returns the lines of raw that sanitizeRequestHead dropped.
func removedLines(raw, clean string) []string {
	kept := map[string]int{}
	for _, line := range strings.SplitAfter(clean, "\n") {
		kept[line]++
	}
	var out []string
	for _, line := range strings.SplitAfter(raw, "\n") {
		if kept[line] > 0 {
			kept[line]--
			continue
		}
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

// indexHoldsAny reports whether the index entry rowID matches any of lines.
func indexHoldsAny(ctx context.Context, tx *sql.Tx, rowID int64, lines []string) (bool, error) {
	for _, line := range lines {
		if len([]rune(line)) < minTrigram {
			continue
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ex_fts WHERE rowid=? AND ex_fts MATCH ?`, rowID, ftsQuote(line)).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

// readLegacyFile reads at most maxLegacyHead bytes of one legacy file. A
// missing or unreadable file, or an unusable path, reads as empty.
func (t *Traffic) readLegacyFile(rel, name string) string {
	dir, err := t.openLegacyDir(rel)
	if err != nil {
		return ""
	}
	defer dir.Close()
	if fi, err := dir.Lstat(name); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	f, err := dir.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLegacyHead))
	if err != nil {
		return ""
	}
	return string(data)
}
