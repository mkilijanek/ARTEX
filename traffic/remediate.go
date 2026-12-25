package traffic

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// Historical-data remediation for #656.
//
// Before #656 the recording proxy stored the client's Proxy-Authorization and
// the other hop-by-hop headers in exchange_bodies.req_head and fed that head to
// the contentless trigram index ex_fts. Every read path now filters the head
// (sanitizeRequestHead), but the index itself cannot be filtered at read time:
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
// Legacy request.http files (exchanges.path != "") are left on disk unchanged:
// every read path filters them, and the pre-SQLite layout never indexed them.
// An index entry for such a row, should one exist, is rebuilt from the
// filtered file.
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
}

// remediateStoredHeads runs the #656 historical-data pass to completion. It is
// called by Open before the recorder serves anything; on success it marks the
// full-text index searchable.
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
	if version == indexPurged {
		t.ftsReady.Store(t.fts)
		return stats, nil
	}
	if version != remediationNone && version != mergePending && version != rewriting {
		return stats, fmt.Errorf("unknown traffic index user_version %d", version)
	}
	// secure_delete overwrites the freed bytes of the old heads and of the index
	// segments the merge discards, instead of leaving them in free pages. It is a
	// per-connection setting, so it is restored before conn returns to the pool.
	if _, err := conn.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
		return stats, err
	}
	defer conn.ExecContext(context.Background(), `PRAGMA secure_delete=OFF`) //nolint:errcheck // best effort on a pooled connection

	if version != mergePending {
		if err := t.remediateBodies(ctx, conn, &stats); err != nil {
			return stats, err
		}
		if err := t.remediateLegacy(ctx, conn, &stats); err != nil {
			return stats, err
		}
		if version == remediationNone && stats.Rewritten == 0 && stats.Reindexed == 0 {
			// Nothing was ever rewritten, so there is no old text to merge away:
			// an upgraded store with no affected rows skips the full merge.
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
	if t.fts {
		// A full merge, once, and only on a store that held affected rows.
		t.wmu.Lock()
		_, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`)
		t.wmu.Unlock()
		if err != nil {
			// Retried on the next start: user_version stays at mergePending.
			log.Printf("[traffic] head remediation: merging the full-text index failed: %v", err)
			return stats, nil
		}
		stats.Merged = true
	}
	if err := setUserVersion(ctx, conn, indexPurged); err != nil {
		return stats, err
	}
	// Old pages also live in the WAL until a checkpoint copies them back.
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		log.Printf("[traffic] head remediation: truncating the WAL failed: %v", err)
	}
	return stats, nil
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
	exRowID   sql.NullInt64
}

// remediateBodies rewrites every exchange_bodies row whose req_head still holds
// a hop-by-hop header, and rebuilds its index entry. Rows are walked by the
// body table's rowid; an UPDATE does not change it.
func (t *Traffic) remediateBodies(ctx context.Context, conn *sql.Conn, stats *RemediationStats) error {
	var after int64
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
	rows, err := tx.QueryContext(ctx, `SELECT b.rowid, b.req_head, e.rowid FROM exchange_bodies b
LEFT JOIN exchanges e ON e.id=b.id WHERE b.rowid > ? ORDER BY b.rowid LIMIT ?`, after, remediateBatch)
	if err != nil {
		return 0, 0, err
	}
	var batch []headRow
	for rows.Next() {
		var r headRow
		if err := rows.Scan(&r.bodyRowID, &r.head, &r.exRowID); err != nil {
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
		if clean == r.head {
			continue
		}
		if !changed {
			if err := markRewriting(ctx, tx); err != nil {
				return 0, 0, err
			}
			changed = true
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exchange_bodies SET req_head=? WHERE rowid=?`, clean, r.bodyRowID); err != nil {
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
	rowID int64
	url   string
	path  string
}

// remediateLegacy handles exchanges whose bodies still live in the pre-SQLite
// tree. Their files are not rewritten (read paths filter them), but if one has
// an index entry it is rebuilt from the filtered file.
func (t *Traffic) remediateLegacy(ctx context.Context, conn *sql.Conn, stats *RemediationStats) error {
	if !t.fts {
		return nil
	}
	var after int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, last, err := t.remediateLegacyBatch(ctx, conn, after, stats)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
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
	rows, err := tx.QueryContext(ctx, `SELECT e.rowid, e.url, e.path FROM exchanges e
WHERE e.rowid > ? AND e.path != '' AND NOT EXISTS (SELECT 1 FROM exchange_bodies b WHERE b.id=e.id)
ORDER BY e.rowid LIMIT ?`, after, remediateBatch)
	if err != nil {
		return 0, 0, err
	}
	var batch []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(&r.rowID, &r.url, &r.path); err != nil {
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
		var indexed int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ex_fts WHERE rowid=?`, r.rowID).Scan(&indexed); err != nil {
			return 0, 0, err
		}
		if indexed == 0 {
			continue
		}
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
		if clean == req {
			continue
		}
		// The file itself is left as it is, so whether the entry still holds a
		// removed line is asked of the index: that keeps a re-run a no-op.
		dirty, err := indexHoldsAny(ctx, tx, r.rowID, removedLines(req, clean))
		if err != nil {
			return 0, 0, err
		}
		if !dirty {
			continue
		}
		if err := mark(); err != nil {
			return 0, 0, err
		}
		resp := t.readLegacyFile(r.path, "response.http")
		if err := replaceIndexEntry(ctx, tx, r.rowID, strings.Join([]string{r.url, clean, resp}, "\n")); err != nil {
			return 0, 0, err
		}
		stats.Reindexed++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return len(batch), batch[len(batch)-1].rowID, nil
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
	if !filepath.IsLocal(rel) {
		return ""
	}
	f, err := os.Open(filepath.Join(t.dir, rel, name))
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
