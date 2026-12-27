package traffic

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// downgradeSentinel marks the credential a pre-#656 build records after a
// downgrade (synthetic only).
const downgradeSentinel = "SYNTHDOWNGRADESENTINEL0670"

// appendLikeV089m writes n exchanges into a closed store exactly as v0.8.9m's
// record() does (git show v0.8.9m:traffic/traffic.go, insertExchange): INSERT OR
// REPLACE into exchanges with path ”, the raw heads into exchange_bodies, and
// the url, raw heads and bodies into ex_fts at the exchanges rowid. It touches
// neither user_version nor maintenance_state. It returns the ids written.
func appendLikeV089m(t *testing.T, dir, prefix string, n int) []string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var fts bool
	_ = db.QueryRow(`SELECT count(*) > 0 FROM sqlite_master WHERE name='ex_fts'`).Scan(&fts)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var ids []string
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%s-%04d", prefix, i)
		url := "http://downgrade.example.com/d/" + id
		reqHead := "GET /d/" + id + " HTTP/1.1\nHost: downgrade.example.com\nProxy-Authorization: Basic " + downgradeSentinel + "\nX-Marker: dgmarker" + prefix + "\n"
		respHead := "HTTP 200\nContent-Type: text/plain\nProxy-Authentication-Info: rspauth=\"" + downgradeSentinel + "R\"\n"
		res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, time.Now().Unix(), "downgrade.example.com", "GET", "/d/{id}", url, 200, "text/plain", 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		rowid, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, id, reqHead, nil, nil, respHead, []byte("ok"), nil); err != nil {
			t.Fatal(err)
		}
		if fts {
			idx := strings.Join([]string{url, reqHead, "", respHead, "ok"}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ids
}

// openRemediatedStore opens a fresh store with the current code, records n
// clean exchanges through it and closes it, as a store that ran this build.
func openRemediatedStore(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	for i := 0; i < n; i++ {
		seedPreFix(t, tr, fmt.Sprintf("clean-%04d", i), "clean.example.com", "GET /c HTTP/1.1\nHost: clean.example.com\n", nil, nil, "", "")
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func assertDowngradeRowsClean(t *testing.T, tr *Traffic, dir, prefix string) {
	t.Helper()
	rows, err := tr.DB().Query(`SELECT req_head || resp_head FROM exchange_bodies`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		rows.Scan(&h)
		if strings.Contains(h, downgradeSentinel) || strings.Contains(strings.ToLower(h), "proxy-auth") {
			t.Errorf("stored head still holds the credential: %q", h)
		}
	}
	rows.Close()
	if tr.fts {
		for _, term := range []string{downgradeSentinel, downgradeSentinel[:12], downgradeSentinel[6:20], "Basic " + downgradeSentinel[:8], "rspauth", "Proxy-Authorization"} {
			if n := bodySearch(t, tr, term); n != 0 {
				t.Errorf("full-text search for %q still finds %d rows", term, n)
			}
		}
		// Positive control: the rows are indexed and searchable.
		if n := bodySearch(t, tr, "dgmarker"+prefix); n == 0 {
			t.Errorf("positive control: the rewritten rows are not searchable")
		}
	}
	for _, name := range []string{"index.sqlite", "index.sqlite-wal"} {
		f, err := os.Open(filepath.Join(dir, "_index", name))
		if err != nil {
			continue
		}
		found, err := readerHoldsFold(f, []byte(strings.ToLower(downgradeSentinel)))
		f.Close()
		if err != nil || found {
			t.Errorf("%s still holds the credential bytes (err %v)", name, err)
		}
	}
	st := tr.Maintenance()
	if st.LogicalSanitization != StateDone || st.IndexSanitization != StateDone || st.PhysicalCleanup != StateDone {
		t.Errorf("after the catch-up: %+v", st)
	}
}

// TestRemediationCatchesRowsFromDowngrade (#670 review F1): a store remediated
// by this build, then recorded into by v0.8.9m after a downgrade, is cleaned at
// the next start of this build, and the cleanup is not reported done until it is.
func TestRemediationCatchesRowsFromDowngrade(t *testing.T) {
	dir := openRemediatedStore(t, 3)
	appendLikeV089m(t, dir, "small", 5)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	assertDowngradeRowsClean(t, tr, dir, "small")
}

// TestRemediationCatchUpNotDoneWhilePending holds a background catch-up at its
// start: status must not say done, and body search must be off.
func TestRemediationCatchUpNotDoneWhilePending(t *testing.T) {
	dir := openRemediatedStore(t, 2)
	appendLikeV089m(t, dir, "bg", remediateSyncRows+20)
	release := make(chan struct{})
	started := make(chan struct{})
	// The wait is bounded so that a pass run inline (inside Open) cannot hang
	// the test; the assertions below then fail instead.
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
	st := tr.Maintenance()
	if st.LogicalSanitization == StateDone || st.IndexSanitization == StateDone || st.LogicalPendingReason != ReasonUnremediatedRows {
		t.Errorf("pending catch-up reported as %+v", st)
	}
	if tr.ftsReady.Load() {
		t.Error("body search served while rows above the high-water mark are unscanned")
	}
	close(release)
	<-tr.remediated
	assertDowngradeRowsClean(t, tr, dir, "bg")
}

// TestRemediationCatchesReusedRowids: v0.8.9m deletes the newest rows (a host
// delete) and its next rows reuse their rowids, below the high-water mark.
func TestRemediationCatchesReusedRowids(t *testing.T) {
	dir := openRemediatedStore(t, 4)
	db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE id IN ('clean-0002','clean-0003'))`,
		`DELETE FROM exchange_bodies WHERE id IN ('clean-0002','clean-0003')`,
		`DELETE FROM exchanges WHERE id IN ('clean-0002','clean-0003')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	appendLikeV089m(t, dir, "reuse", 3)
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	<-tr.remediated
	assertDowngradeRowsClean(t, tr, dir, "reuse")
}

// TestRemediationHighWaterSteadyState: reopening a store only this build wrote
// rewrites nothing and changes no cleanup state; a fresh store stays not_needed.
func TestRemediationHighWaterSteadyState(t *testing.T) {
	dir := openRemediatedStore(t, 3)
	for i := 0; i < 2; i++ {
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		<-tr.remediated
		st := tr.Maintenance()
		if st.LogicalSanitization != StateDone || st.PhysicalCleanup != StateNotNeeded || !tr.ftsReady.Load() && tr.fts {
			t.Fatalf("reopen %d: %+v", i, st)
		}
		if from, err := catchUpFrom(t.Context(), tr.DB()); err != nil || from != -1 {
			t.Fatalf("reopen %d: catchUpFrom = %d, %v; want -1", i, from, err)
		}
		// Rows recorded in this session are covered by the mark at close.
		seedPreFix(t, tr, fmt.Sprintf("session-%d", i), "clean.example.com", "GET /s HTTP/1.1\nHost: clean.example.com\n", nil, nil, "", "")
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
		// The mark moved at close: the next start has nothing to scan.
		db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		from, err := catchUpFrom(t.Context(), db)
		db.Close()
		if err != nil || from != -1 {
			t.Fatalf("after close %d: catchUpFrom = %d, %v; want -1", i, from, err)
		}
	}
}
