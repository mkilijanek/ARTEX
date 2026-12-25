package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Synthetic sentinels only (#656, B3).

// legacyBody is a body that must survive a head rewrite byte for byte: binary
// bytes, a CRLF blank line of its own and a line shaped like the credential.
var legacyBody = []byte("\x00\x01binary\r\n\r\nProxy-Authorization: body-data-not-a-header\nlast-line-no-eol")

// seedLegacy writes one pre-SQLite exchange: its request.http (head, blank line,
// body), its response.http and its exchanges row. It returns the relative path
// and the rowid.
func seedLegacy(t *testing.T, tr *Traffic, dir, id, head string, mode os.FileMode) (string, int64) {
	t.Helper()
	rel := filepath.Join("legacy.example.com", "legacy", "POST", id)
	if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rel, "request.http"), append([]byte(head+"\r\n"), legacyBody...), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, rel, "request.http"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rel, "response.http"), []byte("HTTP 200\n\nok"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1,'legacy.example.com','POST','/l',?,200,'text/plain',?,2,?)`, id, "http://legacy.example.com/l/"+id, len(legacyBody), rel)
	if err != nil {
		t.Fatal(err)
	}
	rowid, _ := res.LastInsertId()
	return rel, rowid
}

func legacyHead(path string) string {
	return "POST " + path + " HTTP/1.1\r\n" +
		"Host: legacy.example.com\r\n" +
		"Authorization: Bearer " + remE2EToken + "\r\n" +
		"Connection: keep-alive, X-Hop\r\n" +
		"proxy-authorization : " + synthProxyAuth + "\r\n" +
		"Content-Length: 4\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"X-Hop: synthetic-hop-value\r\n"
}

// TestLegacyRequestFilesRewrittenAtomically covers B3: legacy request.http files
// lose the proxy credential in place, keep their body, the other headers and
// their permission bits, the evidence body hash is unchanged, the pass is
// bounded, resumable from its saved position and a no-op when repeated, and it
// never follows a link.
func TestLegacyRequestFilesRewrittenAtomically(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	var rels []string
	for i := range 3 {
		rel, _ := seedLegacy(t, tr, dir, fmt.Sprintf("9-%04d", i), legacyHead(fmt.Sprintf("/l/%d", i)), 0o640)
		rels = append(rels, rel)
	}
	// A clean legacy file is never touched.
	cleanRel, _ := seedLegacy(t, tr, dir, "9-0100", "GET /clean HTTP/1.1\r\nX-K: v\r\n", 0o644)
	cleanBefore, _ := os.Stat(filepath.Join(dir, cleanRel, "request.http"))
	// A request.http that is a link is refused, and its target left alone.
	outside := filepath.Join(t.TempDir(), "outside.http")
	if err := os.WriteFile(outside, []byte(legacyHead("/outside")+"\r\nbody"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkRel, _ := seedLegacy(t, tr, dir, "9-0200", "GET / HTTP/1.1\r\n", 0o644)
	linkPath := filepath.Join(dir, linkRel, "request.http")
	os.Remove(linkPath)
	linked := runtime.GOOS != "windows" && os.Symlink(outside, linkPath) == nil
	// A temporary file left by a crashed rewrite is removed.
	stale := filepath.Join(dir, rels[0], legacyTempPrefix+"crashed")
	if err := os.WriteFile(stale, []byte(synthProxyAuth), 0o600); err != nil {
		t.Fatal(err)
	}

	// The evidence body hash before the rewrite.
	bodyHash := func(id string) [32]byte {
		var sum [32]byte
		err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			b, err := io.ReadAll(e.Request)
			sum = sha256.Sum256(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	want := sha256.Sum256(legacyBody)
	if bodyHash("9-0000") != want {
		t.Fatal("seed: evidence body differs from the written body")
	}

	// One bounded batch, then an interruption: the position is saved.
	tr.remediateBatchRows = 1
	conn, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var stats RemediationStats
	n, last, err := tr.remediateLegacyBatch(context.Background(), conn, 0, &stats)
	if err != nil || n != 1 || stats.LegacyRewritten != 1 {
		t.Fatalf("one batch: n=%d err=%v stats=%+v", n, err, stats)
	}
	if cur, err := legacyCursor(context.Background(), conn); err != nil || cur != last {
		t.Fatalf("saved position %d (%v), want %d", cur, err, last)
	}
	conn.Close()
	if raw, _ := os.ReadFile(filepath.Join(dir, rels[1], "request.http")); !bytes.Contains(raw, []byte(synthProxyCred)) {
		t.Fatal("the batch went past its bound")
	}

	// Resume: a forced pass starts at the saved position and finishes.
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	stats, err = tr.remediateStoredHeads(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.LegacyRewritten != 2 {
		t.Errorf("resumed pass rewrote %d files, want 2 (stats %+v)", stats.LegacyRewritten, stats)
	}
	if linked && stats.LegacyFailed != 1 {
		t.Errorf("a linked request.http must be refused and counted: %+v", stats)
	}
	var cursors int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM maintenance_state WHERE key=?`, stateLegacyCursor).Scan(&cursors); err != nil || cursors != 0 {
		t.Errorf("a completed pass must clear its position (%d, %v)", cursors, err)
	}

	for i, rel := range rels {
		path := filepath.Join(dir, rel, "request.http")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
		assertHeadClean(t, fmt.Sprintf("legacy file %d head", i), head)
		wantFile := strings.Replace(legacyHead(fmt.Sprintf("/l/%d", i)), "proxy-authorization : "+synthProxyAuth+"\r\n", "", 1) + "\r\n" + string(legacyBody)
		if string(raw) != wantFile {
			t.Errorf("legacy file %d: head not filtered exactly, or body/other headers changed", i)
		}
		if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
			t.Errorf("legacy file %d: mode %v, want 0640", i, fi.Mode().Perm())
		}
		if bodyHash(fmt.Sprintf("9-%04d", i)) != want {
			t.Errorf("legacy file %d: evidence body hash changed", i)
		}
		temps, _ := filepath.Glob(filepath.Join(dir, rel, legacyTempPrefix+"*"))
		if len(temps) != 0 {
			t.Errorf("legacy dir %d: %d temporary files left", i, len(temps))
		}
	}
	if cleanAfter, _ := os.Stat(filepath.Join(dir, cleanRel, "request.http")); !os.SameFile(cleanBefore, cleanAfter) || !cleanAfter.ModTime().Equal(cleanBefore.ModTime()) {
		t.Error("a clean legacy file was rewritten")
	}
	if linked {
		if raw, _ := os.ReadFile(outside); !bytes.Contains(raw, []byte(synthProxyCred)) {
			t.Error("the rewrite followed a link out of the store")
		}
	}

	// Repeated: nothing left to do.
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	stats, err = tr.remediateStoredHeads(context.Background())
	if err != nil || stats.LegacyRewritten != 0 {
		t.Errorf("repeated pass: err=%v stats=%+v", err, stats)
	}
}

// TestLegacyIndexCommittedBeforeFileRewrite covers the order of a legacy batch:
// the index entry is fixed from the file as it still is, and the file is
// rewritten only after that commit. A pass interrupted after the commit (index
// clean, file dirty) is finished by the next one.
func TestLegacyIndexCommittedBeforeFileRewrite(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	if !tr.fts {
		t.Skip("driver build without FTS5")
	}
	head := legacyHead("/crash")
	rel, rowid := seedLegacy(t, tr, dir, "9-0300", head, 0o644)
	if _, err := tr.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, "http://legacy.example.com/l/9-0300\n"+head); err != nil {
		t.Fatal(err)
	}
	if bodySearch(t, tr, synthProxyCred) == 0 {
		t.Fatal("seed: the index entry does not hold the credential")
	}
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.remediateStoredHeads(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := bodySearch(t, tr, synthProxyCred); n != 0 {
		t.Errorf("index entry still holds the credential (%d rows)", n)
	}
	if n := bodySearch(t, tr, remE2EToken); n != 1 {
		t.Errorf("rebuilt entry lost the end-to-end header (%d rows)", n)
	}
	// Interrupted after the commit: the file is dirty again, the index clean.
	path := filepath.Join(dir, rel, "request.http")
	if err := os.WriteFile(path, append([]byte(head+"\r\n"), legacyBody...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	stats, err := tr.remediateStoredHeads(context.Background())
	if err != nil || stats.LegacyRewritten != 1 {
		t.Fatalf("resumed pass: err=%v stats=%+v", err, stats)
	}
	if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(synthProxyCred)) {
		t.Error("resumed pass left the file dirty")
	}
}
