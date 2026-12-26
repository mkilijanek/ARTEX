package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic sentinels only (#656): the proxy credential is synthProxyAuth
// (hopheaders_test.go); these mark the end-to-end headers and bodies that must
// survive the remediation.
const (
	remE2EToken   = "synthetic-e2e-bearer-0656"
	remCookie     = "synthetic-cookie-0656"
	remReqBody    = "synthetic-request-body-0656"
	remBlobMarker = "synthetic-deep-blob-marker-0656"
)

// preFixHead is a request head as the recording proxy stored it before #656.
func preFixHead(path string) string {
	return "POST " + path + " HTTP/1.1\n" +
		"Authorization: Bearer " + remE2EToken + "\n" +
		"Connection: keep-alive, X-Hop\n" +
		"Content-Type: text/plain\n" +
		"Cookie: session=" + remCookie + "\n" +
		"Proxy-Authorization: " + synthProxyAuth + "\n" +
		"Proxy-Connection: keep-alive\n" +
		"X-Hop: synthetic-hop-value\n"
}

// seedPreFix writes one exchange the way a pre-#656 build did: the head is
// stored and indexed verbatim, bypassing every sanitizer. It returns the
// exchange's rowid.
func seedPreFix(t *testing.T, tr *Traffic, id, host, head string, reqBody []byte, respBody []byte, respBlob string, respIndex string) int64 {
	t.Helper()
	url := "http://" + host + "/p/" + id
	res, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1,?,'POST','/p/{id}',?,200,'text/plain',?,?,'')`, id, host, url, len(reqBody), len(respBody))
	if err != nil {
		t.Fatal(err)
	}
	rowid, _ := res.LastInsertId()
	var blob any
	if respBlob != "" {
		blob = respBlob
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,NULL,'HTTP 200
Content-Type: text/plain
',?,?)`, id, head, reqBody, respBody, blob); err != nil {
		t.Fatal(err)
	}
	if tr.fts {
		idx := indexContent(url, head, string(reqBody), "HTTP 200\nContent-Type: text/plain\n", respIndex)
		if _, err := tr.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			t.Fatal(err)
		}
	}
	return rowid
}

func bodySearch(t *testing.T, tr *Traffic, term string) int {
	t.Helper()
	rows, err := tr.query("", "", term, 0, 10)
	if err != nil {
		t.Fatalf("body search: %v", err)
	}
	return len(rows)
}

// oracleTerms are what the #662 review used to walk the credential out of the
// trigram index one character at a time: substrings, a prefix with the scheme,
// the whole value, and the header name. The other hop-by-hop headers of
// preFixHead (Connection, Proxy-Connection, X-Hop) are evidence under the B1
// policy and must stay searchable (see the positive controls).
var oracleTerms = []string{synthProxyCred[:10], "Basic c3l", synthProxyCred, synthProxyAuth, "Proxy-Authorization"}

func reopen(t *testing.T, tr *Traffic, dir string) *Traffic {
	t.Helper()
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-fresh.remediated
	t.Cleanup(func() { fresh.Close() })
	return fresh
}

func userVersion(t *testing.T, tr *Traffic) int {
	t.Helper()
	var v int
	if err := tr.DB().QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestRemediationRemovesHistoricalProxyCredentials seeds a pre-#656 store and
// reopens it. Afterwards the credential cannot be found by substring search,
// is gone from the stored heads, and no read path returns it; end-to-end
// headers and bodies are still stored and searchable.
func TestRemediationRemovesHistoricalProxyCredentials(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		t.Skip("driver build without FTS5")
	}
	host := "old.example.com"
	seedPreFix(t, tr, "1-0001", host, preFixHead("/inline"), []byte(remReqBody), []byte("ok"), "", "ok")

	// A response that spilled to the blob store before #656: the index held
	// the whole body, the row only a preview.
	big := strings.Repeat("a", maxInlineBody) + remBlobMarker
	sum := sha256.Sum256([]byte(big))
	hash := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(filepath.Join(dir, "_blobs", "sha256", hash[:2]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	seedPreFix(t, tr, "1-0002", host, preFixHead("/blob"), nil, []byte(big[:blobPreview]), hash, big)

	// A pre-#656 browser-extension head whose header value held a blank line:
	// the credential line sits after it, where sanitizeRequestHead sees body.
	injected := "GET /ext HTTP/1.1\nx-note: a\n\nproxy-authorization: " + synthProxyAuth + "\n"
	seedPreFix(t, tr, "1-0005", host, injected, nil, []byte("ok"), "", "ok")

	// A clean row must be left alone.
	clean := "GET /clean HTTP/1.1\nAuthorization: Bearer " + remE2EToken + "-clean\n"
	seedPreFix(t, tr, "1-0003", host, clean, nil, []byte("ok"), "", "ok")

	// A body row whose index row is gone is unreachable, but still stored.
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head) VALUES('orphan',?)`, preFixHead("/orphan")); err != nil {
		t.Fatal(err)
	}

	// A legacy row: bodies in the pre-SQLite tree, with an index entry.
	legacyRel := filepath.Join(host, "legacy", "POST", "1-0004")
	if err := os.MkdirAll(filepath.Join(dir, legacyRel), 0o755); err != nil {
		t.Fatal(err)
	}
	legacyReq := preFixHead("/legacy") + "\nlegacy-body"
	if err := os.WriteFile(filepath.Join(dir, legacyRel, "request.http"), []byte(legacyReq), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyRel, "response.http"), []byte("HTTP 200\n\nlegacy-response"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1-0004',1,?,'POST','/legacy','http://old.example.com/legacy',200,'text/plain',0,0,?)`, host, legacyRel)
	if err != nil {
		t.Fatal(err)
	}
	legacyRowID, _ := res.LastInsertId()
	if _, err := tr.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, legacyRowID, "http://old.example.com/legacy\n"+legacyReq); err != nil {
		t.Fatal(err)
	}

	// Positive control: the seeded store is the pre-#656 oracle.
	// Failures name the term by index, never by value.
	for i, term := range oracleTerms {
		if bodySearch(t, tr, term) == 0 {
			t.Fatalf("seed is not a pre-#656 store: oracle term %d not found", i)
		}
	}
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}

	tr = reopen(t, tr, dir)
	if got := userVersion(t, tr); got != indexPurged {
		t.Fatalf("user_version = %d after remediation, want %d", got, indexPurged)
	}
	// Open discards the stats; the merge is checked through a forced re-run below
	// and in TestRemediationMergesOnlyAffectedStores.
	if !tr.ftsReady.Load() {
		t.Fatal("full-text search not enabled after a completed remediation")
	}
	for i, term := range oracleTerms {
		if n := bodySearch(t, tr, term); n != 0 {
			t.Errorf("substring oracle: body search for oracle term %d still hits %d rows", i, n)
		}
		rows, _, err := tr.Page(PageQuery{Query: term, Body: term, RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("traffic UI search for oracle term %d still hits %d rows", i, len(rows))
		}
	}
	// End-to-end headers and bodies are still indexed, the spilled body in full.
	// B1: hop-by-hop evidence (and the header Connection names) survives.
	if n := bodySearch(t, tr, "synthetic-hop-value"); n == 0 {
		t.Error("remediation removed hop-by-hop evidence from the index")
	}
	for term, want := range map[string]int{remE2EToken: 4, remCookie: 3, remReqBody: 1, remBlobMarker: 1, "legacy-response": 1} {
		if got := bodySearch(t, tr, term); got != want {
			t.Errorf("body search %q = %d rows, want %d", term, got, want)
		}
	}

	rows, err := tr.DB().Query(`SELECT id, req_head FROM exchange_bodies`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, head string
		if err := rows.Scan(&id, &head); err != nil {
			t.Fatal(err)
		}
		assertHeadClean(t, "stored req_head "+id, head)
		if id == "1-0003" && head != clean {
			t.Errorf("clean row rewritten: %q", head)
		}
		if id != "1-0003" && id != "1-0005" && (!strings.Contains(head, "Authorization: Bearer "+remE2EToken+"\n") ||
			!strings.Contains(head, "Cookie: session="+remCookie+"\n") || !strings.Contains(head, "Content-Type: text/plain\n")) {
			t.Errorf("remediation lost an end-to-end header of %s:\n%s", id, head)
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	assertExportsClean(t, tr, host, []string{"1-0001", "1-0002", "1-0003", "1-0004", "1-0005"})

	// B3: the legacy file is rewritten under the evidence policy; the body and
	// every other header are kept byte for byte.
	if raw, _ := os.ReadFile(filepath.Join(dir, legacyRel, "request.http")); string(raw) != sanitizeRequestHead(legacyReq) {
		t.Error("legacy request.http was not rewritten to its filtered form")
	} else {
		assertHeadClean(t, "legacy request.http", string(raw))
		if !strings.HasSuffix(string(raw), "\nlegacy-body") || !strings.Contains(string(raw), "X-Hop: synthetic-hop-value\n") {
			t.Error("legacy request.http lost its body or an evidence header")
		}
	}

	// Idempotent: a forced re-run finds nothing left to change.
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	stats, err := tr.remediateStoredHeads(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Rewritten != 0 || stats.Reindexed != 0 || stats.LegacyRewritten != 0 || stats.LegacyFailed != 0 || stats.Scanned == 0 {
		t.Errorf("re-run changed data: %+v", stats)
	}
	// Once marked complete, the pass does not even scan.
	stats, err = tr.remediateStoredHeads(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats != (RemediationStats{}) {
		t.Errorf("completed remediation scanned again: %+v", stats)
	}
}

// TestRemediationIsBoundedAndResumable checks that one batch commits at most
// remediateBatch rows, that an interrupted pass leaves body search disabled,
// and that the next pass finishes the rest.
func TestRemediationIsBoundedAndResumable(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		t.Skip("driver build without FTS5")
	}
	total := remediateBatch + 44
	for i := range total {
		id := fmt.Sprintf("2-%04d", i)
		seedPreFix(t, tr, id, "bulk.example.com", preFixHead("/b"), nil, []byte("ok"), "", "ok")
	}
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	tr.ftsReady.Store(false)
	conn, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var stats RemediationStats
	n, _, err := tr.remediateBodyBatch(context.Background(), conn, 0, &stats)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if n != remediateBatch || stats.Rewritten != remediateBatch {
		t.Fatalf("one batch: n=%d stats=%+v, want %d rows", n, stats, remediateBatch)
	}
	var dirty int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE '%Proxy-Authorization%'`).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty != total-remediateBatch {
		t.Fatalf("%d dirty rows after one batch, want %d", dirty, total-remediateBatch)
	}
	// Interrupted here: search must refuse body terms rather than serve the oracle.
	if _, err := tr.query("bulk.example.com", "", synthProxyCred, 0, 10); err == nil {
		t.Fatal("body search served before the remediation completed")
	}

	// Resume, as the next Open would.
	tr = reopen(t, tr, dir)
	if got := userVersion(t, tr); got != indexPurged {
		t.Fatalf("user_version = %d, want %d", got, indexPurged)
	}
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE '%Proxy-Authorization%'`).Scan(&dirty); err != nil {
		t.Fatal(err)
	}
	if dirty != 0 {
		t.Fatalf("%d dirty rows after resume", dirty)
	}
	if n := bodySearch(t, tr, synthProxyCred); n != 0 {
		t.Fatalf("credential still searchable in %d rows", n)
	}
	if n := bodySearch(t, tr, remE2EToken); n != 10 { // query caps at 10
		t.Fatalf("end-to-end header search = %d rows, want 10", n)
	}
}

// TestRemediationMergesOnlyAffectedStores: a store with no affected rows is
// marked complete without the full index merge; one with affected rows is
// merged, also when the pass that rewrote them was interrupted.
func TestRemediationMergesOnlyAffectedStores(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("driver build without FTS5")
	}
	seedPreFix(t, tr, "3-0001", "clean.example.com", "GET / HTTP/1.1\nAuthorization: Bearer "+remE2EToken+"\n", nil, []byte("ok"), "", "ok")
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	stats, err := tr.remediateStoredHeads(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Merged || stats.Rewritten != 0 || userVersion(t, tr) != indexPurged || !tr.ftsReady.Load() {
		t.Fatalf("clean store: stats=%+v user_version=%d", stats, userVersion(t, tr))
	}

	seedPreFix(t, tr, "3-0002", "dirty.example.com", preFixHead("/d"), nil, []byte("ok"), "", "ok")
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	conn, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var partial RemediationStats
	if _, _, err := tr.remediateBodyBatch(context.Background(), conn, 0, &partial); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if partial.Rewritten != 1 || userVersion(t, tr) != rewriting {
		t.Fatalf("interrupted batch: stats=%+v user_version=%d", partial, userVersion(t, tr))
	}
	// The resumed pass finds nothing left to rewrite but must still merge.
	stats, err = tr.remediateStoredHeads(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !stats.Merged || stats.Rewritten != 0 || userVersion(t, tr) != indexPurged {
		t.Fatalf("resumed pass: stats=%+v user_version=%d", stats, userVersion(t, tr))
	}
}
