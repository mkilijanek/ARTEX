package traffic

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rawResidue lists the byte patterns of the synthetic proxy credential that must
// not survive in the index files once remediation completes. Failures name a
// pattern by index, never by value. Other hop-by-hop headers are evidence under
// the B1 policy and stay.
var rawResidue = []string{synthProxyCred, "Proxy-Authorization"}

// indexFiles returns the raw bytes of the SQLite store and its side files.
func indexFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		data, err := os.ReadFile(filepath.Join(dir, "_index", "index.sqlite"+suffix))
		if err == nil {
			out["index.sqlite"+suffix] = data
		}
	}
	return out
}

func countResidue(files map[string][]byte) map[string]int {
	hits := map[string]int{}
	for name, data := range files {
		for i, pat := range rawResidue {
			if n := bytes.Count(data, []byte(pat)); n > 0 {
				hits[fmt.Sprintf("%s pattern %d", name, i)] += n
			}
		}
	}
	return hits
}

// sentinelTrigrams are the trigram-index terms (trigram folds case) of the
// credential that occur nowhere in the end-to-end text the store keeps.
func sentinelTrigrams(keep string) []string {
	cred := strings.ToLower(synthProxyCred)
	keep = strings.ToLower(keep)
	var out []string
	for i := 0; i+3 <= len(cred); i++ {
		if tg := cred[i : i+3]; !strings.Contains(keep, tg) {
			out = append(out, tg)
		}
	}
	return out
}

// vocabDocs returns, per term, how many documents of ex_fts hold it, tombstoned
// documents in unmerged segments included. It reads a copy of the closed store,
// so the vocab table never touches the store itself.
func vocabDocs(t *testing.T, dir string, terms []string) []int {
	t.Helper()
	cp := filepath.Join(t.TempDir(), "copy.sqlite")
	for _, suffix := range []string{"", "-wal"} {
		src, err := os.ReadFile(filepath.Join(dir, "_index", "index.sqlite"+suffix))
		if err != nil {
			continue
		}
		if err := os.WriteFile(cp+suffix, src, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", cp)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE VIRTUAL TABLE temp.v USING fts5vocab(main, ex_fts, 'row')`); err != nil {
		t.Fatal(err)
	}
	out := make([]int, len(terms))
	for i, tg := range terms {
		if err := db.QueryRow(`SELECT coalesce(sum(doc),0) FROM temp.v WHERE term=?`, tg).Scan(&out[i]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// seedRawStore writes total pre-#656 rows for host and closes the store with
// user_version reset, as an upgraded store would be found. The positive
// controls show the seeded files hold the credential bytes and index terms.
func seedRawStore(t *testing.T, dir, host string, total int, deleteBeforeUpgrade bool) []string {
	t.Helper()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		tr.Close()
		t.Skip("driver build without FTS5")
	}
	for i := range total {
		seedPreFix(t, tr, fmt.Sprintf("9-%05d", i), host, preFixHead(fmt.Sprintf("/r/%d", i)), []byte(remReqBody), []byte("ok"), "", "ok")
	}
	if deleteBeforeUpgrade {
		// Deleted before the upgrade: no live row is left to rewrite, but the
		// deleted heads linger in the file.
		if _, err := tr.DeleteHost(host); err != nil {
			t.Fatal(err)
		}
		seedPreFix(t, tr, "9-keep", "kept.example.com", "GET /k HTTP/1.1\nAuthorization: Bearer "+remE2EToken+"\n", nil, []byte("ok"), "", "ok")
	}
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if len(countResidue(indexFiles(t, dir))) == 0 {
		t.Fatal("seed is not a pre-#656 store: no credential bytes in the index files")
	}
	terms := sentinelTrigrams(sanitizeStoredHead(preFixHead("/r/0")) + remReqBody + "http://" + host + "/p/9-00000\nHTTP 200\nContent-Type: text/plain\nok")
	if len(terms) == 0 {
		t.Fatal("no credential-only trigram to look for")
	}
	if !deleteBeforeUpgrade {
		for i, docs := range vocabDocs(t, dir, terms) {
			if docs == 0 {
				t.Fatalf("seed is not a pre-#656 store: index term %d absent", i)
			}
		}
	}
	return terms
}

func assertNoRawResidue(t *testing.T, dir string, terms []string) {
	t.Helper()
	for where, n := range countResidue(indexFiles(t, dir)) {
		t.Errorf("raw residue after remediation: %s occurs %d times", where, n)
	}
	for i, docs := range vocabDocs(t, dir, terms) {
		if docs != 0 {
			t.Errorf("index term %d of the credential is still in %d documents", i, docs)
		}
	}
}

// TestRemediationLeavesNoRawResidue checks the file bytes, not only what SQL
// returns. Pre-#656 heads also survive as stale bytes in the unused part of
// live pages (left by b-tree splits) and in free pages, which secure_delete
// does not reach; after the pass the credential must be in neither the main
// database file nor the WAL, and the trigram index must hold none of its terms.
func TestRemediationLeavesNoRawResidue(t *testing.T) {
	dir := t.TempDir()
	// More than one batch, and enough rows to split the b-tree root.
	terms := seedRawStore(t, dir, "raw.example.com", remediateBatch+10, false)

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	if got := userVersion(t, tr); got != indexPurged {
		t.Fatalf("user_version = %d, want %d (VACUUM must keep it)", got, indexPurged)
	}
	if n := bodySearch(t, tr, remE2EToken); n == 0 {
		t.Error("end-to-end header no longer searchable after compaction")
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoRawResidue(t, dir, terms)

	// A completed pass is not repeated: the next open neither scans nor compacts.
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	defer tr.Close()
	stats, err := tr.remediateStoredHeads(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if stats != (RemediationStats{}) {
		t.Errorf("completed remediation ran again: %+v", stats)
	}
}

// TestRemediationCompactsStoreWithOnlyDeletedHeads: every affected row was
// deleted before the upgrade, so nothing is left to rewrite, yet the deleted
// heads are still in the file. The pass must compact it rather than skip.
func TestRemediationCompactsStoreWithOnlyDeletedHeads(t *testing.T) {
	dir := t.TempDir()
	terms := seedRawStore(t, dir, "gone.example.com", 40, true)

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	if got := userVersion(t, tr); got != indexPurged {
		t.Fatalf("user_version = %d, want %d", got, indexPurged)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoRawResidue(t, dir, terms)
}

func TestReaderHoldsFold(t *testing.T) {
	pat := []byte("proxy-authorization")
	chunk := 1 << 20
	for name, tc := range map[string]struct {
		data string
		want bool
	}{
		"absent":         {strings.Repeat("x", 3*chunk), false},
		"mixed case":     {"aa PROXY-Authorization: x", true},
		"chunk boundary": {strings.Repeat("x", chunk-7) + "Proxy-Authorization", true},
		"second chunk":   {strings.Repeat("x", 2*chunk+5) + "proxy-authorization", true},
		"partial only":   {strings.Repeat("x", chunk-7) + "Proxy-Authorizatio", false},
	} {
		got, err := readerHoldsFold(strings.NewReader(tc.data), pat)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, tc.want)
		}
	}
}

// TestRemediationRunsInBackgroundForLargeStores: a store larger than one batch
// is remediated after Open returns, so startup is not held back; Close stops
// the pass and the next start finishes it.
func TestRemediationRunsInBackgroundForLargeStores(t *testing.T) {
	dir := t.TempDir()
	terms := seedRawStore(t, dir, "bg.example.com", remediateSyncRows+20, false)

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Recording goes on while the pass runs; whether this lands before or after
	// a batch, the pass must still finish. The write takes wmu like record()
	// does: a raw write beside a batch or the VACUUM otherwise waits on SQLite's
	// 5 s busy timeout, which a -race run can exceed (SQLITE_BUSY flake, also
	// on 1c720a86).
	tr.wmu.Lock()
	seedPreFix(t, tr, "9-live", "live.example.com", "GET /live HTTP/1.1\nAuthorization: Bearer "+remE2EToken+"\n", nil, []byte("ok"), "", "ok")
	tr.wmu.Unlock()
	if err := tr.Close(); err != nil { // may cut the pass short
		t.Fatal(err)
	}
	select {
	case <-tr.remediated:
	default:
		t.Fatal("Close returned before the background pass stopped")
	}

	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	if got := userVersion(t, tr); got != indexPurged {
		t.Fatalf("user_version = %d, want %d", got, indexPurged)
	}
	if n := bodySearch(t, tr, synthProxyCred); n != 0 {
		t.Fatalf("credential still searchable in %d rows", n)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	assertNoRawResidue(t, dir, terms)
}
