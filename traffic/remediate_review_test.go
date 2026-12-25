package traffic

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Regression tests for the #670 independent review (R1, R3, R4, R8). Synthetic
// sentinels only.

const reviewSentinel = "SYNTHREVIEWSENTINEL0670"

// TestLegacyFailurePersistsAndBlocksDone (R1): a legacy file that cannot be
// rewritten is counted persistently, keeps logical sanitization pending across
// restarts, also once the store is past mergePending, and is retried at each
// start until it succeeds.
func TestLegacyFailurePersistsAndBlocksDone(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test user cannot write")
	}
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	rel, _ := seedLegacy(t, tr, dir, "9-r1", legacyHead("/r1"), 0o644)
	legacyDir := filepath.Join(dir, rel)
	if err := os.Chmod(legacyDir, 0o555); err != nil { // no temporary file can be created: the rewrite fails
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(legacyDir, 0o755) })
	if _, err := tr.DB().Exec(`PRAGMA user_version=0`); err != nil {
		t.Fatal(err)
	}
	tr = reopen(t, tr, dir)
	st := tr.Maintenance()
	if st.LegacyFilesFailed != 1 || st.LogicalSanitization != StatePending || st.LogicalPendingReason != ReasonLegacyFailed {
		t.Fatalf("after a failed rewrite: %+v", st)
	}
	if v := userVersion(t, tr); v != indexPurged && v != mergePending {
		t.Fatalf("user_version %d", v)
	}
	// Restart with the file still unwritable: still pending, the count is the
	// last pass's (not cumulative), never done.
	tr = reopen(t, tr, dir)
	if st := tr.Maintenance(); st.LegacyFilesFailed != 1 || st.LogicalSanitization != StatePending {
		t.Fatalf("after a restart: %+v", st)
	}
	raw, _ := os.ReadFile(filepath.Join(legacyDir, "request.http"))
	if !strings.Contains(string(raw), synthProxyCred) {
		t.Fatal("seed: the file was rewritten although its directory is read-only")
	}
	// The cause goes away: the next start retries and completes.
	os.Chmod(legacyDir, 0o755)
	tr = reopen(t, tr, dir)
	st = tr.Maintenance()
	if st.LegacyFilesFailed != 0 || st.LogicalSanitization != StateDone || st.LogicalPendingReason != "" {
		t.Fatalf("after the retry: %+v", st)
	}
	raw, _ = os.ReadFile(filepath.Join(legacyDir, "request.http"))
	if strings.Contains(string(raw), synthProxyCred) {
		t.Fatal("the failed file was not retried")
	}
	if _, ok, _ := getState(context.Background(), tr.DB(), stateLegacyFailed); ok {
		t.Fatal("the failure count was not cleared")
	}
}

// TestPolicyChangeRescansRemediatedStore (R3): a store remediated under an
// older evidence policy is scanned again, so the tightened rules reach rows and
// index entries that were already processed; the reviewer's vectors are cleaned
// from the stored heads and the index, and the status is pending until then.
func TestPolicyChangeRescansRemediatedStore(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	<-tr.remediated
	// Rows the v1 rules left as they were (v1 kept both lines with the sentinel).
	digest := "GET /d HTTP/1.1\nProxy-Authorization: Digest username=\"u\"\nuri=\"/a:b\", response=\"" + reviewSentinel + "A\"\nHost: a\n"
	injected := "GET /i HTTP/1.1\nHost: a\n\nProxy-Authorization: Basic A\n" + reviewSentinel + "B\n"
	seedPreFix(t, tr, "r3-d", "r3.example.com", digest, nil, nil, "", "")
	seedPreFix(t, tr, "r3-i", "r3.example.com", injected, nil, nil, "", "")
	// A response head that carries an upstream proxy's Proxy-Authentication-Info (R8).
	seedPreFix(t, tr, "r8-r", "r3.example.com", "GET /r HTTP/1.1\nHost: a\n", nil, nil, "", "")
	respHead := "HTTP 200\nProxy-Authentication-Info: nextnonce=\"" + reviewSentinel + "C\"\nContent-Type: text/plain\n"
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET resp_head=? WHERE id='r8-r'`, respHead); err != nil {
		t.Fatal(err)
	}
	if tr.fts {
		var rowid int64
		tr.DB().QueryRow(`SELECT rowid FROM exchanges WHERE id='r8-r'`).Scan(&rowid)
		tr.DB().Exec(`DELETE FROM ex_fts WHERE rowid=?`, rowid)
		if _, err := tr.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, indexContent("http://r3.example.com/p/r8-r", "GET /r HTTP/1.1\nHost: a\n", "", respHead, "")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.DB().Exec(`UPDATE maintenance_state SET value='artex/evidence-redaction/v1' WHERE key=?`, statePolicy); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, tr); v != indexPurged {
		t.Fatalf("seed: user_version %d", v)
	}
	if st := tr.Maintenance(); st.LogicalSanitization != StatePending || st.LogicalPendingReason != ReasonPolicyChanged {
		t.Fatalf("an outdated policy must not read as done: %+v", st)
	}
	// Before the rescan, readers already serve both heads filtered.
	if req, resp, err := tr.Get("r8-r"); err != nil || strings.Contains(req+resp, reviewSentinel) || !strings.Contains(resp, "Content-Type: text/plain") {
		t.Fatalf("served heads before the rescan: %v", err)
	}
	if req, _, err := tr.Get("r3-d"); err != nil || strings.Contains(req, reviewSentinel) {
		t.Fatalf("served request head before the rescan: %v", err)
	}
	// A legacy exchange whose response.http holds Proxy-Authentication-Info and
	// whose index entry was built from it.
	lrel, lrow := seedLegacy(t, tr, dir, "9-r8", "GET /l HTTP/1.1\r\nHost: legacy.example.com\r\n", 0o644)
	legacyResp := "HTTP 200\nProxy-Authentication-Info: rspauth=\"" + reviewSentinel + "D\"\n\nok"
	if err := os.WriteFile(filepath.Join(dir, lrel, "response.http"), []byte(legacyResp), 0o644); err != nil {
		t.Fatal(err)
	}
	if tr.fts {
		if _, err := tr.DB().Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, lrow, "http://legacy.example.com/l\nGET /l HTTP/1.1\n"+legacyResp); err != nil {
			t.Fatal(err)
		}
	}
	if _, resp, err := tr.Get("9-r8"); err != nil || strings.Contains(resp, reviewSentinel) || !strings.Contains(resp, "ok") {
		t.Fatalf("served legacy response: %v %q", err, resp)
	}
	tr = reopen(t, tr, dir)
	var heads, resps string
	rows, err := tr.DB().Query(`SELECT req_head, resp_head FROM exchange_bodies WHERE id IN ('r3-d','r3-i','r8-r')`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h, r string
		rows.Scan(&h, &r)
		heads += h
		resps += r
	}
	rows.Close()
	if strings.Contains(heads+resps, reviewSentinel) || strings.Contains(strings.ToLower(heads+resps), "proxy-auth") {
		t.Fatalf("the rescan left credential material: %q %q", heads, resps)
	}
	if !strings.Contains(resps, "Content-Type: text/plain") {
		t.Fatal("the response head lost an ordinary header")
	}
	if tr.fts {
		for _, term := range []string{reviewSentinel + "A", reviewSentinel + "B", reviewSentinel + "C", reviewSentinel + "D", "nextnonce", "rspauth", "Proxy-Authentication-Info"} {
			if n := bodySearch(t, tr, term); n != 0 {
				t.Errorf("index still finds %q after the rescan (%d)", term, n)
			}
		}
	}
	st := tr.Maintenance()
	if st.EvidencePolicy != EvidencePolicyVersion || st.LogicalSanitization != StateDone || st.PhysicalCleanup != StateDone {
		t.Fatalf("after the rescan: %+v", st)
	}
	// Served views filter the response head as well.
	_, resp, err := tr.Get("r8-r")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp, reviewSentinel) {
		t.Fatal("served response head holds Proxy-Authentication-Info")
	}
	// A further start with the policy current does nothing.
	tr = reopen(t, tr, dir)
	if st := tr.Maintenance(); st.LogicalSanitization != StateDone || st.PhysicalCleanup != StateDone {
		t.Fatalf("idle restart: %+v", st)
	}
}

// TestLegacyPathThroughDirectoryLinkRefused (R4): a legacy path whose directory
// component is a link is refused for rewriting and reading; the link's target is
// never touched.
func TestLegacyPathThroughDirectoryLinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	<-tr.remediated
	outside := t.TempDir()
	target := filepath.Join(outside, "request.http")
	content := legacyHead("/outside") + "\r\nbody"
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "linked.example.com"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked.example.com", "x")); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("linked.example.com", "x")
	if _, err := tr.rewriteLegacyRequest(rel); err == nil {
		t.Fatal("a path through a directory link must be refused")
	}
	if got := tr.readLegacyFile(rel, "request.http"); got != "" {
		t.Fatal("a path through a directory link was read")
	}
	if raw, _ := os.ReadFile(target); string(raw) != content {
		t.Fatal("the link target was changed")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 1 {
		t.Fatalf("files were created next to the link target: %v", ents)
	}
}

// TestRecordedResponseHeadFiltered (R8): a response that carries an upstream
// proxy's Proxy-Authentication-Info is stored and indexed without it.
func TestRecordedResponseHeadFiltered(t *testing.T) {
	tr, _ := openTraffic(t)
	<-tr.remediated
	tr.record(newFlow("rsp.example.com", "GET", "/r", nil, []byte("ok"), func(f *mproxy.Flow) {
		f.Response.Header.Set("Proxy-Authentication-Info", "nextnonce=\""+reviewSentinel+"E\"")
		f.Response.Header.Set("Proxy-Authenticate", "Basic realm=kept")
	}))
	var resp string
	if err := tr.DB().QueryRow(`SELECT resp_head FROM exchange_bodies`).Scan(&resp); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp, reviewSentinel) || !strings.Contains(resp, "Proxy-Authenticate: Basic realm=kept") {
		t.Fatalf("stored response head: %q", resp)
	}
	if tr.fts && bodySearch(t, tr, reviewSentinel+"E") != 0 {
		t.Fatal("the index holds Proxy-Authentication-Info")
	}
}

// TestLegacyPathThroughLinkInsideTreeRefused (R4): a directory link that stays
// inside the traffic tree is refused too; the file it leads to is not touched.
func TestLegacyPathThroughLinkInsideTreeRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	<-tr.remediated
	real := filepath.Join(dir, "real.example.com", "y")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	content := legacyHead("/inside") + "\r\nbody"
	if err := os.WriteFile(filepath.Join(real, "request.http"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "alias.example.com"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "alias.example.com", "x")); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("alias.example.com", "x")
	if _, err := tr.rewriteLegacyRequest(rel); err == nil {
		t.Fatal("a path through a link inside the tree must be refused")
	}
	if tr.readLegacyFile(rel, "request.http") != "" {
		t.Fatal("a path through a link inside the tree was read")
	}
	if raw, _ := os.ReadFile(filepath.Join(real, "request.http")); string(raw) != content {
		t.Fatal("the file behind the link was changed")
	}
}

// TestLegacyRequestFileLinkInsideTreeRefused (B3, R4): a request.http that is a
// link to another file of the traffic tree is refused; neither the link nor
// its target changes.
func TestLegacyRequestFileLinkInsideTreeRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	<-tr.remediated
	other := filepath.Join(dir, "other.example.com", "z")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	content := legacyHead("/target") + "\r\nbody"
	target := filepath.Join(other, "request.http")
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("link.example.com", "x")
	if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, rel, "request.http")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.rewriteLegacyRequest(rel); err == nil {
		t.Fatal("a request.http that is a link must be refused")
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
	if raw, _ := os.ReadFile(target); string(raw) != content {
		t.Fatal("the link target was changed")
	}
}
