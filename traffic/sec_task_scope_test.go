package traffic

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// GHSA-g4mw-cg56-22h8 (#842): task attribution of recorded traffic and
// task-scoped agent reads. Synthetic loopback targets and placeholder values
// only.

// scopeFromCtx is the read scope the tests install: the WithTaskScope value.
func scopeFromCtx(tr *Traffic) { tr.SetReadScope(TaskScopeFrom) }

func taskCtx(id int64) context.Context { return WithTaskScope(context.Background(), id) }

func exchangeTask(t *testing.T, tr *Traffic, id string) int64 {
	t.Helper()
	var task int64
	if err := tr.db.QueryRow(`SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&task); err != nil {
		t.Fatal(err)
	}
	return task
}

func idByURLPath(t *testing.T, tr *Traffic, path string) string {
	t.Helper()
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url LIKE ?`, "%"+path).Scan(&id); err != nil {
		t.Fatalf("no exchange recorded for %s: %v", path, err)
	}
	return id
}

// waitRecorded waits until n exchanges are stored: the proxy records before it
// answers, but the commit races the client's read of the response.
func waitRecorded(t *testing.T, tr *Traffic, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, err := tr.Count()
		if err != nil {
			t.Fatal(err)
		}
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded %d exchanges, want %d", got, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func proxiedClient(t *testing.T, tr *Traffic, proxy string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: proxyCAPool(t, tr)},
		DisableKeepAlives: false,
	}}
}

func getOK(t *testing.T, c *http.Client, u string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// TestTaskMarkerAttributesProxiedExchanges records through the real proxy: a
// task's marker attributes its plain-HTTP and intercepted HTTPS exchanges to
// it; no marker, a forged marker or another task's marker with a changed id
// leave the exchange unattributed; the marker never reaches the target or the
// stored head.
func TestTaskMarkerAttributesProxiedExchanges(t *testing.T) {
	tr, _ := startRecordingProxy(t)
	var seen headerLog
	plain := httptest.NewServer(http.HandlerFunc(seen.handler))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(seen.handler))
	defer secure.Close()

	forged := func(user, pass string) string {
		u, _ := url.Parse(tr.ProxyAddr())
		u.User = url.UserPassword(user, pass)
		return u.String()
	}
	mac7 := strings.SplitN(mustPassword(t, tr.TaskProxyAddr(7)), ".", 2)[1]
	cases := []struct {
		name  string
		proxy string
		want  int64
	}{
		{"task7", tr.TaskProxyAddr(7), 7},
		{"task8", tr.TaskProxyAddr(8), 8},
		{"none", tr.ProxyAddr(), 0},
		{"badmac", forged(TaskProxyUser, "7.00000000000000000000000000000000"), 0},
		{"swapped-id", forged(TaskProxyUser, "8."+mac7), 0},
		{"other-user", forged("someone", mustPassword(t, tr.TaskProxyAddr(7))), 0},
	}
	for _, tc := range cases {
		c := proxiedClient(t, tr, tc.proxy)
		getOK(t, c, plain.URL+"/plain-"+tc.name)
		// The MITM certificate names a host, so the loopback target is addressed as localhost.
		base := strings.Replace(secure.URL, "127.0.0.1", "localhost", 1)
		getOK(t, c, base+"/tls-"+tc.name)
		getOK(t, c, base+"/tls2-"+tc.name) // a second request on the same tunnel
	}
	waitRecorded(t, tr, 3*len(cases))
	for _, tc := range cases {
		for _, p := range []string{"/plain-", "/tls-", "/tls2-"} {
			id := idByURLPath(t, tr, p+tc.name)
			if got := exchangeTask(t, tr, id); got != tc.want {
				t.Errorf("%s%s: task_id = %d, want %d", p, tc.name, got, tc.want)
			}
			assertNoHopHeaders(t, "target "+p+tc.name, seen.get(t, p+tc.name))
			req, _, err := tr.Get(id)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(req, TaskProxyUser) || strings.Contains(strings.ToLower(req), "proxy-authorization") {
				t.Errorf("%s%s: the stored request head holds the marker: %q", p, tc.name, req)
			}
		}
	}
}

func mustPassword(t *testing.T, proxy string) string {
	t.Helper()
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		t.Fatalf("no userinfo in %q", proxy)
	}
	p, _ := u.User.Password()
	return p
}

// TestMarkerTaskRejectsEveryOtherForm is the table that keeps the marker check
// from being loosened again.
func TestMarkerTaskRejectsEveryOtherForm(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:1", taskKey: []byte("0123456789abcdef0123456789abcdef")}
	other := &Traffic{addr: "127.0.0.1:1", taskKey: []byte("another-key-another-key-another-")}
	basic := func(user, pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}
	mac := func(tr *Traffic, id string) string { return tr.taskMAC(id) }
	good := basic(TaskProxyUser, "42."+mac(tr, "42"))
	if got := tr.markerTask(good); got != 42 {
		t.Fatalf("valid marker: task %d, want 42", got)
	}
	if got := tr.markerTask("basic " + strings.TrimPrefix(good, "Basic ")); got != 42 {
		t.Fatalf("scheme is case-insensitive: task %d, want 42", got)
	}
	for name, v := range map[string]string{
		"empty":          "",
		"bearer":         "Bearer " + strings.TrimPrefix(good, "Basic "),
		"other user":     basic("artex", "42."+mac(tr, "42")),
		"no mac":         basic(TaskProxyUser, "42"),
		"empty mac":      basic(TaskProxyUser, "42."),
		"wrong mac":      basic(TaskProxyUser, "42."+mac(tr, "43")),
		"other key":      basic(TaskProxyUser, "42."+mac(other, "42")),
		"leading zero":   basic(TaskProxyUser, "042."+mac(tr, "042")),
		"zero":           basic(TaskProxyUser, "0."+mac(tr, "0")),
		"negative":       basic(TaskProxyUser, "-4."+mac(tr, "-4")),
		"non-numeric":    basic(TaskProxyUser, "abc."+mac(tr, "abc")),
		"plus sign":      basic(TaskProxyUser, "+42."+mac(tr, "+42")),
		"bad base64":     "Basic !!!",
		"truncated mac":  basic(TaskProxyUser, "42."+mac(tr, "42")[:16]),
		"uppercased mac": basic(TaskProxyUser, "42."+strings.ToUpper(mac(tr, "42"))),
	} {
		if got := tr.markerTask(v); got != 0 {
			t.Errorf("%s: markerTask = %d, want 0", name, got)
		}
	}
	if got := (&Traffic{}).markerTask(good); got != 0 {
		t.Errorf("a store without a key accepted a marker: %d", got)
	}
	if got := (&Traffic{addr: "127.0.0.1:1"}).TaskProxyAddr(42); got != "http://127.0.0.1:1" {
		t.Errorf("a store without a key minted a marker: %q", got)
	}
	if got := tr.TaskProxyAddr(0); got != "http://127.0.0.1:1" {
		t.Errorf("TaskProxyAddr(0) = %q, want the bare proxy", got)
	}
	if got := RedactProxyAddr(tr.TaskProxyAddr(42)); got != "http://127.0.0.1:1" {
		t.Errorf("RedactProxyAddr = %q, want the bare proxy", got)
	}
}

// seedTasks records one exchange for task 7, one for task 8 and one with no
// task, each with a spilled body, and returns their ids and blob hashes.
func seedTasks(t *testing.T, tr *Traffic) (ids map[int64]string, blobs map[int64]string) {
	t.Helper()
	ids, blobs = map[int64]string{}, map[int64]string{}
	for _, task := range []int64{7, 8, 0} {
		body := strings.Repeat(fmt.Sprintf("placeholder-task-%d ", task), maxInlineBody/15)
		host := fmt.Sprintf("t%d.example", task)
		tr.recordObserved(newFlow(host, "GET", "/p", nil, []byte(body), withRespType("text/plain")), nil, task)
		var id, hash string
		if err := tr.db.QueryRow(`SELECT e.id, b.resp_blob FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.host=?`, host).Scan(&id, &hash); err != nil {
			t.Fatal(err)
		}
		ids[task], blobs[task] = id, hash
	}
	return ids, blobs
}

func TestAgentTrafficToolsScopeToCallerTask(t *testing.T) {
	tr, _ := openTraffic(t)
	scopeFromCtx(tr)
	ids, blobs := seedTasks(t, tr)

	// The caller's own task: listed, readable, blob readable.
	out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_search", map[string]any{"host": "t7.example"})
	if isErr || !strings.Contains(out, ids[7]) {
		t.Fatalf("task 7 cannot list its own exchange: %s", out)
	}
	if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_get", map[string]any{"id": ids[7]}); isErr || !strings.Contains(out, "placeholder-task-7") {
		t.Fatalf("task 7 cannot read its own exchange: %.200s", out)
	}
	if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_blob", map[string]any{"hash": blobs[7]}); isErr || !strings.Contains(out, "placeholder-task-7") {
		t.Fatalf("task 7 cannot read its own blob: %.200s", out)
	}
	if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_search", map[string]any{"host": "t7.example", "body_contains": "placeholder-task-7"}); isErr || !strings.Contains(out, ids[7]) {
		t.Fatalf("task 7 body search misses its own exchange: %s", out)
	}

	// Another task's and no task's exchanges, by every read path.
	for _, other := range []int64{8, 0} {
		host := fmt.Sprintf("t%d.example", other)
		for _, in := range []map[string]any{{"host": host}, {"host": host, "body_contains": fmt.Sprintf("placeholder-task-%d", other)}, {"host": host, "contains": "/p"}} {
			if out, _ := callTrafficTool(t, tr, taskCtx(7), "traffic_search", in); strings.Contains(out, ids[other]) {
				t.Errorf("task 7 listed task %d's exchange with %v: %s", other, in, out)
			}
		}
		if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_get", map[string]any{"id": ids[other]}); !isErr || strings.Contains(out, "placeholder") {
			t.Errorf("task 7 read task %d's exchange: %.200s", other, out)
		}
		if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_blob", map[string]any{"hash": blobs[other]}); !isErr || strings.Contains(out, "placeholder") {
			t.Errorf("task 7 read task %d's blob: %.200s", other, out)
		}
	}
	// A call acting for no task is refused outright.
	for _, name := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if out, isErr := callTrafficTool(t, tr, context.Background(), name, map[string]any{"host": "t7.example", "id": ids[7], "hash": blobs[7]}); !isErr || strings.Contains(out, "placeholder") {
			t.Errorf("%s without a task: error=%v %.120s", name, isErr, out)
		}
	}
	// The panel's own reads are unchanged.
	if rows, err := tr.query("t8.example", "", "", 0, 10); err != nil || len(rows) != 1 {
		t.Errorf("unscoped query: %d rows, %v", len(rows), err)
	}
}

func TestReadEvidenceRefusesAnotherTasksExchange(t *testing.T) {
	tr, _ := openTraffic(t)
	scopeFromCtx(tr)
	ids, _ := seedTasks(t, tr)
	read := func(ctx context.Context, id string) error {
		return tr.ReadEvidence(ctx, []string{id}, func(e EvidenceExchange) error {
			_, err := io.Copy(io.Discard, e.Response)
			return err
		})
	}
	if err := read(taskCtx(7), ids[7]); err != nil {
		t.Fatalf("task 7 cannot bind its own exchange: %v", err)
	}
	for _, other := range []int64{8, 0} {
		if err := read(taskCtx(7), ids[other]); err == nil {
			t.Errorf("task 7 copied task %d's exchange into evidence", other)
		}
	}
	// A mixed batch fails as a whole.
	if err := tr.ReadEvidence(taskCtx(7), []string{ids[7], ids[8]}, func(EvidenceExchange) error { return nil }); err == nil {
		t.Error("a batch with another task's exchange was accepted")
	}
	// The panel binds any exchange.
	for _, id := range ids {
		if err := read(context.Background(), id); err != nil {
			t.Errorf("panel read of %s: %v", id, err)
		}
	}
}

// TestTaskScopedReadsUnderConcurrency runs both tasks' tool calls while the
// proxy records for both, under -race.
func TestTaskScopedReadsUnderConcurrency(t *testing.T) {
	tr, _ := startRecordingProxy(t)
	scopeFromCtx(tr)
	var seen headerLog
	target := httptest.NewServer(http.HandlerFunc(seen.handler))
	defer target.Close()
	const per = 6
	var wg sync.WaitGroup
	for _, task := range []int64{7, 8} {
		wg.Add(2)
		go func(task int64) {
			defer wg.Done()
			c := proxiedClient(t, tr, tr.TaskProxyAddr(task))
			for i := 0; i < per; i++ {
				getOK(t, c, fmt.Sprintf("%s/c%d-%d", target.URL, task, i))
			}
		}(task)
		go func(task int64) {
			defer wg.Done()
			host := strings.Split(strings.TrimPrefix(target.URL, "http://"), ":")[0]
			for i := 0; i < per; i++ {
				out, _ := callTrafficTool(t, tr, taskCtx(task), "traffic_search", map[string]any{"host": host, "limit": 10})
				other := 15 - task
				if strings.Contains(out, fmt.Sprintf("/c%d-", other)) {
					t.Errorf("task %d saw task %d's exchange: %s", task, other, out)
				}
			}
		}(task)
	}
	wg.Wait()
	waitRecorded(t, tr, 2*per)
	for _, task := range []int64{7, 8} {
		var n int
		if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges WHERE task_id=? AND url LIKE ?`, task, fmt.Sprintf("%%/c%d-%%", task)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != per {
			t.Errorf("task %d: %d of its %d exchanges attributed", task, n, per)
		}
	}
}

// TestProtectedHeadersAreNotStored: a custom tool's configured secret headers
// are replaced in the stored head and the full-text index while registered,
// and recorded verbatim again (ordinary target evidence) once released.
func TestProtectedHeadersAreNotStored(t *testing.T) {
	tr, _ := startRecordingProxy(t)
	var seen headerLog
	target := httptest.NewServer(http.HandlerFunc(seen.handler))
	defer target.Close()
	c := proxiedClient(t, tr, tr.TaskProxyAddr(7))
	send := func(path string) {
		req, _ := http.NewRequest("GET", target.URL+path, nil)
		req.Header.Set("Authorization", "Bearer placeholder-secret-token")
		req.Header.Set("X-Api-Key", "placeholder-api-key")
		req.Header.Set("Accept", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	release := tr.ProtectRequestHeaders(map[string]string{"authorization": "Bearer placeholder-secret-token", "X-Api-Key": "placeholder-api-key"})
	again := tr.ProtectRequestHeaders(map[string]string{"Authorization": "Bearer placeholder-secret-token"}) // an overlapping call
	send("/protected")
	waitRecorded(t, tr, 1)
	release()
	send("/still-protected") // the overlapping call has not released yet
	waitRecorded(t, tr, 2)
	again()
	send("/released")
	waitRecorded(t, tr, 3)

	if got := seen.get(t, "/protected").Get("Authorization"); got != "Bearer placeholder-secret-token" {
		t.Errorf("the target did not receive the tool's header: %q", got)
	}
	head := func(path string) string {
		req, _, err := tr.Get(idByURLPath(t, tr, path))
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	p := head("/protected")
	if strings.Contains(p, "placeholder-secret-token") || strings.Contains(p, "placeholder-api-key") || !strings.Contains(p, RedactedSecret) {
		t.Errorf("protected head stored the secret: %q", p)
	}
	if !strings.Contains(p, "Accept: application/json") {
		t.Errorf("an unprotected header was lost: %q", p)
	}
	s := head("/still-protected")
	if strings.Contains(s, "placeholder-secret-token") {
		t.Errorf("an overlapping registration was released early: %q", s)
	}
	if !strings.Contains(s, "placeholder-api-key") {
		t.Errorf("a released header is still redacted: %q", s)
	}
	if r := head("/released"); !strings.Contains(r, "Bearer placeholder-secret-token") {
		t.Errorf("after release, target evidence is no longer recorded verbatim: %q", r)
	}
	if tr.fts && tr.ftsReady.Load() {
		var n int
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote("placeholder-api-key")).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 2 { // /still-protected and /released carry it verbatim
			t.Errorf("full-text rows holding the api key = %d, want 2 (not the protected one)", n)
		}
	}
	var nilTr *Traffic
	nilTr.ProtectRequestHeaders(map[string]string{"A": "b"})() // nil store: no-op
}

// TestTaskIDColumnUpgradeAndRollback: an index written by a build without
// task_id gains the column on Open with its rows unattributed (hidden from
// agents, visible to the panel); a later write by such a build still succeeds
// and stays unattributed; reopening is idempotent.
func TestTaskIDColumnUpgradeAndRollback(t *testing.T) {
	dir := t.TempDir()
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1700000000-0001',1700000000,'old.example','GET','/x','http://old.example/x',200,'text/plain',0,3,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES('1700000000-0001','GET /x HTTP/1.1','','HTTP 200','old')`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	scopeFromCtx(tr)
	if got := exchangeTask(t, tr, "1700000000-0001"); got != 0 {
		t.Fatalf("an upgraded row is attributed to task %d", got)
	}
	if rows, err := tr.query("old.example", "", "", 0, 10); err != nil || len(rows) != 1 {
		t.Fatalf("the panel lost an upgraded row: %d %v", len(rows), err)
	}
	if out, isErr := callTrafficTool(t, tr, taskCtx(7), "traffic_get", map[string]any{"id": "1700000000-0001"}); !isErr {
		t.Fatalf("an agent read an upgraded, unattributed row: %s", out)
	}
	// A rollback to the previous build: its INSERT names the columns it knows.
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1700000000-0002',1700000001,'old.example','GET','/y','http://old.example/y',200,'text/plain',0,3,'')`); err != nil {
		t.Fatalf("a write by the previous build fails on the new schema: %v", err)
	}
	if got := exchangeTask(t, tr, "1700000000-0002"); got != 0 {
		t.Fatalf("a row written by the previous build is attributed to task %d", got)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reopening an upgraded index: %v", err)
	}
	defer tr.Close()
	var idx int
	if err := tr.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_ex_task'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("idx_ex_task: %d %v", idx, err)
	}
}

// TestArchiveKeepsTaskAttribution: a task archive carries each exchange's
// task, and an archive written before attribution restores unattributed.
func TestArchiveKeepsTaskAttribution(t *testing.T) {
	src, _ := openTraffic(t)
	src.recordObserved(newFlow("arch.example", "GET", "/a", nil, []byte("a")), nil, 7)
	out := filepath.Join(t.TempDir(), "traffic")
	if n, err := src.ExportHosts([]string{"arch.example"}, out); err != nil || n != 1 {
		t.Fatalf("export: %d %v", n, err)
	}
	dst, _ := openTraffic(t)
	if n, err := dst.ImportArchive(out); err != nil || n != 1 {
		t.Fatalf("import: %d %v", n, err)
	}
	if got := exchangeTask(t, dst, onlyExchangeID(t, dst)); got != 7 {
		t.Fatalf("restored exchange task = %d, want 7", got)
	}

	legacy := filepath.Join(t.TempDir(), "traffic")
	src2, _ := openTraffic(t)
	src2.record(newFlow("arch2.example", "GET", "/b", nil, []byte("b")))
	if _, err := src2.ExportHosts([]string{"arch2.example"}, legacy); err != nil {
		t.Fatal(err)
	}
	dst2, _ := openTraffic(t)
	if _, err := dst2.ImportArchive(legacy); err != nil {
		t.Fatal(err)
	}
	if got := exchangeTask(t, dst2, onlyExchangeID(t, dst2)); got != 0 {
		t.Fatalf("an unattributed archive restored as task %d", got)
	}
}
