package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// #914 (GHSA-g4mw-cg56-22h8): the secrets of a custom-tool call are removed from everything
// the recorder stores and indexes. Every test looks at each place a value can end up: the
// url column, the request head, the body, the blob store on disk, the full-text index, and
// an archive export.

func markOf(t *testing.T, tr *Traffic, taskID int64, c ToolCall) (mark, func()) {
	t.Helper()
	addr, end := tr.BeginToolCall(taskID, c)
	if addr == "" {
		t.Fatal("no call address")
	}
	return tr.parseMark("Basic " + basicOf(t, addr)), end
}

func basicOf(t *testing.T, addr string) string {
	t.Helper()
	u, err := url.Parse(addr)
	if err != nil || u.User == nil {
		t.Fatalf("no userinfo in %q", RedactProxyAddr(addr))
	}
	p, _ := u.User.Password()
	return b64(u.User.Username() + ":" + p)
}

// storedEverywhere returns every stored form of every exchange of tr: index columns, bodies, the FTS
// content and every file of the blob store.
func storedEverywhere(t *testing.T, tr *Traffic, dir string) string {
	t.Helper()
	var all strings.Builder
	rows, err := tr.db.Query(`SELECT e.url, e.url_template, COALESCE(b.req_head,''), COALESCE(b.req_body,''), COALESCE(b.resp_head,''), COALESCE(b.resp_body,'') FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a, b, c, d, e, f string
		if err := rows.Scan(&a, &b, &c, &d, &e, &f); err != nil {
			t.Fatal(err)
		}
		all.WriteString(strings.Join([]string{a, b, c, d, e, f}, "\n"))
	}
	rows.Close()
	if tr.fts {
		frows, err := tr.db.Query(`SELECT content FROM ex_fts`)
		if err != nil {
			t.Fatal(err)
		}
		for frows.Next() {
			var c string
			_ = frows.Scan(&c)
			all.WriteString("\n" + c)
		}
		frows.Close()
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(p, "_blobs") {
			if b, err := os.ReadFile(p); err == nil {
				all.Write(b)
			}
		}
		return nil
	})
	return all.String()
}

func assertAbsent(t *testing.T, where, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s holds the secret %q", where, s)
		}
	}
}

func TestRedactFormTable(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"a=1&b=2", "a=1&b=2", true},
		{"user=bob&password=hunter2hunter2", "user=bob&password=" + url.QueryEscape(RedactedValue), true},
		{"PASSWD=x&Token=y&api_key=z&secret=s&authorization=a", strings.Join([]string{"PASSWD", "Token", "api_key", "secret", "authorization"}, "=R&") + "=R", true},
		{"user%5Bpassword%5D=x", "user%5Bpassword%5D=R", true},
		{"pass%77ord=x", "pass%77ord=R", true},
		{"password", "password=R", true},
		{"note=hello+world&x=%41", "note=hello+world&x=%41", true},
		{"a=1;password=x", "", false},
		{"%zz=1", "", false},
		{"a=1&\x00", "", false},
		{"", "", true},
	} {
		got, ok := RedactForm(c.in)
		want := strings.ReplaceAll(c.want, "=R", "="+url.QueryEscape(RedactedValue))
		if ok != c.ok || (ok && got != want) {
			t.Errorf("RedactForm(%q) = %q, %v; want %q, %v", c.in, got, ok, want, c.ok)
		}
	}
}

func TestRedactBodyTable(t *testing.T) {
	const j, f = "application/json", "application/x-www-form-urlencoded"
	for _, c := range []struct {
		name, ct, in, want string
		ok                 bool
	}{
		{"nested key", j, `{"user":"bob","auth":{"password":"hunter2","x":[1,2]},"n":12345678901234567890}`, `{"user":"bob","auth":"` + RedactedValue + `","n":12345678901234567890}`, true},
		{"key order and html kept", j, `{"z":"<a>","a":{"token":["x",{"y":1}]}}`, `{"z":"<a>","a":{"token":"` + RedactedValue + `"}}`, true},
		{"array of objects", j, `[{"api_key":"k1"},{"name":"n"}]`, `[{"api_key":"` + RedactedValue + `"},{"name":"n"}]`, true},
		{"structured json type", "application/vnd.api+json; charset=utf-8", `{"secret":1}`, `{"secret":"` + RedactedValue + `"}`, true},
		{"form", f, "a=1&password=p", "a=1&password=" + url.QueryEscape(RedactedValue), true},
		{"repeated key", j, `{"password":"a","password":"b"}`, "", false},
		{"repeated key by case", j, `{"Password":"a","password":"b"}`, "", false},
		{"invalid json", j, `{"a":`, "", false},
		{"truncated json", j, `{"a":"b"}` + "\n... [truncated by extension]", "", false},
		{"trailing data", j, `{"a":1} {"b":2}`, "", false},
		{"not utf-8", j + "; charset=utf-16", `{"a":1}`, "", false},
		{"text/plain", "text/plain", "password=x", "", false},
		{"xml", "text/xml", "<password>x</password>", "", false},
		{"multipart", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n--x--", "", false},
		{"no content type", "", `{"password":"x"}`, "", false},
		{"binary type", "application/octet-stream", "\x00\x01", "", false},
		{"deep", j, strings.Repeat("[", 80) + strings.Repeat("]", 80), "", false},
	} {
		got, ok := RedactBody([]byte(c.in), c.ct)
		if ok != c.ok || (ok && string(got) != c.want) {
			t.Errorf("%s: RedactBody = %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestMarkedCallSecretsAreNotStoredOrIndexed(t *testing.T) {
	tr, dir := openTraffic(t)
	const (
		tokenQ  = "tok-query-1234567890"
		pass    = "pw-form-1234567890"
		keyJSON = "key-json-1234567890"
		ui      = "userinfo-pass-12345"
		hdr     = "Bearer hdr-secret-1234567890"
		echoed  = "echo-secret-1234567890"
	)
	m, end := markOf(t, tr, 5, ToolCall{Headers: map[string]string{"Authorization": hdr}, Secrets: []string{hdr, "hdr-secret-1234567890", echoed}})
	defer end()
	secrets := []string{tokenQ, pass, keyJSON, ui, hdr, "hdr-secret-1234567890", echoed}

	// Query, JSON body (one big enough to spill to the blob store) and userinfo.
	big := `{"note":"` + strings.Repeat("x", maxInlineBody+10) + `","api_key":"` + keyJSON + `","nested":{"password":"` + pass + `"}}`
	f := newFlow("u:"+ui+"@t.example", "POST", "/login?user=bob&token="+tokenQ, []byte(big), []byte(`{"echo":"`+echoed+`","ok":true}`))
	f.Request.Header.Set("Authorization", hdr)
	f.Request.URL.User = url.UserPassword("u", ui)
	tr.recordMarked(f, nil, m)
	// A form body.
	f2 := newFlow("t.example", "POST", "/f", []byte("user=bob&password="+url.QueryEscape(pass)), []byte("ok"), withRespType("text/plain"))
	f2.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tr.recordMarked(f2, nil, m)

	all := storedEverywhere(t, tr, dir)
	assertAbsent(t, "stored data", all, secrets...)
	assertAbsent(t, "stored data (query-escaped)", all, url.QueryEscape(pass))
	for _, want := range []string{"/login", "user=bob", "t.example", `"note"`, "REDACTED by ARTEX"} {
		if !strings.Contains(all, want) {
			t.Errorf("the exchange lost its safe metadata %q", want)
		}
	}
	if n := tr.mustCount(t, `SELECT count(*) FROM exchanges WHERE task_id=5`); n != 2 {
		t.Fatalf("task attribution lost: %d", n)
	}
	// Sizes stay the true sizes.
	if n := tr.mustCount(t, fmt.Sprintf(`SELECT count(*) FROM exchanges WHERE req_len=%d`, len(big))); n != 1 {
		t.Fatalf("the request size must stay the real size")
	}
	// Full-text search cannot find a secret and still finds safe content.
	if hits, err := tr.Search("", 0, 50); err != nil || len(hits) != 2 {
		t.Fatalf("search: %v %d", err, len(hits))
	}
	// An archive export holds none either.
	out := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{"t.example"}, out); err != nil {
		t.Fatal(err)
	}
	var arch strings.Builder
	_ = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			arch.Write(b)
		}
		return nil
	})
	assertAbsent(t, "archive export", arch.String(), secrets...)
}

func (tr *Traffic) mustCount(t *testing.T, q string) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMarkedCallKeepsOnlyMetadataOfABodyItCannotRedact(t *testing.T) {
	for name, c := range map[string]struct{ ct, body string }{
		"unknown type": {"text/plain", "password=hunter2hunter2"},
		"xml":          {"text/xml", "<password>hunter2hunter2</password>"},
		"no type":      {"", "hunter2hunter2"},
		"binary":       {"application/octet-stream", "\x00hunter2hunter2"},
		"truncated":    {"application/json", `{"password":"hunter2hunter2","x":"`},
		"duplicate":    {"application/json", `{"password":"a","Password":"hunter2hunter2"}`},
		"semicolon":    {"application/x-www-form-urlencoded", "a=1;password=hunter2hunter2"},
		"multipart":    {"multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2hunter2\r\n--b--"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, dir := openTraffic(t)
			m, end := markOf(t, tr, 3, ToolCall{})
			defer end()
			f := newFlow("meta.example", "POST", "/p", []byte(c.body), []byte("ok"), withRespType("text/plain"))
			if c.ct == "" {
				f.Request.Header.Del("Content-Type")
			} else {
				f.Request.Header.Set("Content-Type", c.ct)
			}
			tr.recordMarked(f, nil, m)
			all := storedEverywhere(t, tr, dir)
			assertAbsent(t, "stored data", all, "hunter2hunter2")
			var method, host, ct string
			var status, reqLen int
			if err := tr.db.QueryRow(`SELECT method, host, status, req_len, content_type FROM exchanges`).Scan(&method, &host, &status, &reqLen, &ct); err != nil {
				t.Fatal(err)
			}
			if method != "POST" || host != "meta.example" || status != 200 || reqLen != len(c.body) {
				t.Fatalf("the safe metadata was not kept: %s %s %d %d", method, host, status, reqLen)
			}
		})
	}
}

func TestMarkedCallScrubsEncodedAndShortSecrets(t *testing.T) {
	tr, dir := openTraffic(t)
	const long = "p@ss w/rd&1234567890"
	m, end := markOf(t, tr, 1, ToolCall{Secrets: []string{long, "abc"}})
	defer end()
	enc := url.QueryEscape(long)
	// The long secret in every form; "abc" (too short to scrub) in the URL and in a body.
	f := newFlow("e.example", "POST", "/x/"+url.PathEscape(long)+"?note="+enc+"&short=abc", []byte(`{"msg":"see abc here"}`), []byte(`{"r":"`+long+`"}`))
	tr.recordMarked(f, nil, m)
	all := storedEverywhere(t, tr, dir)
	assertAbsent(t, "stored data", all, long, enc, url.PathEscape(long))
	if strings.Contains(all, "short=abc") || strings.Contains(all, "see abc here") {
		t.Errorf("a short secret was stored: %q", all)
	}
}

func TestMarkedCallUserinfoAndDerivedAuthorization(t *testing.T) {
	tr, dir := openTraffic(t)
	basic := "Basic " + b64("bob:sup3r-s3cret-pw")
	m, end := markOf(t, tr, 1, ToolCall{Headers: map[string]string{"Authorization": basic}, Secrets: []string{"bob", "sup3r-s3cret-pw"}})
	defer end()
	f := newFlow("x.example", "GET", "/", nil, []byte("ok"), withRespType("text/plain"))
	f.Request.URL.User = url.UserPassword("bob", "sup3r-s3cret-pw")
	f.Request.Header.Set("Authorization", basic)
	tr.recordMarked(f, nil, m)
	all := storedEverywhere(t, tr, dir)
	assertAbsent(t, "stored data", all, "sup3r-s3cret-pw", b64("bob:sup3r-s3cret-pw"))
}

func TestMarkedCallHeaderAndEchoSecretsInResponse(t *testing.T) {
	tr, dir := openTraffic(t)
	m, end := markOf(t, tr, 1, ToolCall{Headers: map[string]string{"X-Api-Key": "k-1234567890-abcdef"}, Secrets: []string{"k-1234567890-abcdef"}})
	defer end()
	f := newFlow("h.example", "GET", "/", nil, []byte("your key k-1234567890-abcdef"), withRespType("text/plain"))
	f.Request.Header.Set("X-Api-Key", "k-1234567890-abcdef")
	f.Response.Header.Set("X-Echo", "k-1234567890-abcdef")
	tr.recordMarked(f, http.Header{"X-Api-Key": {"k-1234567890-abcdef"}}, m)
	assertAbsent(t, "stored data", storedEverywhere(t, tr, dir), "k-1234567890-abcdef")
}

// An unmarked exchange (the agent's own WebFetch, a shell tool) is recorded as before:
// a password an agent tries against a target is evidence, not a custom-tool secret.
func TestUnmarkedTrafficIsRecordedAsBefore(t *testing.T) {
	tr, dir := openTraffic(t)
	f := newFlow("w.example", "POST", "/login?token=guess1", []byte(`{"password":"admin-guess"}`), []byte("denied"), withRespType("text/plain"))
	tr.recordObserved(f, nil, 4)
	all := storedEverywhere(t, tr, dir)
	for _, want := range []string{"admin-guess", "token=guess1"} {
		if !strings.Contains(all, want) {
			t.Errorf("unmarked traffic lost %q", want)
		}
	}
}

// A call whose registration has ended (or a marker for a call this process never
// registered) still gets the structure-based redaction: never less.
func TestEndedCallStillRedactsByStructure(t *testing.T) {
	tr, dir := openTraffic(t)
	m, end := markOf(t, tr, 1, ToolCall{Secrets: []string{"known-secret-1234567"}})
	end()
	end() // idempotent
	f := newFlow("late.example", "POST", "/p?password=qwerty-late", []byte(`{"token":"tok-late-123456"}`), []byte("ok"), withRespType("text/plain"))
	tr.recordMarked(f, nil, m)
	assertAbsent(t, "stored data", storedEverywhere(t, tr, dir), "qwerty-late", "tok-late-123456")
}

func TestCallMarkerRejectsEveryOtherForm(t *testing.T) {
	tr, _ := openTraffic(t)
	addr, end := tr.BeginToolCall(7, ToolCall{})
	defer end()
	good := basicOf(t, addr)
	user, pass := splitBasic(t, good)
	parts := strings.Split(pass, ".")
	for name, h := range map[string]string{
		"bad mac":       "Basic " + b64(user+":"+parts[0]+"."+strings.Repeat("0", 32)+"."+parts[2]),
		"other call":    "Basic " + b64(user+":"+parts[0]+"."+parts[1]+".0000000000000000"),
		"other task":    "Basic " + b64(user+":8."+parts[1]+"."+parts[2]),
		"uppercase id":  "Basic " + b64(user+":"+parts[0]+"."+parts[1]+"."+strings.ToUpper(parts[2])),
		"four parts":    "Basic " + b64(user+":"+pass+".x"),
		"short call":    "Basic " + b64(user+":"+parts[0]+"."+parts[1]+".abc"),
		"task mac only": "Basic " + b64(user+":"+parts[0]+"."+parts[1]),
	} {
		if m := tr.parseMark(h); m != (mark{}) {
			t.Errorf("%s: accepted as %+v", name, m)
		}
	}
	if m := tr.parseMark("Basic " + good); m.task != 7 || m.call == "" {
		t.Errorf("the good marker was refused: %+v", m)
	}
	// A call without a task is marked too (task 0), and a store without a key marks nothing.
	a0, end0 := tr.BeginToolCall(0, ToolCall{})
	defer end0()
	if m := tr.parseMark("Basic " + basicOf(t, a0)); m.task != 0 || m.call == "" {
		t.Errorf("a call without a task: %+v", m)
	}
	if a, _ := (&Traffic{addr: "127.0.0.1:1"}).BeginToolCall(1, ToolCall{}); a != "" {
		t.Errorf("a store without a key minted %q", RedactProxyAddr(a))
	}
}

func splitBasic(t *testing.T, b64s string) (user, pass string) {
	t.Helper()
	raw, err := decodeB64(b64s)
	if err != nil {
		t.Fatal(err)
	}
	u, p, _ := strings.Cut(raw, ":")
	return u, p
}

// Two calls recording at once each lose only their own secrets, and no secret of either
// ends up stored.
func TestConcurrentCallsKeepTheirOwnSecrets(t *testing.T) {
	tr, dir := openTraffic(t)
	const n = 8
	var wg sync.WaitGroup
	secrets := make([]string, n)
	for i := 0; i < n; i++ {
		secrets[i] = fmt.Sprintf("conc-secret-%02d-abcdefghij", i)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m, end := markOf(t, tr, int64(i+1), ToolCall{Secrets: []string{secrets[i]}})
			defer end()
			for k := 0; k < 5; k++ {
				f := newFlow(fmt.Sprintf("c%d.example", i), "GET", fmt.Sprintf("/p%d?x=%s", k, secrets[i]), nil, []byte("echo "+secrets[i]), withRespType("text/plain"))
				tr.recordMarked(f, nil, m)
			}
		}(i)
	}
	wg.Wait()
	assertAbsent(t, "stored data", storedEverywhere(t, tr, dir), secrets...)
	if got := tr.mustCount(t, `SELECT count(*) FROM exchanges`); got != n*5 {
		t.Fatalf("recorded %d exchanges, want %d", got, n*5)
	}
}

// Through the real proxy, over plain HTTP and intercepted TLS, including a redirect
// hop: the target receives the request as sent (nothing is changed on the wire), the stored
// copy holds no secret, and the marker reaches neither the target nor the store.
func TestCallSecretsThroughTheRecordingProxy(t *testing.T) {
	tr, _ := startRecordingProxy(t)
	dir := tr.dir
	const key = "wire-key-1234567890abc"
	var mu sync.Mutex
	var got []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.URL.String()+"|"+string(b)+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/final?api_key="+key, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	addr, end := tr.BeginToolCall(9, ToolCall{Headers: map[string]string{"Authorization": "Bearer " + key}, Secrets: []string{key}})
	defer end()
	c := proxiedClient(t, tr, addr)
	send := func(base string) {
		req, _ := http.NewRequest("POST", base+"/hop?token="+key, strings.NewReader(`{"password":"`+key+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	send(plain.URL)
	send(strings.Replace(secure.URL, "127.0.0.1", "localhost", 1))
	waitRecorded(t, tr, 4) // two requests, each with a redirect hop
	mu.Lock()
	for _, g := range got {
		if strings.Contains(g, TaskProxyUser) || strings.HasSuffix(g, "|Basic ") {
			t.Errorf("the marker reached the target: %q", g)
		}
	}
	first := got[0]
	mu.Unlock()
	if !strings.Contains(first, "token="+key) || !strings.Contains(first, `"password":"`+key+`"`) || !strings.Contains(first, "Bearer "+key) {
		t.Fatalf("the request on the wire was changed: %q", first)
	}
	assertAbsent(t, "stored data", storedEverywhere(t, tr, dir), key)
	if n := tr.mustCount(t, `SELECT count(*) FROM exchanges WHERE task_id=9`); n != 4 {
		t.Fatalf("task attribution of a marked call: %d of 4", n)
	}
	// Reading the stored request head shows no marker either.
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url LIKE '%/final%' LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	req, _, _ := tr.Get(id)
	if strings.Contains(strings.ToLower(req), "proxy-authorization") || bytes.Contains([]byte(req), []byte(TaskProxyUser)) {
		t.Errorf("the stored head holds the marker: %q", req)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func decodeB64(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	return string(b), err
}

func TestLeaksSeesEscapedForms(t *testing.T) {
	const pw, short = `Se"cr<t value 1`, "Zq9!x"
	p := newProtection(RedactedValue, []string{pw, short})
	for _, s := range []string{
		pw, `Se%22cr%3Ct%20value%201`, `Se%22cr%3ct+value+1`, `Se\"cr\u003ct value 1`, `\u0053e\u0022cr\x3ct value 1`,
		"Se&quot;cr&lt;t value 1", `Se%2522cr%253Ct%2520value%25201`, "S\x00e\x00\"\x00c\x00r\x00<\x00t\x00 \x00v\x00a\x00l\x00u\x00e\x00 \x001\x00",
		"Zq9%21x", `Zq9\u0021x`, "a=Zq9!x",
	} {
		if !p.leaks(s) {
			t.Errorf("leaks(%q) = false", s)
		}
	}
	for _, s := range []string{"", "ordinary text 100% \\ done", "Zq9 x", RedactedValue, bodyNotStored} {
		if p.leaks(s) {
			t.Errorf("leaks(%q) = true", s)
		}
	}
	if newProtection(RedactedValue, []string{"secret"}).leaks(RedactedValue + bodyNotStored) {
		t.Error("a redaction marker counts as a leak")
	}
}

func TestDecodeBody(t *testing.T) {
	var gz, zl, fl, br, zs bytes.Buffer
	for _, w := range []io.WriteCloser{gzip.NewWriter(&gz), zlib.NewWriter(&zl), brotli.NewWriter(&br)} {
		_, _ = io.WriteString(w, "plain text")
		_ = w.Close()
	}
	f, _ := flate.NewWriter(&fl, flate.DefaultCompression)
	_, _ = io.WriteString(f, "plain text")
	_ = f.Close()
	z, _ := zstd.NewWriter(&zs)
	_, _ = io.WriteString(z, "plain text")
	_ = z.Close()
	for enc, b := range map[string][]byte{"gzip": gz.Bytes(), "deflate": zl.Bytes(), "br": br.Bytes(), "zstd": zs.Bytes(), "identity": []byte("plain text")} {
		if got, ok := decodeBody(b, enc); !ok || string(got) != "plain text" {
			t.Errorf("%s: %q %v", enc, got, ok)
		}
	}
	if got, ok := decodeBody(fl.Bytes(), "deflate"); !ok || string(got) != "plain text" {
		t.Errorf("raw deflate: %q %v", got, ok)
	}
	var bomb bytes.Buffer
	w := gzip.NewWriter(&bomb)
	_, _ = w.Write(make([]byte, maxDecodedBody+1))
	_ = w.Close()
	for name, c := range map[string]struct {
		b   []byte
		enc string
	}{"unknown": {[]byte("x"), "compress"}, "damaged": {[]byte("x"), "gzip"}, "truncated": {gz.Bytes()[:gz.Len()-4], "gzip"}, "bomb": {bomb.Bytes(), "gzip"}} {
		if _, ok := decodeBody(c.b, c.enc); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
