package server

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// Regressions of the independent review of #919 (#914, GHSA-g4mw-cg56-22h8). Every secret
// here is a synthetic sentinel.

// A run acting for several tasks (a merged trigger) must not copy one task's traffic into
// another task's finding.
func TestMergedTriggerCannotBindAcrossTasks(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	s.m.traffic.SetReadScope(trafficReadTask)
	prev, _, _ := s.m.pg.GetSetting(settingAgentTrafficBinding)
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingAgentTrafficBinding, prev) })
	found, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	own := *found.TaskID
	_, other := delegateScopeTask(t, s, "other task of the merged trigger")
	seed := func(id string, task int64) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'merged.local','GET','/','http://merged.local/',200,'text/plain',0,2,'',?)`, id, task); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	seed("1700000002-0001", other)
	seed("1700000002-0002", own)
	merged := withTriggerTaskScope(context.Background(), []int64{own, other})
	bind := func(traffic string) bool {
		t.Helper()
		in := fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, f.FindingID, traffic)
		r, err := s.toolBindFindingTraffic().Call(merged, []byte(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		return !r.IsError
	}
	if bind("1700000002-0001") {
		t.Errorf("a merged run copied task %d's exchange into task %d's finding", other, own)
	}
	if !bind("1700000002-0002") {
		t.Errorf("a merged run could not bind the finding's own task's exchange")
	}
}

// reviewCall is a task with stored credentials and a recording custom tool.
type reviewCall struct {
	s      *Server
	tr     *traffic.Traffic
	taskID int64
}

func newReviewCall(t *testing.T, passwords ...string) reviewCall {
	t.Helper()
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.pg.CreateTask("review regression", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	for i, p := range passwords {
		if _, err := m.pg.UpsertTaskCredential(task.ID, db.TaskCredentialInput{Domain: "x.example", Username: fmt.Sprint("u", i), Password: p, Source: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	tr := recordingTraffic(t)
	m.traffic, m.trafficOn = tr, true
	return reviewCall{s: &Server{m: m}, tr: tr, taskID: task.ID}
}

// run sends one custom-tool call and returns what the tool answered and what the newest
// exchange stores.
func (c reviewCall) run(t *testing.T, ctx context.Context, spec map[string]any) (answer string, row reviewRow) {
	t.Helper()
	spec["use_recording_proxy"] = true
	raw, _ := json.Marshal(spec)
	res, err := c.s.runHTTPTool(ctx, raw, map[string]any{}, nil)
	if err != nil || res.IsError {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	if err := c.tr.DB().QueryRow(`SELECT e.id, e.task_id, e.url, x.req_head, COALESCE(x.req_body,''), x.resp_head, COALESCE(x.resp_body,'') FROM exchanges e JOIN exchange_bodies x ON x.id=e.id ORDER BY e.rowid DESC LIMIT 1`).
		Scan(&row.id, &row.task, &row.url, &row.reqHead, &row.reqBody, &row.respHead, &row.respBody); err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), row
}

type reviewRow struct {
	id                                        string
	task                                      int64
	url, reqHead, reqBody, respHead, respBody string
}

func (r reviewRow) all() string {
	return strings.Join([]string{r.url, r.reqHead, r.reqBody, r.respHead, r.respBody}, "\n")
}

// evidence copies the exchange the way a finding binding does, checking it is complete.
func (c reviewCall) evidence(t *testing.T, id string) {
	t.Helper()
	err := c.tr.ReadEvidence(context.Background(), []string{id}, func(e traffic.EvidenceExchange) error {
		for _, b := range []struct {
			r    io.Reader
			want int64
		}{{e.Request, int64(e.ReqLen)}, {e.Response, int64(e.RespLen)}} {
			n, err := io.Copy(io.Discard, b.r)
			if err != nil {
				return err
			}
			if n != b.want {
				return fmt.Errorf("incomplete body: expected %d bytes, read %d", b.want, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Errorf("the redacted exchange cannot be bound as evidence: %v", err)
	}
}

func echoTarget(t *testing.T, contentType, encoding, body string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		if encoding == "" {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", encoding)
		if encoding != "gzip" { // a coding the recorder cannot read
			_, _ = io.WriteString(w, body)
			return
		}
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, body)
		_ = z.Close()
	}))
	t.Cleanup(s.Close)
	agent.AllowLocalURLForTest(t, s.URL) // the panel never-list refuses loopback; this is the exact listener
	return s.URL
}

const reviewPassword = "sentinel-stored-pw-123"

// A retest turn and a trigger conversation have no RunInfo task: the stored credentials of
// the tasks they act for are still removed, and a retest's exchange stays its task's.
func TestCustomToolScrubsCredentialsOfTheTaskTheRunActsFor(t *testing.T) {
	c := newReviewCall(t, reviewPassword)
	target := echoTarget(t, "text/plain", "", "echo "+reviewPassword)
	for name, ctx := range map[string]context.Context{
		"retest":  agent.WithRulesTaskID(context.Background(), c.taskID),
		"trigger": withTriggerTaskScope(context.Background(), []int64{c.taskID}),
	} {
		answer, row := c.run(t, ctx, map[string]any{"method": "POST", "url": target + "/q?search=" + reviewPassword,
			"body": `{"note":"try ` + reviewPassword + ` here"}`, "headers": map[string]string{"Content-Type": "application/json"}})
		if strings.Contains(storedTraffic(t, c.tr), reviewPassword) {
			t.Errorf("%s: the stored credential was recorded: %s", name, row.all())
		}
		if name == "retest" && row.task != c.taskID {
			t.Errorf("retest: exchange recorded for task %d, want %d", row.task, c.taskID)
		}
		if !strings.Contains(answer, reviewPassword) {
			t.Errorf("%s: the answer to the tool must be unchanged", name)
		}
	}
}

// A compressed response is read before it is searched; one that cannot be read is not kept.
func TestCustomToolEncodedResponseIsScrubbed(t *testing.T) {
	c := newReviewCall(t, reviewPassword)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: c.taskID})
	gz := func(enc, body string) reviewRow {
		_, row := c.run(t, ctx, map[string]any{"method": "GET", "url": echoTarget(t, "text/plain", enc, body) + "/gz",
			"headers": map[string]string{"Accept-Encoding": "gzip"}})
		return row
	}
	row := gz("gzip", "echo "+reviewPassword+" done")
	if row.respBody != "echo "+traffic.RedactedValue+" done" || strings.Contains(row.respHead, "Content-Encoding") {
		t.Errorf("gzip echo stored as %q / %q", row.respBody, row.respHead)
	}
	c.evidence(t, row.id)
	row = gz("x-unknown", "echo "+reviewPassword)
	if strings.Contains(row.all(), reviewPassword) || !strings.HasPrefix(row.respBody, "[body not stored by ARTEX") {
		t.Errorf("unreadable coding stored as %q", row.respBody)
	}
	c.evidence(t, row.id)
	// Allowed use: a compressed response without a secret is kept as received.
	row = gz("gzip", "nothing of interest")
	if !strings.HasPrefix(row.respBody, "\x1f\x8b") || !strings.Contains(row.respHead, "Content-Encoding: gzip") {
		t.Errorf("clean gzip response was rewritten: %q / %q", row.respBody, row.respHead)
	}
	c.evidence(t, row.id)
}

// A stored credential too short to replace leaves only safe metadata of any exchange whose
// URL or body holds it.
func TestCustomToolShortCredentialKeepsOnlyMetadata(t *testing.T) {
	const short = "Zq9!x"
	c := newReviewCall(t, short)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: c.taskID})
	echo, clean := echoTarget(t, "text/plain", "", "echo "+short), echoTarget(t, "text/plain", "", "clean answer")
	for name, url := range map[string]string{
		"response body": echo + "/resp",
		"path":          clean + "/path/" + short,
		"encoded query": clean + "/q?v=Zq9%21x",
	} {
		_, row := c.run(t, ctx, map[string]any{"method": "POST", "url": url, "body": "ordinary body", "headers": map[string]string{"Content-Type": "text/plain", "X-Trace": "abcdefghij"}})
		if all := row.all(); strings.Contains(all, "Zq9") || strings.Contains(all, "ordinary body") || strings.Contains(all, "clean answer") || strings.Contains(all, "X-Trace") {
			t.Errorf("%s: more than safe metadata stored: %s", name, all)
		}
		if !strings.Contains(row.reqHead, "Content-Type: text/plain") || row.task != c.taskID {
			t.Errorf("%s: safe metadata lost: task %d, %q", name, row.task, row.reqHead)
		}
		c.evidence(t, row.id)
	}
	if strings.Contains(storedTraffic(t, c.tr), "Zq9") {
		t.Error("the short credential is stored or indexed")
	}
	// Allowed use: an exchange without it is recorded whole.
	_, row := c.run(t, ctx, map[string]any{"method": "GET", "url": clean + "/ok?page=2"})
	if row.respBody != "clean answer" || !strings.Contains(row.url, "/ok?page=2") {
		t.Errorf("clean exchange over-dropped: %s", row.all())
	}
}

// Every JSON spelling of a credential is replaced or, failing that, not stored.
func TestCustomToolJSONEscapedCredentialIsNotStored(t *testing.T) {
	const pw = `P@ss w0rd"<x>\&/é!`
	c := newReviewCall(t, pw)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: c.taskID})
	std, _ := json.Marshal(pw)
	unicode := `"\u0050\u0040\u0073\u0073 w0rd\u0022\u003C\u0078\u003E\u005c\u0026\/\u00e9!"`
	var decoded string
	if err := json.Unmarshal([]byte(unicode), &decoded); err != nil || decoded != pw {
		t.Fatalf("bad fixture: %q %v", decoded, err)
	}
	literal := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(pw)
	clean := echoTarget(t, "text/plain", "", "ok")
	for name, form := range map[string]string{
		"html escaped": string(std), "literal": `"` + literal + `"`, "slash escaped": strings.ReplaceAll(string(std), "/", `\/`), "unicode": unicode,
	} {
		for _, direction := range []string{"request", "response"} {
			spec := map[string]any{"method": "POST", "url": clean + "/ct", "body": `{"note":` + form + `}`, "headers": map[string]string{"Content-Type": "application/json"}}
			if direction == "response" {
				spec = map[string]any{"method": "GET", "url": echoTarget(t, "text/html", "", "var x="+form+";") + "/js"}
			}
			_, row := c.run(t, ctx, spec)
			if all := row.all(); strings.Contains(all, "w0rd") {
				t.Errorf("%s %s: stored %s", direction, name, all)
			}
			c.evidence(t, row.id)
		}
	}
	// Allowed use: other escaped text is kept as sent.
	_, row := c.run(t, ctx, map[string]any{"method": "POST", "url": clean + "/ct", "body": `{ "note": "a\u003cb" }`, "headers": map[string]string{"Content-Type": "application/json"}})
	if row.reqBody != `{ "note": "a\u003cb" }` {
		t.Errorf("clean JSON body rewritten: %q", row.reqBody)
	}
}

// A redirect makes net/http put the previous URL, query included, into Referer.
func TestCustomToolURLHeadersAreRedacted(t *testing.T) {
	c := newReviewCall(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: c.taskID})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			// No body: http.Redirect would repeat the URL in HTML, which is stored as captured.
			w.Header().Set("Location", "/next?access_token=sentinel-location-1#id_token=sentinel-fragment-2")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(target.Close)
	agent.AllowLocalURLForTest(t, target.URL)
	c.run(t, ctx, map[string]any{"method": "GET", "url": target.URL + "/start?page=7&token=sentinel-referer-3"})
	all := storedTraffic(t, c.tr)
	for _, sec := range []string{"sentinel-location-1", "sentinel-fragment-2", "sentinel-referer-3"} {
		if strings.Contains(all, sec) {
			t.Errorf("%s stored: %s", sec, all)
		}
	}
	if !strings.Contains(all, "/next?access_token=") || !strings.Contains(all, "page=7") {
		t.Errorf("URL headers lost their non-secret parts: %s", all)
	}
}

// ingestFor stores exchanges for a task that holds the given credentials.
func ingestFor(t *testing.T, passwords []string, ex ...map[string]any) (*Server, string) {
	t.Helper()
	s, _ := ingestServer(t)
	withIngestScope(t, s)
	token, _ := signJWT(s.jwtKey)
	task, err := s.m.pg.CreateTask("review ingest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	ingestTaskScope = func(*Server, int64) ([]string, []string, error) { return []string{"example.com"}, nil, nil }
	for i, p := range passwords {
		if _, err := s.m.pg.UpsertTaskCredential(task.ID, db.TaskCredentialInput{Domain: "x.example", Username: fmt.Sprint("u", i), Password: p, Source: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ingestResult(t, ingestAs(t, s, token, ingestBody(t, task.ID, ex...))); got.Ingested != len(ex) {
		t.Fatalf("%+v", got)
	}
	return s, storedTraffic(t, s.m.Traffic())
}

// bindable copies every stored exchange the way a finding binding does.
func bindable(t *testing.T, tr *traffic.Traffic) {
	t.Helper()
	rows, err := tr.DB().Query(`SELECT id FROM exchanges`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		reviewCall{tr: tr}.evidence(t, id)
	}
}

func TestIngestEncodedAndShortCredentialsAreNotStored(t *testing.T) {
	const pw, short = `P@ss w0rd"<x>!`, "Zq9!x"
	std, _ := json.Marshal(pw)
	jsonCT := map[string]string{"content-type": "application/json"}
	cases := []map[string]any{
		exchangeJSON("GET", "https://api.example.com/q1?q="+url.QueryEscape(pw), nil, nil, "", ""),
		exchangeJSON("GET", "https://api.example.com/q2/"+url.PathEscape(pw), nil, nil, "", ""),
		exchangeJSON("GET", "https://api.example.com/q3", nil, map[string]string{"content-type": "text/html"}, "", "var x="+string(std)),
		exchangeJSON("POST", "https://api.example.com/q4", jsonCT, nil, `{"note":`+string(std)+`}`, ""),
		exchangeJSON("GET", "https://api.example.com/q5", nil, map[string]string{"content-type": "text/plain"}, "", "hi "+short),
		exchangeJSON("GET", "https://api.example.com/q6/"+short, nil, nil, "", ""),
		exchangeJSON("GET", "https://api.example.com/q7", map[string]string{"X-Note": "n " + short}, nil, "", ""),
		exchangeJSON("GET", "https://api.example.com/q8", nil, map[string]string{"content-type": "text/plain"}, "", "u=\\u0050\\u0040ss w0rd\\u0022<x>!"),
		exchangeJSON("GET", "https://api.example.com/q9?v=Zq9%2521x", nil, nil, "", ""),
		// Allowed use: nothing secret here, so all of it is kept.
		exchangeJSON("POST", "https://api.example.com/ok?page=2", jsonCT, map[string]string{"content-type": "text/plain"}, `{ "note": "plain" }`, "welcome 100%"),
	}
	s, all := ingestFor(t, []string{pw, short}, cases...)
	for _, sec := range []string{"w0rd", "Zq9"} {
		if strings.Contains(all, sec) {
			t.Errorf("stored credential (%s) recorded: %s", sec, all)
		}
	}
	for _, want := range []string{"/ok?page=2", `{ "note": "plain" }`, "welcome 100%", "/q5", "/q4"} {
		if !strings.Contains(all, want) {
			t.Errorf("over-dropped, missing %q", want)
		}
	}
	bindable(t, s.m.Traffic())
}

func TestIngestRedactsURLsInHeaders(t *testing.T) {
	s, all := ingestFor(t, nil,
		exchangeJSON("GET", "https://api.example.com/cb",
			map[string]string{"Referer": "https://u:sentinel-userinfo-0@api.example.com/reset?token=sentinel-referer-1&lang=pl",
				"X-Forwarded-Uri": "/back?api_key=sentinel-relative-2", ":path": "/cb?password=sentinel-path-3"},
			map[string]string{"Location": "https://api.example.com/app?access_token=sentinel-location-4#id_token=sentinel-fragment-5",
				"Refresh":          "0; url=/next?session_token=sentinel-refresh-6",
				"Link":             `</p?secret=sentinel-link-7>; rel="next", <https://api.example.com/p?page=3>; rel="last"`,
				"Content-Location": "doc?return=%2Freset%3Ftoken%3Dsentinel-nested-8",
				"ETag":             `"abc#1"`, "User-Agent": "Mozilla/5.0 (X11; +http://example.com/bot)"}, "", ""))
	for i := 0; i <= 8; i++ {
		for _, kind := range []string{"userinfo", "referer", "relative", "path", "location", "fragment", "refresh", "link", "nested"} {
			if sec := fmt.Sprintf("sentinel-%s-%d", kind, i); strings.Contains(all, sec) {
				t.Errorf("%s recorded or indexed", sec)
			}
		}
	}
	for _, want := range []string{"lang=pl", "page=3", `"abc#1"`, "Mozilla/5.0 (X11; +http://example.com/bot)", "/app?access_token="} {
		if !strings.Contains(all, want) {
			t.Errorf("non-secret header text lost: %q in %s", want, all)
		}
	}
	bindable(t, s.m.Traffic())
}

// A blob left partial by a failed write is refused as evidence; once the same body is
// recorded again the store holds it whole and the exchange binds.
func TestPartialBlobIsRefusedAsEvidence(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	prev, _, _ := s.m.pg.GetSetting(settingAgentTrafficBinding)
	if err := s.m.pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingAgentTrafficBinding, prev) })
	found, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("D", 1<<20)
	sum := sha256.Sum256([]byte(body))
	h := hex.EncodeToString(sum[:])
	p := filepath.Join(s.m.dir, "traffic", "_blobs", "sha256", h[:2], h+".bin")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body[:100]), 0o644); err != nil {
		t.Fatal(err)
	}
	const id = "1700000003-0001"
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'partial.local','GET','/','http://partial.local/',200,'text/plain',0,?,'',?)`, id, len(body), *found.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body,resp_blob) VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?,?)`, id, []byte{}, []byte(body[:100]), h); err != nil {
		t.Fatal(err)
	}
	ctx := withTriggerTaskScope(context.Background(), []int64{*found.TaskID})
	bind := func() (bool, string) {
		t.Helper()
		in := fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, f.FindingID, id)
		r, err := s.toolBindFindingTraffic().Call(ctx, []byte(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		return !r.IsError, r.Flatten()
	}
	if ok, answer := bind(); ok || !strings.Contains(answer, "incomplete") && !strings.Contains(answer, "mismatch") {
		t.Errorf("a partial blob was bound as evidence: %s", answer)
	}
	if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "http://partial.local/again", ResponseBody: body}); err != nil {
		t.Fatal(err)
	}
	if ok, answer := bind(); !ok {
		t.Errorf("the same body arrived again and the blob is still partial: %s", answer)
	}
}
