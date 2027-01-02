package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

func recordingTraffic(t *testing.T) *traffic.Traffic {
	t.Helper()
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pln.Addr().String()
	_ = pln.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			return tr
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// storedTraffic is every stored form of every exchange: index, heads, bodies, full-text index.
func storedTraffic(t *testing.T, tr *traffic.Traffic) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT e.url || ' ' || x.req_head || ' ' || COALESCE(x.req_body,'') || ' ' || x.resp_head || ' ' || COALESCE(x.resp_body,'') FROM exchanges e JOIN exchange_bodies x ON x.id=e.id`,
		`SELECT content FROM ex_fts`,
	} {
		rows, err := tr.DB().Query(q)
		if err != nil {
			continue // no full-text index in this build
		}
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			b.WriteString(s + "\n")
		}
		rows.Close()
	}
	return b.String()
}

// TestHTTPToolSecretsInURLAndBodyAreNotRecorded (#914): an HTTP custom tool through the recording
// proxy sends its secrets to the target unchanged, and none of them is stored or indexed: not
// the configured header, not the userinfo (and the Authorization net/http derives from it),
// not a credential-named query value or body field; a body that cannot be redacted safely
// keeps only its metadata.
func TestHTTPToolSecretsInURLAndBodyAreNotRecorded(t *testing.T) {
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	tr := recordingTraffic(t)
	var mu sync.Mutex
	var wire []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		wire = append(wire, r.URL.String()+"|"+string(b)+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("X-Tool-Key"))
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	agent.AllowLocalURLForTest(t, target.URL) // the panel never-list refuses loopback; this is the exact listener
	host := strings.TrimPrefix(target.URL, "http://")

	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 5})
	run := func(spec map[string]any, params map[string]any) {
		t.Helper()
		execRaw, _ := json.Marshal(spec)
		res, err := s.runHTTPTool(ctx, execRaw, params, nil)
		if err != nil || res.IsError {
			t.Fatalf("runHTTPTool: %v %+v", err, res)
		}
	}
	const (
		query = "query-secret-1234567890"
		field = "body-secret-1234567890"
		key   = "header-secret-1234567890"
		ui    = "userinfo-secret-1234567890"
		plain = "xml-secret-1234567890"
	)
	run(map[string]any{
		"method": "POST", "url": "http://bob:" + ui + "@" + host + "/json?user=bob&api_key={k}",
		"headers":             map[string]string{"X-Tool-Key": key},
		"body":                `{"login":"bob","password":"{p}"}`,
		"use_recording_proxy": true,
	}, map[string]any{"k": query, "p": field})
	run(map[string]any{
		"method": "POST", "url": "http://" + host + "/xml",
		"headers":             map[string]string{"Content-Type": "text/xml"},
		"body":                `<login><password>` + plain + `</password></login>`,
		"use_recording_proxy": true,
	}, map[string]any{})

	deadline := time.Now().Add(10 * time.Second)
	for {
		if n, _ := tr.Count(); n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	first := ""
	if len(wire) > 0 {
		first = wire[0]
	}
	mu.Unlock()
	if !strings.Contains(first, "api_key="+query) || !strings.Contains(first, field) || !strings.Contains(first, key) || !strings.Contains(first, "Basic ") {
		t.Fatalf("the request on the wire was changed: %q", first)
	}
	all := storedTraffic(t, tr)
	for _, secret := range []string{query, field, key, ui, plain, "Ym9iOnVzZXJpbmZv"} {
		if strings.Contains(all, secret) {
			t.Errorf("stored traffic holds %q", secret)
		}
	}
	for _, want := range []string{"/json", "user=bob", "/xml"} {
		if !strings.Contains(all, want) {
			t.Errorf("the safe metadata %q was lost", want)
		}
	}
}

// The stored credentials of the task are secret values too: a call that carries one in a
// place no name marks (a free-text query value, a body field named "note") does not store it.
func TestHTTPToolStoredTaskCredentialsAreNotRecorded(t *testing.T) {
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.pg.CreateTask("stored secrets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	const pw = "stored-credential-pw-123"
	if _, err := m.pg.UpsertTaskCredential(task.ID, db.TaskCredentialInput{Domain: "x.example", Username: "bob", Password: pw, Source: "user"}); err != nil {
		t.Fatal(err)
	}
	tr := recordingTraffic(t)
	m.traffic, m.trafficOn = tr, true
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok "+pw) }))
	defer target.Close()
	agent.AllowLocalURLForTest(t, target.URL)
	s := &Server{m: m}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID})
	execRaw, _ := json.Marshal(map[string]any{
		"method": "POST", "url": target.URL + "/q?search=" + pw, "body": `{"note":"try ` + pw + ` here"}`,
		"headers": map[string]string{"Content-Type": "application/json"}, "use_recording_proxy": true,
	})
	if res, err := s.runHTTPTool(ctx, execRaw, map[string]any{}, nil); err != nil || res.IsError {
		t.Fatalf("runHTTPTool: %v %+v", err, res)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if n, _ := tr.Count(); n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	all := storedTraffic(t, tr)
	if strings.Contains(all, pw) {
		t.Fatalf("a stored credential was recorded: %q", all)
	}
	if !strings.Contains(all, "/q") {
		t.Fatalf("nothing was recorded: %q", all)
	}
}

// The transport is built before the call is marked. If capture is switched off in between, the
// transport still aims at the recorder; the call must not be sent unmarked (negative), while a
// call through the operator's own proxy, or with capture on, is fine.
func TestMarkRecordedCallNeverSendsUnprotectedToTheRecorder(t *testing.T) {
	tr := recordingTraffic(t)
	m := &Manager{traffic: tr, trafficOn: true}
	s := &Server{m: m}
	spec := httpExec{UseRecordingProxy: true}
	transport, proxyStr, recording := s.httpProxyTransportTask(spec, 5)
	if transport == nil || !recording || !m.isRecorderProxy(proxyStr) {
		t.Fatalf("setup: transport=%v recording=%v proxy=%s", transport, recording, traffic.RedactProxyAddr(proxyStr))
	}
	// Capture off between the two reads: refused.
	m.trafficOn = false
	if end, err := s.markRecordedCall(5, transport, proxyStr, traffic.ToolCall{Secrets: []string{"s3cret-value-123"}}); err == nil {
		end()
		t.Fatal("a call aimed at the recorder was allowed without a mark")
	}
	// Capture on: marked, and the transport now carries the call marker.
	m.trafficOn = true
	end, err := s.markRecordedCall(5, transport, proxyStr, traffic.ToolCall{Secrets: []string{"s3cret-value-123"}})
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	req, _ := http.NewRequest("GET", "http://target.example/", nil)
	pu, err := transport.Proxy(req)
	if err != nil || pu == nil || pu.User == nil {
		t.Fatalf("the transport does not carry the call marker: %v %v", pu, err)
	}
	if p, _ := pu.User.Password(); strings.Count(p, ".") != 2 {
		t.Fatalf("not a call marker: %d parts", strings.Count(p, ".")+1)
	}
	// The operator's global proxy with capture off records nothing: allowed, unmarked.
	off := &Server{m: &Manager{traffic: tr, trafficOn: false, globalProxy: "http://proxy.example:3128"}}
	tr2, proxy2, rec2 := off.httpProxyTransportTask(spec, 5)
	if tr2 == nil || !rec2 || off.m.isRecorderProxy(proxy2) {
		t.Fatalf("global proxy setup: %v %v %s", tr2, rec2, proxy2)
	}
	if end2, err := off.markRecordedCall(5, tr2, proxy2, traffic.ToolCall{}); err != nil {
		t.Fatalf("a call through the global proxy was refused: %v", err)
	} else {
		end2()
	}
}
