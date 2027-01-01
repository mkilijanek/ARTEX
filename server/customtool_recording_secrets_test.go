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
