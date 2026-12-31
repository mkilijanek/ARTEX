package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/traffic"
)

// GHSA-g4mw-cg56-22h8 (#842): the server side of task-scoped traffic.

func TestTrafficReadTask(t *testing.T) {
	bg := context.Background()
	for name, c := range map[string]struct {
		ctx  context.Context
		want int64
	}{
		"task run":          {agent.WithRunInfo(bg, agent.RunInfo{TaskID: 5}), 5},
		"retest of a task":  {agent.WithRulesTaskID(bg, 6), 6},
		"triggered by task": {traffic.WithTaskScope(bg, 9), 9},
		"chat session":      {agent.WithRunInfo(bg, agent.RunInfo{SessionID: "c1"}), 0},
		"panel":             {bg, 0},
		"run wins":          {traffic.WithTaskScope(agent.WithRunInfo(bg, agent.RunInfo{TaskID: 5}), 9), 5},
		"zero scope":        {traffic.WithTaskScope(bg, 0), 0},
	} {
		if got := trafficReadTask(c.ctx); got != c.want {
			t.Errorf("%s: trafficReadTask = %d, want %d", name, got, c.want)
		}
	}
}

func TestRecordedSecretHeaders(t *testing.T) {
	sent := http.Header{}
	sent.Set("Authorization", "Bearer placeholder")
	sent.Set("X-Api-Key", "k1")
	sent.Set("Content-Type", "application/json")
	sent.Set("Accept", "*/*")
	got := recordedSecretHeaders(map[string]string{
		"authorization": "Bearer {token}", "x-api-key": "k1", "Content-Type": "application/json", "Accept": "*/*", "X-Unset": "",
	}, sent)
	if len(got) != 2 || got["Authorization"] != "Bearer placeholder" || got["X-Api-Key"] != "k1" {
		t.Fatalf("recordedSecretHeaders = %v, want Authorization and X-Api-Key as sent", got)
	}
}

// TestHTTPToolRecordingProxyAttributesTheTask: the custom http tool's transport
// reaches the recording proxy with its task's marker, so the exchange belongs
// to that task; without a task (or with capture off) it carries none.
func TestHTTPToolRecordingProxyAttributesTheTask(t *testing.T) {
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := pln.Addr().String()
	_ = pln.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", proxyAddr)
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	tr.SetReadScope(trafficReadTask)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer target.Close()

	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	for _, c := range []struct {
		path string
		task int64
	}{{"/task5", 5}, {"/none", 0}} {
		transport, proxyStr := s.httpProxyTransportTask(httpExec{UseRecordingProxy: true}, c.task)
		if transport == nil {
			t.Fatal("no transport")
		}
		if c.task == 0 && strings.Contains(proxyStr, "@") {
			t.Fatalf("a call without a task got a marker: %q", traffic.RedactProxyAddr(proxyStr))
		}
		resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: transport}).Get(target.URL + c.path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	host := strings.Split(strings.TrimPrefix(target.URL, "http://"), ":")[0]
	deadline := time.Now().Add(10 * time.Second)
	for {
		if n, _ := tr.Count(); n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	search := func(ctx context.Context) string {
		for _, tool := range tr.Tools() {
			if tool.Name() == "traffic_search" {
				res, err := tool.Call(ctx, []byte(`{"host":"`+host+`","limit":10}`), nil)
				if err != nil {
					t.Fatal(err)
				}
				var b strings.Builder
				for _, c := range res.Content {
					b.WriteString(c.Text)
				}
				return b.String()
			}
		}
		t.Fatal("no traffic_search")
		return ""
	}
	if out := search(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 5})); !strings.Contains(out, "/task5") || strings.Contains(out, "/none") {
		t.Errorf("task 5 sees %s; want its own exchange only", out)
	}
	if out := search(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 6})); strings.Contains(out, "/task5") || strings.Contains(out, "/none") {
		t.Errorf("task 6 sees %s; want nothing", out)
	}

	off := &Server{m: &Manager{traffic: tr, trafficOn: false}}
	if _, proxyStr := off.httpProxyTransportTask(httpExec{UseRecordingProxy: true}, 5); strings.Contains(proxyStr, traffic.TaskProxyUser) {
		t.Errorf("capture off: the marker leaked into %q", traffic.RedactProxyAddr(proxyStr))
	}
}
