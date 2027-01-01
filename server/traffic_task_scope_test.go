package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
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
		ctx    context.Context
		want   []int64
		scoped bool
	}{
		"task run":                   {agent.WithRunInfo(bg, agent.RunInfo{TaskID: 5}), []int64{5}, true},
		"retest of a task":           {agent.WithRulesTaskID(bg, 6), []int64{6}, true},
		"trigger conversation":       {withTriggerTaskScope(bg, []int64{9}), []int64{9}, true},
		"merged trigger":             {withTriggerTaskScope(bg, []int64{9, 10}), []int64{9, 10}, true},
		"trigger for no task":        {withTriggerTaskScope(bg, nil), []int64{}, true},
		"operator chat session":      {agent.WithRunInfo(bg, agent.RunInfo{SessionID: "c1"}), nil, false},
		"panel":                      {bg, nil, false},
		"traffic-only marker unused": {traffic.WithTaskScope(bg, 9), nil, false},
	} {
		got, scoped := trafficReadTask(c.ctx)
		if scoped != c.scoped || fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: trafficReadTask = %v/%v, want %v/%v", name, got, scoped, c.want, c.scoped)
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
		transport, proxyStr, _ := s.httpProxyTransportTask(httpExec{UseRecordingProxy: true}, c.task)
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
	if _, proxyStr, _ := off.httpProxyTransportTask(httpExec{UseRecordingProxy: true}, 5); strings.Contains(proxyStr, traffic.TaskProxyUser) {
		t.Errorf("capture off: the marker leaked into %q", traffic.RedactProxyAddr(proxyStr))
	}
}

// TestBindFindingTrafficStaysInTheCallersTask: a run acting for task B (here a
// reporter triggered by B) cannot bind B's exchange into a finding of task A,
// task A cannot bind B's exchange into its own finding, and A's own exchange
// binds into A's finding.
func TestBindFindingTrafficStaysInTheCallersTask(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	s.m.traffic.SetReadScope(trafficReadTask)
	pg := s.m.pg
	prev, _, _ := pg.GetSetting(settingAgentTrafficBinding)
	if err := pg.SetSetting(settingAgentTrafficBinding, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetSetting(settingAgentTrafficBinding, prev) })
	other, err := s.m.CreateTask("traffic scope other task", "other", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	t.Cleanup(func() { pg.DeleteTask(otherID) })
	found, err := pg.GetFinding(f.FindingID)
	if err != nil || found == nil || found.TaskID == nil {
		t.Fatalf("fixture finding: %v", err)
	}
	ownID := *found.TaskID
	seed := func(id string, task int64) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'scope.local','GET','/','http://scope.local/',200,'text/plain',0,2,'',?)`, id, task); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	seed("1700000000-0101", ownID)
	seed("1700000000-0102", otherID)
	bind := func(ctx context.Context, trafficID string) (string, bool) {
		in := fmt.Sprintf(`{"finding_id":%d,"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, f.FindingID, trafficID)
		res, err := s.toolBindFindingTraffic().Call(ctx, []byte(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, c := range res.Content {
			b.WriteString(c.Text)
		}
		return b.String(), res.IsError
	}
	asOther := withTriggerTaskScope(context.Background(), []int64{otherID})
	if out, isErr := bind(asOther, "1700000000-0102"); !isErr {
		t.Errorf("a run for task %d bound its exchange into task %d's finding: %s", otherID, ownID, out)
	}
	asOwn := withTriggerTaskScope(context.Background(), []int64{ownID})
	if out, isErr := bind(asOwn, "1700000000-0102"); !isErr {
		t.Errorf("task %d bound task %d's exchange into its finding: %s", ownID, otherID, out)
	}
	if out, isErr := bind(asOwn, "1700000000-0101"); isErr {
		t.Errorf("task %d cannot bind its own exchange into its own finding: %s", ownID, out)
	}
}
