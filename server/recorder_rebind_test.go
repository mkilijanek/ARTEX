package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/traffic"
)

// Q-RECORDER-REBIND (#559): while the global proxy is not one verified to be away from the panel,
// the panel tools send no host name to the recording proxy, which would resolve it again.

const (
	rebindName        = "rebind.invalid"          // never resolves: a verified remote proxy is then the only way it is fetched
	rebindLocalProxy  = "http://127.0.0.1:3128"   // a global proxy on the panel itself: not suitable
	rebindRemoteProxy = "http://203.0.113.9:3128" // TEST-NET-3: on no interface of this host
)

// fakeRecorder stands at the recorder's address and notes every request that reaches it.
type fakeRecorder struct {
	addr string
	mu   sync.Mutex
	urls []string
}

func (f *fakeRecorder) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.urls...)
}

func newFakeRecorder(t *testing.T) *fakeRecorder {
	t.Helper()
	f := &fakeRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.urls = append(f.urls, r.URL.String())
		f.mu.Unlock()
		if r.URL.Path == "/redirect-to-name" {
			http.Redirect(w, r, "http://"+rebindName+"/next", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("recorder-ok"))
	}))
	t.Cleanup(srv.Close)
	f.addr = srv.Listener.Addr().String()
	return f
}

// rebindServer is a real server whose recorder is tr, with settings changed through the API.
func rebindServer(t *testing.T, tr *traffic.Traffic) (*Server, func(body string)) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	prevProxy, prevCapture := m.GlobalProxy(), m.TrafficEnabled()
	t.Cleanup(func() { _ = m.SetGlobalProxy(prevProxy); _ = m.SetTrafficEnabled(prevCapture) })
	m.traffic = tr
	if err := m.SetGlobalProxy(""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithDatabaseEndpoints(nil))
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false); agent.ResetRecorderDialCache() })
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	return s, func(body string) {
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Errorf("PUT /api/settings %s: %d %s", body, w.Code, w.Body.String())
		}
	}
}

func fakeRecorderServer(t *testing.T) (*Server, func(string), *fakeRecorder) {
	t.Helper()
	f := newFakeRecorder(t)
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), f.addr) // never started: f listens there
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	s, put := rebindServer(t, tr)
	return s, put, f
}

func rebindChat() context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-rebind"})
}

func rebindTask() context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})
}

func rebindRetest() context.Context {
	return agent.WithRulesTaskID(rebindChat(), 7)
}

func runRecorded(t *testing.T, s *Server, ctx context.Context, rawURL string) (string, bool) {
	t.Helper()
	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": rawURL, "use_recording_proxy": true})
	res, err := s.runHTTPTool(ctx, execRaw, nil, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	out, _ := json.Marshal(res)
	return string(out), res.IsError
}

// checkAt is the destination check of a panel tool whose proxy is proxyAddr (WebFetch's and the
// http tool's TargetGuard).
func checkAt(proxyAddr, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	_, err = agent.NewTargetGuard(proxyAddr, false).Check(rebindChat(), u)
	return err
}

func TestRecorderPathRefusesNamesFollowingTheSettings(t *testing.T) {
	s, put, rec := fakeRecorderServer(t)
	put(`{"traffic_capture":true}`)
	recorder := "http://" + rec.addr
	if s.m.ProxyAddr() != recorder {
		t.Fatalf("fixture: ProxyAddr = %q", s.m.ProxyAddr())
	}
	name := "http://" + rebindName + "/x"
	refused := func(when string) {
		t.Helper()
		before := len(rec.seen())
		for mode, ctx := range map[string]context.Context{"chat": rebindChat(), "task": rebindTask(), "retest": rebindRetest()} {
			out, isErr := runRecorded(t, s, ctx, name)
			if !isErr || !strings.Contains(out, "TARGET_RECORDER_NAME") {
				t.Errorf("%s: custom tool (%s): want TARGET_RECORDER_NAME, got %s", when, mode, out)
			}
		}
		if err := checkAt(recorder, name); err == nil || !strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
			t.Errorf("%s: WebFetch guard: want TARGET_RECORDER_NAME, got %v", when, err)
		}
		if got := rec.seen()[before:]; len(got) != 0 {
			t.Errorf("%s: the recorder was reached: %v", when, got)
		}
	}
	allowed := func(when string) {
		t.Helper()
		before := len(rec.seen())
		out, isErr := runRecorded(t, s, rebindChat(), name)
		if isErr || !strings.Contains(out, "recorder-ok") {
			t.Errorf("%s: a name was not fetched through the recorder: %s", when, out)
		}
		if got := rec.seen()[before:]; len(got) != 1 {
			t.Errorf("%s: recorder requests %v", when, got)
		}
	}

	refused("no global proxy")
	put(`{"global_proxy":"` + rebindLocalProxy + `"}`)
	refused("global proxy on loopback")
	put(`{"global_proxy":"` + rebindRemoteProxy + `"}`)
	allowed("remote global proxy")
	put(`{"global_proxy":"http://proxy.invalid:3128"}`)
	refused("global proxy whose name does not resolve")
	put(`{"global_proxy":"http://localhost:3128"}`)
	refused("global proxy named like loopback")
	put(`{"global_proxy":"` + rebindRemoteProxy + `"}`)
	allowed("remote global proxy again")
	put(`{"global_proxy":""}`)
	refused("global proxy cleared")

	// Capture off: an agent built while it was on still holds the recorder's address, and the
	// recorder still listens. Its names stay refused; a newly built one uses no recorder.
	put(`{"traffic_capture":false}`)
	if err := checkAt(recorder, name); err == nil || !strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
		t.Errorf("stale recorder address after capture off: %v", err)
	}
	if s.m.ProxyAddr() != "" {
		t.Fatalf("capture off, no global proxy: ProxyAddr = %q", s.m.ProxyAddr())
	}
	if err := checkAt("", name); err == nil || strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
		t.Errorf("capture off: the direct path must answer as before (unresolved), got %v", err)
	}
	put(`{"traffic_capture":true}`)
	refused("capture on again")
}

func TestRecorderPathRefusesRedirectFromLiteralToName(t *testing.T) {
	s, put, rec := fakeRecorderServer(t)
	put(`{"traffic_capture":true,"global_proxy":"` + rebindLocalProxy + `"}`)
	out, isErr := runRecorded(t, s, rebindChat(), "http://203.0.113.5/redirect-to-name")
	if !isErr || !strings.Contains(out, "TARGET_RECORDER_NAME") {
		t.Fatalf("want TARGET_RECORDER_NAME on the redirect, got %s", out)
	}
	if got := rec.seen(); len(got) != 1 || strings.Contains(got[0], rebindName) {
		t.Fatalf("only the literal may reach the recorder: %v", got)
	}
}

// Allowed use: an IP literal goes through the real recorder and is recorded; another loopback
// port stays refused by the never-list.
func TestRecorderPathKeepsRecordingIPLiterals(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("lab-ok")) }))
	t.Cleanup(target.Close)
	agent.AllowLocalURLForTest(t, target.URL)
	tr := recordingTraffic(t)
	s, put := rebindServer(t, tr)
	put(`{"traffic_capture":true}`)

	out, isErr := runRecorded(t, s, rebindChat(), target.URL+"/literal")
	if isErr || !strings.Contains(out, "lab-ok") {
		t.Fatalf("IP literal through the recorder: %s", out)
	}
	waitRecorded(t, tr, 1)
	if !strings.Contains(storedTraffic(t, tr), "/literal") {
		t.Fatal("the exchange was not recorded")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	out, isErr = runRecorded(t, s, rebindChat(), "http://"+l.Addr().String()+"/")
	if !isErr || !strings.Contains(out, "TARGET_CONTROL_PLANE") {
		t.Fatalf("loopback literal: want TARGET_CONTROL_PLANE, got %s", out)
	}
}

// Settings change while fetches run: with a proxy that is never suitable, no name passes.
func TestRecorderPathRefusalHoldsWhileSettingsToggle(t *testing.T) {
	_, put, rec := fakeRecorderServer(t)
	put(`{"traffic_capture":true}`)
	recorder := "http://" + rec.addr
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := checkAt(recorder, "http://"+rebindName+"/"); err == nil || !strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
					t.Errorf("during toggling: %v", err)
					return
				}
			}
		})
	}
	var togglers sync.WaitGroup
	togglers.Go(func() {
		for i := range 10 {
			put(map[bool]string{true: `{"traffic_capture":true}`, false: `{"traffic_capture":false}`}[i%2 == 0])
		}
	})
	togglers.Go(func() {
		for i := range 10 {
			put(map[bool]string{true: `{"global_proxy":"` + rebindLocalProxy + `"}`, false: `{"global_proxy":""}`}[i%2 == 0])
		}
	})
	togglers.Wait()
	close(stop)
	wg.Wait()
}

func waitRecorded(t *testing.T, tr *traffic.Traffic, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if n, _ := tr.Count(); n >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no exchange was recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
