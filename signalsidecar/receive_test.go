package signalsidecar

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReceiveNotificationsGoToTheHandlerAndOthersDoNot(t *testing.T) {
	var mu sync.Mutex
	var got []string
	c, s := newPipeClient(t, ClientOptions{OnReceive: func(line []byte) {
		mu.Lock()
		got = append(got, string(line)) // the line is reused after the call: copy
		mu.Unlock()
	}})
	go func() {
		r := s.readReq()
		s.writeLine(`{"jsonrpc":"2.0","method":"receive","params":{"n":1}}`)
		s.writeLine(`{"jsonrpc":"2.0","method":"somethingElse","params":{"n":2}}`)
		s.writeLine(`{"jsonrpc":"2.0","method":"receive","params":{"n":3}}`)
		s.result(r.ID, `1`)
	}()
	var out int
	if err := c.call(context.Background(), "listAccounts", nil, &out); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !strings.Contains(got[0], `"n":1`) || !strings.Contains(got[1], `"n":3`) || c.Notifications() != 3 {
		t.Fatalf("handler got %v, notifications %d", got, c.Notifications())
	}
}

// updBackend is a fakeBackend that also serves updates.
type updBackend struct {
	*fakeBackend
	mu      sync.Mutex
	updates []InboundUpdate
	offset  int64
	wait    time.Duration
	calls   int
}

func (u *updBackend) Updates(_ context.Context, offset int64, wait time.Duration) []InboundUpdate {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.offset, u.wait = offset, wait
	return u.updates
}

func (u *updBackend) callCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func newUpdatesRig(t *testing.T) (*apiRig, *updBackend) {
	t.Helper()
	fb := newFakeBackend()
	ub := &updBackend{fakeBackend: fb}
	sink := &apiLogSink{}
	sock := filepath.Join(privateDir(t), "api.sock")
	ln, err := ListenSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: NewAPI(ub, sink.logf), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}
	t.Cleanup(func() { tr.CloseIdleConnections(); srv.Close() })
	return &apiRig{b: fb, log: sink, http: &http.Client{Transport: tr, Timeout: 10 * time.Second}}, ub
}

const apiPeerUUID = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"

func TestUpdatesRouteServesTheQueueAndPassesOffsetAndWait(t *testing.T) {
	r, ub := newUpdatesRig(t)
	ub.updates = []InboundUpdate{{ID: 5, UUID: apiPeerUUID, TimestampMS: 9, Text: "hi", Name: "P"}}
	code, hdr, body := r.do(t, "GET", "/v1/updates?offset=5&wait=7", nil)
	if code != 200 || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", code, hdr, body)
	}
	var out struct {
		Updates []InboundUpdate `json:"updates"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Updates) != 1 || out.Updates[0].Text != "hi" || out.Updates[0].ID != 5 {
		t.Fatalf("%s (%v)", body, err)
	}
	ub.mu.Lock()
	off, wait := ub.offset, ub.wait
	ub.updates = nil
	ub.mu.Unlock()
	if off != 5 || wait != 7*time.Second {
		t.Fatalf("offset %d wait %v", off, wait)
	}
	if _, _, body := r.do(t, "GET", "/v1/updates", nil); string(body) != `{"updates":[]}` {
		t.Fatalf("an empty answer must be an empty list: %s", body)
	}
}

func TestUpdatesRouteRefusesLikeASendAndBuffersNothing(t *testing.T) {
	r, ub := newUpdatesRig(t)
	for refusal, want := range map[Refusal]int{RefuseNotLinked: 400, RefuseNotConfirmed: 400, RefuseConfigStale: 503, RefuseChildDown: 503} {
		r.b.mu.Lock()
		r.b.refusal = refusal
		r.b.mu.Unlock()
		code, _, body := r.do(t, "GET", "/v1/updates", nil)
		if code != want {
			t.Fatalf("%s: %d %s", refusal, code, body)
		}
		errorText(t, body)
	}
	if ub.callCount() != 0 {
		t.Fatal("a refused request reached the queue")
	}
}

func TestUpdatesRouteChecksMethodAndQuery(t *testing.T) {
	r, ub := newUpdatesRig(t)
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if code, hdr, _ := r.do(t, m, "/v1/updates", nil); code != 405 || hdr.Get("Allow") != "GET" {
			t.Fatalf("%s: %d %v", m, code, hdr)
		}
	}
	for _, q := range []string{"?offset=-1", "?wait=99", "?foo=1", "?offset=a"} {
		if code, _, body := r.do(t, "GET", "/v1/updates"+q, nil); code != 400 {
			t.Fatalf("%s: %d %s", q, code, body)
		}
	}
	if code, _, _ := r.do(t, "GET", "/v1/updates/", nil); code != 404 {
		t.Fatalf("a path below it must be 404, got %d", code)
	}
	if ub.callCount() != 0 {
		t.Fatal("a bad request reached the queue")
	}
}

func TestUpdatesRouteIsAbsentWithoutAnUpdateSource(t *testing.T) {
	r := newAPIRig(t)
	if code, _, body := r.do(t, "GET", "/v1/updates", nil); code != 404 || len(body) != 0 {
		t.Fatalf("%d %q", code, body)
	}
}

func TestSendAcceptsAnAccountUUIDRecipient(t *testing.T) {
	r := newAPIRig(t)
	if code, body := r.send(t, sendBody(apiPeerUUID)); code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	if got := r.b.lastTo.Numbers; len(got) != 1 || got[0] != apiPeerUUID {
		t.Fatalf("target %+v", r.b.lastTo)
	}
	for _, bad := range []string{strings.ToUpper(apiPeerUUID), "bbbbbbbb-2222-4222-8222-bbbbbbbbbbb", "u:name.01"} {
		if code, body := r.send(t, sendBody(bad)); code != 400 {
			t.Fatalf("%q: %d %s", bad, code, body)
		}
	}
}
