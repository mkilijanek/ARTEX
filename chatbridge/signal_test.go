package chatbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/signalsidecar"
)

const (
	sigAccount = "+15555550101"
	sigACI     = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	sigPeer    = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	sigOther   = "cccccccc-3333-4333-8333-cccccccccccc"
)

// sidecarBackend is the real socket API of the sidecar (signalsidecar.NewAPI)
// with the real Inbox behind it and a scripted account, so the transport is
// tested against the actual wire format and not against its own idea of it.
type sidecarBackend struct {
	inbox   *signalsidecar.Inbox
	mu      sync.Mutex
	refusal signalsidecar.Refusal
	sends   []signalsidecar.SendTarget
	texts   []string
	sendErr error
	sendRes signalsidecar.SendResult
	// trust and trustErr script the identity route (S5).
	trust    map[string]string
	trustErr error
}

func (b *sidecarBackend) Ready(context.Context) (string, signalsidecar.Refusal) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return sigAccount, b.refusal
}
func (b *sidecarBackend) Send(_ context.Context, _ string, to signalsidecar.SendTarget, text string) (signalsidecar.SendResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sends = append(b.sends, to)
	b.texts = append(b.texts, text)
	return b.sendRes, b.sendErr
}
func (b *sidecarBackend) About(context.Context) signalsidecar.About {
	return signalsidecar.About{Service: "artex-signal", State: "linked"}
}
func (b *sidecarBackend) Updates(ctx context.Context, offset int64, wait time.Duration) []signalsidecar.InboundUpdate {
	return b.inbox.Poll(ctx, offset, wait)
}

func (b *sidecarBackend) offer(env map[string]any) {
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "receive", "params": map[string]any{"envelope": env}})
	b.inbox.OfferLine(line, sigAccount, sigACI)
}

func sigText(uuid, text string, ts time.Time) map[string]any {
	ms := ts.UnixMilli()
	return map[string]any{
		"sourceNumber": "+15555550102", "sourceUuid": uuid, "sourceName": "Peer", "sourceDevice": 1, "timestamp": ms,
		"dataMessage": map[string]any{"timestamp": ms, "message": text, "expiresInSeconds": 0, "viewOnce": false},
	}
}

// sigRig serves the sidecar API on a Unix socket and returns a transport that
// talks to it.
func sigRig(t *testing.T) (signalTransport, *sidecarBackend) {
	t.Helper()
	b := &sidecarBackend{inbox: signalsidecar.NewInbox(nil), sendRes: signalsidecar.SendResult{Timestamp: 1, Results: []signalsidecar.SendRecipientResult{{Type: "SUCCESS"}}}}
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "api.sock")
	ln, err := signalsidecar.ListenSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: signalsidecar.NewAPI(b, nil), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { b.inbox.Close(); srv.Close() })
	tr := signalTransport{
		client: func(timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			}}}, nil
		},
		account: func(context.Context) (string, error) { return sigAccount, nil },
	}
	return tr, b
}

func TestSignalPollDeliversWhatTheSidecarQueued(t *testing.T) {
	tr, b := sigRig(t)
	ctx := context.Background()
	// The first poll announces the consumer; nothing is queued before it.
	b.offer(sigText(sigPeer, "lost: nobody was polling", time.Now()))
	if ups, err := tr.pollShort(ctx, 0); err != nil || len(ups) != 0 {
		t.Fatalf("first poll: %v %v", ups, err)
	}
	now := time.Now()
	b.offer(sigText(sigPeer, "/tasks", now))
	b.offer(sigText(sigOther, "hello", now))
	ups, err := tr.pollShort(ctx, 0)
	if err != nil || len(ups) != 2 {
		t.Fatalf("poll: %v %v", ups, err)
	}
	u := ups[0]
	if u.Text != "/tasks" || u.ChatID != sigPeer || u.UserID != sigPeer || u.ChatType != ChatTypePrivate || u.UserName != "Peer" || u.FromBot || u.CallbackID != "" {
		t.Fatalf("update %+v", u)
	}
	if d := time.Since(u.Date); d < 0 || d > time.Minute {
		t.Fatalf("date %v", u.Date)
	}
	if ups[0].ID >= ups[1].ID || ups[0].ID <= 0 {
		t.Fatalf("ids %d %d", ups[0].ID, ups[1].ID)
	}
	// The runner's cursor: the id after the last update taken over.
	again, _ := tr.pollShort(ctx, ups[1].ID+1)
	if len(again) != 0 {
		t.Fatalf("an acknowledged update came again: %+v", again)
	}
}

// pollShort is Poll with a short wait, for tests; the wire format is the same.
func (t signalTransport) pollShort(ctx context.Context, offset int64) ([]Update, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t.noWait = true
	return t.Poll(ctx, nil, offset)
}

func TestSignalPollRefusesLikeTheSidecarDoes(t *testing.T) {
	tr, b := sigRig(t)
	for _, c := range []struct {
		refusal signalsidecar.Refusal
		want    string
	}{
		{signalsidecar.RefuseNotLinked, "no Signal account is linked"},
		{signalsidecar.RefuseNotConfirmed, "not confirmed"},
		{signalsidecar.RefuseChildDown, "signal-cli is not running"},
		{signalsidecar.RefuseConfigStale, "stale"},
	} {
		b.mu.Lock()
		b.refusal = c.refusal
		b.mu.Unlock()
		_, err := tr.pollShort(context.Background(), 0)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.refusal, err)
		}
	}
}

func TestSignalPollFailsClosedWithoutASocket(t *testing.T) {
	tr := signalTransport{client: func(time.Duration) (*http.Client, error) { return nil, errors.New("Signal service is not configured") }}
	if _, err := tr.Poll(context.Background(), nil, 0); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("%v", err)
	}
}

// A hostile sidecar answer: the transport does not trust it.
func TestSignalPollRevalidatesTheAnswer(t *testing.T) {
	huge := strings.Repeat("a", signalInboundLimit+1)
	body := map[string]any{"updates": []map[string]any{
		{"id": 5, "uuid": sigPeer, "timestamp_ms": time.Now().UnixMilli(), "text": "old, below the offset"},
		{"id": 9, "uuid": "+15555550102", "timestamp_ms": time.Now().UnixMilli(), "text": "a number, not a uuid"},
		{"id": 10, "uuid": strings.ToUpper(sigPeer), "timestamp_ms": time.Now().UnixMilli(), "text": "upper case"},
		{"id": 11, "uuid": sigPeer, "timestamp_ms": time.Now().UnixMilli(), "text": huge},
		{"id": 12, "uuid": sigPeer, "timestamp_ms": time.Now().UnixMilli(), "too_long": true},
		{"id": 13, "uuid": sigPeer, "timestamp_ms": 0, "text": "no timestamp"},
		{"id": 14, "uuid": sigPeer, "timestamp_ms": time.Now().UnixMilli(), "text": "ok", "name": "N\u0007\nA" + strings.Repeat("é", 100)},
	}}
	raw, _ := json.Marshal(body)
	srv := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
	})
	ups, err := srv.Poll(context.Background(), nil, 6)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]Update{}
	for _, u := range ups {
		byID[u.ID] = u
	}
	if _, ok := byID[5]; ok {
		t.Error("an update below the offset was returned")
	}
	for _, id := range []int64{9, 10} {
		if u := byID[id]; u.Text != "" || u.ChatID != "" {
			t.Errorf("update %d with a bad uuid must be a cursor-only tombstone: %+v", id, u)
		}
	}
	if u := byID[11]; u.Text != "" || !u.TooLong {
		t.Errorf("oversize text must become a too-long marker: %+v", u)
	}
	if u := byID[12]; u.Text != "" || !u.TooLong {
		t.Errorf("a too-long stub: %+v", u)
	}
	if u := byID[13]; !u.Date.Before(time.Now().Add(-MaxUpdateAge)) {
		t.Errorf("a missing timestamp must read as stale: %v", u.Date)
	}
	u := byID[14]
	if u.Text != "ok" || strings.ContainsAny(u.UserName, "\a\n") || len([]rune(u.UserName)) > signalNameRunes {
		t.Errorf("update 14: %+v", u)
	}
	if len(ups) != 6 {
		t.Errorf("%d updates, want 6 (ids 9 to 14)", len(ups))
	}
}

// fakeSidecar serves one handler on a socket and returns a transport for it.
func fakeSidecar(t *testing.T, h http.HandlerFunc) signalTransport {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return signalTransport{
		client: func(timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			}}}, nil
		},
		account: func(context.Context) (string, error) { return sigAccount, nil },
	}
}

func TestSignalPollCapsTheAnswerBody(t *testing.T) {
	tr := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"updates":[],"pad":"` + strings.Repeat("x", signalBodyLimit+10) + `"}`))
	})
	if _, err := tr.Poll(context.Background(), nil, 0); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("%v", err)
	}
}

func TestSignalSendGoesToTheUUIDAndCutsOnARuneBoundary(t *testing.T) {
	tr, b := sigRig(t)
	long := strings.Repeat("é", 1500) // 3000 bytes
	if err := tr.Send(context.Background(), nil, sigPeer, long); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.sends) != 1 || len(b.sends[0].Numbers) != 1 || b.sends[0].Numbers[0] != sigPeer {
		t.Fatalf("recipients %+v", b.sends)
	}
	if got := b.texts[0]; len(got) > signalOutboundLimit || !strings.HasSuffix(got, "…") || strings.ContainsRune(strings.TrimSuffix(got, "…"), '�') {
		t.Fatalf("text: %d bytes", len(got))
	}
}

func TestSignalSendRefusesAnythingButAUUIDAndReportsFailures(t *testing.T) {
	tr, b := sigRig(t)
	for _, bad := range []string{"+15555550102", "group.QUJD", "", strings.ToUpper(sigPeer)} {
		if err := tr.Send(context.Background(), nil, bad, "x"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if len(b.sends) != 0 {
		t.Fatal("a bad recipient reached the sidecar")
	}
	b.mu.Lock()
	b.sendErr = &signalsidecar.RPCError{Code: -5, Message: "challenge for +15555550102 token abc"}
	b.mu.Unlock()
	err := tr.Send(context.Background(), nil, sigPeer, "x")
	var ra *RetryAfterError
	if !errors.As(err, &ra) || ra.After <= 0 || strings.Contains(err.Error(), "challenge") {
		t.Fatalf("rate limit: %v", err)
	}
	b.mu.Lock()
	b.sendErr = &signalsidecar.RPCError{Code: -4, Message: "failed for +15555550102 and " + sigOther}
	b.mu.Unlock()
	err = tr.Send(context.Background(), nil, sigPeer, "x")
	if err == nil || strings.Contains(err.Error(), "15555550102") || strings.Contains(err.Error(), sigOther) {
		t.Fatalf("an error text carries an identifier: %v", err)
	}
	b.mu.Lock()
	b.sendErr = nil
	b.sendRes = signalsidecar.SendResult{Timestamp: 1, Results: []signalsidecar.SendRecipientResult{{Type: "UNREGISTERED_FAILURE"}}}
	b.mu.Unlock()
	if err := tr.Send(context.Background(), nil, sigPeer, "x"); err == nil {
		t.Fatal("a per-recipient failure must be an error")
	}
}

func TestSignalSendFailsClosedWithoutAConfirmedAccount(t *testing.T) {
	tr, b := sigRig(t)
	tr.account = func(context.Context) (string, error) { return "", errors.New("Signal account is not linked") }
	if err := tr.Send(context.Background(), nil, sigPeer, "x"); err == nil || len(b.sends) != 0 {
		t.Fatalf("%v %d", err, len(b.sends))
	}
	if _, err := tr.Identity(context.Background(), nil); err == nil {
		t.Fatal("identity without an account")
	}
}

func TestSignalIdentityIsTheMaskedAccount(t *testing.T) {
	tr, _ := sigRig(t)
	me, err := tr.Identity(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(me.ID+me.Name+me.UserName, "5555550101") || me.ID != "…0101" || me.UserName != "" {
		t.Fatalf("identity %+v", me)
	}
}

func TestSignalIdentityNeedsTheSidecarToAnswer(t *testing.T) {
	tr := fakeSidecar(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	if _, err := tr.Identity(context.Background(), nil); err == nil {
		t.Fatal("identity without a sidecar answer")
	}
}

func TestSignalValidation(t *testing.T) {
	tr := signalTransport{}
	if err := tr.Validate(map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Validate(map[string]any{"refuse_reply": true}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]any{{"refuse_reply": "yes"}, {"bot_token": "x"}, {"base_url": "https://x"}, {"refuse_reply": true, "extra": 1}} {
		if err := tr.Validate(bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	for _, ok := range []string{sigPeer, sigOther} {
		if err := tr.ValidateChatID(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "+15555550102", "123456789", strings.ToUpper(sigPeer), sigPeer + "x", "group.QUJD", "-1001234567890"} {
		if err := tr.ValidateChatID(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := tr.ValidateUserID(sigPeer); err == nil {
		t.Fatal("a user allowlist must not exist")
	}
	if tr.SecretKeys() == nil || len(tr.SecretKeys()) != 0 || tr.DestinationKeys() == nil || len(tr.DestinationKeys()) != 0 {
		t.Fatal("secret and destination keys must be empty, not nil")
	}
	if _, ok := Get(KindSignal); !ok {
		t.Fatal("not registered")
	}
	if k := Kinds(); len(k) != 2 || k[0] != KindSignal || k[1] != KindTelegram {
		t.Fatalf("kinds %v", k)
	}
	if _, ok := any(tr).(Interactive); ok {
		t.Fatal("Signal has no buttons")
	}
}

func TestSignalConfigIsRoundTrippedWithoutSecrets(t *testing.T) {
	cfg := map[string]any{"refuse_reply": true}
	if got := MaskConfig(KindSignal, cfg); got["refuse_reply"] != true {
		t.Fatalf("%v", got)
	}
	merged, err := PrepareConfigUpdate(KindSignal, map[string]any{}, cfg)
	if err != nil || merged["refuse_reply"] != true {
		t.Fatalf("%v %v", merged, err)
	}
}

func TestSignalRouterIsSilentLimitedAndStrict(t *testing.T) {
	tr := signalTransport{}
	r := &Router{}
	tr.ConfigureRouter(r, map[string]any{})
	if !r.Silent || r.Limit == nil || r.MaxFuture != signalMaxFuture || r.BotUserName != "" {
		t.Fatalf("router %+v", r)
	}
	r2 := &Router{}
	tr.ConfigureRouter(r2, map[string]any{"refuse_reply": true})
	if r2.Silent {
		t.Fatal("refuse_reply must switch the silence off")
	}
	var _ RouterConfigurer = tr
}
