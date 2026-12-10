package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/notify"
	"github.com/mkilijanek/artex/signalsidecar"
)

const (
	e2eAccount = "+15555550101"
	e2eACI     = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	e2eAllowed = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	e2eStrange = "cccccccc-3333-4333-8333-cccccccccccc"
)

// e2eSidecar is the socket API of the sidecar over a real Inbox, with a
// scripted account. It records what Core sends.
type e2eSidecar struct {
	inbox *signalsidecar.Inbox
	mu    sync.Mutex
	to    []string
	texts []string
}

func (b *e2eSidecar) Ready(context.Context) (string, signalsidecar.Refusal) {
	return e2eAccount, signalsidecar.RefuseNone
}
func (b *e2eSidecar) Send(_ context.Context, _ string, to signalsidecar.SendTarget, text string) (signalsidecar.SendResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.to = append(b.to, to.Numbers...)
	b.texts = append(b.texts, text)
	return signalsidecar.SendResult{Timestamp: 1, Results: []signalsidecar.SendRecipientResult{{Type: "SUCCESS"}}}, nil
}
func (b *e2eSidecar) About(context.Context) signalsidecar.About {
	return signalsidecar.About{Service: "artex-signal", State: "linked"}
}
func (b *e2eSidecar) Updates(ctx context.Context, offset int64, wait time.Duration) []signalsidecar.InboundUpdate {
	return b.inbox.Poll(ctx, offset, wait)
}
func (b *e2eSidecar) sent() ([]string, []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.to...), append([]string(nil), b.texts...)
}

func (b *e2eSidecar) offer(uuid, text string) {
	ms := time.Now().UnixMilli()
	env := map[string]any{
		"sourceNumber": "+15555550102", "sourceUuid": uuid, "sourceName": "Peer", "sourceDevice": 1, "timestamp": ms,
		"dataMessage": map[string]any{"timestamp": ms, "message": text, "expiresInSeconds": 0, "viewOnce": false},
	}
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "receive", "params": map[string]any{"envelope": env}})
	b.inbox.OfferLine(line, e2eAccount, e2eACI)
}

// The whole Signal path in one process, with the real wire format: a message
// that signal-cli would have received is offered to the sidecar inbox, travels
// over the Unix socket to the real Signal transport, the runner commits the
// cursor in Postgres, routes the command and sends the reply to the sender's
// UUID through the sidecar. A stranger gets nothing and is listed.
func TestChatBridgeSignalEndToEnd(t *testing.T) {
	pg := bridgeTestDB(t)
	ctx := context.Background()
	if _, err := pg.ChatBridgeByKind(ctx, chatbridge.KindSignal); err == nil {
		t.Skip("a signal bridge is already configured in this test database; not touching it")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, chatbridge.KindSignal) })

	sc := &e2eSidecar{inbox: signalsidecar.NewInbox(nil)}
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "api.sock")
	ln, err := signalsidecar.ListenSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: signalsidecar.NewAPI(sc, nil), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { sc.inbox.Close(); srv.Close() })

	// The operator's socket and the confirmed account, as the server installs them.
	notify.LoadSignalEnv(func(k string) string {
		if k == notify.SignalAPIEnv {
			return "unix:" + sock
		}
		return ""
	})
	notify.SetSignalSenderKind(func(context.Context) (string, string, bool) { return e2eAccount, "", false })
	t.Cleanup(func() {
		notify.SetSignalSenderKind(nil)
		notify.LoadSignalEnv(os.Getenv)
	})

	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: chatbridge.KindSignal, Enabled: true, Config: json.RawMessage(`{}`), AllowedChats: []string{e2eAllowed}}, false); err != nil {
		t.Fatal(err)
	}
	r := newChatBridgeRunner(pg)

	// What arrives while the sidecar's consumer is waiting.
	go func() {
		time.Sleep(300 * time.Millisecond)
		sc.offer(e2eStrange, "/whoami")
		sc.offer(e2eAllowed, "/whoami")
	}()
	// One step returns on the first message; a second picks up the rest.
	for i := 0; i < 2; i++ {
		done := make(chan time.Duration, 1)
		go func() { done <- r.step(ctx, chatbridge.KindSignal) }()
		select {
		case wait := <-done:
			if wait != 0 {
				t.Fatalf("step waited %v, status %+v", wait, r.Status(chatbridge.KindSignal))
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the step did not return")
		}
		if to, _ := sc.sent(); len(to) > 0 {
			break
		}
	}

	st := r.Status(chatbridge.KindSignal)
	if st.State != "online" || st.Bot == nil || st.Bot.ID != "…0101" || strings.Contains(st.Bot.Name+st.Bot.ID, "5555550101") {
		t.Fatalf("status %+v", st)
	}
	to, texts := sc.sent()
	if len(to) != 1 || to[0] != e2eAllowed || !strings.Contains(texts[0], "Chat ID: "+e2eAllowed) {
		t.Fatalf("replies %v %v", to, texts)
	}
	un := r.Unknown(chatbridge.KindSignal)
	if len(un) != 1 || un[0].ID != e2eStrange {
		t.Fatalf("unknown senders %+v", un)
	}
	// The cursor moved in Postgres, so the next poll starts after both messages.
	b, err := pg.ChatBridgeByKind(ctx, chatbridge.KindSignal)
	if err != nil || b.PollOffset <= 0 {
		t.Fatalf("cursor %+v %v", b, err)
	}
	if got := sc.inbox.Poll(ctx, b.PollOffset, 0); len(got) != 0 {
		t.Fatalf("the cursor did not free the queue: %+v", got)
	}
}
