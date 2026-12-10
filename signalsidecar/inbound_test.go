package signalsidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	inAccount = "+15555550101"
	inACI     = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
	inPeer    = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
)

// receiveLine builds a "receive" notification the way the signal-cli v0.14.10
// manual shows it. The shapes are NOT verified against a real account.
func receiveLine(env map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "receive", "params": map[string]any{"envelope": env}})
	return b
}

func textEnv(uuid, text string, ts int64) map[string]any {
	return map[string]any{
		"source": "+15555550102", "sourceNumber": "+15555550102", "sourceUuid": uuid, "sourceName": "Peer",
		"sourceDevice": 1, "timestamp": ts,
		"dataMessage": map[string]any{"timestamp": ts, "message": text, "expiresInSeconds": 0, "viewOnce": false},
	}
}

func TestParseReceiveOffersAPlainTextMessage(t *testing.T) {
	p, why := parseReceive(receiveLine(textEnv(inPeer, "/tasks", 1700000000123)), inAccount, inACI)
	if why != "" {
		t.Fatalf("dropped: %s", why)
	}
	if p.uuid != inPeer || p.text != "/tasks" || p.ts != 1700000000123 || p.name != "Peer" || p.tooLong {
		t.Fatalf("parsed %+v", p)
	}
}

func TestParseReceiveDropsEverythingButPlain1to1Text(t *testing.T) {
	with := func(mut func(env, data map[string]any)) []byte {
		env := textEnv(inPeer, "hi", 1700000000123)
		mut(env, env["dataMessage"].(map[string]any))
		return receiveLine(env)
	}
	cases := []struct {
		name string
		line []byte
		want DropReason
	}{
		{"not json", []byte(`{not json`), DropNotJSON},
		{"array", []byte(`[]`), DropNotJSON},
		{"other method", []byte(`{"jsonrpc":"2.0","method":"other","params":{}}`), DropNotJSON},
		{"no params", []byte(`{"method":"receive"}`), DropNotJSON},
		{"no envelope", []byte(`{"method":"receive","params":{}}`), DropNoEnvelope},
		{"envelope is a string", []byte(`{"method":"receive","params":{"envelope":"x"}}`), DropNotJSON},
		{"other account", []byte(`{"method":"receive","params":{"account":"+15555550999","envelope":{"a":1}}}`), DropOtherAccount},
		{"sync message", with(func(e, _ map[string]any) {
			e["syncMessage"] = map[string]any{"sentMessage": map[string]any{"message": "x"}}
		}), DropSync},
		{"no sender uuid", with(func(e, _ map[string]any) { delete(e, "sourceUuid") }), DropNoSender},
		{"bad sender uuid", with(func(e, _ map[string]any) { e["sourceUuid"] = "+15555550102" }), DropNoSender},
		{"own account", with(func(e, _ map[string]any) { e["sourceUuid"] = strings.ToUpper(inACI) }), DropOwnAccount},
		{"typing message", receiveLine(map[string]any{"sourceUuid": inPeer, "typingMessage": map[string]any{"action": "STARTED"}}), DropNoData},
		{"receipt message", receiveLine(map[string]any{"sourceUuid": inPeer, "receiptMessage": map[string]any{"type": "DELIVERY"}}), DropNoData},
		{"edit message", receiveLine(map[string]any{"sourceUuid": inPeer, "editMessage": map[string]any{"dataMessage": map[string]any{"message": "x"}}}), DropNoData},
		{"group message", with(func(_, d map[string]any) { d["groupInfo"] = map[string]any{"groupId": "abc", "type": "DELIVER"} }), DropUnsupported},
		{"quote", with(func(_, d map[string]any) { d["quote"] = map[string]any{"id": 1, "text": "x"} }), DropUnsupported},
		{"reaction", with(func(_, d map[string]any) { d["reaction"] = map[string]any{"emoji": "x"} }), DropUnsupported},
		{"remote delete", with(func(_, d map[string]any) { d["remoteDelete"] = map[string]any{"timestamp": 1} }), DropUnsupported},
		{"sticker", with(func(_, d map[string]any) { d["sticker"] = map[string]any{"packId": "x"} }), DropUnsupported},
		{"attachment", with(func(_, d map[string]any) { d["attachments"] = []any{map[string]any{"id": "x"}} }), DropUnsupported},
		{"view once", with(func(_, d map[string]any) { d["viewOnce"] = true }), DropUnsupported},
		{"empty text", with(func(_, d map[string]any) { d["message"] = "" }), DropEmptyText},
		{"blank text", with(func(_, d map[string]any) { d["message"] = " \n\t" }), DropEmptyText},
		{"null text", with(func(_, d map[string]any) { d["message"] = nil }), DropEmptyText},
		{"text is a number", with(func(_, d map[string]any) { d["message"] = 7 }), DropEmptyText},
		{"nul in text", with(func(_, d map[string]any) { d["message"] = "a\x00b" }), DropBadText},
		{"no timestamp", with(func(e, d map[string]any) { delete(e, "timestamp"); delete(d, "timestamp") }), DropBadTime},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, why := parseReceive(c.line, inAccount, inACI); why != c.want {
				t.Fatalf("got %q, want %q", why, c.want)
			}
		})
	}
}

func TestParseReceiveToleratesUnknownFieldsAndEmptyMarkers(t *testing.T) {
	env := textEnv(strings.ToUpper(inPeer), "hello", 5)
	env["serverReceivedTimestamp"] = 6
	env["somethingNew"] = map[string]any{"x": 1}
	data := env["dataMessage"].(map[string]any)
	data["quote"] = nil
	data["attachments"] = []any{}
	data["mentions"] = []any{map[string]any{"start": 0}}
	data["previews"] = []any{map[string]any{"url": "https://example.test"}}
	data["futureField"] = "x"
	p, why := parseReceive(receiveLine(env), inAccount, inACI)
	if why != "" || p.uuid != inPeer {
		t.Fatalf("got %+v %q", p, why)
	}
}

func TestParseReceiveUsesTheEnvelopeTimestampWhenTheDataMessageHasNone(t *testing.T) {
	env := textEnv(inPeer, "x", 42)
	delete(env["dataMessage"].(map[string]any), "timestamp")
	if p, why := parseReceive(receiveLine(env), inAccount, inACI); why != "" || p.ts != 42 {
		t.Fatalf("got %+v %q", p, why)
	}
}

func TestParseReceiveOversizeTextBecomesAStubWithoutText(t *testing.T) {
	p, why := parseReceive(receiveLine(textEnv(inPeer, strings.Repeat("a", MaxInboundText+1), 5)), inAccount, inACI)
	if why != "" || !p.tooLong || p.text != "" {
		t.Fatalf("got %+v %q", p, why)
	}
	p, _ = parseReceive(receiveLine(textEnv(inPeer, strings.Repeat("a", MaxInboundText), 5)), inAccount, inACI)
	if p.tooLong || len(p.text) != MaxInboundText {
		t.Fatalf("a text of exactly the limit must pass: %+v", p)
	}
}

func TestParseReceiveCleansTheDisplayName(t *testing.T) {
	env := textEnv(inPeer, "x", 5)
	env["sourceName"] = "A\u0007B\nC D" + strings.Repeat("é", 100)
	p, _ := parseReceive(receiveLine(env), inAccount, inACI)
	if strings.ContainsAny(p.name, "\a\n ") || utf8.RuneCountInString(p.name) > MaxInboundName || !strings.HasPrefix(p.name, "ABCD") {
		t.Fatalf("name %q", p.name)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestInbox() (*Inbox, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1700000000, 0)}
	return NewInbox(clk.now), clk
}

func offer(in *Inbox, uuid, text string, ts int64) {
	in.OfferLine(receiveLine(textEnv(uuid, text, ts)), inAccount, inACI)
}

func TestInboxKeepsNothingWithoutAConsumer(t *testing.T) {
	in, clk := newTestInbox()
	offer(in, inPeer, "secret", 1)
	if st := in.Stats(); st.Queued != 0 || st.Dropped["no_consumer"] != 1 {
		t.Fatalf("stats %+v", st)
	}
	in.Poll(context.Background(), 0, 0)
	offer(in, inPeer, "one", 2)
	clk.add(InboxPresenceTTL + time.Second)
	offer(in, inPeer, "two", 3)
	got := in.Poll(context.Background(), 0, 0)
	if len(got) != 1 || got[0].Text != "one" {
		t.Fatalf("got %+v", got)
	}
	if st := in.Stats(); st.Dropped["no_consumer"] != 2 {
		t.Fatalf("stats %+v", st)
	}
}

func TestInboxExpiresTheQueueWhenTheConsumerLeaves(t *testing.T) {
	in, clk := newTestInbox()
	in.Poll(context.Background(), 0, 0)
	offer(in, inPeer, "one", 1)
	clk.add(InboxPresenceTTL + time.Second)
	in.expire()
	if st := in.Stats(); st.Queued != 0 {
		t.Fatalf("the queue still holds text: %+v", st)
	}
}

func TestInboxOffsetFreesAndIdsOnlyRise(t *testing.T) {
	in, _ := newTestInbox()
	in.Poll(context.Background(), 0, 0)
	for i := 1; i <= 3; i++ {
		offer(in, inPeer, fmt.Sprintf("m%d", i), int64(i))
	}
	got := in.Poll(context.Background(), 0, 0)
	if len(got) != 3 || got[0].ID >= got[1].ID || got[1].ID >= got[2].ID {
		t.Fatalf("got %+v", got)
	}
	got2 := in.Poll(context.Background(), got[1].ID+1, 0)
	if len(got2) != 1 || got2[0].Text != "m3" {
		t.Fatalf("offset must free what is below it: %+v", got2)
	}
	if again := in.Poll(context.Background(), got[2].ID+1, 0); len(again) != 0 || in.Stats().Queued != 0 {
		t.Fatalf("everything below the offset must be freed: %+v", again)
	}
}

func TestInboxIdsRiseAcrossARestart(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1700000000, 0)}
	a := NewInbox(clk.now)
	a.Poll(context.Background(), 0, 0)
	for i := 0; i < 1000; i++ {
		offer(a, inPeer, "x", int64(i+1))
	}
	last := a.lastID
	clk.add(time.Millisecond) // the next boot, one millisecond later
	b := NewInbox(clk.now)
	b.Poll(context.Background(), 0, 0)
	offer(b, inPeer, "y", 1)
	if got := b.Poll(context.Background(), 0, 0); len(got) != 1 || got[0].ID <= last {
		t.Fatalf("ids of the new boot (%+v) must be above every old id (%d)", got, last)
	}
}

func TestInboxDropsTheOldestWhenFull(t *testing.T) {
	in, _ := newTestInbox()
	in.Poll(context.Background(), 0, 0)
	for i := 0; i < InboxCap+5; i++ {
		offer(in, inPeer, fmt.Sprintf("m%d", i), int64(i+1))
	}
	st := in.Stats()
	if st.Queued != InboxCap || st.Dropped["overflow"] != 5 {
		t.Fatalf("stats %+v", st)
	}
	got := in.Poll(context.Background(), 0, 0)
	if len(got) != MaxUpdatesBatch || got[0].Text != "m5" {
		t.Fatalf("first kept update %q, batch %d", got[0].Text, len(got))
	}
}

func TestInboxDedupesASenderAndTimestamp(t *testing.T) {
	in, _ := newTestInbox()
	in.Poll(context.Background(), 0, 0)
	offer(in, inPeer, "a", 7)
	offer(in, inPeer, "a", 7)
	offer(in, "cccccccc-3333-4333-8333-cccccccccccc", "a", 7)
	offer(in, inPeer, "a", 8)
	if st := in.Stats(); st.Queued != 3 || st.Dropped["duplicate"] != 1 {
		t.Fatalf("stats %+v", st)
	}
	// The dedupe memory is bounded: an old pair is forgotten.
	for i := 0; i < inboxDedupe+1; i++ {
		offer(in, inPeer, "z", int64(1000+i))
	}
	offer(in, inPeer, "a", 7)
	if st := in.Stats(); st.Dropped["duplicate"] != 1 {
		t.Fatalf("an old pair was still remembered: %+v", st)
	}
}

func TestInboxPollWaitsAndWakesOnOfferAndClose(t *testing.T) {
	in := NewInbox(nil)
	in.Poll(context.Background(), 0, 0)
	done := make(chan []InboundUpdate, 1)
	go func() { done <- in.Poll(context.Background(), 0, 5*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	offer(in, inPeer, "now", 1)
	select {
	case got := <-done:
		if len(got) != 1 || got[0].Text != "now" {
			t.Fatalf("got %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the poll did not wake on an offer")
	}
	go func() { done <- in.Poll(context.Background(), 1<<62, 5*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	in.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the poll did not wake on Close")
	}
	offer(in, inPeer, "late", 2)
	if st := in.Stats(); st.Queued != 0 {
		t.Fatalf("a closed inbox took text: %+v", st)
	}
}

func TestInboxPollEndsWithTheContextAndTheWait(t *testing.T) {
	in := NewInbox(nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { in.Poll(ctx, 0, 5*time.Second); close(done) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the poll ignored its context")
	}
	start := time.Now()
	if got := in.Poll(context.Background(), 0, 100*time.Millisecond); len(got) != 0 || time.Since(start) < 90*time.Millisecond {
		t.Fatalf("got %v after %v", got, time.Since(start))
	}
}

func TestParseUpdatesQuery(t *testing.T) {
	ok := func(q string, off int64, wait time.Duration) {
		t.Helper()
		v, _ := url.ParseQuery(q)
		o, w, p := parseUpdatesQuery(v)
		if p != "" || o != off || w != wait {
			t.Fatalf("%q: %d %v %q", q, o, w, p)
		}
	}
	bad := func(q string) {
		t.Helper()
		v, _ := url.ParseQuery(q)
		if _, _, p := parseUpdatesQuery(v); p == "" {
			t.Fatalf("%q accepted", q)
		}
	}
	ok("", 0, 0)
	ok("offset=12&wait=25", 12, 25*time.Second)
	bad("offset=-1")
	bad("offset=x")
	bad("wait=31")
	bad("wait=-1")
	bad("wait=1.5")
	bad("after=1")
	bad("offset=1&offset=2")
}

// FuzzParseReceive: whatever signal-cli (or something pretending to be it)
// writes, the parser must not panic, and what it offers must satisfy the
// invariants Core relies on.
func FuzzParseReceive(f *testing.F) {
	f.Add(receiveLine(textEnv(inPeer, "hello", 1700000000123)))
	f.Add(receiveLine(textEnv(inPeer, strings.Repeat("é", 3000), 1)))
	f.Add([]byte(`{"method":"receive","params":{"envelope":{"sourceUuid":"` + inPeer + `","dataMessage":{"message":"x","timestamp":1,"quote":{}}}}}`))
	f.Add([]byte(`{"method":"receive","params":{"envelope":null}}`))
	f.Add([]byte(`{"method":"receive","params":{"envelope":{"syncMessage":{}}}}`))
	f.Add([]byte("\xff\xfe"))
	f.Add([]byte(`{"method":"receive","params":{"envelope":{"sourceUuid":"` + inPeer + `","sourceName":"\u0000‮","dataMessage":{"message":"\ud800"}}}}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		p, why := parseReceive(line, inAccount, inACI)
		if why != "" {
			return
		}
		if !uuidRe.MatchString(p.uuid) || p.uuid == inACI || p.ts <= 0 {
			t.Fatalf("bad sender or time: %+v", p)
		}
		if !utf8.ValidString(p.text) || strings.ContainsRune(p.text, 0) || len(p.text) > MaxInboundText {
			t.Fatalf("bad text")
		}
		if p.tooLong == (p.text != "") {
			t.Fatalf("a stub has no text and a text is not a stub: %+v", p)
		}
		if utf8.RuneCountInString(p.name) > MaxInboundName || strings.ContainsAny(p.name, "\x00\n\r") {
			t.Fatalf("bad name %q", p.name)
		}
	})
}
