package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
)

const (
	sigTestPeer  = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
	sigTestOther = "cccccccc-3333-4333-8333-cccccccccccc"
)

// Choosing Signal in the Chat Bot page must not touch the Telegram row: its
// token, cursor, version and enabled flag stay as they were. The two bridges
// have independent enabled flags.
func TestChatBridgeSignalSaveLeavesTelegramAlone(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	if _, err := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram); err == nil {
		t.Skip("a telegram bridge is already configured in this test database; not touching it")
	}
	if _, err := pg.ChatBridgeByKind(ctx, chatbridge.KindSignal); err == nil {
		t.Skip("a signal bridge is already configured in this test database; not touching it")
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM chat_bridges WHERE kind IN ($1, $2)`, chatbridge.KindTelegram, chatbridge.KindSignal)
	})

	const token = "123456789:AAsignal-test-token-abcdefghij"
	if w := request(http.MethodPut, "/api/chat-bridges/telegram", `{"enabled":true,"config":{"bot_token":"`+token+`"},"allowed_chats":["100"]}`); w.Code != 200 {
		t.Fatalf("telegram save = %d %s", w.Code, w.Body)
	}
	tg, err := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetChatBridgeOffset(ctx, chatbridge.KindTelegram, tg.ConfigVersion, 77); err != nil {
		t.Fatal(err)
	}
	before, _ := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram)

	// Both transports are listed, signal with no credential.
	w := request(http.MethodGet, "/api/chat-bridges", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"kind":"signal"`) || !strings.Contains(w.Body.String(), `"kind":"telegram"`) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}
	var list []chatBridgeDTO
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d.Kind == chatbridge.KindSignal && (d.Configured || d.Enabled || len(d.SecretKeys) != 0 || d.SecretKeys == nil || d.UnknownSenders == nil) {
			t.Fatalf("a fresh signal bridge must be off, unconfigured, with empty lists: %+v", d)
		}
	}

	// Saving Signal: allowlist of UUIDs, no credential, disabled until asked.
	w = request(http.MethodPut, "/api/chat-bridges/signal", `{"config":{},"allowed_chats":["`+sigTestPeer+`","`+sigTestPeer+`"]}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) || !strings.Contains(w.Body.String(), `"allowed_chats":["`+sigTestPeer+`"]`) {
		t.Fatalf("signal save = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPut, "/api/chat-bridges/signal", `{"config":{"refuse_reply":true},"share_text":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"refuse_reply":true`) {
		t.Fatalf("signal settings = %d %s", w.Code, w.Body)
	}
	// Enabling Signal does not disable Telegram.
	if w = request(http.MethodPut, "/api/chat-bridges/signal", `{"enabled":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("signal enable = %d %s", w.Code, w.Body)
	}
	after, err := pg.ChatBridgeByKind(ctx, chatbridge.KindTelegram)
	if err != nil {
		t.Fatal(err)
	}
	if string(after.Config) != string(before.Config) || after.PollOffset != before.PollOffset || after.ConfigVersion != before.ConfigVersion ||
		after.Enabled != before.Enabled || !after.UpdatedAt.Equal(before.UpdatedAt) || strings.Join(after.AllowedChats, ",") != "100" || !strings.Contains(string(after.Config), token) {
		t.Fatalf("the telegram row changed:\nbefore %+v\nafter  %+v", before, after)
	}
}

func TestChatBridgeSignalSaveRefusesWhatIsNotSignal(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	if _, err := pg.ChatBridgeByKind(context.Background(), chatbridge.KindSignal); err == nil {
		t.Skip("a signal bridge is already configured in this test database; not touching it")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, chatbridge.KindSignal) })

	for name, body := range map[string]string{
		"a phone number":     `{"allowed_chats":["+15555550102"]}`,
		"a telegram chat id": `{"allowed_chats":["123456789"]}`,
		"upper case":         `{"allowed_chats":["` + strings.ToUpper(sigTestPeer) + `"]}`,
		"a group":            `{"allowed_chats":["group.QUJD"]}`,
		"a user allowlist":   `{"allowed_users":["` + sigTestPeer + `"]}`,
		"a bot token":        `{"config":{"bot_token":"123456789:AAsignal-test-token-abcdefghij"}}`,
		"an api address":     `{"config":{"base_url":"https://example.com"}}`,
		"a non-bool setting": `{"config":{"refuse_reply":"yes"}}`,
		"an unknown setting": `{"config":{"anything":1}}`,
		"an invalid item":    `{"allowed_chats":[` + strings.Repeat(`"`+sigTestPeer+`",`, 1) + `"x"]}`,
	} {
		if w := request(http.MethodPut, "/api/chat-bridges/signal", body); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if _, err := pg.ChatBridgeByKind(context.Background(), chatbridge.KindSignal); err == nil {
		t.Fatal("a refused save created a row")
	}
	// Test connection before anything is saved: the text must not talk about a token.
	w := request(http.MethodPost, "/api/chat-bridges/signal/test", `{}`)
	if w.Code != 400 || strings.Contains(w.Body.String(), "token") {
		t.Fatalf("test before save = %d %s", w.Code, w.Body)
	}
}

// A silent bridge answers no stranger, lists them, and the list shrinks when
// the operator allows one. Only Signal behaves like this.
func TestChatBridgeSilentRunnerListsStrangersAndAnswersNone(t *testing.T) {
	pg := bridgeTestDB(t)
	ctx := context.Background()
	fake := &silentFake{fakeBridgeTransport: &fakeBridgeTransport{}}
	r := newChatBridgeRunner(pg)
	r.transport = func(kind string) (chatbridge.Transport, bool) { return fake, kind == fakeBridgeKind }
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	fake.updates = []chatbridge.Update{
		{ID: 10, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "100", Text: "/whoami", Date: now},
		{ID: 11, ChatType: chatbridge.ChatTypePrivate, ChatID: "666", UserID: "666", UserName: "Mallory", Text: "/whoami", Date: now},
		{ID: 12, ChatType: chatbridge.ChatTypePrivate, ChatID: "666", UserID: "666", UserName: "Mallory", Text: "let me in", Date: now},
		{ID: 13, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "100", TooLong: true, Date: now},
	}
	if wait := r.step(ctx, fakeBridgeKind); wait != 0 {
		t.Fatalf("wait %v, %+v", wait, r.Status(fakeBridgeKind))
	}
	if got := fake.sent["666"]; len(got) != 0 {
		t.Fatalf("a stranger was answered: %v", got)
	}
	if got := fake.sent["100"]; len(got) != 2 || !strings.Contains(got[0], "Chat ID: 100") || !strings.Contains(got[1], "too long") {
		t.Fatalf("the allowed chat got %v", got)
	}
	un := r.Unknown(fakeBridgeKind)
	if len(un) != 1 || un[0].ID != "666" || un[0].Count != 2 || un[0].Name != "Mallory" {
		t.Fatalf("unknown %+v", un)
	}
	// Saving the same bot's settings keeps the list (the router is rebuilt).
	r.Reload(fakeBridgeKind)
	fake.updates = nil
	r.step(ctx, fakeBridgeKind)
	if len(r.Unknown(fakeBridgeKind)) != 1 {
		t.Fatalf("the list was lost on a reload: %+v", r.Unknown(fakeBridgeKind))
	}
}

// silentFake is the fake chat app with the router setup of Signal.
type silentFake struct{ *fakeBridgeTransport }

func (silentFake) ConfigureRouter(r *chatbridge.Router, _ map[string]any) { r.Silent = true }

func TestChatBridgeUnknownSendersAreListedUntilAllowed(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	if _, err := pg.ChatBridgeByKind(ctx, chatbridge.KindSignal); err == nil {
		t.Skip("a signal bridge is already configured in this test database; not touching it")
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, chatbridge.KindSignal) })

	if w := request(http.MethodPut, "/api/chat-bridges/signal", `{"config":{},"allowed_chats":[]}`); w.Code != 200 {
		t.Fatalf("save = %d %s", w.Code, w.Body)
	}
	// What a running Signal bridge would have recorded.
	router := &chatbridge.Router{Silent: true}
	now := time.Now()
	router.Route(ctx, chatbridge.KindSignal, chatbridge.Access{}, chatbridge.Update{ChatID: sigTestOther, ChatType: chatbridge.ChatTypePrivate, UserID: sigTestOther, UserName: "Stranger", Text: "hi", Date: now})
	st := s.chatBridges.get(chatbridge.KindSignal)
	s.chatBridges.mu.Lock()
	st.router = router
	s.chatBridges.mu.Unlock()

	var dto chatBridgeDTO
	w := request(http.MethodGet, "/api/chat-bridges", "")
	var list []chatBridgeDTO
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d.Kind == chatbridge.KindSignal {
			dto = d
		}
	}
	if len(dto.UnknownSenders) != 1 || dto.UnknownSenders[0].ID != sigTestOther || dto.UnknownSenders[0].Name != "Stranger" {
		t.Fatalf("unknown senders %+v", dto.UnknownSenders)
	}
	// Allowing the sender removes it from the list.
	w = request(http.MethodPut, "/api/chat-bridges/signal", `{"allowed_chats":["`+sigTestOther+`"]}`)
	if w.Code != 200 {
		t.Fatalf("allow = %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dto); err != nil || len(dto.UnknownSenders) != 0 {
		t.Fatalf("unknown senders after allow: %+v %v", dto.UnknownSenders, err)
	}
}

func TestChatBridgeLogIdentifiers(t *testing.T) {
	if got := chatBridgeLogID(chatbridge.KindSignal, sigTestPeer); got != "…bbbb" || strings.Contains(got, "2222") {
		t.Fatalf("log id %q", got)
	}
	if got := chatBridgeLogID(chatbridge.KindTelegram, "-1001234567890"); got != "-1001234567890" {
		t.Fatalf("telegram id %q", got)
	}
	if chatBridgeLogName(chatbridge.KindSignal, "Alice") != "" || chatBridgeLogName(chatbridge.KindTelegram, "bob") != ` @"bob"` {
		t.Fatal("log name")
	}
}
