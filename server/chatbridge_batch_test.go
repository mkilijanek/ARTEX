package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
)

// hookBridgeTransport is the fake chat app with a hook that runs after the
// first reply is sent: the moment an operator's save lands between two
// updates of one batch.
type hookBridgeTransport struct {
	*fakeBridgeTransport
	once   sync.Once
	onSend func()
}

func (h *hookBridgeTransport) Send(ctx context.Context, cfg map[string]any, chatID, text string) error {
	err := h.fakeBridgeTransport.Send(ctx, cfg, chatID, text)
	if h.onSend != nil {
		h.once.Do(h.onSend)
	}
	return err
}

func (h *hookBridgeTransport) sentCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, msgs := range h.sent {
		n += len(msgs)
	}
	return n
}

// TestChatBridgeBatchRechecksAccess covers GHSA-36r2-63p8-v73q: a text
// command or plain text later in a poll batch must run with the access in
// force when it is handled, not with the row read before the poll.
func TestChatBridgeBatchRechecksAccess(t *testing.T) {
	type saveFn func(t *testing.T, pg *db.DB)
	save := func(enabled bool, chats, users []string) saveFn {
		return func(t *testing.T, pg *db.DB) {
			if _, err := pg.SaveChatBridge(context.Background(), &db.ChatBridge{
				Kind: fakeBridgeKind, Enabled: enabled, Config: json.RawMessage(`{"bot_token":"x"}`),
				AllowedChats: chats, AllowedUsers: users,
			}, false); err != nil {
				t.Error(err)
			}
		}
	}
	const private, group = "100", "-100"
	cases := []struct {
		name string
		// chat is where the batch comes from; the bridge starts allowing it
		// (and user 7 in a group).
		chat string
		// second is the update after "/task <id>"; prePaused pauses the task
		// first (for /resume).
		second    string
		prePaused bool
		// hook runs after the reply to the first update; nil = no change.
		hook saveFn
		// wantSecondRan: the second update was acted on.
		wantSecondRan bool
	}{
		// Legitimate use: nothing changed, both updates run.
		{name: "unchanged/pause", chat: private, second: "/pause", wantSecondRan: true},
		{name: "unchanged/group pause", chat: group, second: "/pause", wantSecondRan: true},
		{name: "unchanged/resume", chat: private, second: "/resume", prePaused: true, wantSecondRan: true},
		{name: "unchanged/text", chat: private, second: "a hint for the agent", wantSecondRan: true},
		// The chat lost access between the two updates.
		{name: "chat removed/pause", chat: private, second: "/pause", hook: save(true, []string{"200"}, nil)},
		{name: "chat removed/resume", chat: private, second: "/resume", prePaused: true, hook: save(true, []string{"200"}, nil)},
		{name: "chat removed/findings", chat: private, second: "/findings", hook: save(true, []string{"200"}, nil)},
		{name: "chat removed/text", chat: private, second: "a hint for the agent", hook: save(true, []string{"200"}, nil)},
		// The bridge was turned off.
		{name: "disabled/pause", chat: private, second: "/pause", hook: save(false, []string{private}, nil)},
		{name: "disabled/text", chat: private, second: "a hint for the agent", hook: save(false, []string{private}, nil)},
		// In a group, the sender was removed from the allowed users.
		{name: "group user removed/pause", chat: group, second: "/pause", hook: save(true, []string{group}, []string{"8"})},
		{name: "group user removed/text", chat: group, second: "a hint for the agent", hook: save(true, []string{group}, []string{"8"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, task, fake := bridgeCommandServer(t)
			pg := s.m.PG()
			ctx := context.Background()
			chatType := chatbridge.ChatTypePrivate
			if tc.chat == group {
				chatType = "supergroup"
			}
			save(true, []string{tc.chat}, []string{"7"})(t, pg)
			if tc.prePaused {
				if _, err := s.applyTaskControl(task, "pause"); err != nil {
					t.Fatal(err)
				}
			}
			hook := &hookBridgeTransport{fakeBridgeTransport: fake}
			if tc.hook != nil {
				hook.onSend = func() { tc.hook(t, pg) }
			}
			s.chatBridges.transport = func(kind string) (chatbridge.Transport, bool) { return hook, kind == fakeBridgeKind }

			marker := "a hint for the agent"
			now := time.Now()
			fake.mu.Lock()
			fake.updates = []chatbridge.Update{
				{ID: 1, ChatType: chatType, ChatID: tc.chat, UserID: "7", Text: "/task " + task.ID, Date: now},
				{ID: 2, ChatType: chatType, ChatID: tc.chat, UserID: "7", Text: tc.second, Date: now},
			}
			fake.mu.Unlock()
			if wait := s.chatBridges.step(ctx, fakeBridgeKind); wait != 0 {
				t.Fatalf("step wait %v, status %+v", wait, s.chatBridges.Status(fakeBridgeKind))
			}

			var ran bool
			switch {
			case tc.second == "/pause":
				ran = task.lifecycleSnapshot().Paused
			case tc.second == "/resume":
				ran = !task.lifecycleSnapshot().Paused
			case tc.second == "/findings":
				ran = hook.sentCount() > 1
			default:
				acts, _, err := task.Store.ActivityList(nil, 0, 200)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range acts {
					if a.Worker == "mainagent" && a.Kind == "user" && strings.Contains(a.Summary, marker) {
						ran = true
					}
				}
			}
			if ran != tc.wantSecondRan {
				t.Fatalf("second update %q ran = %v, want %v (sent %q)", tc.second, ran, tc.wantSecondRan, fake.sent)
			}
			if !tc.wantSecondRan && hook.sentCount() != 1 {
				t.Fatalf("a reply went out after access was removed: %q", fake.sent)
			}
		})
	}
}

// TestChatBridgeBatchConcurrentSaves runs poll batches while the
// configuration is saved from another goroutine (run with -race). Once a save
// that removes the chat has returned, no later update of any batch may be
// acted on.
func TestChatBridgeBatchConcurrentSaves(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	pg := s.m.PG()
	ctx := context.Background()
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	hook := &hookBridgeTransport{fakeBridgeTransport: fake}
	s.chatBridges.transport = func(kind string) (chatbridge.Transport, bool) { return hook, kind == fakeBridgeKind }

	var wg sync.WaitGroup
	removed := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Saves that keep the chat, then one that removes it.
		for i := range 5 {
			if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}, ShareText: i%2 == 0}, false); err != nil {
				t.Error(err)
			}
		}
		if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"200"}}, false); err != nil {
			t.Error(err)
		}
		close(removed)
	}()
	id := int64(1)
	batch := func() {
		now := time.Now()
		fake.mu.Lock()
		fake.updates = []chatbridge.Update{
			{ID: id, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/task " + task.ID, Date: now},
			{ID: id + 1, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/findings", Date: now},
		}
		fake.mu.Unlock()
		id += 2
		s.chatBridges.step(ctx, fakeBridgeKind)
	}
	for range 10 {
		batch()
	}
	<-removed
	wg.Wait()
	// After the removing save: a batch from the removed chat does nothing.
	before := hook.sentCount()
	now := time.Now()
	fake.mu.Lock()
	fake.updates = []chatbridge.Update{
		{ID: id, ChatType: chatbridge.ChatTypePrivate, ChatID: "100", UserID: "7", Text: "/resume " + task.ID, Date: now},
	}
	fake.mu.Unlock()
	s.chatBridges.step(ctx, fakeBridgeKind)
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("a removed chat resumed the task")
	}
	if after := hook.sentCount(); after != before {
		// The removed chat may get the refusal notice, never a command reply.
		fake.mu.Lock()
		defer fake.mu.Unlock()
		for _, m := range fake.sent["100"][before:] {
			if strings.Contains(m, "resumed") {
				t.Fatalf("a removed chat got a command reply: %q", m)
			}
		}
	}
}
