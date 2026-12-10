package chatbridge

import (
	"context"
	"strings"
	"testing"
	"time"
)

func sigUpdate(chat, text string, at time.Time) Update {
	return Update{ID: 1, ChatID: chat, ChatType: ChatTypePrivate, UserID: chat, UserName: "Peer", Text: text, Date: at}
}

func signalRouter(now *time.Time) *Router {
	r := &Router{Now: func() time.Time { return *now }, Text: func(context.Context, Request) string { return "to the agent" }}
	signalTransport{}.ConfigureRouter(r, map[string]any{})
	r.Limit = NewRateLimiter(DefaultRatePerMinute, DefaultRateBurst, func() time.Time { return *now })
	return r
}

func TestSilentRouterAnswersNoStrangerAndListsThem(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	acc := Access{Chats: []string{sigPeer}}
	for i := 0; i < 3; i++ {
		d, reply := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigOther, "hello", now))
		if d != DecisionMuted || reply != "" {
			t.Fatalf("stranger: %v %q", d, reply)
		}
		now = now.Add(time.Second)
	}
	un := r.Unknown()
	if len(un) != 1 || un[0].ID != sigOther || un[0].Count != 3 || un[0].Name != "Peer" {
		t.Fatalf("unknown %+v", un)
	}
	// An allowed sender is served and is not listed.
	if d, reply := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "hi", now)); d != DecisionHandled || reply != "to the agent" {
		t.Fatalf("%v %q", d, reply)
	}
	if len(r.Unknown()) != 1 {
		t.Fatal("an allowed sender was listed as unknown")
	}
}

func TestEmptyAllowlistServesNobodyOnSignal(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	d, reply := r.Route(context.Background(), KindSignal, Access{}, sigUpdate(sigPeer, "/tasks", now))
	if d != DecisionMuted || reply != "" {
		t.Fatalf("%v %q", d, reply)
	}
}

func TestSilentRouterRefusesWhenRefuseReplyIsOn(t *testing.T) {
	now := time.Now()
	r := &Router{Now: func() time.Time { return now }}
	signalTransport{}.ConfigureRouter(r, map[string]any{"refuse_reply": true})
	d, reply := r.Route(context.Background(), KindSignal, Access{}, sigUpdate(sigOther, "hello", now))
	if d != DecisionRefused || !strings.Contains(reply, sigOther) {
		t.Fatalf("%v %q", d, reply)
	}
	if d, _ := r.Route(context.Background(), KindSignal, Access{}, sigUpdate(sigOther, "hello", now)); d != DecisionMuted {
		t.Fatal("one refusal, then silence")
	}
}

func TestSilentRouterBoundsTheUnknownList(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	for i := 0; i < MaxUnknownSenders+10; i++ {
		id := strings.Repeat("0", 8) + "-0000-4000-8000-" + strings.Repeat("0", 8) + string(rune('a'+i/26)) + string(rune('a'+i%26)) + "00"
		r.Route(context.Background(), KindSignal, Access{}, sigUpdate(id, "x", now))
		now = now.Add(time.Second)
	}
	if n := len(r.Unknown()); n != MaxUnknownSenders {
		t.Fatalf("%d entries", n)
	}
}

func TestSignalRateLimitIsPerSenderWithOneNoticeAMinute(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	acc := Access{Chats: []string{sigPeer, sigOther}}
	handled, notices, silent := 0, 0, 0
	for i := 0; i < 12; i++ {
		d, reply := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now))
		switch {
		case d == DecisionHandled:
			handled++
		case d == DecisionLimited && reply != "":
			notices++
		case d == DecisionLimited:
			silent++
		default:
			t.Fatalf("%v %q", d, reply)
		}
	}
	if handled != DefaultRateBurst || notices != 1 || silent != 12-DefaultRateBurst-1 {
		t.Fatalf("handled %d notices %d silent %d", handled, notices, silent)
	}
	// Another sender has its own bucket.
	if d, _ := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigOther, "x", now)); d != DecisionHandled {
		t.Fatalf("%v", d)
	}
	// Tokens come back: 20 a minute is one every three seconds.
	now = now.Add(7 * time.Second)
	if d, _ := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now)); d != DecisionHandled {
		t.Fatalf("after a pause: %v", d)
	}
	// A second notice only after a minute.
	for i := 0; i < 6; i++ {
		r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now))
	}
	now = now.Add(limitNoticeEvery + time.Second)
	for i := 0; i < 30; i++ {
		r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now))
	}
}

func TestSignalRouterDropsAFarFutureTimestamp(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	acc := Access{Chats: []string{sigPeer}}
	if d, _ := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now.Add(6*time.Minute))); d != DecisionStale {
		t.Fatalf("future: %v", d)
	}
	if d, _ := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now.Add(4*time.Minute))); d != DecisionHandled {
		t.Fatalf("a small skew must pass: %v", d)
	}
	if d, _ := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "x", now.Add(-3*time.Minute))); d != DecisionStale {
		t.Fatalf("old: %v", d)
	}
	// Telegram's router is unchanged: no future rule.
	tg := &Router{Now: func() time.Time { return now }}
	if d, _ := tg.Route(context.Background(), KindTelegram, acc, sigUpdate(sigPeer, "/help", now.Add(time.Hour))); d != DecisionHandled {
		t.Fatalf("telegram: %v", d)
	}
}

func TestTooLongIsAnsweredOnlyToAnAllowedSender(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	acc := Access{Chats: []string{sigPeer}}
	long := Update{ID: 1, ChatID: sigPeer, ChatType: ChatTypePrivate, UserID: sigPeer, TooLong: true, Date: now}
	if d, reply := r.Route(context.Background(), KindSignal, acc, long); d != DecisionHandled || !strings.Contains(reply, "too long") {
		t.Fatalf("%v %q", d, reply)
	}
	long.ChatID, long.UserID = sigOther, sigOther
	if d, reply := r.Route(context.Background(), KindSignal, acc, long); d != DecisionMuted || reply != "" {
		t.Fatalf("a stranger must get nothing: %v %q", d, reply)
	}
}

func TestSignalCommandsAndTextReachTheHandlers(t *testing.T) {
	now := time.Now()
	r := signalRouter(&now)
	var got Request
	r.Commands = []Command{{Name: "tasks", Run: func(_ context.Context, req Request) string { got = req; return "list" }}}
	acc := Access{Chats: []string{sigPeer}}
	if d, reply := r.Route(context.Background(), KindSignal, acc, sigUpdate(sigPeer, "/tasks@whatever 3", now)); d != DecisionHandled || reply != "list" || got.Command != "tasks" || got.ChatID != sigPeer || got.ChatType != ChatTypePrivate {
		t.Fatalf("%v %q %+v", d, reply, got)
	}
}

func TestKeepRefusalsCarriesTheUnknownListAndTheLimiter(t *testing.T) {
	now := time.Now()
	old := signalRouter(&now)
	old.Route(context.Background(), KindSignal, Access{}, sigUpdate(sigOther, "x", now))
	fresh := signalRouter(&now)
	fresh.KeepRefusals(old)
	if len(fresh.Unknown()) != 1 || fresh.Limit != old.Limit {
		t.Fatalf("%+v", fresh.Unknown())
	}
}
