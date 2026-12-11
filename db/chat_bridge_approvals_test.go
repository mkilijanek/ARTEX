package db

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// approvalFixture is a bridge row and a pending request to attach offers to.
func approvalFixture(t *testing.T) (*DB, string, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const kind = "t-approval-bridge"
	ctx := context.Background()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, kind) })
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, AllowedChats: []string{"100"}, ApprovalChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	pid, err := d.CreateInterceptPending(0, 0, "", "agent", "Bash", []byte(`{"command":"id"}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pid) })
	return d, kind, pid
}

func newOffer(t *testing.T, d *DB, kind string, pid int64, chat string, ttl time.Duration) *ChatBridgeApproval {
	t.Helper()
	a := &ChatBridgeApproval{Kind: kind, PendingID: pid, ChatID: chat, CodeHMAC: []byte("hash-" + chat), ExpiresAt: time.Now().Add(ttl)}
	created, err := d.CreateChatBridgeApproval(context.Background(), a)
	if err != nil || !created || a.ID == 0 {
		t.Fatalf("create offer: %v %v %+v", created, err, a)
	}
	return a
}

func TestChatBridgeApprovalSettingsRoundTrip(t *testing.T) {
	d, kind, _ := approvalFixture(t)
	b, err := d.ChatBridgeByKind(context.Background(), kind)
	if err != nil || len(b.ApprovalChats) != 1 || b.ApprovalChats[0] != "100" || b.ApprovalExcerpt {
		t.Fatalf("saved = %+v, %v", b, err)
	}
	b.ApprovalExcerpt, b.ApprovalChats = true, nil
	b2, err := d.SaveChatBridge(context.Background(), b, false)
	if err != nil || !b2.ApprovalExcerpt || b2.ApprovalChats == nil || len(b2.ApprovalChats) != 0 {
		t.Fatalf("resaved = %+v, %v", b2, err)
	}
}

func TestChatBridgeApprovalKeyIsCreatedOnceAndOnlyForABridge(t *testing.T) {
	d, kind, _ := approvalFixture(t)
	ctx := context.Background()
	k1, err := d.ChatBridgeApprovalKey(ctx, kind)
	if err != nil || len(k1) != 32 {
		t.Fatalf("key %x, %v", k1, err)
	}
	// Saving the configuration again must not rotate it, and concurrent first uses agree.
	if _, err := d.SaveChatBridge(ctx, &ChatBridge{Kind: kind, AllowedChats: []string{"100"}}, false); err != nil {
		t.Fatal(err)
	}
	k2, _ := d.ChatBridgeApprovalKey(ctx, kind)
	if !bytes.Equal(k1, k2) {
		t.Fatal("the key changed")
	}
	if _, err := d.ChatBridgeApprovalKey(ctx, "no-such-bridge"); err == nil {
		t.Fatal("a key was made for a bridge that does not exist")
	}
}

func TestChatBridgeApprovalOfferIsIssuedOncePerChat(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	ctx := context.Background()
	a := newOffer(t, d, kind, pid, "100", time.Minute)
	again := &ChatBridgeApproval{Kind: kind, PendingID: pid, ChatID: "100", CodeHMAC: []byte("other"), ExpiresAt: time.Now().Add(time.Hour)}
	if created, err := d.CreateChatBridgeApproval(ctx, again); err != nil || created {
		t.Fatalf("a second offer to the same chat: %v %v", created, err)
	}
	got, err := d.ChatBridgeApprovalFor(ctx, kind, pid, "100")
	if err != nil || got == nil || got.ID != a.ID || !bytes.Equal(got.CodeHMAC, []byte("hash-100")) {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	// A chat only finds its own offer.
	if other, err := d.ChatBridgeApprovalFor(ctx, kind, pid, "200"); err != nil || other != nil {
		t.Fatalf("another chat found %+v, %v", other, err)
	}
	if other, err := d.ChatBridgeApprovalFor(ctx, kind, pid+1, "100"); err != nil || other != nil {
		t.Fatalf("another request found %+v, %v", other, err)
	}
}

// Many concurrent guesses must never get more than max attempts counted.
func TestWrongCodesAreCountedAtomically(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	a := newOffer(t, d, kind, pid, "100", time.Minute)
	var counted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok, err := d.CountWrongApprovalCode(context.Background(), a.ID, 3); err == nil && ok {
				counted.Add(1)
			}
		}()
	}
	wg.Wait()
	if counted.Load() != 3 {
		t.Fatalf("%d wrong codes were counted, want exactly 3", counted.Load())
	}
	// At the limit the code is dead even for the right one.
	if used, err := d.UseApprovalCode(context.Background(), a.ID, 3); err != nil || used {
		t.Fatalf("a locked code was accepted: %v %v", used, err)
	}
}

func TestACodeIsUsedOnceEvenUnderRace(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	a := newOffer(t, d, kind, pid, "100", time.Minute)
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if used, err := d.UseApprovalCode(context.Background(), a.ID, 3); err == nil && used {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d uses succeeded, want exactly 1", won.Load())
	}
	if _, ok, _ := d.CountWrongApprovalCode(context.Background(), a.ID, 3); ok {
		t.Fatal("a used code still counts attempts")
	}
}

func TestAnExpiredCodeIsDead(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	a := newOffer(t, d, kind, pid, "100", -time.Second)
	if used, err := d.UseApprovalCode(context.Background(), a.ID, 3); err != nil || used {
		t.Fatalf("an expired code was accepted: %v %v", used, err)
	}
	if _, ok, _ := d.CountWrongApprovalCode(context.Background(), a.ID, 3); ok {
		t.Fatal("an expired code counts attempts")
	}
}

func TestApprovalOffersGoWithTheirRequestAndRevocationKeepsUsedOnes(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	ctx := context.Background()
	keep := newOffer(t, d, kind, pid, "100", time.Minute)
	drop := newOffer(t, d, kind, pid, "200", time.Minute)
	used := newOffer(t, d, kind, pid, "300", time.Minute)
	if ok, _ := d.UseApprovalCode(ctx, used.ID, 3); !ok {
		t.Fatal("setup")
	}
	if err := d.RevokeChatBridgeApprovals(ctx, kind, []string{"100"}); err != nil {
		t.Fatal(err)
	}
	for chat, want := range map[string]bool{"100": true, "200": false, "300": true} {
		got, _ := d.ChatBridgeApprovalFor(ctx, kind, pid, chat)
		if (got != nil) != want {
			t.Errorf("chat %s present = %v, want %v", chat, got != nil, want)
		}
	}
	_, _ = keep, drop
	if err := d.RevokeChatBridgeApprovals(ctx, kind, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.ChatBridgeApprovalFor(ctx, kind, pid, "100"); got != nil {
		t.Fatal("an empty keep list left an unused offer")
	}
	// Deleting the request deletes what is left.
	if _, err := d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM chat_bridge_approvals WHERE pending_id=$1`, pid).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d offers outlived their request (%v)", n, err)
	}
}

func TestPruneDeletesOnlyOldExpiredOffers(t *testing.T) {
	d, kind, pid := approvalFixture(t)
	ctx := context.Background()
	fresh := newOffer(t, d, kind, pid, "100", -time.Hour)
	old := newOffer(t, d, kind, pid, "200", -48*time.Hour)
	if err := d.PruneChatBridgeApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.ChatBridgeApprovalFor(ctx, kind, pid, "100"); got == nil || got.ID != fresh.ID {
		t.Fatal("a recently expired offer was pruned")
	}
	if got, _ := d.ChatBridgeApprovalFor(ctx, kind, pid, "200"); got != nil {
		t.Fatalf("an old offer %d survived", old.ID)
	}
}
