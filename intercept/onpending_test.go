package intercept

import (
	"context"
	"testing"
	"time"
)

// The pending callback (ADR 0017, phase S6) is told about a request that waits for a person, with its own timeout and
// the tool input, and a decision made through it settles HandleAsk like any other.
func TestHandleAskAnnouncesAPendingRequestAndAChatDecisionSettlesIt(t *testing.T) {
	pg := openAskDB(t)
	// Closed by t.Cleanup, not defer: it is registered before the cleanups below that use pg,
	// so it runs after them (a deferred Close ran first and made them fail on a closed pool).
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("cleanup: close: %v", err)
		}
	})
	tool := "t-onpending-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1`, tool); err != nil {
			t.Errorf("cleanup: Exec: %v", err)
		}
	})
	i := New(pg)
	got := make(chan PendingInfo, 2)
	i.SetOnPending(func(p PendingInfo) { got <- p })

	res := make(chan bool, 1)
	go func() {
		res <- i.HandleAsk(context.Background(), 0, Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 90, TimeoutAction: "deny"}, tool, []byte(`{"command":"id"}`))
	}()
	var info PendingInfo
	select {
	case info = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("the callback was not called")
	}
	if info.ID <= 0 || info.ToolName != tool || string(info.Input) != `{"command":"id"}` || info.Timeout != 90*time.Second {
		t.Fatalf("info %+v", info)
	}
	ref := ApproverRef([]byte("0123456789abcdef-test-key"), "100")
	if err := i.Decide(info.ID, true, Actor{Via: ViaTelegram, ApproverRef: ref, ChatRef: ChatRef([]byte("0123456789abcdef-test-key"), "100"), ApprovalID: 7}); err != nil {
		t.Fatal(err)
	}
	select {
	case allowed := <-res:
		if !allowed {
			t.Fatal("HandleAsk denied after an allow")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("HandleAsk did not return")
	}
	d, err := pg.GetInterceptDetail(info.ID)
	if err != nil || d == nil || d.Audit == nil || d.Audit.DecidedVia != ViaTelegram || d.Audit.ApproverRef != ref || d.Audit.ApprovalID != 7 || d.Audit.ChatRef == "" {
		t.Fatalf("detail %+v, %v", d, err)
	}
}

func TestNoTimeoutMeansNoTimeoutInTheAnnouncement(t *testing.T) {
	pg := openAskDB(t)
	// Closed by t.Cleanup, not defer: it is registered before the cleanups below that use pg,
	// so it runs after them (a deferred Close ran first and made them fail on a closed pool).
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("cleanup: close: %v", err)
		}
	})
	tool := "t-onpending2-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1`, tool); err != nil {
			t.Errorf("cleanup: Exec: %v", err)
		}
	})
	i := New(pg)
	got := make(chan PendingInfo, 1)
	i.SetOnPending(func(p PendingInfo) { got <- p })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- i.HandleAsk(ctx, 0, Decision{Action: "ask"}, tool, []byte(`{}`)) }()
	select {
	case info := <-got:
		if info.Timeout != 0 {
			t.Fatalf("timeout %v", info.Timeout)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the callback was not called")
	}
	cancel() // a cancelled run denies
	if <-done {
		t.Fatal("a cancelled run was allowed")
	}
}
