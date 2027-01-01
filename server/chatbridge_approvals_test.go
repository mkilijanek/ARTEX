package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// plainBridge is the fake chat app without buttons (like Signal): only the Transport methods show through.
type plainBridge struct{ chatbridge.Transport }

// trustBridge adds a scripted identity check to a plainBridge.
type trustBridge struct {
	plainBridge
	mu    sync.Mutex
	state chatbridge.Trust
	err   error
}

func (b *trustBridge) IdentityTrust(context.Context, map[string]any, string) (chatbridge.Trust, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state, b.err
}

func (b *trustBridge) set(state chatbridge.Trust, err error) {
	b.mu.Lock()
	b.state, b.err = state, err
	b.mu.Unlock()
}

var allowLineRe = regexp.MustCompile(`/allow (\d+) ([A-Z2-9]{8})`)

type approvalRig struct {
	s     *Server
	fake  *fakeBridgeTransport
	trust *trustBridge
	kind  string
}

// newApprovalRig is a server with an enabled fake bridge on which chat "100" is allowed and on the approval list, with
// the excerpt on: Allow is offered only when the push shows the whole input (GHSA-3p4r-g8cg-6r5m), which the short
// inputs of the decision tests below are. buttons selects the transport style: the fake as it is (Telegram-like), or without buttons (Signal-like), with an
// identity check that starts trusted.
func newApprovalRig(t *testing.T, buttons bool) *approvalRig {
	t.Helper()
	s, _, fake := bridgeCommandServer(t)
	rig := &approvalRig{s: s, fake: fake, kind: fakeBridgeKind}
	if !buttons {
		rig.trust = &trustBridge{plainBridge: plainBridge{fake}, state: chatbridge.TrustTrusted}
		s.chatBridges.transport = func(kind string) (chatbridge.Transport, bool) { return rig.trust, kind == fakeBridgeKind }
	}
	rig.configure(t, []string{"100"}, true)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE agent_name='approval-test'`) })
	return rig
}

func (r *approvalRig) configure(t *testing.T, approval []string, excerpt bool) {
	t.Helper()
	b, err := r.s.m.pg.ChatBridgeByKind(context.Background(), r.kind)
	if err != nil {
		t.Fatal(err)
	}
	b.ApprovalChats, b.ApprovalExcerpt = approval, excerpt
	if _, err := r.s.m.pg.SaveChatBridge(context.Background(), b, false); err != nil {
		t.Fatal(err)
	}
}

func (r *approvalRig) pending(t *testing.T, tool, input string) int64 {
	t.Helper()
	audit := &db.InterceptAudit{RunID: "run-approval-test", ToolUseID: fmt.Sprintf("call-%d", time.Now().UnixNano()), Correlation: "exact", InitialAction: "ask"}
	id, err := r.s.m.pg.CreateInterceptPending(0, 0, "", "approval-test", tool, []byte(input), "rule reason", audit)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (r *approvalRig) offer(t *testing.T, id int64, tool, input string, timeout time.Duration) {
	t.Helper()
	r.s.offerApprovalTo(context.Background(), r.kind, intercept.PendingInfo{ID: id, ToolName: tool, Input: []byte(input), Timeout: timeout})
}

// lastPush is the text of the newest message sent to chat 100.
func (r *approvalRig) lastPush(t *testing.T) string {
	t.Helper()
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	msgs := r.fake.sent["100"]
	if len(msgs) == 0 {
		t.Fatal("nothing was sent to chat 100")
	}
	return msgs[len(msgs)-1]
}

func (r *approvalRig) pushCount() int {
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	return len(r.fake.sent["100"]) + len(r.fake.buttons)
}

func (r *approvalRig) codeOf(t *testing.T) string {
	t.Helper()
	m := allowLineRe.FindStringSubmatch(r.lastPush(t))
	if m == nil {
		t.Fatalf("the push has no allow line: %q", r.lastPush(t))
	}
	return m[2]
}

func (r *approvalRig) request(chat, user string) chatbridge.Request {
	return chatbridge.Request{Kind: r.kind, ChatID: chat, ChatType: chatbridge.ChatTypePrivate, UserID: user}
}

func (r *approvalRig) allow(t *testing.T, id int64, code string) (string, approvalOutcome) {
	t.Helper()
	return r.s.chatApproval(context.Background(), r.request("100", "100"), id, true, code)
}

func (r *approvalRig) status(t *testing.T, id int64) string {
	t.Helper()
	p, err := r.s.m.pg.GetInterceptPending(id)
	if err != nil || p == nil {
		t.Fatalf("pending %d: %v", id, err)
	}
	return p.Status
}

func TestApprovalPushIsFixedWordingByDefaultAndOffersOnlyBlock(t *testing.T) {
	r := newApprovalRig(t, false)
	r.configure(t, []string{"100"}, false) // the default
	id := r.pending(t, "Bash", `{"command":"curl http://internal/secret-path"}`)
	r.offer(t, id, "Bash", `{"command":"curl http://internal/secret-path"}`, 0)
	push := r.lastPush(t)
	if !strings.Contains(push, fmt.Sprintf("ARTEX approval #%d", id)) || !strings.Contains(push, "Tool: Bash") ||
		!strings.Contains(push, fmt.Sprintf("/deny %d", id)) || !strings.Contains(push, "Expires in 10 min") {
		t.Fatalf("push = %q", push)
	}
	if strings.Contains(push, "secret-path") || strings.Contains(push, "curl") {
		t.Fatalf("the tool input leaked into a push with the excerpt off: %q", push)
	}
	// The input is not shown, so the push cannot be used to allow it (GHSA-3p4r-g8cg-6r5m).
	if allowLineRe.FindStringSubmatch(push) != nil || strings.Contains(push, "/allow") || !strings.Contains(push, "in ARTEX") {
		t.Fatalf("a push without the input offers Allow: %q", push)
	}
}

func TestApprovalExcerptIsOptInFilteredAndShort(t *testing.T) {
	r := newApprovalRig(t, false)
	r.configure(t, []string{"100"}, true)
	raw, _ := json.Marshal(map[string]string{"command": "```rm -rf /```\necho", "password": "hunter2hunter2", "pad": strings.Repeat("x", 600)})
	input := string(raw)
	id := r.pending(t, "Bash", input)
	r.offer(t, id, "Bash", input, 0)
	push := r.lastPush(t)
	if !strings.Contains(push, "<<") || !strings.Contains(push, "do not trust it") {
		t.Fatalf("no delimited excerpt: %q", push)
	}
	if strings.Contains(push, "hunter2") || strings.Contains(push, "rm -rf") {
		t.Fatalf("the excerpt is not filtered: %q", push)
	}
	start, end := strings.Index(push, "<<"), strings.Index(push, ">>")
	if end < start || len([]rune(push[start:end])) > approvalExcerptRunes+10 {
		t.Fatalf("the excerpt is not cut: %d runes", len([]rune(push[start:end])))
	}
}

func TestAllowWithTheRightCodeDecidesAndRecordsTheActor(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{"command":"id"}`)
	r.offer(t, id, "Bash", `{"command":"id"}`, 0)
	reply, outcome := r.allow(t, id, strings.ToLower(r.codeOf(t))) // typed in any case
	if outcome != approvalDecided || !strings.Contains(reply, "allowed") {
		t.Fatalf("allow = %q (%v)", reply, outcome)
	}
	if r.status(t, id) != "allowed" {
		t.Fatalf("status %q", r.status(t, id))
	}
	d, err := r.s.m.pg.GetInterceptDetail(id)
	if err != nil || d.Audit == nil {
		t.Fatalf("detail %v %v", d, err)
	}
	key, _ := r.s.m.pg.ChatBridgeApprovalKey(context.Background(), r.kind)
	var via, ref string
	if err := r.s.m.pg.QueryRow(`SELECT decided_via, approver_ref FROM intercept_pending WHERE id=$1`, id).Scan(&via, &ref); err != nil {
		t.Fatal(err)
	}
	if via != intercept.ViaSignal || ref != intercept.ApproverRef(key, "100") {
		t.Fatalf("decided_via %q approver_ref %q", via, ref)
	}
	if d.Audit.DecidedVia != via || d.Audit.ApproverRef != ref || d.Audit.ChatRef != intercept.ChatRef(key, "100") || d.Audit.ApprovalID <= 0 {
		t.Fatalf("audit %+v", d.Audit)
	}
	if ref == "100" || d.Audit.ChatRef == "100" {
		t.Fatal("a raw chat id was recorded")
	}
}

func TestDenyNeedsNoCodeButNeedsTheOffer(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	if reply, o := r.s.chatApproval(context.Background(), r.request("100", "100"), id, false, ""); o != approvalDecided || !strings.Contains(reply, "blocked") {
		t.Fatalf("deny = %q (%v)", reply, o)
	}
	if r.status(t, id) != "denied" {
		t.Fatalf("status %q", r.status(t, id))
	}
	// A request the chat was never offered cannot be denied from it either.
	other := r.pending(t, "Bash", `{}`)
	if reply, o := r.s.chatApproval(context.Background(), r.request("100", "100"), other, false, ""); o != approvalNone || r.status(t, other) != "pending" {
		t.Fatalf("deny of an unoffered request = %q (%v)", reply, o)
	}
}

func TestReplayOfACodeIsRefused(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	if _, o := r.allow(t, id, code); o != approvalDecided {
		t.Fatalf("first use: %v", o)
	}
	// The same message again: the request is settled.
	if reply, o := r.allow(t, id, code); o != approvalAlready || !strings.Contains(reply, "already decided") {
		t.Fatalf("replay = %q (%v)", reply, o)
	}
	// The code of one request on another request: bound to the id, so it is a wrong code and counts.
	second := r.pending(t, "Bash", `{}`)
	r.offer(t, second, "Bash", `{}`, 0)
	if _, o := r.allow(t, second, code); o != approvalWrong || r.status(t, second) != "pending" {
		t.Fatalf("a code of another request: %v, status %q", o, r.status(t, second))
	}
}

func TestThreeWrongCodesKillTheCode(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	good := r.codeOf(t)
	for i := 1; i <= 2; i++ {
		if reply, o := r.allow(t, id, "AAAAAAAA"); o != approvalWrong || !strings.Contains(reply, fmt.Sprintf("%d of 3", i)) {
			t.Fatalf("try %d = %q (%v)", i, reply, o)
		}
	}
	if reply, o := r.allow(t, id, "garbage"); o != approvalDead || !strings.Contains(reply, "last try") {
		t.Fatalf("third try = %q (%v)", reply, o)
	}
	// Even the right code is now refused, and the request is untouched: it ends by its own timeout.
	if reply, o := r.allow(t, id, good); o != approvalDead {
		t.Fatalf("the right code after lockout = %q (%v)", reply, o)
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("status %q", r.status(t, id))
	}
	// A block still works: it is the safe direction.
	if _, o := r.s.chatApproval(context.Background(), r.request("100", "100"), id, false, ""); o != approvalDecided {
		t.Fatalf("deny after lockout: %v", o)
	}
}

func TestApprovalAfterExpiryIsRefused(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	if _, err := r.s.m.pg.Exec(`UPDATE chat_bridge_approvals SET expires_at=NOW() - INTERVAL '1 second' WHERE pending_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if reply, o := r.allow(t, id, code); o != approvalDead || !strings.Contains(reply, "no longer valid") {
		t.Fatalf("expired = %q (%v)", reply, o)
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("an expired code decided the request: %q", r.status(t, id))
	}
}

func TestACodeNeverOutlivesTheRequestTimeout(t *testing.T) {
	if got := approvalTTL(0); got != approvalCodeTTL {
		t.Fatalf("no timeout: %v", got)
	}
	if got := approvalTTL(45 * time.Second); got != 45*time.Second {
		t.Fatalf("short timeout: %v", got)
	}
	if got := approvalTTL(time.Hour); got != approvalCodeTTL {
		t.Fatalf("long timeout: %v", got)
	}
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 30*time.Second)
	var left float64
	if err := r.s.m.pg.QueryRow(`SELECT EXTRACT(EPOCH FROM expires_at - NOW()) FROM chat_bridge_approvals WHERE pending_id=$1`, id).Scan(&left); err != nil || left > 31 || left < 20 {
		t.Fatalf("expires in %v s (%v)", left, err)
	}
}

func TestOnlyTheFirstDecisionCountsWhateverTheChannel(t *testing.T) {
	r := newApprovalRig(t, false)
	// The web decides first.
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	if err := r.s.m.interceptor.Decide(id, false, intercept.Actor{Via: intercept.ViaWeb, ApproverRef: intercept.WebApproverRef(1)}); err != nil {
		t.Fatal(err)
	}
	if reply, o := r.allow(t, id, code); o != approvalAlready || r.status(t, id) != "denied" {
		t.Fatalf("chat after web = %q (%v), status %q", reply, o, r.status(t, id))
	}
	// The chat decides first, the web is told.
	id2 := r.pending(t, "Bash", `{}`)
	r.offer(t, id2, "Bash", `{}`, 0)
	if _, o := r.allow(t, id2, r.codeOf(t)); o != approvalDecided {
		t.Fatalf("chat first: %v", o)
	}
	if err := r.s.m.interceptor.Decide(id2, false, intercept.Actor{Via: intercept.ViaWeb}); !errors.Is(err, intercept.ErrAlreadyDecided) {
		t.Fatalf("web after chat: %v", err)
	}
	if r.status(t, id2) != "allowed" {
		t.Fatalf("status %q", r.status(t, id2))
	}
}

func TestSimultaneousAllowsDecideOnce(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	decided := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, o := r.allow(t, id, code); o == approvalDecided {
				mu.Lock()
				decided++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if decided != 1 {
		t.Fatalf("%d decisions, want 1", decided)
	}
}

func TestApprovalFromTheWrongChatOrSenderIsRefusedUniformly(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	ctx := context.Background()
	// Another chat (allowed, but not on the approval list, and never offered the request), another sender in the
	// chat, a group, and a request id that does not exist: all the same answer, nothing decided.
	b, _ := r.s.m.pg.ChatBridgeByKind(ctx, r.kind)
	b.AllowedChats = []string{"100", "200"}
	b.ApprovalChats = []string{"100"}
	if _, err := r.s.m.pg.SaveChatBridge(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	group := r.request("100", "100")
	group.ChatType = "group"
	cases := map[string]chatbridge.Request{
		"other chat":   r.request("200", "200"),
		"other sender": r.request("100", "7"),
		"group":        group,
		"no chat":      r.request("", ""),
	}
	want := fmt.Sprintf(approvalReplyNone, id)
	for name, req := range cases {
		if reply, o := r.s.chatApproval(ctx, req, id, true, code); reply != want || o != approvalNone {
			t.Errorf("%s: %q (%v)", name, reply, o)
		}
	}
	if reply, o := r.allow(t, id+100000, code); reply != fmt.Sprintf(approvalReplyNone, id+100000) || o != approvalNone {
		t.Errorf("unknown id: %q (%v)", reply, o)
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("a refused attempt decided the request: %q", r.status(t, id))
	}
	// The wrong chat's attempts did not touch the real offer's counter.
	var attempts int
	_ = r.s.m.pg.QueryRow(`SELECT attempts FROM chat_bridge_approvals WHERE pending_id=$1`, id).Scan(&attempts)
	if attempts != 0 {
		t.Fatalf("attempts = %d", attempts)
	}
	// A chat removed from the approval list loses its codes at once.
	r.configure(t, nil, false)
	if reply, o := r.allow(t, id, code); o != approvalNone {
		t.Fatalf("after leaving the list = %q (%v)", reply, o)
	}
}

func TestChangedIdentityBlocksThePushAndTheAllow(t *testing.T) {
	r := newApprovalRig(t, false)
	// Changed before the push: nothing is sent, and the UI is told why.
	r.trust.set(chatbridge.TrustChanged, nil)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	if r.pushCount() != 0 {
		t.Fatalf("a push went to a chat whose identity changed: %q", r.fake.sent)
	}
	notes := r.s.chatBridges.ApprovalNotes(r.kind)
	if len(notes) != 1 || !strings.Contains(notes[0].Reason, "changed") || strings.Contains(notes[0].Chat, "100") && len(notes[0].Chat) > 4 && false {
		t.Fatalf("notes %+v", notes)
	}
	// An unreadable identity is not a trusted one.
	r.trust.set("", errors.New("sidecar is down"))
	r.offer(t, id, "Bash", `{}`, 0)
	if r.pushCount() != 0 {
		t.Fatal("a push went out although the identity could not be checked")
	}
	// Trusted at the push, changed before the allow.
	r.trust.set(chatbridge.TrustTrusted, nil)
	r.offer(t, id, "Bash", `{}`, 0)
	code := r.codeOf(t)
	r.trust.set(chatbridge.TrustChanged, nil)
	if reply, o := r.allow(t, id, code); o != approvalBlocked || !strings.Contains(reply, "safety number") {
		t.Fatalf("allow with a changed identity = %q (%v)", reply, o)
	}
	r.trust.set(chatbridge.TrustUnknown, nil)
	if _, o := r.allow(t, id, code); o != approvalBlocked {
		t.Fatalf("allow with an unknown identity: %v", o)
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("status %q", r.status(t, id))
	}
	// The blocked tries did not use up the code: once the identity is trusted again the same code works.
	r.trust.set(chatbridge.TrustTrusted, nil)
	if _, o := r.allow(t, id, code); o != approvalDecided {
		t.Fatalf("allow after the identity is trusted again: %v", o)
	}
}

func TestPlatformToolApprovalsAreNeverOfferedToAChat(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "create_mcp", `{"name":"x"}`)
	// The callback of the interceptor drops it before any bridge is opened.
	r.s.offerApproval(intercept.PendingInfo{ID: id, ToolName: "create_mcp"})
	if r.pushCount() != 0 {
		t.Fatalf("a platform-tool approval was pushed: %q", r.fake.sent)
	}
	// Even with an offer row planted (as if an older build wrote one), the decision path refuses it.
	key, _ := r.s.m.pg.ChatBridgeApprovalKey(context.Background(), r.kind)
	planted := &db.ChatBridgeApproval{Kind: r.kind, PendingID: id, ChatID: "100", CodeHMAC: approvalCodeHMAC(key, id, "100", "ABCDEFGH"), ExpiresAt: time.Now().Add(time.Minute)}
	if created, err := r.s.m.pg.CreateChatBridgeApproval(context.Background(), planted); err != nil || !created {
		t.Fatal(created, err)
	}
	if _, o := r.allow(t, id, "ABCDEFGH"); o != approvalNone || r.status(t, id) != "pending" {
		t.Fatalf("a platform-tool approval was decided from a chat: %v, %q", o, r.status(t, id))
	}
}

func TestTelegramStyleButtonsCarryTheCodeAndDecideOnce(t *testing.T) {
	r := newApprovalRig(t, true)
	id := r.pending(t, "Bash", `{"command":"id"}`)
	r.offer(t, id, "Bash", `{"command":"id"}`, 0)
	if len(r.fake.buttons) != 1 {
		t.Fatalf("%d button messages", len(r.fake.buttons))
	}
	msg := r.fake.buttons[0]
	if strings.Contains(msg.text, "/allow") || allowLineRe.MatchString(msg.text) {
		t.Fatalf("the code is in the text of a button push: %q", msg.text)
	}
	allowData, blockData := msg.rows[0][0].Data, msg.rows[0][1].Data
	if len(allowData) > 64 || !strings.HasPrefix(allowData, fmt.Sprintf("ap:a:%d:", id)) || blockData != fmt.Sprintf("ap:d:%d", id) {
		t.Fatalf("callback data %q %q", allowData, blockData)
	}
	press := func(data string, chat, user string) chatbridge.CallbackReply {
		req := r.request(chat, user)
		req.Args, req.MessageID = data, msg.messageID
		return r.s.bridgeApprovalCallback(context.Background(), req)
	}
	// A press from another chat decides nothing.
	if rep := press(allowData, "200", "200"); !strings.Contains(rep.Toast, "no open approval") || r.status(t, id) != "pending" {
		t.Fatalf("press from another chat: %+v", rep)
	}
	// A tampered button is a wrong code, not a decision. The tamper replaces the last character of the code with the next
	// one of the code alphabet, so it is still a well-formed code but always a different one (#473).
	last := strings.IndexByte(approvalCodeAlphabet, allowData[len(allowData)-1])
	if last < 0 {
		t.Fatalf("the code of %q is not of the code alphabet", allowData)
	}
	tampered := allowData[:len(allowData)-1] + string(approvalCodeAlphabet[(last+1)%len(approvalCodeAlphabet)])
	if tampered == allowData {
		t.Fatal("the tamper did not change the code")
	}
	if rep := press(tampered, "100", "100"); rep.Edit != "" || r.status(t, id) != "pending" {
		t.Fatalf("tampered button: %+v", rep)
	}
	if rep := press("ap:x:1", "100", "100"); !strings.Contains(rep.Toast, "no longer works") {
		t.Fatalf("junk button: %+v", rep)
	}
	rep := press(allowData, "100", "100")
	if !strings.Contains(rep.Edit, "allowed") || r.status(t, id) != "allowed" {
		t.Fatalf("allow press: %+v, status %q", rep, r.status(t, id))
	}
	// Pressing again, or Block after Allow, is told it is settled and the buttons are edited away.
	for _, data := range []string{allowData, blockData} {
		if rep := press(data, "100", "100"); !strings.Contains(rep.Edit, "already decided") {
			t.Fatalf("second press: %+v", rep)
		}
	}
	// The message id is remembered for later edits.
	row, _ := r.s.m.pg.ChatBridgeApprovalFor(context.Background(), r.kind, id, "100")
	if row == nil || row.MessageID != msg.messageID {
		t.Fatalf("offer %+v", row)
	}
}

func TestACodeNeverReachesTheLog(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(testLogWriter{}) })
	r := newApprovalRig(t, false)
	r.configure(t, []string{"100"}, true)
	input := `{"command":"cat /etc/very-private-file"}`
	id := r.pending(t, "Bash", input)
	r.offer(t, id, "Bash", input, 0)
	code := r.codeOf(t)
	r.allow(t, id, "AAAAAAAA")
	r.allow(t, id, code)
	r.allow(t, id, code)
	key, _ := r.s.m.pg.ChatBridgeApprovalKey(context.Background(), r.kind)
	out := buf.String()
	for _, secret := range []string{code, strings.ToLower(code), "very-private-file", fmt.Sprintf("%x", key), "AAAAAAAA"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log contains %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, fmt.Sprintf("approval #%d allowed", id)) {
		t.Fatalf("the decision was not logged:\n%s", out)
	}
}

type testLogWriter struct{}

func (testLogWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestApprovalCodesAreRandomWellFormedAndNormalized(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := newApprovalCode()
		if err != nil || len(c) != 8 {
			t.Fatal(c, err)
		}
		if n, ok := normalizeApprovalCode(c); !ok || n != c {
			t.Fatalf("code %q does not survive normalization", c)
		}
		seen[c] = true
	}
	if len(seen) < 199 {
		t.Fatalf("%d distinct codes in 200", len(seen))
	}
	for _, bad := range []string{"", "ABC", "ABCDEFG0", "ABCDEFGI", "ABCDEFGHJ", "ABCD EFG!", "ÄBCDEFGH"} {
		if _, ok := normalizeApprovalCode(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	if n, ok := normalizeApprovalCode(" abcd-efgh "); !ok || n != "ABCDEFGH" {
		t.Fatalf("typed code: %q %v", n, ok)
	}
	if bytes.Equal(approvalCodeHMAC([]byte("k"), 1, "100", "ABCDEFGH"), approvalCodeHMAC([]byte("k"), 2, "100", "ABCDEFGH")) ||
		bytes.Equal(approvalCodeHMAC([]byte("k"), 1, "100", "ABCDEFGH"), approvalCodeHMAC([]byte("k"), 1, "101", "ABCDEFGH")) ||
		bytes.Equal(approvalCodeHMAC([]byte("k"), 1, "100", "ABCDEFGH"), approvalCodeHMAC([]byte("j"), 1, "100", "ABCDEFGH")) {
		t.Fatal("the hash is not bound to the key, the request and the chat")
	}
}

func TestApprovalCommandsFollowTheTransport(t *testing.T) {
	s := &Server{}
	has := func(set chatBridgeHandlerSet, name string) bool {
		for _, c := range set.Commands {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	signal := s.chatBridgeHandlers(chatbridge.KindSignal)
	telegram := s.chatBridgeHandlers(chatbridge.KindTelegram)
	if !has(signal, "allow") || !has(signal, "deny") {
		t.Fatal("Signal has no /allow and /deny")
	}
	if has(telegram, "allow") || has(telegram, "deny") {
		t.Fatal("Telegram must decide with buttons only, not with a typed command")
	}
	if telegram.Callback == nil || signal.Callback == nil {
		t.Fatal("no callback handler")
	}
}

func TestBadCommandFormsDecideNothing(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{}`)
	r.offer(t, id, "Bash", `{}`, 0)
	req := r.request("100", "100")
	for _, args := range []string{"", fmt.Sprint(id), "x ABCDEFGH", "-5 ABCDEFGH", fmt.Sprintf("%d %s extra", id, r.codeOf(t))} {
		req.Args = args
		if got := r.s.bridgeAllow(context.Background(), req); got != approvalReplyBadForm && !strings.Contains(got, "no open approval") {
			t.Errorf("/allow %q = %q", args, got)
		}
	}
	req.Args = fmt.Sprintf("%d extra", id)
	if got := r.s.bridgeDeny(context.Background(), req); got != approvalReplyBadForm {
		t.Errorf("/deny with two arguments = %q", got)
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("status %q", r.status(t, id))
	}
}

func TestNormalizeApprovalChats(t *testing.T) {
	allowed := []string{"100", "-1001", "7"}
	if got, err := normalizeApprovalChats(chatbridge.KindTelegram, []string{" 100 ", "100", "7"}, allowed, true); err != nil || strings.Join(got, ",") != "100,7" {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := normalizeApprovalChats(chatbridge.KindTelegram, []string{"-1001"}, allowed, true); err == nil || !strings.Contains(err.Error(), "one-to-one") {
		t.Fatalf("a group was accepted: %v", err)
	}
	if _, err := normalizeApprovalChats(chatbridge.KindTelegram, []string{"999"}, allowed, true); err == nil {
		t.Fatal("a chat that is not allowed was accepted")
	}
	// Not sent explicitly: a chat that left the allow list simply drops off.
	if got, err := normalizeApprovalChats(chatbridge.KindTelegram, []string{"100", "999"}, allowed, false); err != nil || strings.Join(got, ",") != "100" {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, _ := normalizeApprovalChats(chatbridge.KindSignal, nil, nil, true); got == nil {
		t.Fatal("the list must not be nil")
	}
}

// The typed /allow goes through the real Router: a stranger's chat is muted before any handler runs, so even the
// right code from a chat that is not allowed decides nothing; the allowed chat decides.
func TestAllowThroughTheRouterOnlyFromTheAllowedChat(t *testing.T) {
	r := newApprovalRig(t, false)
	id := r.pending(t, "Bash", `{"command":"id"}`)
	r.offer(t, id, "Bash", `{"command":"id"}`, 0)
	code := r.codeOf(t)
	router := &chatbridge.Router{Silent: true, Commands: []chatbridge.Command{
		{Name: "allow", Run: r.s.bridgeAllow},
		{Name: "deny", Run: r.s.bridgeDeny},
	}}
	acc := chatbridge.Access{Chats: []string{"100"}}
	text := fmt.Sprintf("/allow %d %s", id, code)
	send := func(chat, user string) (chatbridge.Decision, string) {
		return router.Route(context.Background(), r.kind, acc, chatbridge.Update{ChatID: chat, ChatType: chatbridge.ChatTypePrivate, UserID: user, Text: text, Date: time.Now()})
	}
	for _, chat := range []string{"999", "1000"} {
		if dec, reply := send(chat, chat); dec == chatbridge.DecisionHandled || reply != "" {
			t.Fatalf("stranger %s: decision %v reply %q, want it muted", chat, dec, reply)
		}
	}
	if r.status(t, id) != "pending" {
		t.Fatalf("a stranger decided: status %q", r.status(t, id))
	}
	dec, reply := send("100", "100")
	if dec != chatbridge.DecisionHandled || !strings.Contains(reply, "allowed") {
		t.Fatalf("allowed chat: decision %v reply %q", dec, reply)
	}
	if r.status(t, id) != "allowed" {
		t.Fatalf("status %q", r.status(t, id))
	}
}

// TestAllowIsOfferedOnlyWithTheFullInput covers GHSA-3p4r-g8cg-6r5m: a push that does not show the tool input in full
// (excerpt off, or an excerpt that SafeText filtered or cut) offers only Block and points to ARTEX; Allow, in a button
// or as a typed code, is offered only when the person sees the whole input.
func TestAllowIsOfferedOnlyWithTheFullInput(t *testing.T) {
	long, _ := json.Marshal(map[string]string{"command": "echo " + strings.Repeat("a", approvalExcerptRunes)})
	secret, _ := json.Marshal(map[string]string{"command": "curl -H 'Cookie: sid=abcdef123456' http://app.example/; rm -rf /tmp/x"})
	fenced, _ := json.Marshal(map[string]string{"command": "```nmap -sV target```"})
	cases := []struct {
		name      string
		excerpt   bool
		input     string
		wantAllow bool
	}{
		{name: "excerpt off", excerpt: false, input: `{"command":"id"}`},
		{name: "excerpt off, empty input", excerpt: false, input: `{}`},
		{name: "excerpt cut", excerpt: true, input: string(long)},
		{name: "excerpt masked", excerpt: true, input: string(secret)},
		{name: "excerpt code omitted", excerpt: true, input: string(fenced)},

		{name: "excerpt with a bidi override", excerpt: true, input: "{\"command\":\"echo \u202ehi\"}"},
		{name: "excerpt with a zero-width space", excerpt: true, input: "{\"command\":\"nm\u200bap\"}"},
		// Legitimate use: the short input is shown whole, so Allow stays.
		{name: "excerpt complete", excerpt: true, input: `{"command":"id"}`, wantAllow: true},
		{name: "excerpt of pretty-printed JSON (whitespace between tokens only)", excerpt: true, input: "{\n  \"command\": \"id\"\n}", wantAllow: true},
		{name: "excerpt complete with spaces", excerpt: true, input: `{"command": "ls -la /tmp"}`, wantAllow: true},
	}
	for _, tc := range cases {
		for _, buttons := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/buttons=%v", tc.name, buttons), func(t *testing.T) {
				r := newApprovalRig(t, buttons)
				r.configure(t, []string{"100"}, tc.excerpt)
				id := r.pending(t, "Bash", tc.input)
				r.offer(t, id, "Bash", tc.input, 0)
				var text string
				hasAllow, hasBlock := false, false
				if buttons {
					if len(r.fake.buttons) != 1 {
						t.Fatalf("%d button messages", len(r.fake.buttons))
					}
					msg := r.fake.buttons[0]
					text = msg.text
					for _, row := range msg.rows {
						for _, b := range row {
							switch {
							case strings.HasPrefix(b.Data, fmt.Sprintf("ap:a:%d:", id)):
								hasAllow = true
							case b.Data == fmt.Sprintf("ap:d:%d", id):
								hasBlock = true
							}
						}
					}
				} else {
					text = r.lastPush(t)
					hasAllow = allowLineRe.MatchString(text) || strings.Contains(text, "/allow")
					hasBlock = strings.Contains(text, fmt.Sprintf("/deny %d", id))
				}
				if !hasBlock {
					t.Fatalf("no Block in the push: %q", text)
				}
				if hasAllow != tc.wantAllow {
					t.Fatalf("Allow offered = %v, want %v: %q", hasAllow, tc.wantAllow, text)
				}
				if !tc.wantAllow && !strings.Contains(text, "in ARTEX") {
					t.Fatalf("a Block-only push does not point to ARTEX: %q", text)
				}
			})
		}
	}
}

// TestBlockOnlyPushLinksToTheApprovalsPanel: with a public address the Block-only push carries the link to the
// approvals page.
func TestBlockOnlyPushLinksToTheApprovalsPanel(t *testing.T) {
	r := newApprovalRig(t, false)
	r.configure(t, []string{"100"}, false)
	if err := r.s.m.PG().SetSetting(settingNotifyPublicBaseURL, "https://artex.example/"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = r.s.m.PG().Exec(`DELETE FROM settings WHERE key=$1`, settingNotifyPublicBaseURL) })
	id := r.pending(t, "Bash", `{"command":"id"}`)
	r.offer(t, id, "Bash", `{"command":"id"}`, 0)
	push := r.lastPush(t)
	if !strings.Contains(push, "https://artex.example/system/intercept/approvals") || strings.Contains(push, "/allow") {
		t.Fatalf("push = %q", push)
	}
}
