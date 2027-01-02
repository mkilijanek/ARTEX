package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// #794: every turn of a finding retest runs under the target rules (block and allow) of the task that filed the
// finding, outside ARTEX_SANDBOX=required too, exactly as that task's own runs do. When the rules cannot be determined
// (the finding is gone or unreadable) the turn does not run.

// retestRulesFixture is a retest server with the production target-rule loader, a finding filed by a task of its own,
// and a provider that calls WebFetch once per turn on the given URL.
type retestRulesFixture struct {
	s      *Server
	taskID int64
	fid    int64
	hits   atomic.Int32
	web    *httptest.Server
	calls  atomic.Int32
	mu     sync.Mutex
	result []string // the tool_result text of each turn
	tool   string   // the tool the provider calls: WebFetch (default) or Bash
	marker string   // the file the Bash call would create
}

func newRetestRulesFixture(t *testing.T) *retestRulesFixture {
	t.Helper()
	s, _ := newRetestServer(t)
	pg := s.m.pg
	x := &retestRulesFixture{s: s, tool: "WebFetch", marker: filepath.Join(t.TempDir(), "bash-ran")}
	x.web = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		x.hits.Add(1)
		_, _ = w.Write([]byte("rules-marker"))
	}))
	t.Cleanup(x.web.Close)
	agent.AllowLocalURLForTest(t, x.web.URL)
	task, err := pg.CreateTaskWithOptions("retest-rules-794", "retest target rules goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	x.taskID = task.ID
	x.fid, err = pg.AddFinding(task.ID, 0, "retest-rules", "retest rules test", "high", "summary", "original proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, x.fid)
		_, _ = pg.DeleteFinding(x.fid)
		_, _ = pg.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, x.taskID)
		_, _ = pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, x.taskID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, x.taskID)
	})
	// The production loader (global rules plus the task's), ARTEX's own ports unset and no database endpoint, so the
	// loopback test server is not a control-plane address.
	s.m.assets = pg.Assets()
	s.tpMu.Lock()
	s.dbEndpoints, s.dbCaptured = nil, true
	s.tpMu.Unlock()
	s.registerTargetPolicy()
	t.Cleanup(func() {
		agent.SetTargetPolicy(nil, agent.ControlPlane{}, false)
		agent.SetTaskScopeLoader(nil)
		agent.SetScopeRefusalRecorder(nil)
	})

	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		// A request that carries a tool result ends the turn; its WebFetch result is recorded.
		for _, m := range req.Messages {
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					raw, _ := json.Marshal(m.Content)
					x.mu.Lock()
					x.result = append(x.result, string(raw))
					x.mu.Unlock()
					return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
				}
			}
		}
		if len(req.Tools) == 0 { // not the conversation's own request (a summary): answer it plainly
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}, "end_turn", llm.Usage{}, nil
		}
		n := x.calls.Add(1)
		in, _ := json.Marshal(map[string]string{"url": x.web.URL + "/probe", "prompt": "read the page"})
		if x.tool == "Bash" {
			in, _ = json.Marshal(map[string]string{"command": "touch " + x.marker})
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "wf" + string(rune('0'+n)), Name: x.tool, Input: in}}}, "tool_use", llm.Usage{}, nil
	}})
	return x
}

func (x *retestRulesFixture) rule(t *testing.T, action, kind, pattern string) {
	t.Helper()
	if _, err := x.s.m.pg.Assets().CreateTaskInterceptRule(x.taskID, action, kind, pattern, "test #794", true); err != nil {
		t.Fatal(err)
	}
}

// scope adds a task_scope row (kind cidr) for the fixture's task.
func (x *retestRulesFixture) scope(t *testing.T, cidr, source string) {
	t.Helper()
	if _, err := x.s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source) VALUES ($1,'cidr',$2::cidr,$3)`, x.taskID, cidr, source); err != nil {
		t.Fatal(err)
	}
}

// start runs the retest's executing turn and returns its conversation.
func (x *retestRulesFixture) start(t *testing.T) int64 {
	t.Helper()
	if w := retestRequest(x.s.startFindingRetest, "POST", x.fid, `{}`); w.Code != 202 {
		t.Fatalf("start retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, x.s)
	rows, err := x.s.m.pg.ListFindingRetests(x.fid)
	if err != nil || len(rows) != 1 || rows[0].ConversationID == nil {
		t.Fatalf("retests %+v %v", rows, err)
	}
	return *rows[0].ConversationID
}

// followUp runs one more turn on the retest's conversation, as a message from the operator would.
func (x *retestRulesFixture) followUp(t *testing.T, convID int64) {
	t.Helper()
	c, err := x.s.m.pg.GetConversation(convID)
	if err != nil || c == nil {
		t.Fatalf("conversation %d: %v", convID, err)
	}
	key := x.s.convBusyKey(c.ID)
	x.s.chatMu.Lock()
	x.s.chatBusy[key] = true
	x.s.chatMu.Unlock()
	x.s.runConversation(c, "fetch it again", key)
	waitRetestIdle(t, x.s)
}

func (x *retestRulesFixture) lastResult(t *testing.T) string {
	t.Helper()
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.result) == 0 {
		t.Fatal("no WebFetch result was recorded")
	}
	return x.result[len(x.result)-1]
}

func TestRetestAppliesTheTasksTargetRulesAndScopeOutsideRequiredMode(t *testing.T) {
	if agent.SandboxRequired() {
		t.Fatal("test expects the default (non-required) sandbox mode")
	}
	inScope := [][2]string{{"127.0.0.1/32", "manual"}}
	cases := []struct {
		name    string
		scope   [][2]string // cidr, source
		rules   [][3]string // action, kind, pattern
		fetched bool
		code    string
	}{
		{"in scope, no task rule fetches", inScope, nil, true, ""},
		{"a task block rule refuses", inScope, [][3]string{{"block", "exact_ip", "127.0.0.1"}}, false, db.EgressBlocked},
		{"outside the task's allow rules refuses", inScope, [][3]string{{"allow", "exact_ip", "127.0.0.2"}}, false, db.EgressNotAllowed},
		{"inside the task's allow rules fetches", inScope, [][3]string{{"allow", "exact_ip", "127.0.0.1"}}, true, ""},
		// The task's authorised scope (#794 step 2), cumulative with the rules.
		{"an empty task scope refuses", nil, nil, false, agent.TaskScopeDenied},
		{"outside the task scope refuses", [][2]string{{"192.0.2.0/24", "manual"}}, nil, false, agent.TaskScopeDenied},
		{"a scope row the operator did not approve grants nothing", [][2]string{{"127.0.0.1/32", "auto"}}, nil, false, agent.TaskScopeDenied},
		{"a goal-agent scope row grants", [][2]string{{"127.0.0.1/32", "agent"}}, nil, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := newRetestRulesFixture(t)
			for _, sc := range tc.scope {
				x.scope(t, sc[0], sc[1])
			}
			for _, r := range tc.rules {
				x.rule(t, r[0], r[1], r[2])
			}
			conv := x.start(t)
			check := func(turn string) {
				t.Helper()
				res := x.lastResult(t)
				if tc.fetched {
					if !strings.Contains(res, "rules-marker") {
						t.Fatalf("%s: the allowed address was not fetched: %s", turn, res)
					}
					return
				}
				if !strings.Contains(res, tc.code) || strings.Contains(res, "rules-marker") {
					t.Fatalf("%s: want refusal %s, got %s", turn, tc.code, res)
				}
			}
			check("executing turn")
			// A follow-up turn on the sealed retest runs under the same rules.
			x.followUp(t, conv)
			check("follow-up turn")
			if got, want := x.hits.Load() > 0, tc.fetched; got != want {
				t.Fatalf("target reached = %v, want %v (hits %d)", got, want, x.hits.Load())
			}
		})
	}
}

// A retest conversation whose finding was deleted (which deletes its retests) does not run another turn: the task's
// rules can no longer be determined, and it must not fall back to the global rules alone.
func TestRetestTurnFailsClosedWhenItsFindingIsGone(t *testing.T) {
	x := newRetestRulesFixture(t)
	x.rule(t, "block", "exact_ip", "127.0.0.1")
	conv := x.start(t)
	before := x.calls.Load()
	if _, err := x.s.m.pg.DeleteFinding(x.fid); err != nil {
		t.Fatal(err)
	}
	x.followUp(t, conv)
	if x.calls.Load() != before {
		t.Fatal("the turn ran although the finding's task rules cannot be applied")
	}
	if x.hits.Load() != 0 {
		t.Fatal("the target was reached")
	}
	acts, _, err := x.s.m.pg.ConvActivityList(conv, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var refused bool
	for _, a := range acts {
		if a.IsError && strings.Contains(a.Summary, "retest refused") {
			refused = true
		}
	}
	if !refused {
		t.Fatal("the refusal is not visible in the conversation")
	}
}

// The same when the finding can no longer be read: no rules task is derived, so the caller refuses the turn.
func TestRetestRulesTaskIDFailsClosed(t *testing.T) {
	x := newRetestRulesFixture(t)
	conv := x.start(t)
	r, err := x.s.m.pg.FindingRetestForConversation(context.Background(), conv)
	if err != nil || r == nil {
		t.Fatalf("retest %v %v", r, err)
	}
	if id, err := x.s.retestRulesTaskID(r); err != nil || id != x.taskID {
		t.Fatalf("rules task %d %v, want %d", id, err, x.taskID)
	}
	if _, err := x.s.retestRulesTaskID(nil); err == nil {
		t.Fatal("a conversation without a retest gave a rules task")
	}
	// An unreadable finding: the server's database handle is closed.
	closed, err := db.Open(mustDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	unreadable := &Server{m: &Manager{pg: closed}}
	if _, err := unreadable.retestRulesTaskID(r); err == nil {
		t.Fatal("an unreadable finding gave a rules task")
	}
}

// With ARTEX_SANDBOX=off a retest is refused Bash (#794 step 2): the session does not get it, nothing runs, and the
// conversation says why.
func TestRetestBashRefusedOutsideRequiredMode(t *testing.T) {
	x := newRetestRulesFixture(t)
	x.scope(t, "127.0.0.1/32", "manual")
	x.tool = "Bash"
	conv := x.start(t)
	if _, err := os.Stat(x.marker); err == nil {
		t.Fatal("Bash ran for a retest with the sandbox off")
	}
	acts, _, err := x.s.m.pg.ConvActivityList(conv, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var told bool
	for _, a := range acts {
		if strings.Contains(a.Summary, "ARTEX_SANDBOX=off") && strings.Contains(a.Summary, "Bash") {
			told = true
		}
	}
	if !told {
		t.Fatal("the conversation does not say why Bash is unavailable")
	}
}

// A finding that belongs to no task has no authorisation a retest could inherit: starting one is refused up front.
func TestRetestOfATasklessFindingIsRefused(t *testing.T) {
	x := newRetestRulesFixture(t)
	if _, err := x.s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, x.fid); err != nil {
		t.Fatal(err)
	}
	w := retestRequest(x.s.startFindingRetest, "POST", x.fid, `{}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "belongs to no task") {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if rows, _ := x.s.m.pg.ListFindingRetests(x.fid); len(rows) != 0 || x.calls.Load() != 0 {
		t.Fatalf("a retest was created (%d) or ran (%d calls)", len(rows), x.calls.Load())
	}
}

// G2 finding 1: the finding's task is deleted after its retest was created (findings.task_id is set NULL, the task's
// rules cascade away). The executing turn and every follow-up are refused, the pending retest is sealed, and the
// target, which the task's allow rules forbade, is never reached.
func TestRetestOfAFindingWhoseTaskWasDeletedFailsClosed(t *testing.T) {
	x := newRetestRulesFixture(t)
	x.rule(t, "allow", "exact_ip", "127.0.0.2")
	pg := x.s.m.pg
	retest, conv, created, err := pg.CreateFindingRetest(context.Background(), x.fid, "")
	if err != nil || !created || conv == nil {
		t.Fatalf("create retest: %v %v %v", err, created, conv)
	}
	if _, err := pg.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, x.taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, x.fid); err != nil {
		t.Fatal(err)
	}
	// The executing turn, as startFindingRetest runs it.
	key := x.s.convBusyKey(conv.ID)
	x.s.chatMu.Lock()
	x.s.chatBusy[key] = true
	x.s.chatMu.Unlock()
	x.s.runConversation(conv, retest.InitialMessage(), key)
	waitRetestIdle(t, x.s)
	rows, err := pg.ListFindingRetests(x.fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "failed" {
		t.Fatalf("the refused retest is not sealed: %+v %v", rows, err)
	}
	// A follow-up turn on the sealed retest.
	x.followUp(t, conv.ID)
	if x.calls.Load() != 0 || x.hits.Load() != 0 {
		t.Fatalf("a turn ran (%d provider calls) or reached the target (%d hits)", x.calls.Load(), x.hits.Load())
	}
	acts, _, err := pg.ConvActivityList(conv.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	refusals := 0
	for _, a := range acts {
		if a.IsError && strings.Contains(a.Summary, "retest refused") {
			refusals++
		}
	}
	if refusals != 2 {
		t.Fatalf("want a visible refusal on both turns, got %d", refusals)
	}
}

// G2 M5: a retest row whose finding no longer exists gives no rules task.
func TestRetestRulesTaskIDOfAMissingFinding(t *testing.T) {
	x := newRetestRulesFixture(t)
	if _, err := x.s.retestRulesTaskID(&db.FindingRetest{FindingID: 1 << 60}); err == nil {
		t.Fatal("a missing finding gave a rules task")
	}
}

// G2 finding 2: the rule loader refuses a task that no longer exists instead of returning its (cascaded, empty) rules.
func TestTargetRulesOfAVanishedTaskFailClosed(t *testing.T) {
	x := newRetestRulesFixture(t)
	x.scope(t, "127.0.0.1/32", "manual") // the existing task's fetch is in scope, so only the rules decide
	u, _ := url.Parse(x.web.URL + "/probe")
	g := agent.NewTargetGuard("", false)
	if _, err := g.Check(agent.WithRulesTaskID(context.Background(), x.taskID), u); err != nil {
		t.Fatalf("existing task: %v", err)
	}
	_, err := g.Check(agent.WithRulesTaskID(context.Background(), 1<<60), u)
	var te *agent.TargetError
	if !errors.As(err, &te) || te.Code != agent.TargetUnavailable {
		t.Fatalf("vanished task: want %s, got %v", agent.TargetUnavailable, err)
	}
}

func mustDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	return dsn
}

// In ARTEX_SANDBOX=required mode nothing changes: the rules task is no sandbox context and no task attribution, so a
// retest's WebFetch is still refused for the missing sandbox context, as before (#784 gives a retest its own sandbox).
func TestRetestRequiredModeUnchanged(t *testing.T) {
	ctx := agent.WithRulesTaskID(context.Background(), 42)
	if agent.RulesTaskIDFrom(ctx) != 42 {
		t.Fatal("rules task not carried")
	}
	if _, ok := agent.SandboxRunInfoFromContext(ctx); ok {
		t.Fatal("the rules task created a sandbox context")
	}
	if agent.RunInfoFrom(ctx).TaskID != 0 {
		t.Fatal("the rules task changed the run's task attribution")
	}
	x := newRetestRulesFixture(t)
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	x.start(t)
	if res := x.lastResult(t); !strings.Contains(res, "missing task sandbox context") {
		t.Fatalf("required mode: want the missing-sandbox refusal, got %s", res)
	}
	if x.hits.Load() != 0 {
		t.Fatal("required mode reached the target without a sandbox")
	}
}
