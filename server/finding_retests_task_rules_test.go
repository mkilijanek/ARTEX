package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// A retest's WebFetch obeys the target rules (block, allow) of the finding's task, not only the global ones: an address
// that is in the task's scope but blocked by a rule of the task is not fetched.
func TestRetestWebFetchObeysTheTasksTargetRules(t *testing.T) {
	for name, blocked := range map[string]bool{"no rule": false, "block rule of the task": true} {
		t.Run(name, func(t *testing.T) {
			s, fid := newRetestServer(t)
			taskID, _ := retestTask(t, s, fid)
			var hits atomic.Int32
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte("web-marker"))
			}))
			t.Cleanup(web.Close)
			if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,'ip','127.0.0.1','manual')`, taskID); err != nil {
				t.Fatal(err)
			}
			if blocked {
				if _, err := s.m.pg.Exec(`INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note) VALUES($1,true,'block','exact_ip','127.0.0.1','')`, taskID); err != nil {
					t.Fatal(err)
				}
			}
			installRunner(t, s, &stubSandboxClient{})
			// The panel's own address is elsewhere, so the loopback target is not refused as the control plane.
			agent.SetTargetPolicy(func(_ context.Context, id int64) (block, allow []db.AssetInterceptRule, err error) {
				if id > 0 {
					return s.m.pg.Assets().TaskInterceptRulesSplit(id)
				}
				return nil, nil, nil
			}, agent.ControlPlane{DBCaptured: true, InterfaceAddrs: func() ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.77.0.5")}, nil
			}}, false)
			t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false) })
			var mu sync.Mutex
			var transcript []byte
			scriptRetest(s, []retestStep{{"WebFetch", `{"url":"` + web.URL + `","prompt":"read"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
			startRetestRun(t, s, fid)
			waitRetestIdle(t, s)
			mu.Lock()
			defer mu.Unlock()
			if got := hits.Load(); (got == 0) != blocked {
				t.Fatalf("target hit %d times with a task block rule = %v: %s", got, blocked, transcript)
			}
			// The task's block rules reach the sandbox egress policy too (GHSA-2356), which runs
			// before the target policy, so the sandbox layer is the one that refuses.
			if refused := bytes.Contains(transcript, []byte(agent.SandboxEgressDenied)); refused != blocked {
				t.Fatalf("refused=%v, want %v: %s", refused, blocked, transcript)
			}
			if !blocked && bytes.Contains(transcript, []byte(db.EgressBlocked)) {
				t.Fatalf("refused by a target rule without one: %s", transcript)
			}
			// The target policy still applies the task's rules to a retest on its own (RulesTaskID).
			u, err := url.Parse(web.URL)
			if err != nil {
				t.Fatal(err)
			}
			ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "retest-rules", RulesTaskID: taskID})
			_, err = agent.NewTargetGuard("", false).Check(ctx, u)
			var te *agent.TargetError
			if got := errors.As(err, &te) && te.Code == db.EgressBlocked; got != blocked {
				t.Fatalf("target policy refusal = %v (%v), want %v", got, err, blocked)
			}
		})
	}
}

// The file tools of a retest are confined to the directory the session works in, the one its prompt names. Confined to
// another directory, every relative path and every path from the prompt is refused.
func TestRetestFileToolsAreConfinedToTheirWorkingDirectory(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	var mu sync.Mutex
	var confine string
	installRunner(t, s, &stubSandboxClient{execFn: func(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		info, _ := agent.SandboxRunInfoFromContext(ctx)
		mu.Lock()
		confine = info.TaskDir
		mu.Unlock()
		return sandbox.ExecResponse{Stdout: "ok"}, nil
	}})
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, nil, &mu)
	r := startRetestRun(t, s, fid)
	waitRetestIdle(t, s)
	mu.Lock()
	defer mu.Unlock()
	if want := filepath.Join(s.m.dir, "sessions", s.convBusyKey(*r.ConversationID)); confine != want {
		t.Fatalf("file tools confined to %s, the session works in %s", confine, want)
	}
}
