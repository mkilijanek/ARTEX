package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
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
			if refused := bytes.Contains(transcript, []byte(db.EgressBlocked)); refused != blocked {
				t.Fatalf("refused=%v, want %v: %s", refused, blocked, transcript)
			}
		})
	}
}
