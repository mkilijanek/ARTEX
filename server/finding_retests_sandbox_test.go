package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// retestTask files the rig's finding under a new task with one approved scope domain.
func retestTask(t *testing.T, s *Server, fid int64) (taskID int64, dom string) {
	t.Helper()
	pg := s.m.pg
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("retest-sandbox-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	dom = "retest-" + suffix + ".test"
	if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'subdomain',$2,'manual')`, task.ID, dom); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET task_id=$1 WHERE id=$2`, task.ID, fid); err != nil {
		t.Fatal(err)
	}
	return task.ID, dom
}

// installRunner puts the server and the agent tools in ARTEX_SANDBOX=required mode with client
// as the runner.
func installRunner(t *testing.T, s *Server, client SandboxClient) {
	t.Helper()
	s.engine = &Engine{m: s.m}
	s.engine.SetSandbox(client, sandbox.ModeRequired, s.m.dir)
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
}

// startRetestRun starts a retest of fid and returns its record.
func startRetestRun(t *testing.T, s *Server, fid int64) *db.FindingRetest {
	t.Helper()
	w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
	if w.Code != 202 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var out struct {
		Retest db.FindingRetest `json:"retest"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Retest.ID == 0 || out.Retest.ConversationID == nil {
		t.Fatalf("create body %s: %v", w.Body, err)
	}
	return &out.Retest
}

func retestStatus(t *testing.T, s *Server, fid, id int64) *db.FindingRetest {
	t.Helper()
	items, err := s.m.pg.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range items {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("retest %d not found", id)
	return nil
}

// retestStep is one scripted model step: a tool call, or end_turn when name is "".
type retestStep struct{ name, input string }

// scriptRetest answers the model calls in order; before step i it runs before[i] if set.
// transcript receives the request messages of every call.
func scriptRetest(s *Server, steps []retestStep, before map[int]func(), transcript *[]byte, mu *sync.Mutex) {
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		i := int(calls.Add(1)) - 1
		if raw, err := json.Marshal(req.Messages); err == nil && transcript != nil {
			mu.Lock()
			*transcript = raw
			mu.Unlock()
		}
		if f := before[i]; f != nil {
			f()
		}
		if i >= len(steps) || steps[i].name == "" {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
		st := steps[i]
		id := st.name + "-" + strconv.Itoa(i)
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: st.name, Input: json.RawMessage(st.input)}}}, "tool_use", llm.Usage{}, nil
	}})
}

const recordInconclusive = `{"verdict":"inconclusive","summary":"s","evidence":"e"}`

// egressAllows reports whether the panel-side WebFetch egress policy of ctx allows host,
// resolving every name to one public address (no network).
func egressAllows(ctx context.Context, host string) bool {
	ctx = sandbox.WithResolver(context.WithoutCancel(ctx), func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	return agent.SandboxEgressPolicy(ctx).CheckURL(ctx, "http://"+host+"/") == nil
}

// #774: a retest's Bash runs in the retest's own sandbox (runner key retest-<id>), with the
// egress scope of the task that filed the finding, and that sandbox is removed when the turn
// ends. A finding without a task stays refused (no local fallback). On main every Bash call
// of a retest failed with "missing task sandbox context".
func TestRetestBashRunsInFindingTaskSandbox(t *testing.T) {
	for _, withTask := range []bool{true, false} {
		t.Run("task="+strconv.FormatBool(withTask), func(t *testing.T) {
			s, fid := newRetestServer(t)
			var dom string
			if withTask {
				_, dom = retestTask(t, s, fid)
			}
			var mu sync.Mutex
			var keys []string
			var execCtx context.Context
			var inScope, outOfScope bool
			stub := &stubSandboxClient{execFn: func(ctx context.Context, id string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
				in, out := egressAllows(ctx, dom), egressAllows(ctx, "other.test") // WebFetch policy while the retest runs
				mu.Lock()
				keys = append(keys, id)
				execCtx, inScope, outOfScope = ctx, in, out
				mu.Unlock()
				return sandbox.ExecResponse{Stdout: "sandbox-marker"}, nil
			}}
			installRunner(t, s, stub)
			var transcript []byte
			scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
			if !withTask {
				// The fixture files its finding under a task since #802 (#794); a finding without a task is one
				// whose task_id is NULL. Its retest is refused before any turn or sandbox (#802: HTTP 409), so
				// nothing runs and no sandbox is created or removed: still fail-closed, one step earlier than
				// the per-call "missing task sandbox context" refusal this case asserted before #802.
				if _, err := s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
					t.Fatal(err)
				}
				w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
				waitRetestIdle(t, s)
				mu.Lock()
				defer mu.Unlock()
				stub.mu.Lock()
				defer stub.mu.Unlock()
				if w.Code != 409 || len(keys) != 0 || len(stub.deletes) != 0 || len(transcript) != 0 {
					t.Fatalf("finding without a task: start %d %s, execs=%v deletes=%v transcript=%s", w.Code, w.Body, keys, stub.deletes, transcript)
				}
				return
			}
			r := startRetestRun(t, s, fid)
			waitRetestIdle(t, s)

			mu.Lock()
			defer mu.Unlock()
			stub.mu.Lock()
			defer stub.mu.Unlock()
			key := retestSandboxKey(r.ID)
			if !slices.Equal(keys, []string{key}) || !bytes.Contains(transcript, []byte("sandbox-marker")) {
				t.Fatalf("execs=%v want [%s], transcript=%s", keys, key, transcript)
			}
			if got := stub.execs[0]; !slices.Equal(got.ScopeDomains, []string{sandbox.ExactDomainEntry(dom)}) || got.Workdir != "/workspace" {
				t.Fatalf("scope=%v workdir=%q, want [%s] /workspace", got.ScopeDomains, got.Workdir, dom)
			}
			if !inScope || outOfScope {
				t.Fatalf("the retest's WebFetch policy is not the task's scope: in=%v out=%v", inScope, outOfScope)
			}
			if egressAllows(execCtx, dom) {
				t.Fatal("the WebFetch policy of an ended retest still allows its task's scope")
			}
			if !slices.Equal(stub.deletes, []string{key}) || len(stub.kills) != 0 {
				t.Fatalf("teardown deletes=%v kills=%v, want exactly [%s]", stub.deletes, stub.kills, key)
			}
		})
	}
}

// Owner review of #774 (blocking): stopping a retest, or a retest command that times out,
// must not interrupt an execution of the original task. The runner removes a worker when
// one of its execs is cancelled or times out, which ends every exec in it; this runs the
// real runner (client, RunnerServer, DockerBackend) against a stateful Docker stub.
func TestRetestStopOrTimeoutDoesNotInterruptTheOriginalTask(t *testing.T) {
	for _, mode := range []string{"stop", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			s, fid := newRetestServer(t)
			taskID, dom := retestTask(t, s, fid)
			tid := strconv.FormatInt(taskID, 10)
			client, eng := newFakeRunner(t)
			installRunner(t, s, client)

			// The original task has a command running in its worker.
			taskDone := make(chan sandbox.ExecResponse, 1)
			taskErr := make(chan error, 1)
			go func() {
				resp, err := client.Exec(context.Background(), tid, sandbox.ExecRequest{Argv: []string{"bash", "-c", "hold:task"}, TimeoutMS: 60000, Workdir: "/workspace", ScopeDomains: []string{dom}})
				taskDone <- resp
				taskErr <- err
			}()
			taskWorker := "artex-worker-" + tid
			eng.waitRun(t, taskWorker, "hold:task")

			steps := []retestStep{{"Bash", `{"command":"hold:retest","timeout_ms":60000}`}}
			if mode == "timeout" {
				steps = []retestStep{{"Bash", `{"command":"sleep124:300","timeout_ms":200}`}, {"record_finding_retest_result", recordInconclusive}}
			}
			var mu sync.Mutex
			scriptRetest(s, steps, nil, nil, &mu)
			r := startRetestRun(t, s, fid)
			key := retestSandboxKey(r.ID)
			retestWorker := "artex-worker-" + key
			if mode == "stop" {
				eng.waitRun(t, retestWorker, "hold:retest")
				s.chatMu.Lock()
				cancel := s.chatCancel[s.convBusyKey(*r.ConversationID)]
				s.chatMu.Unlock()
				cancel(agent.AbortChatStoppedByUser)
			}
			waitRetestIdle(t, s)

			_, removed, _ := eng.snapshot()
			if !slices.Contains(removed, retestWorker) || !slices.Contains(removed, "artex-egress-"+key) {
				t.Fatalf("retest sandbox not removed: removed=%v", removed)
			}
			if slices.Contains(removed, taskWorker) || !eng.alive(taskWorker) {
				t.Fatalf("the task's worker was removed by the retest: removed=%v", removed)
			}
			select {
			case resp := <-taskDone:
				t.Fatalf("the task's command was interrupted by the retest: %+v %v", resp, <-taskErr)
			default:
			}
			eng.Release("task")
			if resp, err := <-taskDone, <-taskErr; err != nil || resp.ExitCode != 0 || resp.Stdout != "released:task" {
				t.Fatalf("task command: %+v %v", resp, err)
			}
			want := map[string]string{"stop": "stopped", "timeout": "completed"}[mode]
			if got := retestStatus(t, s, fid, r.ID); got.Status != want {
				t.Fatalf("retest status %q (%s), want %q", got.Status, got.Error, want)
			}
		})
	}
}

// Owner review of #774 (blocking): only the turn that executes the retest gets a sandbox.
// A follow-up turn on the sealed retest conversation, here an administrator's message, has
// no sandbox context, so its Bash is refused and never reaches the runner.
func TestRetestFollowUpTurnGetsNoSandbox(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "sandbox-marker"}}
	installRunner(t, s, stub)
	var mu sync.Mutex
	scriptRetest(s, []retestStep{{"record_finding_retest_result", recordInconclusive}}, nil, nil, &mu)
	r := startRetestRun(t, s, fid)
	waitRetestIdle(t, s)
	if got := retestStatus(t, s, fid, r.ID); got.Status != "completed" {
		t.Fatalf("retest status %q (%s)", got.Status, got.Error)
	}

	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}}, nil, &transcript, &mu)
	c, err := s.m.pg.GetConversation(*r.ConversationID)
	if err != nil || c == nil {
		t.Fatalf("conversation: %v", err)
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversationFor(sandbox.InitiatorAdmin, c, "run id on the target again", busyKey)
	waitRetestIdle(t, s)

	mu.Lock()
	defer mu.Unlock()
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.execs) != 0 || !bytes.Contains(transcript, []byte("missing task sandbox context")) {
		t.Fatalf("a sealed retest's follow-up turn reached the runner: execs=%d transcript=%s", len(stub.execs), transcript)
	}
}

// Owner review of #774: every call of a running retest is admitted again. When the task is
// being deleted or is deleted, when the finding no longer belongs to it, or when its egress
// scope changed, the next Bash call is refused before the runner and the WebFetch policy
// allows no host. The retest's sandbox is still removed at the end, and the task's own
// sandbox is never touched by the retest.
func TestRetestSandboxIsRefusedWhenTheTaskChanges(t *testing.T) {
	cases := map[string]func(t *testing.T, s *Server, taskID, fid int64){
		"scope changed": func(t *testing.T, s *Server, taskID, _ int64) {
			if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'subdomain','widened.test','manual')`, taskID); err != nil {
				t.Error(err)
			}
		},
		"finding moved": func(t *testing.T, s *Server, _, fid int64) {
			if _, err := s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
				t.Error(err)
			}
		},
		"task being deleted": func(t *testing.T, s *Server, taskID, _ int64) {
			tid := strconv.FormatInt(taskID, 10)
			s.engine.BeginDelete(tid)
			t.Cleanup(func() { s.engine.AbortDelete(tid, false) })
		},
		"task paused": func(t *testing.T, s *Server, taskID, _ int64) {
			s.engine.Pause(strconv.FormatInt(taskID, 10), nil)
		},
		"task paused (persisted)": func(t *testing.T, s *Server, taskID, _ int64) {
			if err := s.m.pg.SetPaused(taskID, true); err != nil {
				t.Error(err)
			}
		},
		"task deleted": func(t *testing.T, s *Server, taskID, _ int64) {
			if _, err := s.m.pg.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); err != nil {
				t.Error(err)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, fid := newRetestServer(t)
			taskID, dom := retestTask(t, s, fid)
			var mu sync.Mutex
			var keys []string
			var execCtx context.Context
			stub := &stubSandboxClient{execFn: func(ctx context.Context, id string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
				mu.Lock()
				keys = append(keys, id)
				execCtx = ctx
				mu.Unlock()
				return sandbox.ExecResponse{Stdout: "sandbox-marker"}, nil
			}}
			installRunner(t, s, stub)
			var allowedBefore, allowedAfter bool
			var transcript []byte
			scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}},
				map[int]func(){
					1: func() {
						mu.Lock()
						ctx := execCtx
						mu.Unlock()
						allowedBefore = ctx != nil && egressAllows(ctx, dom)
						change(t, s, taskID, fid)
						allowedAfter = ctx != nil && egressAllows(ctx, dom)
					},
				}, &transcript, &mu)
			r := startRetestRun(t, s, fid)
			waitRetestIdle(t, s)

			mu.Lock()
			defer mu.Unlock()
			key := retestSandboxKey(r.ID)
			if !slices.Equal(keys, []string{key}) {
				t.Fatalf("execs=%v, want only the first call on %s", keys, key)
			}
			if !bytes.Contains(transcript, []byte("sandbox exec refused")) {
				t.Fatalf("second Bash was not refused: %s", transcript)
			}
			if !allowedBefore || allowedAfter {
				t.Fatalf("WebFetch egress before=%v after=%v, want allowed then refused", allowedBefore, allowedAfter)
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if !slices.Equal(stub.deletes, []string{key}) {
				t.Fatalf("teardown deletes=%v, want [%s]", stub.deletes, key)
			}
		})
	}
}

// Owner requirement: pausing or deleting a task recreates none of its resources. Through the
// real runner chain: the task has run a command, then it is paused (Kill) or deleted
// (Delete); a retest of its finding started afterwards is refused before the runner, and no
// container of the task, or of the retest, is created after that point.
func TestRetestOfAPausedOrDeletedTaskRecreatesNothing(t *testing.T) {
	for _, state := range []string{"paused", "deleted"} {
		t.Run(state, func(t *testing.T) {
			s, fid := newRetestServer(t)
			taskID, dom := retestTask(t, s, fid)
			tid := strconv.FormatInt(taskID, 10)
			client, eng := newFakeRunner(t)
			installRunner(t, s, client)
			if _, err := client.Exec(context.Background(), tid, sandbox.ExecRequest{Argv: []string{"bash", "-c", "id"}, TimeoutMS: 10000, Workdir: "/workspace", ScopeDomains: []string{dom}}); err != nil {
				t.Fatalf("task command: %v", err)
			}
			switch state {
			case "paused":
				s.engine.Pause(tid, nil)
			case "deleted":
				if !s.engine.BeginDelete(tid) {
					t.Fatal("begin delete")
				}
				if _, err := client.Delete(context.Background(), tid); err != nil {
					t.Fatalf("runner delete: %v", err)
				}
				if _, err := s.m.pg.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); err != nil {
					t.Fatal(err)
				}
			}
			before, _, runsBefore := eng.snapshot()

			var mu sync.Mutex
			var transcript []byte
			scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
			startRetestRun(t, s, fid)
			waitRetestIdle(t, s)

			after, _, runsAfter := eng.snapshot()
			if len(after) != len(before) || len(runsAfter) != len(runsBefore) {
				t.Fatalf("resources recreated after the task was %s: created %v -> %v, runs %v -> %v", state, before, after, runsBefore, runsAfter)
			}
			mu.Lock()
			defer mu.Unlock()
			if !bytes.Contains(transcript, []byte("sandbox exec refused")) {
				t.Fatalf("retest Bash of a %s task was not refused: %s", state, transcript)
			}
		})
	}
}

// G2 review of #784, finding 1: at start, the sandbox of every retest that is not running is
// removed, not only of those the restart interrupted. A retest whose turn-end removal failed
// is found by its workspace, tasks/retest-<id>.
func TestRetestSandboxSweepAtStart(t *testing.T) {
	dataDir := t.TempDir()
	for _, d := range []string{"retest-5", "retest-9", "42", "retest-x", "retest-08"} {
		if err := os.MkdirAll(filepath.Join(dataDir, "tasks", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dataDir, "tasks", "retest-11"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	stub := &stubSandboxClient{}
	s := &Server{engine: &Engine{}}
	s.engine.SetSandbox(stub, sandbox.ModeRequired, dataDir)
	s.sweepRetestSandboxes([]int64{7, 9})
	if !slices.Equal(stub.deletes, []string{"retest-5", "retest-7", "retest-9"}) {
		t.Fatalf("deletes=%v", stub.deletes)
	}
	for _, d := range []string{"retest-5", "retest-9", "42", "retest-x", "retest-08", "retest-11"} {
		if _, err := os.Lstat(filepath.Join(dataDir, "tasks", d)); err != nil {
			t.Fatalf("the sweep removed tasks/%s: %v", d, err)
		}
	}
	off := &stubSandboxClient{}
	s.engine.SetSandbox(off, sandbox.ModeOff, dataDir)
	s.sweepRetestSandboxes([]int64{7})
	if len(off.deletes) != 0 {
		t.Fatalf("sandbox off: deletes=%v", off.deletes)
	}
}

// G2 review of #784: the start-time sweep leaves the sandbox of a pending or running retest
// alone, even when the restart reported it interrupted and it has a workspace.
func TestRetestSandboxSweepSparesActiveRetests(t *testing.T) {
	s, fid := newRetestServer(t)
	r, _, _, err := s.m.pg.CreateFindingRetest(context.Background(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`UPDATE finding_retests SET status='failed' WHERE id=$1`, r.ID) })
	done := r.ID + 1000000 // a retest that is not active: no row
	for _, id := range []int64{r.ID, done} {
		if err := os.MkdirAll(filepath.Join(s.m.dir, "tasks", retestSandboxKey(id)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, status := range []string{"pending", "running"} {
		t.Run(status, func(t *testing.T) {
			if _, err := s.m.pg.Exec(`UPDATE finding_retests SET status=$2 WHERE id=$1`, r.ID, status); err != nil {
				t.Fatal(err)
			}
			stub := &stubSandboxClient{}
			installRunner(t, s, stub)
			s.sweepRetestSandboxes([]int64{r.ID})
			if !slices.Equal(stub.deletes, []string{retestSandboxKey(done)}) {
				t.Fatalf("deletes=%v, want only %s (the %s retest %d must keep its sandbox)", stub.deletes, retestSandboxKey(done), status, r.ID)
			}
		})
	}
}

// flakyDeleteClient fails the first failures Delete calls with err.
type flakyDeleteClient struct {
	*stubSandboxClient
	failures int
	err      error
}

func (c *flakyDeleteClient) Delete(ctx context.Context, key string) (sandbox.DeleteResponse, error) {
	resp, _ := c.stubSandboxClient.Delete(ctx, key)
	c.mu.Lock()
	n := len(c.deletes)
	c.mu.Unlock()
	if n <= c.failures {
		return sandbox.DeleteResponse{}, c.err
	}
	return resp, nil
}

// G2 review of #784, finding 1: the turn-end removal is retried, a bounded number of times.
func TestRetestTeardownIsRetriedBounded(t *testing.T) {
	old := retestTeardownBackoff
	retestTeardownBackoff = []time.Duration{0, 0}
	t.Cleanup(func() { retestTeardownBackoff = old })
	down := errors.New("runner down")
	for _, tc := range []struct {
		name      string
		failures  int
		err       error
		wantCalls int
		wantErr   bool
	}{
		{"recovers", 2, down, 3, false},
		{"gives up", 10, down, 3, true},
		{"not found is removed", 10, sandbox.ErrNotFound, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &flakyDeleteClient{stubSandboxClient: &stubSandboxClient{}, failures: tc.failures, err: tc.err}
			s := &Server{engine: &Engine{}}
			s.engine.SetSandbox(c, sandbox.ModeRequired, t.TempDir())
			err := s.deleteRetestSandbox("retest-5")
			if (err != nil) != tc.wantErr || len(c.deletes) != tc.wantCalls {
				t.Fatalf("err=%v calls=%d, want error=%v calls=%d", err, len(c.deletes), tc.wantErr, tc.wantCalls)
			}
		})
	}
}

// taskDeleteClient is a runner stub whose Delete of a retest key can fail or hang.
type taskDeleteClient struct {
	*stubSandboxClient
	fail map[string]error
	hang map[string]bool
}

func (c *taskDeleteClient) Delete(ctx context.Context, key string) (sandbox.DeleteResponse, error) {
	resp, _ := c.stubSandboxClient.Delete(ctx, key)
	c.mu.Lock()
	hang, err := c.hang[key], c.fail[key]
	c.mu.Unlock()
	if hang {
		<-ctx.Done()
		return sandbox.DeleteResponse{}, ctx.Err()
	}
	if err != nil {
		return sandbox.DeleteResponse{}, err
	}
	return resp, nil
}

func (c *taskDeleteClient) deleteCount(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, k := range c.deletes {
		if k == key {
			n++
		}
	}
	return n
}

// G2 review of #784, finding 2: DELETE /api/tasks/{id} with delete_files removes the runner
// sandboxes and the workspaces of the task's findings' retests, and no other retest's
// workspace. The removal makes one attempt per retest, bounded by the request; when it fails
// or the runner hangs, it stops, the DELETE still completes, and the workspaces of the retests
// whose sandbox may remain stay for the start-time sweep.
func TestTaskDeleteRemovesItsRetestWorkspacesAndSandboxes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fail       bool
		hang       bool
		wantGone   bool // the retest workspaces were removed with the task
		wantSecond int  // Delete calls for the second retest
	}{
		{name: "removed", wantGone: true, wantSecond: 1},
		{name: "runner fails", fail: true},
		{name: "runner hangs", hang: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldTimeout := retestTaskDeleteTimeout
			retestTaskDeleteTimeout = 200 * time.Millisecond
			t.Cleanup(func() { retestTaskDeleteTimeout = oldTimeout })
			oldExec := agent.CurrentSandboxExecutor()
			t.Cleanup(func() { agent.SetSandboxExecutor(oldExec) })

			dir := t.TempDir()
			m, err := NewManager(dir, "", testDSN())
			if err != nil {
				t.Skipf("postgres unavailable (%v)", err)
			}
			t.Cleanup(func() { m.Close() })
			client := &taskDeleteClient{stubSandboxClient: &stubSandboxClient{}, fail: map[string]error{}, hang: map[string]bool{}}
			keys := t.TempDir()
			s := newLiveTestServer(t, m, keys, dir, keys, WithSandbox(client, sandbox.ModeRequired))
			<-s.retestSweepDone
			tok, err := signJWT(s.jwtKey)
			if err != nil {
				t.Fatal(err)
			}
			do := func(method, path string, body any) (int, map[string]any) {
				b, _ := json.Marshal(body)
				req := httptest.NewRequest(method, path, bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer "+tok)
				rec := httptest.NewRecorder()
				s.Handler().ServeHTTP(rec, req)
				var out map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &out)
				return rec.Code, out
			}
			code, out := do("POST", "/api/tasks", map[string]string{"description": "retest delete", "goal": "Probe the lab target at http://127.0.0.1:9/v1 for unauthenticated data exposure; record one record as evidence and stop."})
			if code != 201 {
				t.Fatalf("create task: %d %v", code, out)
			}
			tid, _ := out["id"].(string)
			nid, err := strconv.ParseInt(tid, 10, 64)
			if err != nil {
				t.Fatalf("task id %q: %v", tid, err)
			}
			var retests []int64
			for i := range 2 {
				fid, err := m.pg.AddFinding(nid, 0, "retest-task-delete", "finding "+strconv.Itoa(i), db.SeverityHigh, "summary", "evidence", "tester", nil)
				if err != nil {
					t.Fatal(err)
				}
				r, _, _, err := m.pg.CreateFindingRetest(context.Background(), fid, "")
				if err != nil {
					t.Fatal(err)
				}
				// Not active, so no other path touches its sandbox.
				if _, err := m.pg.Exec(`UPDATE finding_retests SET status='failed' WHERE id=$1`, r.ID); err != nil {
					t.Fatal(err)
				}
				retests = append(retests, r.ID)
			}
			slices.Sort(retests)
			first, second := retestSandboxKey(retests[0]), retestSandboxKey(retests[1])
			// A retest of another task that still exists: neither the delete nor the sweep
			// may remove its workspace.
			otherTask, err := m.pg.CreateTaskWithOptions("retest-delete-other", "goal", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.pg.DeleteTask(otherTask.ID) })
			otherFinding, err := m.pg.AddFinding(otherTask.ID, 0, "retest-task-delete", "other", db.SeverityHigh, "summary", "evidence", "tester", nil)
			if err != nil {
				t.Fatal(err)
			}
			otherRetest, _, _, err := m.pg.CreateFindingRetest(context.Background(), otherFinding, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.pg.Exec(`UPDATE finding_retests SET status='failed' WHERE id=$1`, otherRetest.ID); err != nil {
				t.Fatal(err)
			}
			other := retestSandboxKey(otherRetest.ID)
			for _, d := range []string{tid, first, second, other} {
				if err := os.MkdirAll(filepath.Join(dir, "tasks", d, "out"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			client.mu.Lock()
			if tc.fail {
				client.fail[first] = errors.New("runner down")
			}
			client.hang[first] = tc.hang
			client.mu.Unlock()

			start := time.Now()
			code, out = do("DELETE", "/api/tasks/"+tid, map[string]bool{"delete_files": true, "delete_findings": true})
			if code != 200 {
				t.Fatalf("delete task: %d %v", code, out)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Fatalf("the DELETE took %v; a hung runner stalled it", took)
			}
			if n := client.deleteCount(first); n != 1 {
				t.Fatalf("runner Delete of %s called %d times, want one attempt", first, n)
			}
			if n := client.deleteCount(second); n != tc.wantSecond {
				t.Fatalf("runner Delete of %s called %d times, want %d", second, n, tc.wantSecond)
			}
			if _, err := os.Lstat(filepath.Join(dir, "tasks", tid)); !os.IsNotExist(err) {
				t.Fatalf("the task workspace survived the delete: %v", err)
			}
			for _, d := range []string{first, second} {
				_, err := os.Lstat(filepath.Join(dir, "tasks", d))
				if gone := os.IsNotExist(err); gone != tc.wantGone {
					t.Fatalf("tasks/%s removed=%v, want %v (err %v)", d, gone, tc.wantGone, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(dir, "tasks", other)); err != nil {
				t.Fatalf("another retest's workspace was removed: %v", err)
			}
			// G2 review of #784: the response reports the kept workspaces.
			kept, _ := out["retest_workspaces_kept"].(float64)
			if want := map[bool]float64{true: 0, false: 2}[tc.wantGone]; kept != want {
				t.Fatalf("retest_workspaces_kept=%v, want %v (%v)", kept, want, out)
			}
			if tc.wantGone {
				return
			}
			// The runner is back at the next start: the sweep removes the sandboxes and never a
			// workspace, also not those of the deleted task's retests (G2 review of #784: an
			// archive purge or a single finding delete makes a retest look the same).
			before := map[string]int{first: client.deleteCount(first), second: client.deleteCount(second)}
			client.mu.Lock()
			clear(client.fail)
			clear(client.hang)
			client.mu.Unlock()
			s.sweepRetestSandboxes(nil)
			for _, key := range []string{first, second} {
				if client.deleteCount(key) != before[key]+1 {
					t.Fatalf("the sweep did not remove the sandbox %s once: deletes %d before, %d after", key, before[key], client.deleteCount(key))
				}
			}
			for _, key := range []string{first, second, other} {
				if _, err := os.Lstat(filepath.Join(dir, "tasks", key, "out")); err != nil {
					t.Fatalf("the sweep removed the workspace %s: %v", key, err)
				}
			}
		})
	}
}

// The staged task-file delete moves retest workspaces with the task's own and restores both on
// rollback (a failed PostgreSQL delete).
func TestTaskFileStageCarriesRetestWorkspaces(t *testing.T) {
	dataDir := t.TempDir()
	for _, d := range []string{"77", "retest-5", "retest-6"} {
		if err := os.MkdirAll(filepath.Join(dataDir, "tasks", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskFiles(dataDir, "77", 12, 5, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	for _, d := range []string{"77", "retest-5", "retest-6"} {
		if _, err := os.Lstat(filepath.Join(dataDir, "tasks", d)); err != nil {
			t.Fatalf("rollback lost tasks/%s: %v", d, err)
		}
	}
	stage, err = stageTaskFiles(dataDir, "77", 12, 5, 8)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for d, want := range map[string]bool{"77": false, "retest-5": false, "retest-6": true} {
		if _, err := os.Lstat(filepath.Join(dataDir, "tasks", d)); (err == nil) != want {
			t.Fatalf("tasks/%s present=%v, want %v", d, err == nil, want)
		}
	}
}

// A runner outage seen by a retest's own sandbox fails that call; it pauses no task.
func TestRunnerUnavailableOnARetestKeyPausesNoTask(t *testing.T) {
	s := &Server{engine: &Engine{}}
	s.onSandboxUnavailable(retestSandboxKey(5), sandbox.ErrRunnerUnavailable)
	if s.engine.IsPaused(retestSandboxKey(5)) || s.engine.IsPaused("5") {
		t.Fatal("a retest key's runner outage paused a task")
	}
}
