package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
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
			r := startRetestRun(t, s, fid)
			waitRetestIdle(t, s)

			mu.Lock()
			defer mu.Unlock()
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if !withTask {
				if len(keys) != 0 || len(stub.deletes) != 0 || !bytes.Contains(transcript, []byte("missing task sandbox context")) {
					t.Fatalf("finding without a task: execs=%v deletes=%v transcript=%s", keys, stub.deletes, transcript)
				}
				return
			}
			key := retestSandboxKey(r.ID)
			if !slices.Equal(keys, []string{key}) || !bytes.Contains(transcript, []byte("sandbox-marker")) {
				t.Fatalf("execs=%v want [%s], transcript=%s", keys, key, transcript)
			}
			if got := stub.execs[0]; !slices.Equal(got.ScopeDomains, []string{dom}) || got.Workdir != "/workspace" {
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

// Retests that a previous server process left running are removed from the runner at start.
func TestInterruptedRetestSandboxesAreRemovedAtStart(t *testing.T) {
	stub := &stubSandboxClient{}
	s := &Server{engine: &Engine{}}
	s.engine.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())
	s.removeRetestSandboxes([]int64{5, 6})
	if !slices.Equal(stub.deletes, []string{"retest-5", "retest-6"}) {
		t.Fatalf("deletes=%v", stub.deletes)
	}
	off := &stubSandboxClient{}
	s.engine.SetSandbox(off, sandbox.ModeOff, t.TempDir())
	s.removeRetestSandboxes([]int64{7})
	if len(off.deletes) != 0 {
		t.Fatalf("sandbox off: deletes=%v", off.deletes)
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
