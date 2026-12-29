package server

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// Shared lifecycle test of #774 and #780 through the real runner chain (sandbox.Client ->
// RunnerServer -> DockerBackend) against a stateful Docker stub, with one task and one
// retest of its finding:
//
//  1. #774: the task has a command running (A). A retest of its finding runs in its own
//     sandbox and is stopped mid-command: the retest's worker is removed, A goes on.
//  2. #780: a second task command (B) picks the task's worker; before Docker creates B's
//     exec, A is cancelled and the runner's cleanup removes that worker. Docker refuses B
//     (no exec exists), and B runs exactly once on a new worker of the same task.
//  3. Nothing of the retest comes back: its key is not recreated by the task's renewal.
func TestRetestAndSiblingRemovalShareNoWorker(t *testing.T) {
	s, fid := newRetestServer(t)
	taskID, dom := retestTask(t, s, fid)
	tid := strconv.FormatInt(taskID, 10)
	client, eng := newFakeRunner(t)
	installRunner(t, s, client)
	req := func(cmd string) sandbox.ExecRequest {
		return sandbox.ExecRequest{Argv: []string{"bash", "-c", cmd}, TimeoutMS: 60000, Workdir: "/workspace", ScopeDomains: []string{dom}}
	}
	type result struct {
		resp sandbox.ExecResponse
		err  error
	}

	// 1. Task command A runs; a retest is started and stopped mid-command.
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	doneA := make(chan result, 1)
	go func() {
		resp, err := client.Exec(ctxA, tid, req("hold:a"))
		doneA <- result{resp, err}
	}()
	taskWorker := "artex-worker-" + tid
	eng.waitRun(t, taskWorker, "hold:a")

	var mu sync.Mutex
	scriptRetest(s, []retestStep{{"Bash", `{"command":"hold:retest","timeout_ms":60000}`}}, nil, nil, &mu)
	r := startRetestRun(t, s, fid)
	key := retestSandboxKey(r.ID)
	eng.waitRun(t, "artex-worker-"+key, "hold:retest")
	s.chatMu.Lock()
	stop := s.chatCancel[s.convBusyKey(*r.ConversationID)]
	s.chatMu.Unlock()
	stop(agent.AbortChatStoppedByUser)
	waitRetestIdle(t, s)
	if !eng.alive(taskWorker) {
		t.Fatal("stopping the retest removed the task's worker")
	}
	select {
	case res := <-doneA:
		t.Fatalf("stopping the retest ended the task's command: %+v %v", res.resp, res.err)
	default:
	}

	// 2. B picks the task's worker; A's cancellation removes it before B's exec is created.
	doneB := make(chan result, 1)
	go func() {
		resp, err := client.Exec(context.Background(), tid, req("late:b"))
		doneB <- result{resp, err}
	}()
	eng.lateWaiting(t, "b")
	cancelA()
	if res := <-doneA; res.err == nil {
		t.Fatalf("cancelled command A reported success: %+v", res.resp)
	}
	resB := <-doneB
	if resB.err != nil || resB.resp.ExitCode != 0 || resB.resp.Stdout != "ran:"+taskWorker {
		t.Fatalf("B after the sibling removed the worker: %+v %v", resB.resp, resB.err)
	}

	// 3. Counts: B ran once; the task got exactly one new worker; the retest's sandbox was
	// removed and never recreated.
	created, removed, runs := eng.snapshot()
	nB, taskWorkers, retestCreates := 0, 0, 0
	for _, run := range runs {
		if run == taskWorker+" late:b" {
			nB++
		}
	}
	for _, name := range created {
		switch {
		case name == taskWorker:
			taskWorkers++
		case strings.HasSuffix(name, "-"+key):
			retestCreates++
		}
	}
	if nB != 1 || taskWorkers != 2 {
		t.Fatalf("B ran %d times; task workers created %d (want 1 and 2); runs=%v", nB, taskWorkers, runs)
	}
	if retestCreates != 2 || !slices.Contains(removed, "artex-worker-"+key) || !slices.Contains(removed, "artex-egress-"+key) || eng.alive("artex-worker-"+key) {
		t.Fatalf("retest sandbox: created=%v removed=%v", created, removed)
	}
	if got := retestStatus(t, s, fid, r.ID); got.Status != "stopped" {
		t.Fatalf("retest status %q (%s)", got.Status, got.Error)
	}
}
