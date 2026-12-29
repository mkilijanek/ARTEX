package server

import (
	"context"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// Worker lifecycle comparison for #780 (review of #786, condition 2). The same two black-box
// tests run unchanged at main, at I6's variant and at the contributor's variant. They use only
// the public runner chain (sandbox.Client -> RunnerServer -> DockerBackend) against the
// stateful Docker stub fakeEngine, so they do not depend on either variant's internals. They
// assert only what Docker sees and what the caller gets.

type lifecycleResult struct {
	resp sandbox.ExecResponse
	err  error
}

func lifecycleReq(cmd string) sandbox.ExecRequest {
	return sandbox.ExecRequest{Argv: []string{"bash", "-c", cmd}, TimeoutMS: 60000, Workdir: "/workspace", ScopeDomains: []string{"lifecycle.test"}}
}

func countLifecycle(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

// B picked the task's worker; before Docker creates B's exec, A is cancelled and the runner's
// cleanup removes that worker, so Docker refuses B's exec create (404). B's command never
// started, so it must run exactly once, on one new worker of the same task. On main the runner
// returns the refusal (HTTP 500), which the panel treats as the runner being unavailable and
// pauses the task.
func TestWorkerLifecycleSiblingRemovalRunsTheExecOnce(t *testing.T) {
	client, eng := newFakeRunner(t)
	const task = "4780"
	worker := "artex-worker-" + task
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	doneA := make(chan lifecycleResult, 1)
	go func() {
		resp, err := client.Exec(ctxA, task, lifecycleReq("hold:a"))
		doneA <- lifecycleResult{resp, err}
	}()
	eng.waitRun(t, worker, "hold:a")

	doneB := make(chan lifecycleResult, 1)
	go func() {
		resp, err := client.Exec(context.Background(), task, lifecycleReq("late:b"))
		doneB <- lifecycleResult{resp, err}
	}()
	eng.lateWaiting(t, "b")
	cancelA()
	if res := <-doneA; res.err == nil {
		t.Fatalf("cancelled command A reported success: %+v", res.resp)
	}
	resB := <-doneB
	created, _, runs := eng.snapshot()
	t.Logf("B: resp=%+v err=%v unavailable=%v; worker creates=%d; B runs=%d", resB.resp, resB.err, sandbox.IsUnavailable(resB.err), countLifecycle(created, worker), countLifecycle(runs, worker+" late:b"))
	if resB.err != nil {
		t.Fatalf("B failed although its command never started: %v", resB.err)
	}
	if resB.resp.ExitCode != 0 || resB.resp.Stdout != "ran:"+worker {
		t.Fatalf("B: %+v, want exit 0 and stdout ran:%s", resB.resp, worker)
	}
	if n := countLifecycle(runs, worker+" late:b"); n != 1 {
		t.Fatalf("B ran %d times, want exactly once", n)
	}
	if n := countLifecycle(created, worker); n != 2 {
		t.Fatalf("task worker created %d times, want 2 (the first and one renewal)", n)
	}
}

// B picked the task's worker; before Docker creates B's exec, the task is deleted. B's command
// must not run, and nothing of the deleted task may be created again (no resurrection).
func TestWorkerLifecycleDeleteDuringCreateRecreatesNothing(t *testing.T) {
	client, eng := newFakeRunner(t)
	const task = "4781"
	worker, proxy := "artex-worker-"+task, "artex-egress-"+task
	doneA := make(chan lifecycleResult, 1)
	go func() {
		resp, err := client.Exec(context.Background(), task, lifecycleReq("hold:a"))
		doneA <- lifecycleResult{resp, err}
	}()
	eng.waitRun(t, worker, "hold:a")

	doneB := make(chan lifecycleResult, 1)
	go func() {
		resp, err := client.Exec(context.Background(), task, lifecycleReq("late:b"))
		doneB <- lifecycleResult{resp, err}
	}()
	eng.lateWaiting(t, "b")
	if _, err := client.Delete(context.Background(), task); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	resA, resB := <-doneA, <-doneB
	created, _, runs := eng.snapshot()
	t.Logf("A: %+v %v; B: %+v %v; worker creates=%d proxy creates=%d", resA.resp, resA.err, resB.resp, resB.err, countLifecycle(created, worker), countLifecycle(created, proxy))
	if resB.err == nil {
		t.Fatalf("B succeeded after its task was deleted: %+v", resB.resp)
	}
	if n := countLifecycle(runs, worker+" late:b"); n != 0 {
		t.Fatalf("B ran %d times after its task was deleted", n)
	}
	if n := countLifecycle(created, worker); n != 1 {
		t.Fatalf("task worker created %d times, want 1 (no resurrection after Delete)", n)
	}
	if n := countLifecycle(created, proxy); n != 1 {
		t.Fatalf("task egress proxy created %d times, want 1 (no resurrection after Delete)", n)
	}
	if eng.alive(worker) || eng.alive(proxy) {
		t.Fatalf("containers of the deleted task are alive: worker=%v proxy=%v", eng.alive(worker), eng.alive(proxy))
	}
}
