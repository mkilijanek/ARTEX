package server

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// A finding without a task gets no retest sandbox, at every layer, so that none of them depends on another (#774,
// #794/#802). The start is refused with 409 (TestRetestBashRunsInFindingTaskSandbox/task=false); these tests cover
// the turn and the sandbox layers that the 409 now pre-empts.

// Layer 2, in required mode: a retest whose finding loses its task after the retest was created is refused at its
// turn, before a sandbox is built or the runner is asked to run anything.
func TestRetestOfAFindingThatLostItsTaskIsRefusedBeforeTheSandbox(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "sandbox-marker"}}
	installRunner(t, s, stub)
	var mu sync.Mutex
	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
	pg := s.m.pg
	retest, conv, created, err := pg.CreateFindingRetest(context.Background(), fid, "")
	if err != nil || !created || conv == nil {
		t.Fatalf("create retest: %v %v %v", err, created, conv)
	}
	if _, err := pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	key := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[key] = true
	s.chatMu.Unlock()
	s.runConversation(conv, retest.InitialMessage(), key)
	waitRetestIdle(t, s)

	mu.Lock()
	defer mu.Unlock()
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.execs) != 0 || len(stub.deletes) != 0 || bytes.Contains(transcript, []byte("sandbox-marker")) {
		t.Fatalf("the turn reached the runner: execs=%d deletes=%v transcript=%s", len(stub.execs), stub.deletes, transcript)
	}
	rows, err := pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "failed" {
		t.Fatalf("the refused retest is not sealed: %+v %v", rows, err)
	}
}

// Layer 3, #784's own refusals, called directly: the retest sandbox builder gives a finding without a task no sandbox
// context, so an exec is refused for the missing context; and the per-call check refuses an exec once the finding no
// longer belongs to the retest's task. Neither reaches the runner.
func TestRetestSandboxRefusesAFindingWithoutATask(t *testing.T) {
	t.Run("builder", func(t *testing.T) {
		s, fid := newRetestServer(t)
		stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "sandbox-marker"}}
		installRunner(t, s, stub)
		retest, _, created, err := s.m.pg.CreateFindingRetest(context.Background(), fid, "")
		if err != nil || !created {
			t.Fatalf("create retest: %v %v", err, created)
		}
		if _, err := s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		ctx, done := s.withRetestSandbox(context.Background(), retest)
		defer done()
		if _, ok := agent.SandboxRunInfoFromContext(ctx); ok {
			t.Fatal("a finding without a task got a retest sandbox context")
		}
		_, err = agent.ExecInSandbox(ctx, []string{"id"}, "", 1000, nil)
		if err == nil || !strings.Contains(err.Error(), "missing task sandbox context") {
			t.Fatalf("exec without a task: %v", err)
		}
		stub.mu.Lock()
		defer stub.mu.Unlock()
		if len(stub.execs) != 0 {
			t.Fatalf("the runner ran %d execs", len(stub.execs))
		}
	})
	t.Run("per-call check", func(t *testing.T) {
		s, fid := newRetestServer(t)
		retestTask(t, s, fid)
		stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "sandbox-marker"}}
		installRunner(t, s, stub)
		retest, _, created, err := s.m.pg.CreateFindingRetest(context.Background(), fid, "")
		if err != nil || !created {
			t.Fatalf("create retest: %v %v", err, created)
		}
		ctx, done := s.withRetestSandbox(context.Background(), retest)
		defer done()
		if _, ok := agent.SandboxRunInfoFromContext(ctx); !ok {
			t.Fatal("a finding with a task got no retest sandbox context")
		}
		if _, err := s.m.pg.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		_, err = agent.ExecInSandbox(ctx, []string{"id"}, "", 1000, nil)
		if err == nil || !strings.Contains(err.Error(), "sandbox exec refused") || !strings.Contains(err.Error(), "no longer belongs to task") {
			t.Fatalf("exec after the finding lost its task: %v", err)
		}
		stub.mu.Lock()
		defer stub.mu.Unlock()
		if len(stub.execs) != 0 {
			t.Fatalf("the runner ran %d execs", len(stub.execs))
		}
	})
}
