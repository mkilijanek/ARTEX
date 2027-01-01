package server

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/intercept"
	"github.com/mkilijanek/artex/sandbox"
)

// TestRetestSessionGetsTheFindingTasksGuard: a finding retest is a conversation turn, not a task session, so its
// session gets its intercept guard from retestSessionCtx. With the guard the retest keeps Bash: a call no rule matches
// reaches the task's sandbox, and a call that a deny rule matches is refused and never reaches it (#842). Before, the
// session was left without a guard and lost every exec-capable tool ("unknown tool Bash").
func TestRetestSessionGetsTheFindingTasksGuard(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	const canary = "zq-retest-guard-canary"
	rule, err := s.m.pg.CreateInterceptRule("retest guard canary", "tool_input", "string", canary, "deny", "retest guard canary denied", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteInterceptRule(rule.ID) })
	s.m.interceptor = intercept.New(s.m.pg)

	var mu sync.Mutex
	stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stdout: "sandbox-marker"}, nil
	}}
	installRunner(t, s, stub)
	bad, _ := json.Marshal(map[string]string{"command": "echo denied-marker # " + canary})
	good, _ := json.Marshal(map[string]string{"command": "echo allowed-marker"})
	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", string(bad)}, {"Bash", string(good)}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
	startRetestRun(t, s, fid)
	waitRetestIdle(t, s)

	mu.Lock()
	defer mu.Unlock()
	stub.mu.Lock()
	defer stub.mu.Unlock()
	var ran []string
	for _, e := range stub.execs {
		ran = append(ran, strings.Join(e.Argv, " "))
	}
	all := strings.Join(ran, "\n")
	if strings.Contains(all, "denied-marker") {
		t.Fatalf("the retest ran a Bash call that a deny rule matches: %q", ran)
	}
	if !strings.Contains(all, "allowed-marker") {
		t.Fatalf("the retest did not run an allowed Bash call (no guard, so no Bash?): ran=%q transcript=%s", ran, transcript)
	}
	if !bytes.Contains(transcript, []byte("retest guard canary denied")) {
		t.Fatalf("the deny rule's refusal is not in the transcript: %s", transcript)
	}
	if bytes.Contains(transcript, []byte(`unknown tool`)) {
		t.Fatalf("the retest session lost a tool: %s", transcript)
	}
}
