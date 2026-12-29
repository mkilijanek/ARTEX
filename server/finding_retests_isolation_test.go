//go:build unix

package server

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #673/#674 with the retest sandbox of #774: a retest is automatic work (no initiator), so
// the trusted administrator LAB mode does not lend it the administrator's authority, even
// when an administrator started it. Its session gets no tools and the runner sees no exec.
func TestRetestGetsNoToolsInAdminLabMode(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	stub := &stubSandboxClient{execResp: sandbox.ExecResponse{Stdout: "sandbox-marker"}}
	installRunner(t, s, stub)
	activateWith(t, labPlatform{})
	if err := sandbox.Current().Authorize(sandbox.InitiatorAdmin); err != nil {
		t.Fatalf("set-up: the LAB mode must admit an administrator's own session: %v", err)
	}
	var mu sync.Mutex
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, nil, &mu)

	r := httptest.NewRequest("POST", "/", strings.NewReader(`{}`))
	r = r.WithContext(sandbox.WithInitiator(r.Context(), sandbox.InitiatorAdmin))
	r.SetPathValue("id", strconv.FormatInt(fid, 10))
	w := httptest.NewRecorder()
	s.startFindingRetest(w, r)
	if w.Code != 202 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)

	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.execs) != 0 {
		t.Fatalf("a retest in the administrator LAB mode reached the runner %d times", len(stub.execs))
	}
	items, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(items) != 1 {
		t.Fatalf("retests: %v %v", items, err)
	}
	if got := items[0]; got.Status != "failed" || !strings.Contains(got.Error, "execution_not_isolated") {
		t.Fatalf("retest status %q error %q, want failed with execution_not_isolated", got.Status, got.Error)
	}
}

// When isolation leaves enforced while a retest runs, its next tool call is refused before
// the runner (guardHooks.PreToolUse re-checks every call).
func TestRetestLosesToolsWhenIsolationDrops(t *testing.T) {
	s, fid := newRetestServer(t)
	retestTask(t, s, fid)
	var mu sync.Mutex
	var keys []string
	stub := &stubSandboxClient{execFn: func(_ context.Context, id string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		mu.Lock()
		keys = append(keys, id)
		mu.Unlock()
		return sandbox.ExecResponse{Stdout: "sandbox-marker"}, nil
	}}
	installRunner(t, s, stub)
	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}},
		map[int]func(){1: func() { activateWith(t, platform{}) }}, &transcript, &mu)
	r := startRetestRun(t, s, fid)
	waitRetestIdle(t, s)

	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 1 || keys[0] != retestSandboxKey(r.ID) {
		t.Fatalf("execs=%v, want only the call made while isolation was enforced", keys)
	}
	if !bytes.Contains(transcript, []byte("execution_not_isolated")) {
		t.Fatalf("the call after the drop was not refused for isolation: %s", transcript)
	}
}
