package server

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// TestSandboxRuleAddedMidIntentBindsTheNextExec (GHSA-2356-2275-mcx4 follow-up): one worker
// context, built when an intent starts; the operator then adds a task block rule and toggles a
// global one. The very next exec of that same context recreates the task's egress proxy with the
// rules, not the next intent. A rule that cannot be read refuses the exec instead.
func TestSandboxRuleAddedMidIntentBindsTheNextExec(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	dom := "mid-" + suffix + ".test"
	task, err := pg.CreateTaskWithOptions("mid-intent-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Exec(`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'root_domain', $2, 'manual')`, task.ID, dom); err != nil {
		t.Fatal(err)
	}
	tid := strconv.FormatInt(task.ID, 10)
	client, eng := newFakeRunner(t)
	e := &Engine{m: &Manager{pg: pg}}
	e.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })

	ctx := e.withTaskSandbox(context.Background(), tid) // the intent starts: the scope is read here
	exec := func() error {
		_, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 5000, nil)
		return err
	}
	if err := exec(); err != nil {
		t.Fatal(err)
	}
	first, _ := eng.proxyScope(tid)
	if strings.Contains(first, "bad."+dom) {
		t.Fatalf("no block rule exists yet, proxy scope %q", first)
	}

	// Mid-intent: a task block rule, then an enabled global one.
	if _, err := pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1,true,'block','exact_domain',$2,'')`, task.ID, "bad."+dom); err != nil {
		t.Fatal(err)
	}
	g, err := pg.CreateAssetInterceptRule("exact_domain", "gbad."+dom, "mid-intent global", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, g.ID) })

	if err := exec(); err != nil {
		t.Fatal(err)
	}
	second, _ := eng.proxyScope(tid)
	for _, want := range []string{"!exact_domain=bad." + dom, "!exact_domain=gbad." + dom} {
		if !strings.Contains(second, want) {
			t.Errorf("the next exec did not carry %s: proxy scope %q", want, second)
		}
	}
	created, removed, _ := eng.snapshot()
	count := func(l []string, n string) (c int) {
		for _, x := range l {
			if x == n {
				c++
			}
		}
		return
	}
	if count(created, "artex-egress-"+tid) != 2 || count(removed, "artex-egress-"+tid) < 1 {
		t.Errorf("the proxy was not replaced once: created=%v removed=%v", created, removed)
	}

	// No silent fallback: a scope that cannot be read refuses the exec, the runner is not asked.
	before := len(created)
	bad := agent.WithSandboxRunInfo(ctx, func() agent.SandboxRunInfo {
		info, _ := agent.SandboxRunInfoFromContext(ctx)
		info.Rescope = func(context.Context) ([]string, []string, error) { return nil, nil, context.DeadlineExceeded }
		return info
	}())
	if _, err := agent.ExecInSandbox(bad, []string{"true"}, "", 5000, nil); err == nil {
		t.Fatal("an exec ran although its egress scope could not be read")
	}
	if c2, _, _ := eng.snapshot(); len(c2) != before {
		t.Fatalf("a refused exec created containers: %v", c2[before:])
	}
}
