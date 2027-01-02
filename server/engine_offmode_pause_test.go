//go:build linux

package server

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// spawnMarked runs script as the test's own user with the task mark in its environment, as a tool shell of the task
// gets it when tool isolation is off (LAB mode).
func spawnMarked(t *testing.T, task, script string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = os.Environ()
	if task != "" {
		cmd.Env = append(cmd.Env, sandbox.EnvToolTask+"="+task)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// killOwnSleepers ends the test's own sleepers (sleep <n> for n in ns), whatever happened.
func killOwnSleepers(t *testing.T, ns []int) {
	t.Cleanup(func() {
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			for _, n := range ns {
				cl, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
				if err == nil && strings.HasSuffix(string(cl), "sleep\x00"+fmt.Sprint(n)+"\x00") {
					var pid int
					if _, err := fmt.Sscan(e.Name(), &pid); err == nil {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			}
		}
	})
}

// Tool isolation off (no drop chain, LAB mode): Pause and Stop in ARTEX_SANDBOX=off end, best effort, the processes
// that carry the task's mark, concurrently and per task (-race). A process started with a cleared environment
// survives: the documented residual of that mode. Another task's and unmarked processes are untouched.
func TestOffModeWithoutIsolationPauseIsBestEffortPerTask(t *testing.T) {
	sandbox.Set(nil) // inactive: tools would run as the server user
	base := 61000 + os.Getpid()%500*11
	q := " </dev/null >/dev/null 2>&1"
	esc := func(b int) string {
		return fmt.Sprintf("setsid sleep %d%s &\nnohup sleep %d%s &\n( ( sleep %d%s & ) & )\nenv -i /bin/sleep %d%s &", b, q, b+1, q, b+2, q, b+3, q)
	}
	all := []int{}
	for i := 0; i < 4*4+2; i++ {
		all = append(all, base+i)
	}
	killOwnSleepers(t, all)
	spawnMarked(t, "61", esc(base))
	spawnMarked(t, "62", esc(base+4))
	spawnMarked(t, "63", esc(base+8))
	spawnMarked(t, "64", esc(base+12))
	spawnMarked(t, "", fmt.Sprintf("setsid sleep %d%s &", base+16, q))
	if bad := waitSleepers(t, all[:17], true, 5*time.Second); len(bad) > 0 {
		t.Fatalf("fixture sleepers did not start: %v", bad)
	}
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeOff, "")
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { e.Pause("61", agent.AbortPausedByUser) },
		func() { e.Pause("62", agent.AbortPausedByUser) },
		func() { e.StopTask("63") },
		func() { e.Pause("61", agent.AbortPausedByUser) },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	wg.Wait()
	var gone, kept []int
	for _, b := range []int{base, base + 4, base + 8} {
		gone = append(gone, b, b+1, b+2)
		kept = append(kept, b+3) // env -i: no mark, the residual of this mode
	}
	kept = append(kept, base+12, base+13, base+14, base+15, base+16) // task 64 and the unmarked process
	if bad := waitSleepers(t, gone, false, 10*time.Second); len(bad) > 0 {
		t.Errorf("marked processes still running after Pause/Stop: sleep %v", bad)
	}
	if bad := waitSleepers(t, kept, true, 0); len(bad) > 0 {
		t.Errorf("processes ended that are not the paused tasks' marked ones: sleep %v", bad)
	}
}

// The off-mode kill belongs to ARTEX_SANDBOX=off only: in required mode the runner's Kill ends the task's container
// and the engine must not sweep the server's processes.
func TestRequiredModePauseDoesNotSweepLocalProcesses(t *testing.T) {
	sandbox.Set(nil)
	n := 63500 + os.Getpid()%400
	killOwnSleepers(t, []int{n})
	spawnMarked(t, "71", fmt.Sprintf("setsid sleep %d </dev/null >/dev/null 2>&1 &", n))
	if bad := waitSleepers(t, []int{n}, true, 5*time.Second); len(bad) > 0 {
		t.Fatal("fixture did not start")
	}
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeRequired, "")
	e.Pause("71", agent.AbortPausedByUser)
	if bad := waitSleepers(t, []int{n}, true, 300*time.Millisecond); len(bad) > 0 {
		t.Fatal("required mode swept a local process")
	}
}
