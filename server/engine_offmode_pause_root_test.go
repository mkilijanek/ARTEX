//go:build linux

package server

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// #940: with ARTEX_SANDBOX=off and tool isolation on, Pause and Stop must end every process the task's tools left
// behind, including the ones that left their process group (setsid, nohup, double fork, env -i), and must leave other
// tasks' processes and untagged tool processes alone.
//
// The test runs the real drop chain: it needs root, setpriv and a static artex binary named by
// ARTEX_TEST_STATIC_ARTEX. It is meant for a disposable container (no network, no host sockets); elsewhere it skips.

const envStaticArtex = "ARTEX_TEST_STATIC_ARTEX"

func realChainIsolation(t *testing.T) *sandbox.Isolation {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: the drop chain changes the user")
	}
	bin := os.Getenv(envStaticArtex)
	if bin == "" {
		t.Skip(envStaticArtex + " is not set (a static artex binary for the drop chain)")
	}
	if _, err := os.Stat("/usr/bin/setpriv"); err != nil {
		t.Skip("setpriv is not installed")
	}
	root := t.TempDir()
	l := sandbox.DefaultLayout()
	l.Artex, l.Setpriv, l.ProcRoot = bin, "/usr/bin/setpriv", "/proc"
	l.ShimDir = filepath.Join(root, "shims")
	l.PrivateDir, l.VarsDir, l.ServerTmp, l.ToolHome = filepath.Join(root, "p"), filepath.Join(root, "p", "v"), filepath.Join(root, "t"), filepath.Join(root, "home")
	data := filepath.Join(root, "data")
	for _, d := range []string{data, l.ToolHome, l.VarsDir, l.ServerTmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", os.Getenv("PATH"))
	t.Setenv("TMPDIR", os.Getenv("TMPDIR"))
	iso, err := sandbox.Activate(t.Context(), sandbox.Config{Layout: l, DataDir: data, KeyDir: root, Probe: goodHost{l},
		Runner: func(context.Context, string, string) (string, error) {
			return "", errors.New("no self-check shell here")
		},
		Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	if !iso.On() {
		t.Fatalf("isolation is off: %+v", iso.View())
	}
	sandbox.Set(iso)
	t.Cleanup(func() {
		_ = sandbox.ProcKiller{Layout: l}.KillAll(context.Background()) // nothing of the test outlives it
		sandbox.Set(nil)
	})
	return iso
}

// spawnTool starts script as a tool process of task (no tag when task is "") and waits for the shell to return.
func spawnTool(t *testing.T, iso *sandbox.Isolation, task, script string) {
	t.Helper()
	lease, err := iso.Leases().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	cmd, cleanup, err := iso.Command(t.Context(), lease, sandbox.Spec{Dir: "/", Program: "/bin/bash", Args: []string{"-c", script}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cmd.Env = os.Environ()
	if task != "" {
		cmd.Env = append(cmd.Env, "ARTEX_TOOL_TASK="+task) // the variable the server puts into a task's tool environment
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("spawn for task %q: %v: %s", task, err, out.String())
	}
}

// escapes is a script that leaves sleepers behind in every way a process can leave its group or its environment.
func escapes(base int) string {
	q := " </dev/null >/dev/null 2>&1"
	return strings.Join([]string{
		"setsid sleep " + strconv.Itoa(base) + q + " &",
		"nohup sleep " + strconv.Itoa(base+1) + q + " &",
		"( ( sleep " + strconv.Itoa(base+2) + q + " & ) & )",
		"env -i /bin/sleep " + strconv.Itoa(base+3) + q + " &",
		"setsid -f env -i /bin/sleep " + strconv.Itoa(base+4) + q,
		"exit 0",
	}, "\n")
}

// liveSleeper reports whether a non-zombie `sleep <n>` runs.
func liveSleeper(t *testing.T, n int) bool {
	t.Helper()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	want := "sleep\x00" + strconv.Itoa(n) + "\x00"
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cl, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || !strings.HasSuffix(string(cl), want) {
			continue
		}
		st, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		if i := bytes.LastIndexByte(st, ')'); i > 0 && i+2 < len(st) && st[i+2] != 'Z' && st[i+2] != 'X' {
			return true
		}
	}
	return false
}

func waitSleepers(t *testing.T, ns []int, alive bool, within time.Duration) []int {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		var wrong []int
		for _, n := range ns {
			if liveSleeper(t, n) != alive {
				wrong = append(wrong, n)
			}
		}
		if len(wrong) == 0 || time.Now().After(deadline) {
			return wrong
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func span(base, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = base + i
	}
	return out
}

// Regression for #940: Pause in off mode ended only the run context; every escaped process kept running.
func TestPauseOffModeEndsTheTasksEscapedToolProcesses(t *testing.T) {
	iso := realChainIsolation(t)
	spawnTool(t, iso, "101", escapes(31010))
	spawnTool(t, iso, "202", "setsid sleep 32020 </dev/null >/dev/null 2>&1 &")
	spawnTool(t, iso, "", "setsid sleep 33030 </dev/null >/dev/null 2>&1 &")
	a, others := span(31010, 5), []int{32020, 33030}
	if bad := waitSleepers(t, append(append([]int{}, a...), others...), true, 5*time.Second); len(bad) > 0 {
		t.Fatalf("fixture sleepers did not start: %v", bad)
	}

	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeOff, "")
	if got := e.Pause("101", agent.AbortPausedByUser); got.State != StopNoneFound {
		t.Errorf("Pause reported %+v after the group scan found nothing left, want none_found", got)
	}

	if bad := waitSleepers(t, a, false, 10*time.Second); len(bad) > 0 {
		t.Errorf("processes of the paused task are still running after Pause: sleep %v", bad)
	}
	if bad := waitSleepers(t, others, true, 0); len(bad) > 0 {
		t.Errorf("Pause of task 101 ended processes that are not its own: sleep %v", bad)
	}
}

// Stop (delete) and concurrent pauses of different tasks, under -race: each ends exactly its own task's processes.
func TestOffModeConcurrentPauseAndStopEndOnlyTheirTasks(t *testing.T) {
	iso := realChainIsolation(t)
	spawnTool(t, iso, "11", escapes(41010))
	spawnTool(t, iso, "12", escapes(42010))
	spawnTool(t, iso, "13", escapes(43010))
	spawnTool(t, iso, "14", "setsid sleep 44040 </dev/null >/dev/null 2>&1 &")
	all := append(append(append(span(41010, 5), span(42010, 5)...), span(43010, 5)...), 44040)
	if bad := waitSleepers(t, all, true, 5*time.Second); len(bad) > 0 {
		t.Fatalf("fixture sleepers did not start: %v", bad)
	}
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeOff, "")
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); e.Pause("11", agent.AbortPausedByUser) }()
	go func() { defer wg.Done(); e.Pause("12", agent.AbortPausedByUser) }()
	go func() { defer wg.Done(); e.StopTask("13") }()
	go func() { defer wg.Done(); e.Pause("11", agent.AbortPausedByUser) }() // a second pause of the same task
	wg.Wait()
	if bad := waitSleepers(t, append(append(span(41010, 5), span(42010, 5)...), span(43010, 5)...), false, 10*time.Second); len(bad) > 0 {
		t.Errorf("still running after Pause/Stop: sleep %v", bad)
	}
	if bad := waitSleepers(t, []int{44040}, true, 0); len(bad) > 0 {
		t.Errorf("an untouched task lost its process: sleep %v", bad)
	}
}

// The mark cannot be removed by the tool: the tool user has no CAP_SETGID, so setgroups fails, and the group is
// still there in a process started with setsid and a cleared environment.
func TestToolCannotDropItsTaskGroup(t *testing.T) {
	iso := realChainIsolation(t)
	lease, err := iso.Leases().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	script := `id -G; if setpriv --clear-groups -- true 2>/dev/null; then echo DROPPED; else echo REFUSED; fi; setsid env -i /usr/bin/id -G`
	cmd, cleanup, err := iso.Command(t.Context(), lease, sandbox.Spec{Dir: "/", Program: "/bin/bash", Args: []string{"-c", script}})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cmd.Env = append(os.Environ(), "ARTEX_TOOL_TASK=909")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 3 || lines[0] != "30002 1000000909" || lines[1] != "REFUSED" || lines[2] != "30002 1000000909" {
		t.Fatalf("output %q, want the task group kept and setgroups refused", out)
	}
}

// The Pause/spawn race (#940): a task process that keeps forking escapers while Pause runs. The kill signals in rounds
// through all its rounds, so here (a long-lived forking parent) the forker and every sleeper it made are gone when
// Pause returns. That is not a guarantee for a fork-then-parent-exit chain, which is why the state is only none_found.
func TestPauseOffModeEndsAProcessThatKeepsForking(t *testing.T) {
	iso := realChainIsolation(t)
	q := " </dev/null >/dev/null 2>&1"
	spawnTool(t, iso, "303", "setsid bash -c 'n=0; while [ $n -lt 400 ]; do setsid sleep "+strconv.Itoa(34000)+q+" & n=$((n+1)); sleep 0.01; done'"+q+" &")
	time.Sleep(300 * time.Millisecond) // the forker is mid-loop
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeOff, "")
	got := e.Pause("303", agent.AbortPausedByUser)
	if got.State != StopNoneFound {
		t.Fatalf("Pause reported %+v for a forking task", got)
	}
	time.Sleep(500 * time.Millisecond) // a survivor of the last scan would have forked more by now
	if bad := waitSleepers(t, []int{34000}, false, 5*time.Second); len(bad) > 0 {
		t.Errorf("sleepers of the forking task survive Pause")
	}
}

// Processes that cannot be ended are reported, never hidden: a task process in uninterruptible state cannot be
// simulated in a container, so the report path is driven by a killer that leaves the processes (see TestToolStopStates).
