//go:build linux

package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sleeperPids lists the live (not zombie) `sleep <n>` processes for n in [base, base+count).
func sleeperPids(base, count int) []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cl, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		f := strings.Split(strings.TrimSuffix(string(cl), "\x00"), "\x00")
		if len(f) != 2 || !strings.HasSuffix(f[0], "sleep") {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n < base || n >= base+count {
			continue
		}
		st, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if i := bytes.LastIndexByte(st, ')'); err == nil && i > 0 && i+2 < len(st) && st[i+2] != 'Z' {
			out = append(out, pid)
		}
	}
	return out
}

func countSleepers(base, count int) int { return len(sleeperPids(base, count)) }

// killSleepers ends the test's own sleepers.
func killSleepers(base, count int) {
	for _, p := range sleeperPids(base, count) {
		_ = syscall.Kill(p, syscall.SIGKILL)
	}
}

func eventually(cond func() bool) bool {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

// Without isolation (LAB mode), the best-effort kill ends the server user's processes whose environment carries the
// task's mark, setsid'd and double-forked ones included; it leaves other tasks' alone. A process started with a
// cleared environment is not found: this is the documented residual of that mode, asserted here so a change in it
// is noticed.
func TestKillUnisolatedTaskIsBestEffort(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("needs /proc")
	}
	base := 52000 + os.Getpid()%1000*7
	spawn := func(task, script string) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(), EnvToolTask+"="+task)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	q := " </dev/null >/dev/null 2>&1"
	spawn("77", fmt.Sprintf("setsid sleep %d%s &\nnohup sleep %d%s &\n( ( sleep %d%s & ) & )\nenv -i /bin/sleep %d%s &", base, q, base+1, q, base+2, q, base+3, q))
	spawn("78", fmt.Sprintf("setsid sleep %d%s &", base+4, q))
	t.Cleanup(func() { killSleepers(base, 5) })
	if !eventually(func() bool { return countSleepers(base, 5) == 5 }) {
		t.Fatalf("fixture: %d sleepers", countSleepers(base, 5))
	}
	left, err := KillUnisolatedTask("/proc", "77", uint32(os.Geteuid()), os.Getpid(), fastKill)
	if left != 0 || (err != nil && !strings.Contains(err.Error(), "could not be inspected")) {
		t.Fatalf("left %d err %v", left, err)
	}
	if err != nil {
		t.Logf("reported, as it must be: %v", err) // a non-dumpable process of the same user on this host
	}
	if !eventually(func() bool { return countSleepers(base, 3) == 0 }) {
		t.Errorf("marked processes of the task survived: %d", countSleepers(base, 3))
	}
	if countSleepers(base+3, 1) != 1 {
		t.Error("residual changed: a process with a cleared environment was found; update the documentation")
	}
	if countSleepers(base+4, 1) != 1 {
		t.Error("another task's process was ended")
	}
}
