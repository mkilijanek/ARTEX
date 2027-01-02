//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #940: the task key in the root stage's environment becomes the task's supplementary group on setpriv's command
// line, and never reaches the program.
func TestChainMarksTheTasksProcessesWithItsGroup(t *testing.T) {
	c := newChain(t)
	out, errOut, code := c.astool(t, []string{"PATH=/usr/bin:/bin", sandbox.EnvToolTask + "=42"}, nil, "--", "/bin/sh", "-c", "env")
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
	if strings.Contains(out, sandbox.EnvToolTask) {
		t.Errorf("the task key reached the program:\n%s", out)
	}
	args, _ := os.ReadFile(c.logFile)
	if !strings.Contains(string(args), "\n--groups=1000000042\n") || strings.Contains(string(args), "--clear-groups") {
		t.Errorf("setpriv arguments:\n%s", args)
	}
}

// A malformed key refuses the start: the program never runs without its task's mark.
func TestChainRefusesAMalformedTaskKey(t *testing.T) {
	c := newChain(t)
	for _, v := range []string{"5,0", "", "0", "-1", "retest-x"} {
		out, _, code := c.astool(t, []string{"PATH=/usr/bin:/bin", sandbox.EnvToolTask + "=" + v}, nil, "--", "/bin/sh", "-c", "echo program-ran")
		if code != sandbox.ExitUsage || strings.Contains(out, "program-ran") {
			t.Errorf("%q: exit %d out %q", v, code, out)
		}
	}
}

// `__killtask` runs as the tool user only, and takes exactly one task group.
func TestKilltaskRefusesOtherUsers(t *testing.T) {
	c := newChain(t)
	out, err := exec.Command(c.bin, sandbox.CmdKilltask, "1000000005").CombinedOutput()
	if err == nil {
		t.Fatalf("__killtask ran as uid %d: %s", os.Getuid(), out)
	}
	if !strings.Contains(string(out), "artex:") {
		t.Errorf("no message: %q", out)
	}
}
