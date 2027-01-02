//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"

	"github.com/mkilijanek/artex/sandbox"
)

// Exit codes of `__killtask` besides 0 (none of the task's processes is left).
const (
	killtaskFailed = 1 // /proc could not be read or a signal failed: nothing is known (fail closed)
	killtaskLeft   = 3 // processes are left after the last round; the count is on stderr
)

// runKilltask ends the processes of one task (#940): `artex __killtask <gid>`. It is started through the drop chain
// without a task mark, so it runs as the tool user and is not one of the processes it signals; it refuses to run as
// anyone else. It signals only processes of the tool user that carry gid as a supplementary group, which the root
// stage gave every tool process of that task and which no tool process can drop.
func runKilltask(args []string) int {
	if err := sandbox.CheckToolIdentity(sandbox.CmdKilltask, os.Getuid(), os.Geteuid()); err != nil {
		fmt.Fprintln(os.Stderr, "artex: "+err.Error())
		return killtaskFailed
	}
	gid, err := sandbox.ParseTaskGIDArg(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex: "+err.Error())
		return sandbox.ExitCodeOf(err)
	}
	proc, self := stageLayout.ProcRoot, os.Getpid()
	scan := func() ([]int, error) { return sandbox.ScanTaskProcesses(proc, sandbox.ToolUID, gid, self) }
	signal := func(pid int, sig syscall.Signal) error { return signalTaskProcess(proc, pid, gid, sig) }
	left, err := sandbox.KillTaskRounds(scan, signal, sandbox.KillTaskOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex: %s: %v\n", sandbox.CmdKilltask, err)
		return killtaskFailed
	}
	if left > 0 {
		fmt.Fprintf(os.Stderr, "artex: %s: %d processes left\n", sandbox.CmdKilltask, left)
		return killtaskLeft
	}
	return 0
}

// signalTaskProcess signals pid only while it still is a process of the task (sandbox.SignalPinned).
func signalTaskProcess(procRoot string, pid int, gid uint32, sig syscall.Signal) error {
	return sandbox.SignalPinned(pid, sig, func() (bool, error) {
		return sandbox.ScanTaskProcess(procRoot, pid, sandbox.ToolUID, gid)
	})
}
