//go:build linux

package server

import "golang.org/x/sys/unix"

// SealProcess keeps the startup secrets out of this process's /proc files (GHSA-prm8-vw2v-wjwh).
//
// ScrubSecretEnv removes the secrets from the Go environment, so child processes no longer
// inherit them, but /proc/<pid>/environ shows the initial environment block, which still holds
// them. A process that is not dumpable has root-owned /proc files, and the kernel refuses
// environ, mem and the other ptrace-checked files to every reader without CAP_SYS_PTRACE, the
// server's own user included. That covers a tool process of the tool user and one running as the
// server's user (ARTEX_INSECURE_ADMIN_LAB without isolation; Docker does not grant CAP_SYS_PTRACE).
// Children reset the flag when they execute a program, so tools are unaffected. main calls it
// before reading any secret; a failure stops the start.
func SealProcess() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
