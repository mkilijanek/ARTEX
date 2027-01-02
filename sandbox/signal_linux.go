//go:build linux

package sandbox

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// SignalPinned sends sig to pid only if still() holds for it: it pins the process with a pidfd, asks still() again
// and signals through the pidfd, so a pid reused by an unrelated process between a scan and the signal is never hit.
// A kernel without pidfds (before 5.3) gets a plain kill after the same check. A process that is gone returns ESRCH.
func SignalPinned(pid int, sig syscall.Signal, still func() (bool, error)) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		if ok, err := still(); err != nil || !ok {
			return err
		}
		return unix.Kill(pid, sig)
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if ok, err := still(); err != nil || !ok {
		return err
	}
	return unix.PidfdSendSignal(fd, sig, nil, 0)
}
