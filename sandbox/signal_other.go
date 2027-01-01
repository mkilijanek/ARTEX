//go:build !linux

package sandbox

import (
	"errors"
	"syscall"
)

// SignalPinned needs Linux (pidfds and /proc); elsewhere the per-task kill is not available.
func SignalPinned(int, syscall.Signal, func() (bool, error)) error {
	return errors.New("per-task kill is available on Linux only")
}
