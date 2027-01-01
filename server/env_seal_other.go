//go:build !linux

package server

import "log"

// SealProcess is a no-op off Linux: the startup environment of this process is not sealed there.
func SealProcess() error {
	log.Printf("[isolation] the process environment is not sealed: sealing is Linux-only")
	return nil
}
