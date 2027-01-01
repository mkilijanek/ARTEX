//go:build linux

package sandbox

import "golang.org/x/sys/unix"

// Dumpable reports whether this process is dumpable. main makes the server non-dumpable before it
// reads any secret (server.SealProcess), so its initial environment (/proc/<pid>/environ) and
// memory are refused to tool processes; activation refuses to go on otherwise.
func (HostProbe) Dumpable() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return false, err
	}
	return v != 0, nil
}
