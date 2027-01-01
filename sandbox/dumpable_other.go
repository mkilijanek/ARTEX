//go:build !linux

package sandbox

// Dumpable: there is no /proc/<pid>/environ to protect off Linux, so the process counts as sealed.
func (HostProbe) Dumpable() (bool, error) { return false, nil }
