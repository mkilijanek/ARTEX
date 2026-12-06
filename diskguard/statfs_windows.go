//go:build windows

package diskguard

import "errors"

// No probe on Windows: every check fails open.
func statfs(string) (uint64, uint64, error) { return 0, 0, errors.New("statfs unsupported") }
