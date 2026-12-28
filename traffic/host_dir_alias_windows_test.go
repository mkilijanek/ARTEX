//go:build windows

package traffic

import "testing"

// filepath.IsLocal refuses Windows device names, so a host named like one has
// no legacy directory on Windows.
func TestLegacyHostDirRefusesDeviceNamesOnWindows(t *testing.T) {
	f := newPathFixture(t)
	for _, host := range []string{"NUL", "con", "COM1.txt", "LPT1", "aux"} {
		if dir, ok := f.tr.legacyHostDir(host); ok {
			t.Errorf("legacyHostDir(%q)=%q; a device name must have no legacy directory", host, dir)
		}
	}
}
