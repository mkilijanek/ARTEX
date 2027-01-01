//go:build linux

package sandbox

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// GHSA-prm8-vw2v-wjwh reintroduction guard: on the real host, activation refuses a process that
// is still dumpable, so removing server.SealProcess from main (or moving it after activation)
// stops the start instead of leaving the startup secrets readable in /proc/<pid>/environ.
func TestActivateRefusesADumpableProcessOnTheHost(t *testing.T) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v == 0 {
		t.Fatal("the test process is not dumpable; the guard cannot be observed")
	}
	var steps []string
	_, err = Activate(t.Context(), Config{
		Layout: DefaultLayout(), DataDir: t.TempDir(), Logf: func(string, ...any) {},
		Steps: func(s string) { steps = append(steps, s) },
	})
	if err == nil || !strings.Contains(err.Error(), "dumpable") {
		t.Fatalf("activation of a dumpable process: %v", err)
	}
	if strings.Join(steps, ",") != "secrets" {
		t.Fatalf("activation went past the secrets step: %v", steps)
	}
	if d, err := (HostProbe{}).Dumpable(); err != nil || !d {
		t.Fatalf("HostProbe.Dumpable = %v, %v; want true", d, err)
	}
}
