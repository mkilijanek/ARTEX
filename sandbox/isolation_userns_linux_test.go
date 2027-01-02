package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// envUserns holds the tasks directory for the part of TestLinkProtectionInAUserNamespace that runs inside. Set by hand,
// it runs that part as root in a container that exists: unshare -m env ARTEX_TEST_USERNS=/app/data/tasks.
const envUserns = "ARTEX_TEST_USERNS"

// C11 with nothing replaced: this test starts itself as root of a new user namespace, as in an unprivileged LXD
// container, where a setting that the kernel shows to root of the host only really answers EACCES.
func TestLinkProtectionInAUserNamespace(t *testing.T) {
	if tasks := os.Getenv(envUserns); tasks != "" {
		linkProtectionInside(t, tasks)
		return
	}
	needLinkProtection(t)
	dir := t.TempDir()
	tasks := filepath.Join(dir, "tasks")
	// Root of the namespace, seen from outside. The range covers ToolUID and fits in the 65536 ids of an unprivileged
	// container, so that the test also runs in one.
	const hostUID, size = 1000, 40000
	if err := errors.Join(os.Chmod(filepath.Dir(dir), 0o755), os.Mkdir(tasks, 0o711), os.Chown(tasks, hostUID, hostUID)); err != nil {
		t.Fatal(err)
	}
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: hostUID, Size: size}}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestLinkProtectionInAUserNamespace$", "-test.v")
	cmd.Env = append(os.Environ(), envUserns+"="+tasks)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS, UidMappings: ids, GidMappings: ids,
		GidMappingsEnableSetgroups: true, Credential: &syscall.Credential{}}
	out, err := cmd.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("no user namespaces here: %v", err)
	}
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func linkProtectionInside(t *testing.T, tasks string) {
	procRoot := "/proc"
	if _, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err == nil {
		// Newer kernels show the two settings to everybody. Two others that are still for root of the host only take
		// their place: real files of procfs, with their real owner and mode.
		procRoot = t.TempDir()
		fs := filepath.Join(procRoot, "sys", "fs")
		if err := errors.Join(os.MkdirAll(fs, 0o755), os.Symlink("/proc/self", filepath.Join(procRoot, "self")),
			os.Symlink("/proc/sys/kernel", filepath.Join(procRoot, "sys", "kernel"))); err != nil {
			t.Fatal(err)
		}
		for name, hidden := range map[string]string{"protected_hardlinks": "bset", "protected_symlinks": "inheritable"} {
			p := filepath.Join(fs, name)
			if err := errors.Join(os.WriteFile(p, nil, 0o600), syscall.Mount("/proc/sys/kernel/usermodehelper/"+hidden, p, "", syscall.MS_BIND, "")); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Unmount(p, syscall.MNT_DETACH) })
		}
	}
	for _, name := range []string{"protected_hardlinks", "protected_symlinks"} {
		if _, err := os.ReadFile(filepath.Join(procRoot, "sys", "fs", name)); !hiddenByUserNamespace(procRoot, name, err) {
			t.Fatalf("not the case this test is about: %s: %v", name, err)
		}
	}
	c, _ := linkProtection(t.Context(), asTool, procRoot, tasks)
	t.Logf("%+v", c)
	if c.Degrades || !strings.HasPrefix("C11: "+c.Detail, bothTried) {
		t.Errorf("both protections are on, but %+v", c)
	}

	// A trial that cannot be cleaned up is not a clean one.
	t.Run("a directory that cannot be removed", func(t *testing.T) {
		c, _ := linkProtection(t.Context(), func(ctx context.Context, dir, script string) (string, error) {
			busy := filepath.Join(dir, "busy")
			if err := errors.Join(os.Mkdir(busy, 0o700), syscall.Mount("tmpfs", busy, "tmpfs", 0, "")); err != nil {
				t.Skipf("no mounts here: %v", err)
			}
			t.Cleanup(func() { _ = errors.Join(syscall.Unmount(busy, syscall.MNT_DETACH), os.RemoveAll(dir)) })
			return asTool(ctx, dir, script)
		}, procRoot, tasks)
		if !c.Degrades || !strings.Contains(c.Detail, hardUnproved) || !strings.Contains(c.Detail, symUnproved) {
			t.Errorf("%+v", c)
		}
	})
}
