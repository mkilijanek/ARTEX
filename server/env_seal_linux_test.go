//go:build linux

package server

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const sealCanary = "CANARY-PG-PASSWORD-prm8"

// TestSealChild is the server stand-in of TestSealedServerEnvironIsNotReadable: it starts with a
// secret in its initial environment, does what cmd/artex's main does (scrub, then seal) and waits.
func TestSealChild(t *testing.T) {
	if os.Getenv("ARTEX_TEST_SEAL_CHILD") != "1" {
		return // only meaningful as a helper process
	}
	ScrubSecretEnv()
	if err := SealProcess(); err != nil {
		fmt.Println("seal-error", err)
		os.Exit(3)
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin) // until the parent closes stdin
	os.Exit(0)
}

// TestSealReader is the reader stand-in: it tries to read the server's environment, the way a tool
// process would, and prints what it got and who owns the file.
func TestSealReader(t *testing.T) {
	pid := os.Getenv("ARTEX_TEST_SEAL_READ_PID")
	if pid == "" {
		return // only meaningful as a helper process
	}
	b, err := os.ReadFile("/proc/" + pid + "/environ")
	switch {
	case err != nil:
		fmt.Printf("environ: refused: %v\n", err)
	case strings.Contains(string(b), sealCanary):
		fmt.Println("environ: LEAK")
	default:
		fmt.Printf("environ: read %d bytes\n", len(b))
	}
	// The kernel shows a non-dumpable process's /proc files as root's: the owner tells whether the
	// flag is set, independently of why a read was refused (Yama, uid separation).
	if fi, err := os.Stat("/proc/" + pid + "/environ"); err == nil {
		fmt.Printf("owner: %d\n", fi.Sys().(*syscall.Stat_t).Uid)
	}
	os.Exit(0)
}

// GHSA-prm8-vw2v-wjwh: removing a variable with os.Unsetenv does not change /proc/<pid>/environ,
// which shows the initial environment. A process of the same user (or, as root, of any user) could
// read the startup secrets there. After SealProcess it cannot: same-user readers without
// CAP_SYS_PTRACE are refused (the ARTEX_INSECURE_ADMIN_LAB case, where tools run as the server's own
// user), and so is a reader of another user (the tool user).
func TestSealedServerEnvironIsNotReadable(t *testing.T) {
	nobody := &syscall.Credential{Uid: 65534, Gid: 65534}
	type reader struct {
		name string
		cred *syscall.Credential
	}
	scenarios := []struct {
		name    string
		target  *syscall.Credential
		readers []reader
	}{}
	if os.Geteuid() != 0 {
		scenarios = append(scenarios, struct {
			name    string
			target  *syscall.Credential
			readers []reader
		}{"unprivileged server", nil, []reader{{"same user", nil}}})
	} else {
		// Root normally holds CAP_SYS_PTRACE: run the server stand-in and a same-user reader as one
		// unprivileged user, and add the tool user as a reader of another user.
		scenarios = append(scenarios, struct {
			name    string
			target  *syscall.Credential
			readers []reader
		}{"server as nobody", nobody, []reader{{"same user", nobody}, {"tool user", &syscall.Credential{Uid: 30002, Gid: 30002}}}})
		if !hasCapSysPtrace(t) {
			// A root server in a container without CAP_SYS_PTRACE (the Docker default), read by a
			// root tool process: the lab case without isolation.
			scenarios = append(scenarios, struct {
				name    string
				target  *syscall.Credential
				readers []reader
			}{"root server without CAP_SYS_PTRACE", nil, []reader{{"root", nil}, {"tool user", &syscall.Credential{Uid: 30002, Gid: 30002}}}})
		}
	}
	for _, sc := range scenarios {
		pid, stop := startSealedServer(t, sc.target)
		for _, r := range sc.readers {
			got := readServerProc(t, pid, r.cred)
			if strings.Contains(got, "LEAK") {
				t.Errorf("%s / %s: the startup secret is readable from the server's /proc files:\n%s", sc.name, r.name, got)
			}
			if !strings.Contains(got, "environ: refused") {
				t.Errorf("%s / %s: /proc/<server>/environ was not refused:\n%s", sc.name, r.name, got)
			}
			// A server of an unprivileged user must show root-owned /proc files: it is non-dumpable.
			if targetUID := targetUID(sc.target); targetUID != 0 && !strings.Contains(got, "owner: 0\n") {
				t.Errorf("%s / %s: the server (uid %d) is still dumpable:\n%s", sc.name, r.name, targetUID, got)
			}
		}
		stop()
	}
}

func startSealedServer(t *testing.T, cred *syscall.Credential) (int, func()) {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^TestSealChild$")
	child.Env = append(os.Environ(), "ARTEX_TEST_SEAL_CHILD=1", "ARTEX_PG_DSN=postgres://artex:"+sealCanary+"@db/artex",
		"OPENAI_API_KEY="+sealCanary)
	child.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() { stdin.Close(); _ = child.Wait() }
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line)
		_, _ = io.Copy(io.Discard, stdout)
	}()
	select {
	case line := <-ready:
		if line != "ready" {
			stop()
			t.Fatalf("server stand-in: %q", line)
		}
	case <-time.After(30 * time.Second):
		stop()
		t.Fatal("server stand-in did not start")
	}
	return child.Process.Pid, stop
}

func readServerProc(t *testing.T, pid int, cred *syscall.Credential) string {
	t.Helper()
	reader := exec.Command(os.Args[0], "-test.run=^TestSealReader$")
	reader.Env = append(os.Environ(), "ARTEX_TEST_SEAL_READ_PID="+strconv.Itoa(pid))
	reader.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	out, err := reader.Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out)
}

// hasCapSysPtrace reports whether this process holds CAP_SYS_PTRACE (bit 19 of CapEff).
func hasCapSysPtrace(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			return caps&(1<<19) != 0
		}
	}
	t.Fatal("no CapEff in /proc/self/status")
	return false
}

func targetUID(cred *syscall.Credential) uint32 {
	if cred != nil {
		return cred.Uid
	}
	return uint32(os.Geteuid())
}
