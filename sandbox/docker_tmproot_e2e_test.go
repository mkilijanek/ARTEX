package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDockerWorkerTmpRootKeepsTaskFiles is the live regression for the B19 data-loss finding on
// #782 (run 52437012455): with ARTEX_WORKSPACE_ROOT under /tmp, the worker used to get the task
// directory bind-mounted a second time inside its own /tmp tmpfs, and a worker's `rm -rf /tmp/*`
// deleted the task's files on the host. The guard now keeps such a worker at /workspace only, so
// cleaning the worker's scratch space (/tmp, /home/exec) leaves the task's files intact.
// Enable with ARTEX_SANDBOX_DOCKER_TEST=1; ARTEX_SANDBOX_TEST_WORKER_IMAGE and
// ARTEX_SANDBOX_TEST_PROXY_IMAGE override the images.
func TestDockerWorkerTmpRootKeepsTaskFiles(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}
	// The root is under /tmp on purpose, whatever TMPDIR says.
	wsRoot, err := os.MkdirTemp("/tmp", "artex-tmproot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(wsRoot) })
	auditRoot := t.TempDir()
	for _, d := range []string{wsRoot, auditRoot} {
		_ = os.Chmod(d, 0o755)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000)
	task := "tr-" + suffix
	panel := filepath.Join(wsRoot, task)
	if _, ok := panelPathInWorker(panel); ok {
		t.Fatalf("panelPathInWorker accepts %q, a path inside the worker's /tmp", panel)
	}
	cfg := DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       envOrDefault("ARTEX_SANDBOX_TEST_WORKER_IMAGE", DefaultWorkerImage),
		ProxyImage:        envOrDefault("ARTEX_SANDBOX_TEST_PROXY_IMAGE", DefaultProxyImage),
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-tr-" + suffix + "-",
		EgressNet:         "artex-tr-egress-" + suffix,
	}
	b := NewDockerBackend(cfg)
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}
	t.Cleanup(func() {
		_ = b.Delete(context.Background(), task)
		b.removeContainer(context.Background(), "artex-worker-"+task)
		b.removeContainer(context.Background(), "artex-egress-"+task)
		b.removeNetwork(context.Background(), cfg.TaskNetPrefix+task)
		b.removeNetwork(context.Background(), cfg.EgressNet)
	})
	for _, d := range []string{panel, filepath.Join(auditRoot, task)} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o777)
	}
	if err := os.WriteFile(filepath.Join(panel, "host.txt"), []byte("FROM_HOST\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	exec := func(script string) ExecResponse {
		t.Helper()
		res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", script}, Workdir: "/workspace", TimeoutMS: 30000})
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		return res
	}

	res := exec(fmt.Sprintf(`
		echo FROM_WORKER > /workspace/worker.txt
		cat /workspace/host.txt
		echo BINDS=$(awk '$5=="/workspace" || $5=="%[1]s"' /proc/self/mountinfo | wc -l)
		test -e %[1]s/host.txt || echo NO_PANEL_PATH
		rm -rf /tmp/* /tmp/.[!.]* /home/exec/* /home/exec/.[!.]* 2>/dev/null
		cat /workspace/host.txt /workspace/worker.txt
	`, panel))
	for _, want := range []string{"BINDS=1", "NO_PANEL_PATH"} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s\nstderr:\n%s", want, res.Stdout, res.Stderr)
		}
	}
	if strings.Count(res.Stdout, "FROM_HOST") != 2 || !strings.Contains(res.Stdout, "FROM_WORKER") {
		t.Fatalf("the task's files are not visible after the worker cleaned its scratch space:\n%s\nstderr:\n%s", res.Stdout, res.Stderr)
	}
	for name, want := range map[string]string{"host.txt": "FROM_HOST\n", "worker.txt": "FROM_WORKER\n"} {
		if got, err := os.ReadFile(filepath.Join(panel, name)); err != nil || string(got) != want {
			t.Fatalf("task file %s on the host after the worker's rm -rf /tmp/*: %q, %v", name, got, err)
		}
	}
}
