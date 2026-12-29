package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// envOrDefault reads an image override for the live Docker tests. The defaults are the images a
// real install runs; a host without them can point the test at local test builds instead of
// retagging the install's images.
func envOrDefault(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// TestDockerWorkerPanelPathLive checks #777's second worker mount on real Docker through
// DockerBackend: the panel's path and /workspace are the same task directory, a sibling task is
// not visible, Kill and Delete still clean up, and a worker that already exists (adopted by
// Recover) is kept as it is, without the new path, instead of being recreated.
// Enable with ARTEX_SANDBOX_DOCKER_TEST=1; ARTEX_SANDBOX_TEST_WORKER_IMAGE and
// ARTEX_SANDBOX_TEST_PROXY_IMAGE override the images.
func TestDockerWorkerPanelPathLive(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}
	// A custom WorkspaceRoot (not /app/data/tasks): the second mount follows it.
	wsRoot, auditRoot := t.TempDir(), t.TempDir()
	for _, d := range []string{wsRoot, auditRoot} {
		_ = os.Chmod(d, 0o755)
	}
	requirePanelPathRoot(t, wsRoot)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000)
	cfg := DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       envOrDefault("ARTEX_SANDBOX_TEST_WORKER_IMAGE", DefaultWorkerImage),
		ProxyImage:        envOrDefault("ARTEX_SANDBOX_TEST_PROXY_IMAGE", DefaultProxyImage),
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-pp-" + suffix + "-",
		EgressNet:         "artex-pp-egress-" + suffix,
	}
	b := NewDockerBackend(cfg)
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}
	taskA, taskB, taskOld := "pp-a-"+suffix, "pp-b-"+suffix, "pp-old-"+suffix
	t.Cleanup(func() {
		for _, id := range []string{taskA, taskB, taskOld} {
			_ = b.Delete(context.Background(), id)
			b.removeContainer(context.Background(), "artex-worker-"+id)
			b.removeContainer(context.Background(), "artex-egress-"+id)
			b.removeNetwork(context.Background(), cfg.TaskNetPrefix+id)
		}
		b.removeNetwork(context.Background(), cfg.EgressNet)
	})
	for _, id := range []string{taskA, taskOld} {
		dir := filepath.Join(wsRoot, id)
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777)
		if err := os.MkdirAll(filepath.Join(auditRoot, id), 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(filepath.Join(auditRoot, id), 0o777)
	}
	if err := os.MkdirAll(filepath.Join(wsRoot, taskB), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, taskB, "secret-b.txt"), []byte("TASK_B_ONLY"), 0o644); err != nil {
		t.Fatal(err)
	}
	panelA := filepath.Join(wsRoot, taskA)
	exec := func(task, script string) ExecResponse {
		t.Helper()
		res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", script}, Workdir: "/workspace", TimeoutMS: 30000})
		if err != nil {
			t.Fatalf("exec in %s: %v", task, err)
		}
		return res
	}

	// 1) Both paths are the same directory; the panel's path works for cd and absolute paths.
	res := exec(taskA, fmt.Sprintf(`
		echo via-workspace > /workspace/w.txt
		echo via-panel > %[1]s/p.txt
		[ "$(stat -c %%d:%%i /workspace)" = "$(stat -c %%d:%%i %[1]s)" ] && echo SAME_DIR
		cd %[1]s && cat w.txt
		ls -A %[2]s
		test ! -e %[3]s && echo NO_SIBLING
		echo BINDS=$(awk '$5=="/workspace" || $5=="%[1]s"' /proc/self/mountinfo | wc -l)
		touch %[2]s/escape 2>/dev/null || echo PARENT_RO
	`, panelA, wsRoot, filepath.Join(wsRoot, taskB)))
	for _, want := range []string{"SAME_DIR", "via-workspace", "NO_SIBLING", "BINDS=2", "PARENT_RO"} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s\nstderr:\n%s", want, res.Stdout, res.Stderr)
		}
	}
	// The parent of the panel's path lists only this task, never a sibling.
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) == taskB {
			t.Fatalf("sibling task %s is listed in the worker:\n%s", taskB, res.Stdout)
		}
	}
	if got, err := os.ReadFile(filepath.Join(panelA, "p.txt")); err != nil || string(got) != "via-panel\n" {
		t.Fatalf("file written at the panel's path is not in the task directory: %q %v", got, err)
	}

	// 2) Kill (pause/stop) ends the task's processes and keeps the workspace; the next exec still has both paths.
	if err := b.Kill(ctx, taskA); err != nil {
		t.Fatalf("kill: %v", err)
	}
	res = exec(taskA, "cat "+panelA+"/p.txt /workspace/w.txt")
	if !strings.Contains(res.Stdout, "via-panel") || !strings.Contains(res.Stdout, "via-workspace") {
		t.Fatalf("after Kill: %q %q", res.Stdout, res.Stderr)
	}

	// 3) Delete leaves no container of the task; the task directory on the host stays.
	b.mu.Lock()
	tc := b.tasks[taskA]
	wid, pid := tc.workerID, tc.proxyID
	b.mu.Unlock()
	if err := b.Delete(ctx, taskA); err != nil {
		t.Fatalf("delete: %v", err)
	}
	for _, id := range []string{wid, pid} {
		resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+id+"/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("container %s still exists after Delete (HTTP %d)", id, resp.StatusCode)
		}
	}
	if _, err := os.Stat(filepath.Join(panelA, "w.txt")); err != nil {
		t.Fatalf("task directory lost on Delete: %v", err)
	}

	// 4) A worker created before the fix (/workspace only) and adopted by Recover is started and
	// kept as it is: no recreation, so a running task is never interrupted; the new path arrives
	// with its next fresh worker.
	oldID, err := b.createContainer(ctx, "artex-worker-"+taskOld, map[string]any{
		"Image": cfg.WorkerImage, "Cmd": []string{"/usr/local/bin/artex-exec-wrap", "--init"},
		"User": fmt.Sprintf("%d:%d", WorkerUID, WorkerGID), "WorkingDir": "/workspace",
		"Labels": map[string]string{LabelTask: taskOld, LabelComponent: ComponentWorker, LabelManagedBy: ManagedByRunner},
		"HostConfig": map[string]any{"ReadonlyRootfs": true, "CapDrop": []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges:true"}, "NetworkMode": "none",
			"Binds": []string{filepath.Join(wsRoot, taskOld) + ":/workspace:rw"}},
	})
	if err != nil {
		t.Fatalf("create pre-fix worker: %v", err)
	}
	if err := b.startContainer(ctx, oldID); err != nil {
		t.Fatalf("start pre-fix worker: %v", err)
	}
	b2 := NewDockerBackend(cfg)
	if _, err := b2.Recover(ctx); err != nil {
		t.Fatalf("recover: %v", err)
	}
	t.Cleanup(func() { _ = b2.Delete(context.Background(), taskOld) })
	res2, err := b2.Exec(ctx, taskOld, ExecRequest{Argv: []string{"bash", "-c",
		"test -d /workspace && echo HAS_WS; test -e " + filepath.Join(wsRoot, taskOld) + " || echo NO_PANEL_PATH"},
		Workdir: "/workspace", TimeoutMS: 30000})
	if err != nil {
		t.Fatalf("exec in the recovered pre-fix worker: %v", err)
	}
	b2.mu.Lock()
	kept := b2.tasks[taskOld].workerID
	b2.mu.Unlock()
	if kept != oldID {
		t.Fatalf("the pre-fix worker %s was recreated as %s", oldID, kept)
	}
	if !strings.Contains(res2.Stdout, "HAS_WS") || !strings.Contains(res2.Stdout, "NO_PANEL_PATH") {
		t.Fatalf("recovered pre-fix worker: %q %q", res2.Stdout, res2.Stderr)
	}
}
