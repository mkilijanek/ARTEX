package sandbox

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The worker sees its task's directory at /workspace and at the panel's path, which is the one agents are given, and
// nothing else of the host.
func TestWorkerMountsTheTaskDirAtBothPaths(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	binds := map[string][]string{}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" {
			var spec struct{ HostConfig struct{ Binds []string } }
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
			}
			name := r.URL.Query().Get("name")
			d.mu.Lock()
			binds[name] = spec.HostConfig.Binds
			d.mu.Unlock()
		}
		d.ServeHTTP(w, r)
	}))
	// The root lives beside the package, not in TMPDIR: /tmp is a guarded path (the worker's tmpfs).
	root, err := os.MkdirTemp(".", "binds-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if root, err = filepath.Abs(root); err != nil {
		t.Fatal(err)
	}
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = root, t.TempDir()
	requirePanelPathRoot(t, b.cfg.WorkspaceRoot)
	b.cfg.HostWorkspaceRoot = "/srv/artex/tasks"
	if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
		t.Fatal(err)
	}
	for name, got := range binds {
		if strings.Contains(name, "worker") {
			want := []string{"/srv/artex/tasks/task-1:/workspace:rw", "/srv/artex/tasks/task-1:" + filepath.Join(b.cfg.WorkspaceRoot, "task-1") + ":rw"}
			if !slices.Equal(got, want) {
				t.Fatalf("%s mounts %v, want %v", name, got, want)
			}
			return
		}
	}
	t.Fatalf("no worker was created: %v", binds)
}

// The second mount point is the panel's path only when Docker can use it and it covers nothing the
// worker already has; otherwise the worker keeps /workspace alone, as before #777.
func TestPanelPathInWorker(t *testing.T) {
	for dir, ok := range map[string]bool{
		"/app/data/tasks/42":       true,
		"/srv/artex/tasks/task-1":  true,
		"/home/artex/data/tasks/7": true,
		"data/tasks/42":            false, // relative ARTEX_WORKSPACE_ROOT
		"./data/tasks/42":          false,
		"/app/data/../tasks/42":    false, // not clean
		"/":                        false,
		"/workspace":               false,
		"/workspace/42":            false,
		"/tmp/tasks/42":            false, // inside the worker tmpfs: `rm -rf /tmp/*` would delete the task's files
		"/tmp":                     false,
		"/home/exec":               false,
		"/var/lib/artex/42":        false,
		"/home/exec/42":            false,
		"/home":                    false, // would cover /home/exec
		"/usr/local/bin/42":        false,
		"/etc/42":                  false,
		"/proc/42":                 false,
		"/app/da:ta/tasks/42":      false, // a colon breaks Docker's bind syntax
		// The worker's tmpfs mounts: equal, parent and child paths, and unclean spellings, all refused.
		"/tmp/42":               false,
		"/tmp/a/b/c/42":         false,
		"/home/exec/a/42":       false,
		"/home/exec/.cache/42":  false,
		"/tmp/":                 false, // trailing slash: not clean
		"//tmp/42":              false, // double slash: not clean
		"/tmp//42":              false,
		"/srv/../tmp/42":        false, // "..": not clean (filepath.Join would clean it to /tmp/42, refused too)
		"/tmp/./42":             false,
		"/home/exec/../exec/42": false,
		// Look-alikes of the tmpfs paths are ordinary directories.
		"/tmpdata/tasks/42":       true,
		"/home/executor/tasks/42": true,
		"/home/exe/42":            true,
		"/opt/tmp/tasks/42":       true,
		"/srv/home/exec/42":       true,
	} {
		if got, gotOK := panelPathInWorker(dir); gotOK != ok || (ok && got != dir) {
			t.Errorf("panelPathInWorker(%q) = %q, %v; want ok=%v", dir, got, gotOK, ok)
		}
	}
}

// An install whose runner has a relative ARTEX_WORKSPACE_ROOT keeps a worker Docker can create:
// /workspace only, exactly as before.
func TestWorkerBindsKeepOnlyWorkspaceForAnUnusableRoot(t *testing.T) {
	b := newFakeDockerBackend(t, http.NotFoundHandler())
	b.cfg.HostWorkspaceRoot = "/srv/artex/tasks"
	for _, root := range []string{"data/tasks", "/workspace", "/usr/lib"} {
		b.cfg.WorkspaceRoot = root
		got := b.workerBinds(t.Context(), "task-1")
		if want := []string{"/srv/artex/tasks/task-1:/workspace:rw"}; !slices.Equal(got, want) {
			t.Errorf("WorkspaceRoot %q: binds %v, want %v", root, got, want)
		}
	}
	// Through workerBinds, which joins (and so cleans) the root: every spelling of a root in or over
	// the worker's tmpfs falls back to /workspace only; standard roots get the second path, cleaned.
	for root, second := range map[string]string{
		"/tmp":                    "",
		"/tmp/":                   "",
		"//tmp//tasks/":           "",
		"/srv/../tmp/tasks":       "",
		"/tmp/./a/../tasks":       "",
		"/home/exec":              "",
		"/home/exec/tasks":        "",
		"/home/./exec//tasks":     "",
		"/app/data/tasks":         "/app/data/tasks/task-1",
		"/app/data/tasks/":        "/app/data/tasks/task-1",
		"/app//data/./tasks":      "/app/data/tasks/task-1",
		"/srv/artex/tasks":        "/srv/artex/tasks/task-1",
		"/tmp/../srv/artex/tasks": "/srv/artex/tasks/task-1",
	} {
		b.cfg.WorkspaceRoot = root
		want := []string{"/srv/artex/tasks/task-1:/workspace:rw"}
		if second != "" {
			want = append(want, "/srv/artex/tasks/task-1:"+second+":rw")
		}
		if got := b.workerBinds(t.Context(), "task-1"); !slices.Equal(got, want) {
			t.Errorf("WorkspaceRoot %q: binds %v, want %v", root, got, want)
		}
	}
	b.cfg.WorkspaceRoot = "/app/data/tasks"
	got := b.workerBinds(t.Context(), "task-1")
	if want := []string{"/srv/artex/tasks/task-1:/workspace:rw", "/srv/artex/tasks/task-1:/app/data/tasks/task-1:rw"}; !slices.Equal(got, want) {
		t.Errorf("default root: binds %v, want %v", got, want)
	}
	// Both entries mount the task's own directory, never its parent or a sibling.
	for _, bind := range got {
		if src := strings.SplitN(bind, ":", 2)[0]; src != "/srv/artex/tasks/task-1" {
			t.Errorf("bind %q mounts %q, not the task's own directory", bind, src)
		}
	}
}

// Rolling out the second path never recreates a worker that already exists: a worker adopted by
// Recover is started and kept (with its old mounts), also when the task's scope changes and the
// proxy is recreated.
func TestExistingWorkerIsNotRecreatedForThePanelPath(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	b := recoveredBackend(t, d)
	if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
		t.Fatal(err)
	}
	rescoped := recoverExecReq
	rescoped.ScopeDomains = []string{"example.org"}
	if _, err := b.Exec(t.Context(), "task-1", rescoped); err != nil {
		t.Fatal(err)
	}
	if id := b.tasks["task-1"].workerID; id != "worker-old" {
		t.Fatalf("worker is %q, want the recovered worker-old", id)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	proxies := 0
	for _, name := range d.created {
		if strings.HasPrefix(name, "artex-worker-") {
			t.Fatalf("a worker was created beside the recovered one: %v", d.created)
		}
		if strings.HasPrefix(name, "artex-egress-") {
			proxies++
		}
	}
	if proxies != 2 {
		t.Fatalf("proxy created %d times, want 2 (adoption, then the scope change): %v", proxies, d.created)
	}
	for _, c := range d.calls {
		if c == "DELETE /containers/worker-old" {
			t.Fatal("the recovered worker was removed")
		}
	}
}

// requirePanelPathRoot fails (never skips) when root/<id> would be refused by panelPathInWorker, e.g. a
// t.TempDir() under /tmp (the worker's tmpfs, refused since the B19 data-loss finding on #782) or
// under /var: then the worker has no second mount and the test would only report confusing mount
// mismatches. A live run in B19 must not pass by skipping; B19 sets TMPDIR=$RUNNER_TEMP for this.
func requirePanelPathRoot(t *testing.T, root string) {
	t.Helper()
	if _, ok := panelPathInWorker(filepath.Join(root, "x")); !ok {
		t.Fatalf("WorkspaceRoot %q is refused by panelPathInWorker (%s); run with TMPDIR outside /tmp, /home/exec and the system directories, e.g. TMPDIR=$RUNNER_TEMP in CI or TMPDIR=$HOME/tmp locally", root, panelPathProblem(filepath.Join(root, "x")))
	}
}

// The same with real containers, through pause, recovery and delete. Enable with ARTEX_SANDBOX_DOCKER_TEST=1 after
// building the images. The runner's variables name other images or roots; in a container, mount the roots, and their
// path on the host is found as the runner finds it.
func TestDockerWorkerTaskDirAtBothPaths(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker tests")
	}
	cfg := DockerConfig{
		WorkerImage: os.Getenv(EnvWorkerImage), ProxyImage: os.Getenv(EnvProxyImage),
		WorkspaceRoot: cmp.Or(os.Getenv(EnvWorkspaceRoot), t.TempDir()), AuditRoot: cmp.Or(os.Getenv(EnvAuditRoot), t.TempDir()),
		TaskNetPrefix: "artex-test-binds-", EgressNet: "artex-test-binds-egress",
	}
	requirePanelPathRoot(t, cfg.WorkspaceRoot)
	b := NewDockerBackend(cfg)
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	task := fmt.Sprintf("binds-%d", time.Now().UnixNano()%1e9)
	sibling := task + "-other"
	panel := filepath.Join(cfg.WorkspaceRoot, task)
	for _, dir := range []string{panel, filepath.Join(cfg.WorkspaceRoot, sibling), filepath.Join(cfg.AuditRoot, task)} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777) // writable for the worker when the test is not root
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	t.Cleanup(func() {
		_ = b.Delete(ctx, task)
		_ = b.removeNetwork(ctx, cfg.EgressNet)
	})
	for name, dir := range map[string]string{"panel.txt": task, "other.txt": sibling} {
		if err := os.WriteFile(filepath.Join(cfg.WorkspaceRoot, dir, name), []byte("from the panel\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(b *DockerBackend, script string) string {
		t.Helper()
		res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", script}, Workdir: "/workspace", TimeoutMS: 20000})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(res.Stdout + res.Stderr)
	}
	type container struct {
		ID         string `json:"Id"`
		Config     map[string]any
		HostConfig map[string]any
		Mounts     []struct{ Source, Destination string }
	}
	inspect := func() (c container) {
		t.Helper()
		resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/artex-worker-"+task+"/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if err := json.NewDecoder(resp.Body).Decode(&c); err != nil || c.ID == "" {
			t.Fatalf("inspect the worker: HTTP %d %v", resp.StatusCode, err)
		}
		return c
	}

	// One directory at two paths, both ways, and nothing of another task beside it.
	bothPaths := "cat " + panel + "/panel.txt && mkdir -p " + panel + "/i1 && cd " + panel + "/i1 && echo a > a && cat /workspace/i1/a && " +
		"echo b > /workspace/b && cat " + panel + "/b && [ /workspace -ef " + panel + " ] && ls -A " + cfg.WorkspaceRoot
	if got, want := run(b, bothPaths), "from the panel\na\nb\n"+task; got != want {
		t.Fatalf("in the worker:\n%s\nwant:\n%s", got, want)
	}
	if raw, err := os.ReadFile(filepath.Join(panel, "i1", "a")); err != nil || string(raw) != "a\n" {
		t.Errorf("the worker's file in the panel: %q %v", raw, err)
	}
	w := inspect()
	host := b.hostTaskDir(ctx, task)
	dests := []string{}
	for _, m := range w.Mounts {
		if m.Source != host {
			t.Errorf("the worker mounts %s at %s", m.Source, m.Destination)
		}
		dests = append(dests, m.Destination)
	}
	slices.Sort(dests)
	if want := []string{"/workspace", panel}; len(dests) != 2 || !slices.Contains(dests, want[0]) || !slices.Contains(dests, want[1]) {
		t.Errorf("mounted at %v, want %v", dests, want)
	}

	// Pause ends a process that works at the panel's path and keeps the files.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", "cd " + panel + " && touch started && exec sleep 300"}, Workdir: "/workspace", TimeoutMS: 60000})
	}()
	for i := 0; i < 100 && !fileExists(filepath.Join(panel, "started")); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !fileExists(filepath.Join(panel, "started")) {
		t.Fatal("the process at the panel's path never started (no \"started\" file after 5s)")
	}
	if err := b.Kill(ctx, task); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the process survived the pause")
	}
	if got := run(b, "pgrep -x sleep; cat "+panel+"/b"); got != "b" {
		t.Errorf("after the pause: %q", got)
	}

	// A worker of an older runner has only /workspace. A new runner adopts it as it is, and only a new worker gets both.
	// Inspect again: since #786 a Kill that finds an exec past its last check force-removes the worker, and the exec
	// above created a new one under the same name; the worker inspected before the pause is gone.
	w = inspect()
	w.Config["HostConfig"] = w.HostConfig
	w.HostConfig["Binds"] = []string{host + ":/workspace:rw"}
	if err := b.removeContainer(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	old, err := b.createContainer(ctx, "artex-worker-"+task, w.Config)
	if err != nil {
		t.Fatal(err)
	}
	b = NewDockerBackend(cfg)
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if got := run(b, "cat /workspace/b; [ -e "+panel+" ] || echo no panel path"); got != "b\nno panel path" {
		t.Errorf("in the recovered worker: %q", got)
	}
	if id := inspect().ID; id != old {
		t.Errorf("the recovered worker %s was replaced by %s", old, id)
	}
	if err := b.removeContainer(ctx, old); err != nil {
		t.Fatal(err)
	}
	if got := run(b, "cat /workspace/b "+panel+"/b"); got != "b\nb" {
		t.Errorf("in the worker created after it: %q", got)
	}

	// The worker (uid 30002) created i1/ and its files; open them up so the test user's cleanup of the
	// roots cannot fail after the assertions passed. Only the entries the worker owns: the rest (the task
	// dir, the test's own files) belong to the test user, and the worker may not chmod them (EPERM).
	if got := run(b, fmt.Sprintf("find %s -user %d -exec chmod a+rwX {} + && echo ok", panel, WorkerUID)); got != "ok" {
		t.Errorf("chmod before teardown: %q", got)
	}

	// Delete removes the containers and the network, and no file.
	if err := b.Delete(ctx, task); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/containers/artex-worker-" + task + "/json", "/containers/artex-egress-" + task + "/json", "/networks/" + cfg.TaskNetPrefix + task} {
		resp, err := b.dockerDo(ctx, http.MethodGet, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s after delete: HTTP %d", p, resp.StatusCode)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(panel, "b")); err != nil || string(raw) != "b\n" {
		t.Errorf("the task's file after delete: %q %v", raw, err)
	}
}
