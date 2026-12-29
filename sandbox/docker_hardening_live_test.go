package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// createRecorder wraps the backend's Docker transport and keeps the body of every
// POST /containers/create by container name, so the test compares the running worker
// with the spec the backend really sent instead of with literals copied from docker.go.
type createRecorder struct {
	inner http.RoundTripper
	mu    sync.Mutex
	specs map[string][]byte
}

func (r *createRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.URL.Path == "/containers/create" && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		r.mu.Lock()
		r.specs[req.URL.Query().Get("name")] = raw
		r.mu.Unlock()
	}
	return r.inner.RoundTrip(req)
}

// workerHostConfig is the part of the worker's create spec and of ContainerInspect's
// HostConfig that the hardening test checks.
type workerHostConfig struct {
	ReadonlyRootfs bool
	Privileged     bool
	CapAdd         []string
	CapDrop        []string
	SecurityOpt    []string
	PidsLimit      *int64
	Memory         int64
	NanoCpus       int64
	Tmpfs          map[string]string
	Binds          []string
}

// tmpfsSizeBytes reads size=<n>[kmg] from a tmpfs option list ("" if absent).
func tmpfsSizeBytes(opts string) (int64, bool) {
	for _, o := range strings.Split(opts, ",") {
		v, ok := strings.CutPrefix(o, "size=")
		if !ok || v == "" {
			continue
		}
		mul := int64(1)
		switch v[len(v)-1] {
		case 'k', 'K':
			mul, v = 1<<10, v[:len(v)-1]
		case 'm', 'M':
			mul, v = 1<<20, v[:len(v)-1]
		case 'g', 'G':
			mul, v = 1<<30, v[:len(v)-1]
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, false
		}
		return n * mul, true
	}
	return 0, false
}

// TestDockerWorkerHardeningLive checks SANDBOX.md §3's worker confinement on a real
// daemon, against the spec the backend sends: inside the worker the capability sets are
// empty (CapDrop ALL, no CapAdd), NoNewPrivs is 1 (no-new-privileges) and seccomp is in
// filter mode (Docker's default profile, no seccomp=unconfined); ContainerInspect and the
// worker's own cgroup and mount table show the pids, memory and CPU limits and the tmpfs
// bounds of the spec; the root filesystem is read-only and nothing but the task directory
// is bind-mounted (no Docker socket). Enable with ARTEX_SANDBOX_DOCKER_TEST=1 after
// building artex-worker:local and artex-egress-proxy:local. Needs cgroup v2.
func TestDockerWorkerHardeningLive(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}
	wsRoot, auditRoot := t.TempDir(), t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000)
	cfg := DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       DefaultWorkerImage,
		ProxyImage:        DefaultProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-hard-" + suffix + "-",
		EgressNet:         "artex-hard-egress-" + suffix,
	}
	b := NewDockerBackend(cfg)
	rec := &createRecorder{inner: b.http.Transport, specs: map[string][]byte{}}
	b.http.Transport = rec
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}
	task := "hard-" + suffix
	for _, d := range []string{filepath.Join(wsRoot, task), filepath.Join(auditRoot, task)} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o777)
	}
	t.Cleanup(func() {
		_ = b.Delete(context.Background(), task)
		b.removeNetwork(context.Background(), cfg.EgressNet)
	})

	res, err := b.Exec(ctx, task, ExecRequest{Argv: []string{"bash", "-c", `
		id -u
		grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/self/status
		for f in pids.max memory.max cpu.max; do printf 'cg %s %s\n' "$f" "$(cat /sys/fs/cgroup/$f 2>/dev/null || echo MISSING)"; done
		awk '$2=="/" || $2=="/tmp" || $2=="/home/exec" {print "mnt", $2, $3, $4}' /proc/self/mounts
	`}, Workdir: "/workspace", TimeoutMS: 30000})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	out := res.Stdout
	t.Logf("worker:\n%s%s", out, res.Stderr)

	// The spec the backend sent for this worker.
	rec.mu.Lock()
	raw := rec.specs["artex-worker-"+task]
	rec.mu.Unlock()
	if raw == nil {
		t.Fatalf("no create request recorded for artex-worker-%s (recorded: %d)", task, len(rec.specs))
	}
	var spec struct {
		User       string
		HostConfig workerHostConfig
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	want := spec.HostConfig
	// Preconditions taken from the code, so the expectations below follow from them.
	if !slices.Contains(want.CapDrop, "ALL") || len(want.CapAdd) != 0 {
		t.Fatalf("the worker spec no longer drops all capabilities: CapDrop=%v CapAdd=%v", want.CapDrop, want.CapAdd)
	}
	if !slices.Contains(want.SecurityOpt, "no-new-privileges:true") || slices.ContainsFunc(want.SecurityOpt, func(o string) bool { return strings.HasPrefix(o, "seccomp") }) {
		t.Fatalf("unexpected worker SecurityOpt %v", want.SecurityOpt)
	}
	if !want.ReadonlyRootfs || want.PidsLimit == nil || *want.PidsLimit <= 0 || want.Memory <= 0 || want.NanoCpus <= 0 || len(want.Tmpfs) == 0 {
		t.Fatalf("the worker spec has no read-only root or no limits: %+v", want)
	}

	// 1) Inside the worker: uid, capabilities, NoNewPrivs, seccomp.
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			lines[k] = strings.TrimSpace(v)
		}
	}
	if uid, _, _ := strings.Cut(spec.User, ":"); !strings.HasPrefix(out, uid+"\n") {
		t.Errorf("worker uid: got %q, spec User %q", strings.SplitN(out, "\n", 2)[0], spec.User)
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		v, ok := lines[k]
		n, err := strconv.ParseUint(v, 16, 64)
		if !ok || err != nil || n != 0 {
			t.Errorf("%s = %q, want 0 (CapDrop ALL, no CapAdd)", k, v)
		}
	}
	if lines["NoNewPrivs"] != "1" {
		t.Errorf("NoNewPrivs = %q, want 1 (no-new-privileges:true)", lines["NoNewPrivs"])
	}
	if lines["Seccomp"] != "2" {
		t.Errorf("Seccomp = %q, want 2 (filter mode: Docker's default profile; is seccomp enabled in the daemon?)", lines["Seccomp"])
	}

	// 2) The worker's own cgroup (v2) enforces the spec's limits.
	cg := map[string]string{}
	mnt := map[string][2]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) >= 3 && f[0] == "cg":
			cg[f[1]] = strings.Join(f[2:], " ")
		case len(f) == 4 && f[0] == "mnt":
			mnt[f[1]] = [2]string{f[2], f[3]}
		}
	}
	if got := cg["pids.max"]; got != strconv.FormatInt(*want.PidsLimit, 10) {
		t.Errorf("pids.max = %q, spec PidsLimit %d", got, *want.PidsLimit)
	}
	if got := cg["memory.max"]; got != strconv.FormatInt(want.Memory, 10) {
		t.Errorf("memory.max = %q, spec Memory %d", got, want.Memory)
	}
	if q := strings.Fields(cg["cpu.max"]); len(q) != 2 {
		t.Errorf("cpu.max = %q (cgroup v2 needed)", cg["cpu.max"])
	} else {
		quota, err1 := strconv.ParseInt(q[0], 10, 64)
		period, err2 := strconv.ParseInt(q[1], 10, 64)
		if err1 != nil || err2 != nil || period <= 0 || quota*1_000_000_000/period != want.NanoCpus {
			t.Errorf("cpu.max = %q, spec NanoCpus %d", cg["cpu.max"], want.NanoCpus)
		}
	}

	// 3) Mounts: read-only root, the spec's tmpfs bounds and flags.
	if m, ok := mnt["/"]; !ok || !slices.Contains(strings.Split(m[1], ","), "ro") {
		t.Errorf("root filesystem mount %v, want ro", m)
	}
	for path, opts := range want.Tmpfs {
		m, ok := mnt[path]
		if !ok || m[0] != "tmpfs" {
			t.Errorf("%s is %v, want the spec's tmpfs (%s)", path, m, opts)
			continue
		}
		have := strings.Split(m[1], ",")
		wantSize, ok1 := tmpfsSizeBytes(opts)
		gotSize, ok2 := tmpfsSizeBytes(m[1])
		if !ok1 || !ok2 || wantSize != gotSize {
			t.Errorf("%s size: mounted %q, spec %q", path, m[1], opts)
		}
		for _, flag := range []string{"noexec", "nosuid", "nodev"} {
			if slices.Contains(strings.Split(opts, ","), flag) && !slices.Contains(have, flag) {
				t.Errorf("%s lacks %s: mounted %q, spec %q", path, flag, m[1], opts)
			}
		}
	}

	// 4) ContainerInspect of the running worker matches the spec, and nothing but the task
	//    directory is bind-mounted into it (no Docker socket, no host or control-plane path).
	b.mu.Lock()
	wid := b.tasks[task].workerID
	b.mu.Unlock()
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+wid+"/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info struct {
		HostConfig workerHostConfig
		Mounts     []struct{ Type, Source, Destination string }
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&info) != nil {
		t.Fatalf("inspect worker %s: HTTP %d", wid, resp.StatusCode)
	}
	got := info.HostConfig
	if !got.ReadonlyRootfs || got.Privileged {
		t.Errorf("inspect: ReadonlyRootfs=%v Privileged=%v", got.ReadonlyRootfs, got.Privileged)
	}
	if !slices.Contains(got.CapDrop, "ALL") || len(got.CapAdd) != 0 {
		t.Errorf("inspect: CapDrop=%v CapAdd=%v, spec CapDrop=%v", got.CapDrop, got.CapAdd, want.CapDrop)
	}
	for _, o := range want.SecurityOpt {
		if !slices.Contains(got.SecurityOpt, o) {
			t.Errorf("inspect: SecurityOpt=%v lacks the spec's %q", got.SecurityOpt, o)
		}
	}
	if got.PidsLimit == nil || *got.PidsLimit != *want.PidsLimit || got.Memory != want.Memory || got.NanoCpus != want.NanoCpus {
		t.Errorf("inspect: PidsLimit=%v Memory=%d NanoCpus=%d, spec %d/%d/%d", got.PidsLimit, got.Memory, got.NanoCpus, *want.PidsLimit, want.Memory, want.NanoCpus)
	}
	for path, opts := range want.Tmpfs {
		if got.Tmpfs[path] != opts {
			t.Errorf("inspect: Tmpfs[%s]=%q, spec %q", path, got.Tmpfs[path], opts)
		}
	}
	taskDir := b.hostTaskDir(ctx, task)
	// Every mount: no volume (named or anonymous) at all, and no source other than the task
	// directory. The only exception is a tmpfs at a path the spec declares (should the daemon
	// list HostConfig.Tmpfs entries among Mounts); it has no host source.
	for _, m := range info.Mounts {
		switch {
		case m.Type == "volume":
			t.Errorf("the worker has a volume mount %+v", m)
		case m.Type == "tmpfs" && m.Source == "" && want.Tmpfs[m.Destination] != "":
		case m.Source != taskDir:
			t.Errorf("the worker mounts %s (%s) at %s; only %s is allowed", m.Source, m.Type, m.Destination, taskDir)
		}
		if strings.Contains(m.Source, "docker.sock") || strings.Contains(m.Destination, "docker.sock") {
			t.Errorf("the worker mounts the Docker socket: %+v", m)
		}
	}
}

func TestTmpfsSizeBytes(t *testing.T) {
	for opts, want := range map[string]int64{
		"rw,noexec,nosuid,size=512m":                        512 << 20,
		"rw,nosuid,nodev,noexec,relatime,size=524288k":      512 << 20,
		"rw,nosuid,size=128m,uid=30002,gid=30002,mode=0700": 128 << 20,
		"size=1g":   1 << 30,
		"size=4096": 4096,
		"rw,noexec": -1,
		"size=12x":  -1,
	} {
		got, ok := tmpfsSizeBytes(opts)
		if (want < 0) == ok || (ok && got != want) {
			t.Errorf("tmpfsSizeBytes(%q) = %d, %v; want %d", opts, got, ok, want)
		}
	}
}
