package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// GHSA-885h-fmj2-4vq5 (CVE-2026-162811): an internal Docker bridge still gives the host an address on
// it (the gateway), so a worker reached host services bound to 0.0.0.0 around its egress proxy. Task
// bridges must be created with isolated gateways and no host IPv4 address, a bridge that lacks them
// must never get a worker, and an engine that cannot provide them must stop setup.

const (
	testGatewayModeIPv4 = "com.docker.network.bridge.gateway_mode_ipv4"
	testGatewayModeIPv6 = "com.docker.network.bridge.gateway_mode_ipv6"
	testInhibitIPv4     = "com.docker.network.bridge.inhibit_ipv4"
)

func isolatedTaskBridgeOptions() map[string]string {
	return map[string]string{testGatewayModeIPv4: "isolated", testGatewayModeIPv6: "isolated", testInhibitIPv4: "true"}
}

// isolatedTaskNetwork is the inspect answer for a task network created by the fixed runner.
func isolatedTaskNetwork(taskID string) map[string]any {
	return map[string]any{
		"Driver": "bridge", "Internal": true, "Options": isolatedTaskBridgeOptions(),
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID},
	}
}

// writeDockerVersion answers GET /version like Docker Engine 29.
func writeDockerVersion(w http.ResponseWriter) {
	_ = json.NewEncoder(w).Encode(map[string]string{"Version": "29.1.3", "ApiVersion": "1.52", "MinAPIVersion": "1.44"})
}

// netDocker models the network half of the engine, plus enough of containers and execs for one Exec.
type netDocker struct {
	mu          sync.Mutex
	apiVersion  string                    // GET /version ApiVersion; "" answers 500
	nets        map[string]map[string]any // existing networks by name (inspect body)
	getCode     int                       // GET /networks/{name} status override
	createCode  int                       // POST /networks/create status override (no network is stored unless 409)
	conflict    bool                      // POST /networks/create answers 409; the network stored is conflictNet
	conflictNet map[string]any
	dropOptions bool // the engine accepts the create but stores no bridge options (as Podman does)
	netDelCode  int  // DELETE /networks/{name} status
	creates     []map[string]any
	calls       []string
}

func (d *netDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, r.Method+" "+p)
	switch {
	case r.Method == http.MethodGet && p == "/version":
		if d.apiVersion == "" {
			http.Error(w, "engine error", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Version": "x", "ApiVersion": d.apiVersion})
	case r.Method == http.MethodGet && p == "/containers/json":
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "worker-old", "State": "running", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: ComponentWorker}},
			{"Id": "proxy-old", "State": "running", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: ComponentProxy}},
		})
	case r.Method == http.MethodPost && p == "/networks/create":
		var spec map[string]any
		_ = json.NewDecoder(r.Body).Decode(&spec)
		d.creates = append(d.creates, spec)
		name, _ := spec["Name"].(string)
		if d.conflict {
			d.nets[name] = d.conflictNet
			http.Error(w, "network with name "+name+" already exists", http.StatusConflict)
			return
		}
		if d.createCode != 0 {
			http.Error(w, "invalid option", d.createCode)
			return
		}
		stored := map[string]any{"Driver": spec["Driver"], "Internal": spec["Internal"], "Labels": spec["Labels"], "Options": spec["Options"]}
		if d.dropOptions {
			stored["Options"] = map[string]string{}
		}
		d.nets[name] = stored
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"net-1"}`))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		if d.getCode != 0 {
			http.Error(w, "engine error", d.getCode)
			return
		}
		n, ok := d.nets[strings.TrimPrefix(p, "/networks/")]
		if !ok {
			http.Error(w, "network not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(n)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		if d.netDelCode >= 300 {
			http.Error(w, "error while removing network: network has active endpoints", d.netDelCode)
			return
		}
		delete(d.nets, strings.TrimPrefix(p, "/networks/"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/"): // connect
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/create":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": r.URL.Query().Get("name") + "-new"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/exec"):
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *netDocker) count(call string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if c == call {
			n++
		}
	}
	return n
}

func newNetDocker() *netDocker {
	return &netDocker{apiVersion: "1.52", nets: map[string]map[string]any{}}
}

func legacyTaskNetwork(taskID string) map[string]any {
	return map[string]any{"Driver": "bridge", "Internal": true, "Options": map[string]string{},
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID}}
}

// The create request for a task network carries the isolation options; egress-net keeps Docker's defaults.
func TestTaskNetworkCreateRequestsHostIsolation(t *testing.T) {
	d := newNetDocker()
	b := newFakeDockerBackend(t, d)
	if err := b.ensureNetwork(context.Background(), "artex-task-t1", true, "t1"); err != nil {
		t.Fatalf("ensure task network: %v", err)
	}
	if err := b.ensureNetwork(context.Background(), "egress-net", false, ""); err != nil {
		t.Fatalf("ensure egress network: %v", err)
	}
	if len(d.creates) != 2 {
		t.Fatalf("creates = %d, want 2", len(d.creates))
	}
	task, egress := d.creates[0], d.creates[1]
	opts, _ := task["Options"].(map[string]any)
	for k, want := range isolatedTaskBridgeOptions() {
		if got, _ := opts[k].(string); got != want {
			t.Errorf("task network option %s = %q, want %q (all options: %v)", k, got, want, opts)
		}
	}
	if task["Internal"] != true || task["Driver"] != "bridge" {
		t.Errorf("task network spec %v, want an internal bridge", task)
	}
	if o, ok := egress["Options"]; ok && len(o.(map[string]any)) != 0 {
		t.Errorf("egress-net must keep the default gateway (it is the proxy's way out), got options %v", o)
	}
}

// Table: every way a task network could end up without host isolation is refused before a worker is
// attached; the legitimate cases (new network, reused isolated network, a 409 race with an isolated
// one, egress-net) still work. Reintroducing "Internal is enough" fails the legacy rows.
func TestTaskNetworkHostIsolationCases(t *testing.T) {
	withIPv6 := isolatedTaskNetwork("t1")
	withIPv6["EnableIPv6"] = true
	withIPv6["Options"] = map[string]string{testGatewayModeIPv4: "isolated", testInhibitIPv4: "true"}
	macvlan := isolatedTaskNetwork("t1")
	macvlan["Driver"] = "macvlan"
	halfIsolated := legacyTaskNetwork("t1")
	halfIsolated["Options"] = map[string]string{testGatewayModeIPv4: "isolated"}
	inhibitOnly := legacyTaskNetwork("t1")
	inhibitOnly["Options"] = map[string]string{testInhibitIPv4: "true"}
	wrongValue := isolatedTaskNetwork("t1")
	wrongValue["Options"] = map[string]string{testGatewayModeIPv4: "nat", testGatewayModeIPv6: "isolated", testInhibitIPv4: "true"}

	for _, tc := range []struct {
		name        string
		setup       func(*netDocker)
		internal    bool
		wantErr     bool
		wantLegacy  bool // the error says the network predates isolation (a runner-owned, replaceable network)
		wantCreates int
	}{
		{name: "create isolated", internal: true, wantCreates: 1},
		{name: "reuse isolated", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = isolatedTaskNetwork("t1") }},
		{name: "egress network keeps defaults", setup: func(d *netDocker) {}, wantCreates: 1},
		{name: "legacy internal bridge", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = legacyTaskNetwork("t1") }, wantErr: true, wantLegacy: true},
		{name: "half isolated bridge", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = halfIsolated }, wantErr: true, wantLegacy: true},
		{name: "inhibit only bridge", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = inhibitOnly }, wantErr: true, wantLegacy: true},
		{name: "nat gateway mode", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = wrongValue }, wantErr: true, wantLegacy: true},
		{name: "unisolated IPv6 gateway", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = withIPv6 }, wantErr: true, wantLegacy: true},
		{name: "not a bridge", internal: true, setup: func(d *netDocker) { d.nets["artex-task-t1"] = macvlan }, wantErr: true, wantLegacy: true},
		{name: "foreign network is not replaced", internal: true, setup: func(d *netDocker) {
			n := legacyTaskNetwork("t1")
			n["Labels"] = map[string]string{}
			d.nets["artex-task-t1"] = n
		}, wantErr: true},
		{name: "conflict with isolated network", internal: true, setup: func(d *netDocker) {
			d.conflict, d.conflictNet = true, isolatedTaskNetwork("t1")
		}, wantCreates: 1},
		{name: "conflict with legacy network", internal: true, setup: func(d *netDocker) {
			d.conflict, d.conflictNet = true, legacyTaskNetwork("t1")
		}, wantErr: true, wantLegacy: true, wantCreates: 1},
		{name: "engine rejects the options", internal: true, setup: func(d *netDocker) { d.createCode = http.StatusBadRequest }, wantErr: true, wantCreates: 1},
		{name: "engine silently drops the options", internal: true, setup: func(d *netDocker) { d.dropOptions = true }, wantErr: true, wantCreates: 1},
		{name: "inspect error is not absence", internal: true, setup: func(d *netDocker) { d.getCode = http.StatusInternalServerError }, wantErr: true},
		{name: "engine older than 28.0", internal: true, setup: func(d *netDocker) { d.apiVersion = "1.47" }, wantErr: true},
		{name: "engine API 1.9 is older, not newer", internal: true, setup: func(d *netDocker) { d.apiVersion = "1.9" }, wantErr: true},
		{name: "engine version unreadable", internal: true, setup: func(d *netDocker) { d.apiVersion = "" }, wantErr: true},
		{name: "engine version garbage", internal: true, setup: func(d *netDocker) { d.apiVersion = "podman" }, wantErr: true},
		{name: "engine 28.0 accepted", internal: true, setup: func(d *netDocker) { d.apiVersion = "1.48" }, wantCreates: 1},
		{name: "future engine accepted", internal: true, setup: func(d *netDocker) { d.apiVersion = "2.0" }, wantCreates: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newNetDocker()
			if tc.setup != nil {
				tc.setup(d)
			}
			b := newFakeDockerBackend(t, d)
			name, taskID := "artex-task-t1", "t1"
			if !tc.internal {
				name, taskID = "egress-net", ""
			}
			err := b.ensureNetwork(context.Background(), name, tc.internal, taskID)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ensureNetwork error = %v, want error %t", err, tc.wantErr)
			}
			if legacy := errors.Is(err, errTaskNetworkNotIsolated); legacy != tc.wantLegacy {
				t.Errorf("errTaskNetworkNotIsolated = %t, want %t (err %v)", legacy, tc.wantLegacy, err)
			}
			if len(d.creates) != tc.wantCreates {
				t.Errorf("network creates = %d, want %d", len(d.creates), tc.wantCreates)
			}
			if tc.name == "engine silently drops the options" && d.count("DELETE /networks/artex-task-t1") != 1 {
				t.Errorf("a task network created without isolation must be removed again; calls %v", d.calls)
			}
		})
	}
}

// Upgrade: a runner restarted onto a task whose network predates isolation replaces the network (and the
// task's containers on it) on the first exec instead of keeping a worker on it.
func TestExecReplacesALegacyTaskNetwork(t *testing.T) {
	d := newNetDocker()
	d.nets["artex-task-t1"] = legacyTaskNetwork("t1")
	d.nets["egress-net"] = map[string]any{"Driver": "bridge"}
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	if _, err := b.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(context.Background(), "t1", recoverExecReq); err != nil {
		t.Fatalf("exec on a task with a legacy network: %v", err)
	}
	for _, call := range []string{"DELETE /containers/worker-old", "DELETE /containers/proxy-old", "DELETE /networks/artex-task-t1", "POST /networks/create"} {
		if d.count(call) != 1 {
			t.Errorf("%s seen %d times, want 1; calls %v", call, d.count(call), d.calls)
		}
	}
	d.mu.Lock()
	n := d.nets["artex-task-t1"]
	d.mu.Unlock()
	if opts, _ := n["Options"].(map[string]any); opts[testGatewayModeIPv4] != "isolated" || opts[testInhibitIPv4] != "true" {
		t.Fatalf("replacement network lacks isolation: %v", n)
	}
	tc := b.tasks["t1"]
	if tc.workerID != "artex-worker-t1-new" || tc.proxyID != "artex-egress-t1-new" {
		t.Fatalf("containers not recreated on the new network: worker %q proxy %q", tc.workerID, tc.proxyID)
	}
}

// Fail closed: a legacy network that cannot be removed stops the exec; no worker is created or started on it.
func TestExecRefusesALegacyTaskNetworkThatCannotBeReplaced(t *testing.T) {
	d := newNetDocker()
	d.nets["artex-task-t1"] = legacyTaskNetwork("t1")
	d.netDelCode = http.StatusForbidden
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	if _, err := b.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err := b.Exec(context.Background(), "t1", recoverExecReq)
	if err == nil || !strings.Contains(err.Error(), "host isolation") {
		t.Fatalf("exec error = %v, want a refusal naming host isolation", err)
	}
	if d.count("POST /containers/create") != 0 || d.count("POST /containers/worker-old/exec") != 0 {
		t.Fatalf("a worker was created or used on an unisolated network; calls %v", d.calls)
	}
}

// Concurrency (-race): parallel first execs on an adopted legacy task replace the network once.
func TestConcurrentExecsReplaceALegacyTaskNetworkOnce(t *testing.T) {
	d := newNetDocker()
	d.nets["artex-task-t1"] = legacyTaskNetwork("t1")
	d.nets["egress-net"] = map[string]any{"Driver": "bridge"}
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	if _, err := b.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := b.Exec(context.Background(), "t1", recoverExecReq)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("exec: %v", err)
		}
	}
	if got := d.count("DELETE /networks/artex-task-t1"); got != 1 {
		t.Errorf("legacy network removed %d times, want 1", got)
	}
	if got := d.count("POST /networks/create"); got != 1 {
		t.Errorf("task network created %d times, want 1", got)
	}
}

// Live Docker (B19, ARTEX_SANDBOX_DOCKER_TEST=1, run on the Docker host): a task network the runner creates
// leaves the host without an IPv4 address on its bridge, so a worker has no host address to connect to; a
// network made the old way (internal only) is reported as not isolated and is not reused.
func TestDockerTaskNetworkHasNoHostAddress(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker tests")
	}
	b := NewDockerBackend(DockerConfig{TaskNetPrefix: "artex-test-isol-"})
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	task := fmt.Sprintf("isol-%d", time.Now().UnixNano()%1e9)
	name := b.cfg.TaskNetPrefix + task
	t.Cleanup(func() { _ = b.removeNetwork(context.Background(), name) })
	if err := b.ensureNetwork(ctx, name, true, task); err != nil {
		t.Fatalf("ensure task network: %v", err)
	}
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+name, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n struct {
		ID      string            `json:"Id"`
		Options map[string]string `json:"Options"`
	}
	err = json.NewDecoder(resp.Body).Decode(&n)
	resp.Body.Close()
	if err != nil || len(n.ID) < 12 {
		t.Fatalf("inspect %s: %v %+v", name, err, n)
	}
	ifc, err := net.InterfaceByName("br-" + n.ID[:12])
	if err != nil {
		t.Fatalf("bridge of %s not found on this host (run the test on the Docker host): %v", name, err)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			t.Errorf("the host holds %s on the task bridge %s: a worker could reach host services through it", ipn, ifc.Name)
		}
	}

	// The pre-fix shape: same labels, internal, no isolation options.
	legacy := b.cfg.TaskNetPrefix + task + "-legacy"
	t.Cleanup(func() { _ = b.removeNetwork(context.Background(), legacy) })
	cresp, err := b.dockerDo(ctx, http.MethodPost, "/networks/create", map[string]any{
		"Name": legacy, "Driver": "bridge", "Internal": true,
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: task + "-legacy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cresp.Body.Close()
	if err := b.ensureNetwork(ctx, legacy, true, task+"-legacy"); !errors.Is(err, errTaskNetworkNotIsolated) {
		t.Fatalf("a network without isolation was accepted: %v", err)
	}
}
