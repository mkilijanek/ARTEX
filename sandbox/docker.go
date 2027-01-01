package sandbox

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DockerConfig configures the DockerBackend for artex-runner.
type DockerConfig struct {
	SocketPath        string // default /var/run/docker.sock
	WorkerImage       string // default artex-worker:local
	ProxyImage        string // default artex-egress-proxy:local
	WorkspaceRoot     string // panel/runner path, default /app/data/tasks
	HostWorkspaceRoot string // host path used in Docker bind mounts (defaults to WorkspaceRoot)
	AuditRoot         string // proxy-only egress audit log dir (never mounted into worker)
	HostAuditRoot     string // host path used in Docker bind mounts for AuditRoot
	TaskNetPrefix     string // default artex-task-
	EgressNet         string // default egress-net
}

type taskContainers struct {
	taskID    string
	workerID  string
	proxyID   string
	netName   string
	scopeHash string
	// cleanupMu serializes creation, recovery on exec, and cleanup for this task.
	// Commands may execute concurrently, but lifecycle changes share this lock.
	cleanupMu sync.Mutex
	// stops counts the Kill and Delete requests for this task (guarded by DockerBackend.mu).
	// An exec admitted before one must not start or create anything after it.
	stops int
	// starting holds the execs of this worker that passed their last check, until Docker proves their end or
	// the worker is removed (guarded by DockerBackend.mu). Their process may not exist yet, so the process
	// scan cannot prove them stopped: Kill removes the worker while there is one (#780).
	starting map[*execFlight]struct{}
}

// execFlight is one exec between its last check and its return.
type execFlight struct{ execID, workerID string }

// errWorkerRemoved: the worker an exec was about to use is gone, and its command was never started.
var errWorkerRemoved = fmt.Errorf("%w: the worker was removed before the command started", ErrNotFound)

// cleanupTimeout bounds Docker calls that must still complete after the
// caller's request context is gone (a paused or deleted task). Cleanup never
// inherits cancellation: a cancelled request must not turn into a silent no-op
// while a worker or proxy keeps running.
const cleanupTimeout = 30 * time.Second

// cleanupContext detaches from ctx cancellation and applies a fresh bound.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// DockerBackend implements Backend using Docker Engine's Unix socket REST API.
type DockerBackend struct {
	cfg   DockerConfig
	http  *http.Client
	mu    sync.Mutex
	tasks map[string]*taskContainers
	// recoveryIncomplete is set while the last Recover failed (guarded by mu): a task the runner does not know may
	// still have containers from before a restart, so Kill and Delete cannot confirm it has none.
	recoveryIncomplete bool
}

// errRecoveryIncomplete answers Kill and Delete for an unknown task while Recover has not succeeded. It is an
// unconfirmed stop, never "not found": the runner maps it to 409 and the panel logs it as a failed stop.
var errRecoveryIncomplete = fmt.Errorf("%w: container recovery is incomplete, so the runner cannot confirm that the task has no running container", ErrDockerUnavailable)

// NewDockerBackend creates a DockerBackend talking to cfg.SocketPath.
func NewDockerBackend(cfg DockerConfig) *DockerBackend {
	if cfg.SocketPath == "" {
		cfg.SocketPath = "/var/run/docker.sock"
	}
	if cfg.WorkerImage == "" {
		cfg.WorkerImage = DefaultWorkerImage
	}
	if cfg.ProxyImage == "" {
		cfg.ProxyImage = DefaultProxyImage
	}
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = DefaultWorkspaceRoot
	}
	if cfg.HostWorkspaceRoot == "" {
		cfg.HostWorkspaceRoot = cfg.WorkspaceRoot
	}
	if cfg.AuditRoot == "" {
		cfg.AuditRoot = DefaultAuditRoot
	}
	if cfg.HostAuditRoot == "" {
		cfg.HostAuditRoot = cfg.AuditRoot
	}
	if cfg.TaskNetPrefix == "" {
		cfg.TaskNetPrefix = DefaultTaskNetPrefix
	}
	if cfg.EgressNet == "" {
		cfg.EgressNet = DefaultEgressNet
	}
	sock := cfg.SocketPath
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &DockerBackend{
		cfg:   cfg,
		http:  &http.Client{Transport: tr},
		tasks: map[string]*taskContainers{},
	}
}

func (b *DockerBackend) dockerDo(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	return resp, nil
}

// Ping verifies the Docker daemon is reachable.
func (b *DockerBackend) Ping(ctx context.Context) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/_ping", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%w: ping HTTP %d", ErrDockerUnavailable, resp.StatusCode)
	}
	return nil
}

// WorkerCount returns the number of tracked task workers.
func (b *DockerBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// Recover discovers existing runner-created containers by label on startup.
// It strictly filters by artex.managed_by=artex-runner so it never adopts foreign containers.
// A failure marks recovery incomplete until a later Recover succeeds (see RetryRecover); a task the runner already
// knows keeps its own state, so a retry adopts only the tasks it does not know.
func (b *DockerBackend) Recover(ctx context.Context) (_ int, err error) {
	defer func() {
		if err != nil {
			b.mu.Lock()
			b.recoveryIncomplete = true
			b.mu.Unlock()
		}
	}()
	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner},
	})
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("%w: list containers HTTP %d: %s", ErrDockerUnavailable, resp.StatusCode, string(raw))
	}
	var list []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
		State  string            `json:"State"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	adopted := map[string]bool{}
	for _, c := range list {
		if c.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := c.Labels[LabelTask]
		if ValidateTaskID(tid) != nil {
			continue
		}
		tc := b.tasks[tid]
		if tc == nil {
			tc = &taskContainers{taskID: tid, netName: b.cfg.TaskNetPrefix + tid}
			b.tasks[tid], adopted[tid] = tc, true
		} else if !adopted[tid] {
			continue // served since the restart: its IDs are newer than this list
		}
		switch c.Labels[LabelComponent] {
		case ComponentWorker:
			tc.workerID = c.ID
		case ComponentProxy:
			tc.proxyID = c.ID
		}
	}
	b.recoveryIncomplete = false // under mu with the adoption: an unknown task is now really unknown
	return len(b.tasks), nil
}

// RecoveryIncomplete reports whether the last Recover failed.
func (b *DockerBackend) RecoveryIncomplete() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.recoveryIncomplete
}

// RetryRecover repeats Recover while the last one failed, waiting first, then twice as long each time up to maxWait,
// until one succeeds or ctx ends.
func (b *DockerBackend) RetryRecover(ctx context.Context, first, maxWait time.Duration) {
	for wait := first; b.RecoveryIncomplete(); wait = min(2*wait, maxWait) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if n, err := b.Recover(ctx); err != nil {
			log.Printf("[runner] container recovery retry failed (next in at most %v): %v", maxWait, err)
		} else {
			log.Printf("[runner] container recovery complete after a retry: %d task(s)", n)
		}
	}
}

// Host isolation of task networks (GHSA-885h-fmj2-4vq5). An internal bridge still gives the host an
// address on it, the gateway, and a worker could reach every host service bound to 0.0.0.0 there without
// passing its egress proxy. A task network is therefore created with isolated gateways and no host IPv4
// address, which Docker Engine 28.0 (API 1.48) introduced; an older engine stops setup instead of
// creating a bridge that only looks isolated.
const (
	bridgeGatewayModeIPv4 = "com.docker.network.bridge.gateway_mode_ipv4"
	bridgeGatewayModeIPv6 = "com.docker.network.bridge.gateway_mode_ipv6"
	bridgeInhibitIPv4     = "com.docker.network.bridge.inhibit_ipv4"
	minIsolatedAPIMajor   = 1
	minIsolatedAPIMinor   = 48
)

// errTaskNetworkNotIsolated: a runner-owned task network exists without host isolation (created before
// this check). It must not get a worker; ensureTask replaces it.
var errTaskNetworkNotIsolated = errors.New("task network lacks host isolation")

func taskBridgeOptions() map[string]string {
	return map[string]string{bridgeGatewayModeIPv4: "isolated", bridgeGatewayModeIPv6: "isolated", bridgeInhibitIPv4: "true"}
}

// requireIsolatedGateways fails unless the engine's API version is at least 1.48 (Docker Engine 28.0). An
// engine without the isolated gateway mode may store the option and ignore it, so the stored option alone
// proves nothing.
func (b *DockerBackend) requireIsolatedGateways(ctx context.Context) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("read Docker engine version: HTTP %d (task networks need Docker Engine 28.0 or later)", resp.StatusCode)
	}
	var v struct{ Version, ApiVersion string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&v); err != nil {
		return fmt.Errorf("read Docker engine version: %w", err)
	}
	major, minor, ok := strings.Cut(v.ApiVersion, ".")
	maj, err1 := strconv.Atoi(major)
	minr, err2 := strconv.Atoi(minor)
	if !ok || err1 != nil || err2 != nil || maj < minIsolatedAPIMajor || maj == minIsolatedAPIMajor && minr < minIsolatedAPIMinor {
		return fmt.Errorf("docker engine %q (API %q) cannot isolate task networks from the host: Docker Engine 28.0 (API %d.%d) or later is required", v.Version, v.ApiVersion, minIsolatedAPIMajor, minIsolatedAPIMinor)
	}
	return nil
}

// checkNetwork inspects an existing network. It returns an error wrapping ErrNotFound when the network does
// not exist, errTaskNetworkNotIsolated for a runner-owned task network without host isolation, and any other
// error when the network must not be used or its state is unknown.
func (b *DockerBackend) checkNetwork(ctx context.Context, name string, internal bool, taskID string) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("network %s: %w", name, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("inspect network %s: HTTP %d", name, resp.StatusCode)
	}
	var existing struct {
		Driver     string            `json:"Driver"`
		Internal   bool              `json:"Internal"`
		EnableIPv6 bool              `json:"EnableIPv6"`
		Labels     map[string]string `json:"Labels"`
		Options    map[string]string `json:"Options"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&existing); err != nil {
		return fmt.Errorf("inspect existing network %s: %w", name, err)
	}
	if internal && !existing.Internal {
		return fmt.Errorf("existing network %s is not internal=true (refusing to attach worker)", name)
	}
	if taskID != "" {
		if existing.Labels[LabelManagedBy] != ManagedByRunner || existing.Labels[LabelTask] != taskID {
			return fmt.Errorf("existing task network %s has untrusted labels %v (refusing to attach worker)", name, existing.Labels)
		}
		if internal && (existing.Driver != "bridge" ||
			existing.Options[bridgeGatewayModeIPv4] != "isolated" ||
			existing.Options[bridgeInhibitIPv4] != "true" ||
			existing.EnableIPv6 && existing.Options[bridgeGatewayModeIPv6] != "isolated") {
			return fmt.Errorf("existing task network %s (driver %q, options %v): %w", name, existing.Driver, existing.Options, errTaskNetworkNotIsolated)
		}
	}
	return nil
}

func (b *DockerBackend) ensureNetwork(ctx context.Context, name string, internal bool, taskID string) error {
	isolate := internal && taskID != ""
	if isolate {
		if err := b.requireIsolatedGateways(ctx); err != nil {
			return err
		}
	}
	if err := b.checkNetwork(ctx, name, internal, taskID); !errors.Is(err, ErrNotFound) {
		return err
	}
	labels := map[string]string{LabelManagedBy: ManagedByRunner}
	if taskID != "" {
		labels[LabelTask] = taskID
	}
	payload := map[string]any{
		"Name":           name,
		"CheckDuplicate": true,
		"Driver":         "bridge",
		"Internal":       internal,
		"Labels":         labels,
	}
	if isolate {
		payload["Options"] = taskBridgeOptions()
	}
	cresp, err := b.dockerDo(ctx, http.MethodPost, "/networks/create", payload)
	if err != nil {
		return err
	}
	defer cresp.Body.Close()
	if cresp.StatusCode == http.StatusConflict {
		// Created concurrently by someone else: it gets the same checks as any existing network.
		return b.checkNetwork(ctx, name, internal, taskID)
	}
	if cresp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(cresp.Body, 4096))
		return fmt.Errorf("create network %s: HTTP %d: %s", name, cresp.StatusCode, string(raw))
	}
	if !isolate {
		return nil
	}
	// An engine may accept options it does not apply and leave them out of the network (Podman does).
	if err := b.checkNetwork(ctx, name, internal, taskID); err != nil {
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		if rerr := b.removeNetwork(cctx, name); rerr != nil {
			return fmt.Errorf("created task network %s failed its check (%v) and could not be removed: %w", name, err, rerr)
		}
		return fmt.Errorf("created task network %s failed its check (the engine did not apply the isolation options): %v", name, err)
	}
	return nil
}

// replaceUnisolatedTaskNetwork removes a task network without host isolation together with the task's
// worker and egress proxy (the only containers the runner attaches to it), so ensureTask can create all
// three again. The workspace is on the host and survives. Any failure leaves the task unusable rather
// than running a worker on the old network. Called with tc.cleanupMu held.
func (b *DockerBackend) replaceUnisolatedTaskNetwork(ctx context.Context, tc *taskContainers, netName string) error {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	workerID := tc.workerID
	if err := b.removeContainer(cctx, cmp.Or(workerID, "artex-worker-"+tc.taskID)); err != nil {
		return err
	}
	b.clearWorkerID(tc, workerID)
	if err := b.removeContainer(cctx, cmp.Or(tc.proxyID, "artex-egress-"+tc.taskID)); err != nil {
		return err
	}
	tc.proxyID, tc.scopeHash = "", ""
	return b.removeNetwork(cctx, netName)
}

func (b *DockerBackend) connectNetwork(ctx context.Context, netName, containerID string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/networks/"+url.PathEscape(netName)+"/connect", map[string]any{
		"Container": containerID,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if strings.Contains(string(raw), "already exists") {
			return nil
		}
		return fmt.Errorf("connect %s to %s: HTTP %d: %s", containerID, netName, resp.StatusCode, string(raw))
	}
	return nil
}

// removeNetwork deletes one task network. A 404 proves the network is already
// absent and therefore counts as success; every transport or non-2xx failure is
// returned so cleanup cannot report success while the network survives.
func (b *DockerBackend) removeNetwork(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	resp, err := b.dockerDo(ctx, http.MethodDelete, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return fmt.Errorf("remove network %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("remove network %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// removeContainer force-deletes one container. As with removeNetwork, 404 means
// the container is proven absent, and every other failure is reported.
func (b *DockerBackend) removeContainer(ctx context.Context, idOrName string) error {
	_, err := b.removeContainerFound(ctx, idOrName)
	return err
}

// removeContainerFound is removeContainer that also reports whether the container existed (false on 404).
func (b *DockerBackend) removeContainerFound(ctx context.Context, idOrName string) (bool, error) {
	if idOrName == "" {
		return false, nil
	}
	resp, err := b.dockerDo(ctx, http.MethodDelete, "/containers/"+url.PathEscape(idOrName)+"?force=true&v=true", nil)
	if err != nil {
		return false, fmt.Errorf("remove container %s: %w", idOrName, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("remove container %s: HTTP %d: %s", idOrName, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return true, nil
}

func (b *DockerBackend) startContainer(ctx context.Context, id string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("start container %s: HTTP %d: %s", id, resp.StatusCode, string(raw))
	}
	return nil
}

func (b *DockerBackend) createContainer(ctx context.Context, name string, spec map[string]any) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), spec)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("create container %s: HTTP %d: %s", name, resp.StatusCode, string(raw))
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.ID, nil
}

func (b *DockerBackend) resolveHostWorkspaceRoot(ctx context.Context) string {
	if filepath.IsAbs(b.cfg.HostWorkspaceRoot) && b.cfg.HostWorkspaceRoot != b.cfg.WorkspaceRoot {
		return b.cfg.HostWorkspaceRoot
	}
	// When running inside Docker (artex-runner container), inspect our own container
	// mounts via the Docker API to discover the exact host path backing WorkspaceRoot.
	hostname, err := os.Hostname()
	if err == nil && hostname != "" {
		resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(hostname)+"/json", nil)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var info struct {
					Mounts []struct {
						Source      string `json:"Source"`
						Destination string `json:"Destination"`
					} `json:"Mounts"`
				}
				if json.NewDecoder(resp.Body).Decode(&info) == nil {
					cleanWS := filepath.Clean(b.cfg.WorkspaceRoot)
					for _, m := range info.Mounts {
						if filepath.Clean(m.Destination) == cleanWS && m.Source != "" {
							b.cfg.HostWorkspaceRoot = m.Source
							return m.Source
						}
					}
				}
			}
		}
	}
	if abs, err := filepath.Abs(b.cfg.HostWorkspaceRoot); err == nil {
		return abs
	}
	return b.cfg.HostWorkspaceRoot
}

func (b *DockerBackend) resolveHostAuditRoot(ctx context.Context) string {
	if filepath.IsAbs(b.cfg.HostAuditRoot) && b.cfg.HostAuditRoot != b.cfg.AuditRoot {
		return b.cfg.HostAuditRoot
	}
	hostname, err := os.Hostname()
	if err == nil && hostname != "" {
		resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(hostname)+"/json", nil)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var info struct {
					Mounts []struct {
						Source      string `json:"Source"`
						Destination string `json:"Destination"`
					} `json:"Mounts"`
				}
				if json.NewDecoder(resp.Body).Decode(&info) == nil {
					cleanAudit := filepath.Clean(b.cfg.AuditRoot)
					for _, m := range info.Mounts {
						if filepath.Clean(m.Destination) == cleanAudit && m.Source != "" {
							b.cfg.HostAuditRoot = m.Source
							return m.Source
						}
					}
				}
			}
		}
	}
	if abs, err := filepath.Abs(b.cfg.HostAuditRoot); err == nil {
		return abs
	}
	return b.cfg.HostAuditRoot
}

func (b *DockerBackend) hostTaskDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostWorkspaceRoot(ctx), taskID)
}

func (b *DockerBackend) localTaskDir(taskID string) string {
	return filepath.Join(b.cfg.WorkspaceRoot, taskID)
}

// workerBinds is the worker's only bind mount: the task's own directory, at /workspace and,
// when it is a safe container path, a second time at the panel's path (WorkspaceRoot/<id>).
// Agents are told the panel's path (/app/data/tasks/<id>/...), so a Bash command that uses it
// must work in the worker too (#777). The source is the same task directory in both entries, so
// the worker sees nothing new; exec working directories stay confined to /workspace (validate.go).
// Only workers created from now on get the second path: a worker that already exists (running,
// or adopted by Recover) keeps its mounts until it is removed, and nothing forces that.
func (b *DockerBackend) workerBinds(ctx context.Context, taskID string) []string {
	src := b.hostTaskDir(ctx, taskID)
	binds := []string{src + ":/workspace:rw"}
	dir := b.localTaskDir(taskID)
	if why := panelPathProblem(dir); why == "" {
		binds = append(binds, src+":"+dir+":rw")
	} else {
		log.Printf("[runner] task %s: worker gets /workspace only; the panel's task directory %q is not mounted a second time: %s", taskID, dir, why)
	}
	return binds
}

// workerTmpfsPaths are the worker's scratch tmpfs mounts. The second worker bind must not be one of
// them, cover one or lie inside one: inside a tmpfs it exposes the task directory to anything that
// cleans scratch space, and a worker's `rm -rf /tmp/*` deleted the task's files on the host through
// such a bind (B19 run 52437012455, TestDockerSandboxE2EContainment with the root under /tmp).
var workerTmpfsPaths = []string{"/tmp", "/home/exec"}

// workerClosedPaths are the workspace and the image's system directories. The second bind must not
// be one of them, cover one (it would hide it) or lie inside one (it could shadow a file of the image).
var workerClosedPaths = []string{"/workspace", "/proc", "/sys", "/dev", "/etc", "/usr",
	"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/var", "/run", "/root", "/boot"}

// panelPathInWorker reports whether dir can be the worker's second mount point of the task
// directory: absolute, already clean, not "/", free of Docker's bind separator, and clear of the
// paths above. Anything else fails closed: the worker keeps /workspace only, as before #777,
// instead of a mount Docker refuses or one that collides with the worker's own mounts.
//
// dir is compared as a string after it is required to be path.Clean (workerBinds passes
// filepath.Join(WorkspaceRoot, id), which already resolves "..", "." and repeated or trailing
// slashes; an unclean dir is refused, never cleaned here). Symlinks are not resolved, and need not
// be: the bind target is resolved by Docker inside the worker's read-only image rootfs, not on the
// host, and the worker image has no symlink outside the closed paths (/bin, /sbin and /lib* are
// symlinks into /usr there, and all of them are closed).
func panelPathInWorker(dir string) (string, bool) {
	if panelPathProblem(dir) != "" {
		return "", false
	}
	return dir, true
}

// panelPathProblem says why dir cannot be the worker's second mount point, or "" when it can.
func panelPathProblem(dir string) string {
	switch {
	case !path.IsAbs(dir):
		return "not an absolute path"
	case path.Clean(dir) != dir:
		return "not a clean path"
	case dir == "/":
		return "the root directory"
	case strings.Contains(dir, ":"):
		return "contains ':', Docker's bind separator"
	}
	collides := func(r string) bool {
		return dir == r || strings.HasPrefix(r, dir+"/") || strings.HasPrefix(dir, r+"/")
	}
	for _, r := range workerTmpfsPaths {
		if collides(r) {
			return "collides with the worker's tmpfs " + r + ", whose cleanup would reach the task's files"
		}
	}
	for _, r := range workerClosedPaths {
		if collides(r) {
			return "collides with the worker's " + r
		}
	}
	return ""
}

func (b *DockerBackend) hostAuditDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostAuditRoot(ctx), taskID)
}

func (b *DockerBackend) localAuditDir(taskID string) string {
	return filepath.Join(b.cfg.AuditRoot, taskID)
}

func scopeFingerprint(domains, cidrs []string) string {
	d := append([]string(nil), domains...)
	c := append([]string(nil), cidrs...)
	sort.Strings(d)
	sort.Strings(c)
	return strings.Join(d, ",") + "|" + strings.Join(c, ",")
}

// mayStart reports why an exec admitted at the given stop count must not start or create anything
// any more. Called with tc.cleanupMu held: a Kill, a Delete or the caller's cancellation may have
// come while the exec waited for it.
func (b *DockerBackend) mayStart(ctx context.Context, tc *taskContainers, stops int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tasks[tc.taskID] != tc {
		return fmt.Errorf("%w: task %s was deleted", ErrNotFound, tc.taskID)
	}
	if tc.stops != stops {
		return fmt.Errorf("%w: task %s was stopped before the command started", ErrNotFound, tc.taskID)
	}
	return ctx.Err()
}

func (b *DockerBackend) ensureTask(ctx context.Context, tc *taskContainers, stops int, scopeDomains, scopeCIDRs []string) (*taskContainers, error) {
	taskID := tc.taskID
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	if err := b.mayStart(ctx, tc, stops); err != nil {
		return nil, err
	}

	netName := b.cfg.TaskNetPrefix + taskID
	tc.netName = netName
	proxyName := "artex-egress-" + taskID
	workerName := "artex-worker-" + taskID
	sh := scopeFingerprint(scopeDomains, scopeCIDRs)

	if tc.scopeHash == sh {
		proxyOK := tc.proxyID != "" && b.startContainer(ctx, tc.proxyID) == nil
		workerOK := tc.workerID != "" && b.startContainer(ctx, tc.workerID) == nil
		if err := ctx.Err(); err != nil {
			return nil, err // a cancelled start proves nothing: keep the IDs of the running containers
		}
		if !proxyOK && tc.proxyID != "" {
			b.removeContainer(ctx, tc.proxyID)
			tc.proxyID = ""
		}
		if proxyOK && workerOK {
			return tc, nil
		}
	}

	// Prepare per-task workspace directory (owned by the tool user, as the panel keeps it)
	// and separate proxy-only audit directory (NEVER mounted into the worker).
	localDir := b.localTaskDir(taskID)
	if err := os.MkdirAll(localDir, 0o775); err != nil {
		log.Printf("[runner] mkdir %s: %v", localDir, err)
	} else {
		_ = os.Chown(localDir, WorkerUID, WorkerGID)
	}
	localAudit := b.localAuditDir(taskID)
	if err := os.MkdirAll(localAudit, 0o775); err != nil {
		log.Printf("[runner] mkdir audit %s: %v", localAudit, err)
	} else {
		_ = os.Chown(localAudit, ProxyUID, ProxyGID)
	}

	// Ensure per-task internal network (no direct egress) and shared egress-net for the proxy.
	err := b.ensureNetwork(ctx, netName, true, taskID)
	if errors.Is(err, errTaskNetworkNotIsolated) {
		// A network from before host isolation (GHSA-885h-fmj2-4vq5): replace it, never reuse it.
		log.Printf("[runner] task %s: %v; replacing the network, its worker and its egress proxy", taskID, err)
		if rerr := b.replaceUnisolatedTaskNetwork(ctx, tc, netName); rerr != nil {
			return nil, fmt.Errorf("task %s: network %s lacks host isolation and cannot be replaced (remove the containers artex-worker-%s and artex-egress-%s, anything else attached to it, and the network %s, then retry): %w", taskID, netName, taskID, taskID, netName, rerr)
		}
		err = b.ensureNetwork(ctx, netName, true, taskID)
	}
	if err != nil {
		return nil, err
	}
	if err := b.ensureNetwork(ctx, b.cfg.EgressNet, false, ""); err != nil {
		return nil, err
	}

	// Recreate proxy if missing or scope changed.
	if tc.proxyID == "" || tc.scopeHash != sh {
		b.removeContainer(ctx, proxyName)
		proxySpec := map[string]any{
			"Image": b.cfg.ProxyImage,
			"User":  fmt.Sprintf("%d:%d", ProxyUID, ProxyGID),
			"Env": []string{
				"ARTEX_TASK_ID=" + taskID,
				"ARTEX_SCOPE_DOMAINS=" + strings.Join(scopeDomains, ","),
				"ARTEX_SCOPE_CIDRS=" + strings.Join(scopeCIDRs, ","),
				fmt.Sprintf("ARTEX_PROXY_PORT=%d", DefaultProxyPort),
				fmt.Sprintf("ARTEX_SOCKS_PORT=%d", DefaultSocksPort),
				"ARTEX_EGRESS_LOG_PATH=/audit/egress.jsonl",
			},
			"Labels": map[string]string{
				LabelTask:      taskID,
				LabelComponent: ComponentProxy,
				LabelManagedBy: ManagedByRunner,
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges:true"},
				"PidsLimit":      int64(128),
				"Memory":         int64(256 << 20),
				"NanoCpus":       int64(500_000_000),
				"NetworkMode":    netName,
				"Binds":          []string{b.hostAuditDir(ctx, taskID) + ":/audit:rw"},
			},
		}
		pid, err := b.createContainer(ctx, proxyName, proxySpec)
		if err != nil {
			return nil, err
		}
		if err := b.connectNetwork(ctx, b.cfg.EgressNet, pid); err != nil {
			b.removeContainer(ctx, pid)
			return nil, err
		}
		if err := b.startContainer(ctx, pid); err != nil {
			b.removeContainer(ctx, pid)
			return nil, err
		}
		tc.proxyID = pid
		tc.scopeHash = sh
	}

	// A worker adopted by Recover may be stopped (runner or host restart): start it, and
	// recreate it in this call if it cannot be started (issue 621). A running one answers 304.
	if tc.workerID != "" {
		if err := b.startContainer(ctx, tc.workerID); err != nil {
			log.Printf("[runner] start worker %s of task %s: %v; recreating it", tc.workerID, taskID, err)
			cctx, cancel := cleanupContext(ctx)
			rerr := b.removeContainer(cctx, tc.workerID)
			cancel()
			if rerr != nil {
				return nil, fmt.Errorf("worker of task %s cannot be started (%v) or removed: %w", taskID, err, rerr)
			}
			b.clearWorkerID(tc, tc.workerID)
		}
	}

	// Create worker container strictly matching CONTRACT.md §4.
	if tc.workerID == "" {
		b.removeContainer(ctx, workerName)
		proxyURL := fmt.Sprintf("http://%s:%d", proxyName, DefaultProxyPort)
		socksURL := fmt.Sprintf("socks5h://%s:%d", proxyName, DefaultSocksPort)
		workerSpec := map[string]any{
			"Image":      b.cfg.WorkerImage,
			"Cmd":        []string{"/usr/local/bin/artex-exec-wrap", "--init"},
			"User":       fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
			"WorkingDir": "/workspace",
			"Env": []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME=/home/exec",
				"LANG=C.UTF-8",
				"TERM=xterm",
				"HTTP_PROXY=" + proxyURL,
				"HTTPS_PROXY=" + proxyURL,
				"ALL_PROXY=" + socksURL,
				"NO_PROXY=localhost,127.0.0.1",
				"http_proxy=" + proxyURL,
				"https_proxy=" + proxyURL,
				"all_proxy=" + socksURL,
				"no_proxy=localhost,127.0.0.1",
			},
			"Labels": map[string]string{
				LabelTask:      taskID,
				LabelComponent: ComponentWorker,
				LabelManagedBy: ManagedByRunner,
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges:true"},
				"PidsLimit":      int64(512),
				"Memory":         int64(2 << 30),
				"NanoCpus":       int64(2_000_000_000),
				"Tmpfs": map[string]string{
					"/tmp":       "rw,noexec,nosuid,size=512m",
					"/home/exec": fmt.Sprintf("rw,nosuid,size=128m,uid=%d,gid=%d,mode=0700", WorkerUID, WorkerGID),
				},
				"Binds":       b.workerBinds(ctx, taskID),
				"NetworkMode": netName,
			},
		}
		wid, err := b.createContainer(ctx, workerName, workerSpec)
		if err != nil {
			return nil, err
		}
		if err := b.startContainer(ctx, wid); err != nil {
			// A failed or cancelled start may still have started the worker. Remove it past a cancelled
			// ctx; if that fails, keep its ID so Kill and Delete still find it instead of answering
			// "not found" while it runs.
			cctx, cancel := cleanupContext(ctx)
			rerr := b.removeContainer(cctx, wid)
			cancel()
			if rerr != nil {
				tc.workerID = wid
				return nil, fmt.Errorf("worker of task %s cannot be started (%w) or removed: %w", taskID, err, rerr)
			}
			return nil, err
		}
		tc.workerID = wid
	}

	return tc, nil
}

// Exec runs req.Argv directly inside the task's worker container via /usr/local/bin/artex-exec-wrap
// (zero shell interpolation, isolated process group, SIGTERM -> 5s -> SIGKILL on timeout).
//
// The worker is shared by all intents of a task, and a cancelled exec removes it. An exec that finds its worker
// removed before it sent the start request is tried once more on a new one; after that request nothing is retried.
func (b *DockerBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	b.mu.Lock()
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID, netName: b.cfg.TaskNetPrefix + taskID}
		b.tasks[taskID] = tc
	}
	stops := tc.stops
	b.mu.Unlock()
	// Both attempts use this admission, so the second one cannot bring back a deleted or stopped task.
	resp, err := b.execOnce(ctx, tc, stops, req)
	if errors.Is(err, errWorkerRemoved) {
		return b.execOnce(ctx, tc, stops, req)
	}
	return resp, err
}

func (b *DockerBackend) execOnce(ctx context.Context, tc *taskContainers, stops int, req ExecRequest) (ExecResponse, error) {
	start := time.Now()
	tc, err := b.ensureTask(ctx, tc, stops, req.ScopeDomains, req.ScopeCIDRs)
	if err != nil {
		return ExecResponse{}, err
	}
	tc.cleanupMu.Lock()
	workerID := tc.workerID
	tc.cleanupMu.Unlock()
	if workerID == "" {
		return ExecResponse{}, errWorkerRemoved
	}

	// Wrap argv with artex-exec-wrap so every exec gets its own process group,
	// enforces timeout_ms (SIGTERM group -> 5s -> SIGKILL -> exit 124) without
	// relying on any agent-writable state.
	wrappedArgv := append([]string{
		"/usr/local/bin/artex-exec-wrap",
		strconv.Itoa(req.TimeoutMS),
		"--",
	}, req.Argv...)

	envList := make([]string, 0, len(req.Env))
	for k, v := range req.Env {
		envList = append(envList, k+"="+v)
	}
	sort.Strings(envList)

	execID, err := b.createExec(ctx, workerID, map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"WorkingDir":   req.Workdir,
		"Env":          envList,
		"Cmd":          wrappedArgv,
	})
	flight, err := b.lastCheck(ctx, tc, stops, workerID, execID, err)
	if err != nil {
		return ExecResponse{}, err
	}
	// Give the HTTP start stream a small buffer over timeout_ms (5s SIGKILL grace + 5s slack).
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond+12*time.Second)
	defer cancel()

	// The wrapper's timer starts after this request reaches it, so a wrapper timeout is never
	// observed here as less than timeout_ms after this point.
	execStarted := time.Now()
	startResp, err := b.dockerDo(execCtx, http.MethodPost, "/exec/"+url.PathEscape(execID)+"/start", map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	if err != nil {
		return ExecResponse{}, errors.Join(err, b.removeExecWorker(ctx, tc, workerID))
	}
	defer startResp.Body.Close()
	if startResp.StatusCode >= 300 {
		return ExecResponse{}, errors.Join(fmt.Errorf("start exec: HTTP %d", startResp.StatusCode), b.removeExecWorker(ctx, tc, workerID))
	}

	stdout, stderr, truncated, streamErr := demuxDockerStream(startResp.Body, MaxOutputBytes)
	if err := errors.Join(streamErr, execCtx.Err()); err != nil {
		return ExecResponse{}, errors.Join(err, b.removeExecWorker(ctx, tc, workerID))
	}

	ic, cancelInspect := cleanupContext(ctx)
	defer cancelInspect()
	inspectResp, err := b.dockerDo(ic, http.MethodGet, "/exec/"+url.PathEscape(execID)+"/json", nil)
	if err != nil {
		return ExecResponse{}, errors.Join(err, b.removeExecWorker(ctx, tc, workerID))
	}
	defer inspectResp.Body.Close()
	var ins struct {
		ExitCode *int  `json:"ExitCode"`
		Running  *bool `json:"Running"`
	}
	decodeErr := json.NewDecoder(inspectResp.Body).Decode(&ins)
	completed := ins.ExitCode != nil && ins.Running != nil && !*ins.Running
	if decodeErr != nil || inspectResp.StatusCode != http.StatusOK || !completed {
		return ExecResponse{}, errors.Join(fmt.Errorf("cannot prove exec completed (HTTP %d): %v", inspectResp.StatusCode, decodeErr), b.removeExecWorker(ctx, tc, workerID))
	}

	b.mu.Lock()
	delete(tc.starting, flight)
	b.mu.Unlock()
	exitCode := *ins.ExitCode
	// 124 is also what the command itself may return (GNU timeout, or "exit 124"). It is the
	// wrapper's timeout only once timeout_ms has passed: before that the wrapper had not killed
	// anything, and the code is the command's own, which must not destroy the task's container.
	timedOut := exitCode == 124 && time.Since(execStarted) >= time.Duration(req.TimeoutMS)*time.Millisecond
	if timedOut || ctx.Err() != nil {
		// Process-group timeout cannot kill setsid/double-fork descendants.
		// Destroy the captured container, including its PID namespace and cgroup.
		if err := b.removeExecWorker(ctx, tc, workerID); err != nil {
			return ExecResponse{}, err
		}
	}
	return ExecResponse{
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   timedOut,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// lastCheck is an exec's last look before its start request, and its registration in tc.starting, both under
// tc.cleanupMu: a Kill that takes the lock after it finds the exec and removes the worker, so the command cannot
// run after Kill returned (#780). The lock waits for a removal in progress: Docker still accepts an exec in a dying
// worker and reports the failure only in the output stream, which proves nothing. createErr is the exec create's
// error; the record is checked in any case, so a create refused because a sibling removed the worker is renewed.
func (b *DockerBackend) lastCheck(ctx context.Context, tc *taskContainers, stops int, workerID, execID string, createErr error) (*execFlight, error) {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	gate := b.mayStart(ctx, tc, stops)
	if gate == nil && tc.workerID != workerID {
		gate = errWorkerRemoved
	}
	if err := errors.Join(gate, createErr); err != nil {
		return nil, err
	}
	flight := &execFlight{execID: execID, workerID: workerID}
	b.mu.Lock()
	if tc.starting == nil {
		tc.starting = map[*execFlight]struct{}{}
	}
	tc.starting[flight] = struct{}{}
	b.mu.Unlock()
	return flight, nil
}

func (b *DockerBackend) createExec(ctx context.Context, workerID string, spec map[string]any) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", spec)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("create exec: HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", err
	}
	return created.ID, nil
}

// removeExecWorker removes the exact container that ran this exec. A timeout
// also terminates sibling execs in that task, while preserving /workspace.
// Never remove a replacement worker, or forget a failed cleanup.
func (b *DockerBackend) removeExecWorker(ctx context.Context, tc *taskContainers, workerID string) error {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if err := b.removeContainer(cctx, workerID); err != nil {
		return fmt.Errorf("exec cleanup for task %s: %w", tc.taskID, err)
	}
	b.clearWorkerID(tc, workerID)
	return nil
}

// stopKnownTask is stopTask for Kill and Delete. For a task the runner does not know it returns ErrNotFound, or,
// while recovery is incomplete, errRecoveryIncomplete: the task may have a container from before a restart.
// The lookup and the flag are read under one lock, so a Recover that adopts the task cannot fall in between.
func (b *DockerBackend) stopKnownTask(taskID string) (*taskContainers, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if tc := b.tasks[taskID]; tc != nil {
		tc.stops++
		return tc, nil
	}
	if b.recoveryIncomplete {
		return nil, fmt.Errorf("%w (task %s)", errRecoveryIncomplete, taskID)
	}
	return nil, fmt.Errorf("%w: task %s", ErrNotFound, taskID)
}

// stopTask returns the task's entry (nil if unknown) and bars every exec admitted so far from starting.
func (b *DockerBackend) stopTask(taskID string) *taskContainers {
	b.mu.Lock()
	defer b.mu.Unlock()
	tc := b.tasks[taskID]
	if tc != nil {
		tc.stops++
	}
	return tc
}

// Kill terminates EVERY worker-uid process inside the task's worker container
// (excluding PID 1) by running a root exec scanning /proc directly — never
// trusting any agent-writable state. If root exec fails or reports surviving
// processes, Kill falls back to force-removing the worker container so no
// process can ever survive Pause/Stop (preserving /workspace for the next exec).
// The worker ID is cleared only once the container is proven stopped or absent;
// a cleanup that cannot be proven returns an error so the caller can retry.
func (b *DockerBackend) Kill(ctx context.Context, taskID string) error {
	tc, err := b.stopKnownTask(taskID)
	if tc == nil {
		return err
	}

	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	if tc.workerID == "" {
		return b.killUnrecordedWorker(ctx, taskID)
	}
	// An exec admitted before this Kill may have passed its last check and not have a process yet: Docker
	// may report an exec as running before its process exists, so neither the process scan nor an inspect
	// can prove that nothing starts after Kill returns. While any exec of the current worker is past its
	// last check, the worker is removed instead of scanned (fail closed; /workspace is kept).
	if n := b.execsPastCheck(tc); n > 0 {
		return b.forceRemoveWorker(ctx, tc, fmt.Errorf("%d exec(s) past their last check", n))
	}
	return b.killCaptured(ctx, tc)
}

// killUnrecordedWorker is Kill for a task with no recorded worker, called with tc.cleanupMu held (so no ensureTask
// records one meanwhile). An empty ID does not prove that no worker runs: a worker from before a restart whose
// Recover failed, or a create whose ID never arrived, still has the task's name. Docker decides: "not found" only on
// 404; a worker found by name is removed (as forceRemoveWorker, /workspace is kept) and nil means the removal is
// confirmed; any other answer is an unconfirmed stop.
func (b *DockerBackend) killUnrecordedWorker(ctx context.Context, taskID string) error {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	found, err := b.removeContainerFound(cctx, "artex-worker-"+taskID)
	switch {
	case err != nil:
		return fmt.Errorf("%w: kill task %s: no recorded worker, and the stop cannot be confirmed: %v", ErrDockerUnavailable, taskID, err)
	case found:
		log.Printf("[runner] kill for task %s: removed an unrecorded worker found by name", taskID)
		return nil
	}
	return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
}

// execsPastCheck counts the execs of tc's current worker that passed their last check and have not returned.
// Called with tc.cleanupMu held, so no exec passes its check meanwhile. An exec of a removed worker cannot run.
func (b *DockerBackend) execsPastCheck(tc *taskContainers) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for f := range tc.starting {
		if f.workerID == tc.workerID {
			n++
		}
	}
	return n
}

// killCaptured runs the kill sequence for the worker recorded in tc. It must be
// called with tc.cleanupMu held. tc.workerID is mutated under b.mu so a
// concurrent ensureTask cannot resurrect a half-removed container.
func (b *DockerBackend) killCaptured(ctx context.Context, tc *taskContainers) error {
	workerID := tc.workerID
	if workerID == "" {
		return nil
	}

	err := b.killWorkerByProcScan(ctx, workerID)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) {
		// The worker container is gone: nothing can survive it.
		b.clearWorkerID(tc, workerID)
		return nil
	}

	return b.forceRemoveWorker(ctx, tc, fmt.Errorf("proc scan: %w", err))
}

// forceRemoveWorker is Kill's fail-closed path, called with tc.cleanupMu held.
func (b *DockerBackend) forceRemoveWorker(ctx context.Context, tc *taskContainers, err error) error {
	workerID := tc.workerID
	// Fail closed: force-remove the worker container (kernel destroys the
	// entire PID namespace & cgroup) while keeping /workspace and the task
	// network/proxy intact so the next exec recreates a clean worker.
	log.Printf("[runner] kill for task %s: %v; force-removing worker container", tc.taskID, err)
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if rerr := b.removeContainer(cctx, workerID); rerr != nil {
		// Keep the ID: a retry must still be able to find and remove the worker,
		// and a paused task must not look cleaned up while the container lives.
		return fmt.Errorf("kill task %s: %v; %w", tc.taskID, err, rerr)
	}
	b.clearWorkerID(tc, workerID)
	return nil
}

func (b *DockerBackend) clearWorkerID(tc *taskContainers, workerID string) {
	b.mu.Lock()
	if cur := b.tasks[tc.taskID]; cur == tc && cur.workerID == workerID {
		cur.workerID, cur.starting = "", nil
	}
	b.mu.Unlock()
}

func (b *DockerBackend) killWorkerByProcScan(ctx context.Context, workerID string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"Cmd":          []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)},
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: worker %s gone", ErrNotFound, workerID)
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("kill exec create: HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return err
	}
	kctx, cancel := context.WithTimeout(ctx, killExecTimeout)
	defer cancel()
	sresp, err := b.dockerDo(kctx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(io.Discard, sresp.Body)
	sresp.Body.Close()
	if copyErr != nil {
		// The stream was cut (usually by the deadline): the scan may still be running. A
		// stream that ended cleanly is judged by the inspect below, even if ctx ends later.
		return fmt.Errorf("kill-uid stream: %w", copyErr)
	}

	// Success needs proof that the scan finished with exit 0. A running exec reports
	// "Running": true and "ExitCode": null, which must not read as exit 0.
	ictx, icancel := cleanupContext(ctx)
	defer icancel()
	insResp, err := b.dockerDo(ictx, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return err
	}
	defer insResp.Body.Close()
	var ins struct {
		ExitCode *int  `json:"ExitCode"`
		Running  *bool `json:"Running"`
	}
	decodeErr := json.NewDecoder(insResp.Body).Decode(&ins)
	if decodeErr != nil || insResp.StatusCode != http.StatusOK || ins.Running == nil || *ins.Running || ins.ExitCode == nil {
		return fmt.Errorf("cannot prove kill-uid completed (HTTP %d): %v", insResp.StatusCode, decodeErr)
	}
	if *ins.ExitCode != 0 {
		return fmt.Errorf("kill-uid exited %d", *ins.ExitCode)
	}
	return nil
}

// killExecTimeout bounds the in-container kill-uid scan; tests shorten it.
var killExecTimeout = 5 * time.Second

// Delete kills and removes the task's worker container, egress proxy container, and
// per-task internal network, while preserving /app/data/tasks/<id> on disk.
// The task stays in the in-memory map until every resource is proven stopped or
// absent: a failed cleanup must remain visible and retryable instead of leaving
// a worker or proxy running while the control plane forgets its identifiers.
func (b *DockerBackend) Delete(ctx context.Context, taskID string) error {
	tc, err := b.stopKnownTask(taskID)
	if tc == nil {
		return err
	}

	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()

	cctx, cancel := cleanupContext(ctx)
	defer cancel()

	// Removing the worker also stops its processes and detaches the network
	// endpoint. A process scan alone leaves PID 1 and the endpoint alive.
	workerID := tc.workerID
	// Without an ID the name is used: a cancelled create leaves a container whose ID never arrived.
	if err := b.removeContainer(cctx, cmp.Or(workerID, "artex-worker-"+taskID)); err != nil {
		return fmt.Errorf("delete task %s worker: %w", taskID, err)
	}
	b.clearWorkerID(tc, workerID)

	var errs []error
	if err := b.removeContainer(cctx, cmp.Or(tc.proxyID, "artex-egress-"+taskID)); err != nil {
		errs = append(errs, err)
	} else {
		tc.proxyID = ""
	}
	if err := b.removeNetwork(cctx, tc.netName); err != nil {
		errs = append(errs, err)
	} else {
		tc.netName = ""
	}
	if len(errs) > 0 {
		return fmt.Errorf("delete task %s: %w", taskID, errors.Join(errs...))
	}

	b.mu.Lock()
	if b.tasks[taskID] == tc {
		delete(b.tasks, taskID)
	}
	b.mu.Unlock()
	return nil
}

// demuxDockerStream parses Docker's 8-byte multiplexed stdout/stderr framing
// ([stream_type, 0, 0, 0, size_be32]) and caps each stream at maxBytes.
func demuxDockerStream(r io.Reader, maxBytes int) (stdout, stderr string, truncated bool, err error) {
	var outBuf, errBuf bytes.Buffer
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return outBuf.String(), errBuf.String(), truncated, err
		}
		streamType := hdr[0]
		frameLen := int64(binary.BigEndian.Uint32(hdr[4:8]))
		if frameLen <= 0 {
			continue
		}
		var dst *bytes.Buffer
		if streamType == 2 {
			dst = &errBuf
		} else {
			dst = &outBuf
		}
		rem := int64(maxBytes - dst.Len())
		if rem > 0 {
			take := frameLen
			if take > rem {
				take = rem
				truncated = true
			}
			if _, err := io.CopyN(dst, r, take); err != nil {
				return outBuf.String(), errBuf.String(), truncated, err
			}
			frameLen -= take
		} else {
			truncated = true
		}
		if frameLen > 0 {
			if _, err := io.CopyN(io.Discard, r, frameLen); err != nil {
				return outBuf.String(), errBuf.String(), truncated, err
			}
		}
	}
	return outBuf.String(), errBuf.String(), truncated, nil
}
