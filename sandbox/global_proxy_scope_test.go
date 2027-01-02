package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// GHSA-69mv-fq27-cmv9: the panel's global egress proxy (settings key global_proxy) does not apply to
// commands in task workers. The worker's proxy variables name the task's egress proxy, the panel cannot
// override them, and the egress proxy gets no upstream: it connects to targets directly. The settings page
// and docs/SANDBOX.md say so; this test pins the behaviour they describe, so a change to it (for example
// routing the egress proxy through an upstream) has to update both.
func TestTaskCommandsDoNotUseThePanelGlobalProxy(t *testing.T) {
	var mu sync.Mutex
	specs := map[string]struct {
		Env []string `json:"Env"`
	}{}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"Version": "29.1.3", "ApiVersion": "1.52"})
		case r.Method == http.MethodGet && p == "/networks":
			_, _ = w.Write([]byte("[]"))
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			name := strings.TrimPrefix(p, "/networks/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Driver": "bridge", "Internal": strings.HasPrefix(name, DefaultTaskNetPrefix),
				"Options": map[string]string{
					"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
					"com.docker.network.bridge.gateway_mode_ipv6": "isolated",
					"com.docker.network.bridge.inhibit_ipv4":      "true",
				},
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(name, DefaultTaskNetPrefix)},
			})
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec struct {
				Env []string `json:"Env"`
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			mu.Lock()
			specs[name] = spec
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	b.cfg.TaskNetPrefix, b.cfg.EgressNet = DefaultTaskNetPrefix, "egress-net"

	// The panel hands its own proxy settings to every tool: with a global proxy set they name the
	// egress forwarder (capture off) or the recording proxy (capture on).
	panelEnv := []string{
		"HTTP_PROXY=http://127.0.0.1:8789", "HTTPS_PROXY=http://127.0.0.1:8789", "ALL_PROXY=http://127.0.0.1:8789",
		"http_proxy=http://127.0.0.1:8789", "https_proxy=http://127.0.0.1:8789", "all_proxy=http://127.0.0.1:8789",
		"NO_PROXY=*", "LANG=C.UTF-8",
	}
	env := FilterPanelEnv(panelEnv)
	for k := range env {
		if strings.HasSuffix(strings.ToUpper(k), "_PROXY") {
			t.Errorf("panel proxy variable %s reaches the worker", k)
		}
	}
	if env["LANG"] != "C.UTF-8" {
		t.Errorf("ordinary variables must still pass: %v", env)
	}

	req := ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Workdir: "/workspace", Env: env, ScopeDomains: []string{"example.com"}}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatalf("exec: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	worker, proxy := specs["artex-worker-t1"], specs["artex-egress-t1"]
	if worker.Env == nil || proxy.Env == nil {
		t.Fatalf("worker and egress proxy were not created: %v", specs)
	}
	for _, kv := range worker.Env {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY":
			if v != "http://artex-egress-t1:3128" {
				t.Errorf("worker %s = %q, want the task's egress proxy", k, v)
			}
		case "ALL_PROXY":
			if v != "socks5h://artex-egress-t1:1080" {
				t.Errorf("worker %s = %q, want the task's egress proxy", k, v)
			}
		}
	}
	for _, kv := range proxy.Env {
		k, _, _ := strings.Cut(kv, "=")
		if u := strings.ToUpper(k); strings.Contains(u, "PROXY") && u != "ARTEX_PROXY_PORT" || strings.Contains(u, "UPSTREAM") {
			t.Errorf("the task egress proxy got %s: it has no upstream and connects to targets directly (update the settings page and docs/SANDBOX.md if this changes)", k)
		}
	}
}
