package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
	"github.com/mkilijanek/artex/traffic"
)

// registerTargetPolicy installs the WebFetch egress policy (design D1): the rule loader
// backed by the asset intercept tables, ARTEX's own addresses, the database endpoints
// main captured from the DSN, and whether a global egress proxy is set (which disables WebFetch's
// direct retry). Called from New and again whenever the global proxy or the capture switch
// changes; agents pick the proxy flag up when they are rebuilt.
func (s *Server) registerTargetPolicy() {
	s.tpRegMu.Lock()
	defer s.tpRegMu.Unlock()
	s.registerTargetPolicyLocked()
}

// applyGlobalProxy stores and applies a new global proxy; tests wrap it to observe the moment
// the recorder switches upstream.
var applyGlobalProxy = (*Manager).SetGlobalProxy

// setGlobalProxy applies a new global proxy and registers the policy that matches it. The
// recorder switches upstream before the new policy exists, so its verified-remote state is
// withdrawn first; the lock keeps another registration from restoring it in between.
func (s *Server) setGlobalProxy(raw string, apply bool) (err error) {
	s.tpRegMu.Lock()
	defer s.tpRegMu.Unlock()
	if apply {
		agent.DistrustGlobalProxy()
		err = applyGlobalProxy(s.m, raw)
	}
	s.registerTargetPolicyLocked() // the direct retry follows the proxy even if a later step failed
	if apply {
		s.invalidateEgressAgents()
	}
	return err
}

// setTrafficCapture applies the capture switch, registers the policy and drops the cached
// agents, which hold the proxy address they were built with.
func (s *Server) setTrafficCapture(on bool) error {
	s.tpRegMu.Lock()
	defer s.tpRegMu.Unlock()
	if err := s.m.SetTrafficEnabled(on); err != nil {
		return err
	}
	s.registerTargetPolicyLocked()
	s.invalidateEgressAgents()
	return nil
}

// registerTargetPolicyLocked is registerTargetPolicy; the caller holds tpRegMu, so the proxy
// read here and the policy installed from it cannot be overtaken by an older registration.
func (s *Server) registerTargetPolicyLocked() {
	cp := agent.ControlPlane{ListenAddr: s.listenAddr, RecordingProxyAddr: s.recordingProxyAddr}
	// The database endpoints were handed over once by main (WithDatabaseEndpoints). There is no
	// fallback to the DSN: the environment no longer holds it, and without a capture the policy
	// refuses every fetch (agent.dsnEndpoints).
	s.tpMu.Lock()
	cp.DBEndpoints, cp.DBCaptured = s.dbEndpoints, s.dbCaptured
	s.tpMu.Unlock()
	cp.RunnerEndpoints = agent.RunnerEndpoints(os.Getenv(sandbox.EnvRunnerURL))
	m := s.m
	if m != nil && m.Traffic() != nil {
		cp.RecorderURL = m.Traffic().ProxyAddr()
		// An unusable or unread stored proxy, and an unresolvable one, stay unverified.
		if m.GlobalProxyError() == "" {
			cp.RecorderUpstreamRemote = agent.GlobalProxyRemote(context.Background(), cp, m.GlobalProxy())
		}
	}
	loader := func(_ context.Context, taskID int64) (block, allow []db.AssetInterceptRule, err error) {
		if m == nil || m.pg == nil || m.assets == nil {
			return nil, nil, errors.New("rule store not available")
		}
		// Global rules are block-only; a task adds its own block and allow rules.
		block, err = m.pg.ListAssetInterceptRules()
		if err != nil {
			return nil, nil, err
		}
		if taskID > 0 {
			// The task must still exist: its rules cascade away with it, and an empty rule set would let the run
			// continue under the global rules only (#794). A vanished task is a refusal.
			var exists bool
			if err := m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, taskID).Scan(&exists); err != nil {
				return nil, nil, err
			}
			if !exists {
				return nil, nil, fmt.Errorf("task %d no longer exists", taskID)
			}
			tb, ta, err := m.assets.TaskInterceptRulesSplit(taskID)
			if err != nil {
				return nil, nil, err
			}
			block = append(block, tb...)
			allow = ta
		}
		return block, allow, nil
	}
	agent.SetTargetPolicy(loader, cp, m != nil && m.GlobalProxy() != "")
	installRecorderDialCheck(m)
	// The LLM endpoint guard (GHSA-7w8h, GHSA-39w9, GHSA-pm4x) protects the same control plane
	// plus the sandbox runner and the egress forwarder. Without captured database endpoints it
	// stays unregistered and every LLM dial is refused (agent.llmDenylist).
	if cp.DBCaptured {
		agent.SetLLMEgressPolicy(cp, llmControlPlaneExtras(m))
	}
	// The authorised scope of a task (#794): the same rows the required mode's per-task egress proxy and sandbox
	// policy read (taskSandboxRunInfo: operator- and goal-approved task_scope rows plus the task's allow rules). A run
	// bound to a task obeys it in every sandbox mode; an unresolved scope allows nothing.
	agent.SetTaskScopeLoader(func(_ context.Context, taskID int64) (domains, cidrs []string, err error) {
		if m == nil || m.pg == nil {
			return nil, nil, errors.New("task scope store not available")
		}
		info := taskSandboxRunInfo(m.pg, "", strconv.FormatInt(taskID, 10))
		if info.ScopeErr != nil {
			return nil, nil, info.ScopeErr
		}
		return info.ScopeDomains, info.ScopeCIDRs, nil
	})
	// A refusal of a task's own run is also recorded in the task's audit of blocked calls (GET /api/audit?task=).
	agent.SetScopeRefusalRecorder(func(taskID int64, tool, reason string) {
		if m == nil {
			return
		}
		if t := m.ResolveTask(strconv.FormatInt(taskID, 10)); t != nil && t.Guard != nil {
			t.Guard.RecordBlock(tool, reason)
		}
	})
}

// installRecorderDialCheck gives the recorder's direct dials the control-plane
// denylist just registered, checked at the address it dials (EXTRA
// recorder-rebind, #842). Until this runs the recorder refuses them
// (traffic.DenyAllDials, NewManager).
func installRecorderDialCheck(m *Manager) {
	agent.ResetRecorderDialCache()
	if m != nil && m.Traffic() != nil {
		m.Traffic().SetDialCheck(agent.RecorderDialDenied)
	}
}

// llmControlPlaneExtras lists the ARTEX services outside the listen and database addresses that
// an LLM endpoint must never be: the sandbox runner (ARTEX_RUNNER_URL or its default) and the
// egress forwarder (its default and its current address).
func llmControlPlaneExtras(m *Manager) []agent.DBEndpoint {
	var out []agent.DBEndpoint
	addHostPort := func(hp string) {
		host, port, err := netSplitHostPortNum(hp)
		if err == nil {
			out = append(out, agent.DBEndpoint{Host: host, Port: port})
		}
	}
	// The runner only exists in required mode; in off mode its default name does not resolve and
	// would cost a failed lookup on every LLM dial. Its local port stays denied through the
	// egress forwarder entry below (both 8789).
	var runners []string
	if pc, err := sandbox.PanelConfigFromEnv(); err != nil || pc.Mode != sandbox.ModeOff {
		runner := sandbox.DefaultRunnerURL // PanelConfigFromEnv's own default
		if err == nil && pc.RunnerURL != "" {
			runner = pc.RunnerURL
		}
		runners = append(runners, runner)
	}
	for _, raw := range runners {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			port := u.Port()
			if port == "" {
				port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
			}
			addHostPort(u.Hostname() + ":" + port)
		}
	}
	addHostPort(traffic.DefaultEgressAddr)
	if m != nil {
		m.mu.RLock()
		addr := m.egressAddr
		m.mu.RUnlock()
		addHostPort(addr)
	}
	return out
}

func netSplitHostPortNum(hp string) (string, uint16, error) {
	host, p, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("bad port")
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return host, uint16(n), nil
}
