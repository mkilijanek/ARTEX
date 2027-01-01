package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// registerTargetPolicy installs the WebFetch egress policy (design D1): the rule loader
// backed by the asset intercept tables, ARTEX's own addresses, the database endpoints
// main captured from the DSN, and whether a global egress proxy is set (which disables WebFetch's
// direct retry). Called from New and again whenever the global proxy changes; agents
// pick the proxy flag up when they are rebuilt.
func (s *Server) registerTargetPolicy() {
	cp := agent.ControlPlane{ListenAddr: s.listenAddr, RecordingProxyAddr: s.recordingProxyAddr}
	// The database endpoints were handed over once by main (WithDatabaseEndpoints). There is no
	// fallback to the DSN: the environment no longer holds it, and without a capture the policy
	// refuses every fetch (agent.dsnEndpoints).
	s.tpMu.Lock()
	cp.DBEndpoints, cp.DBCaptured = s.dbEndpoints, s.dbCaptured
	s.tpMu.Unlock()
	cp.RunnerEndpoints = agent.RunnerEndpoints(os.Getenv(sandbox.EnvRunnerURL))
	m := s.m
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
