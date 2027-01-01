package agent

import (
	"context"
	"strconv"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// RunInfo identifies WHICH run a tool call belongs to. Tool assembly only receives
// (ctx, agentKey) — the task/exploration ids live in the caller's arguments, not the
// ctx — so anything wired at assembly time (currently the Skill ledger in
// server/assembly.go) has no way to attribute a call to a task. Each run attaches
// its own RunInfo before calling AugmentTools; the wiring closure reads it once and
// captures it, so per-run attribution stays correct without threading parameters
// through the tool layer. Same pattern as TaskClock (see taskclock.go).
//
// Zero value = attribution unknown; every consumer must treat it as optional.
type RunInfo struct {
	TaskID        int64  // task registry id; 0 for non-task runs (chat sessions)
	ExplorationID int64  // exploration id; 0 when unknown
	IntentID      int64  // worker's intent node; 0 for planner/mainagent/chat
	SessionID     string // chat conversation id; empty for task runs
}

// explorationID reads a store's exploration id, tolerating a nil store (planner and
// worker runs can be driven without one in tests).
func explorationID(ts *db.ExplorationStore) int64 {
	if ts == nil {
		return 0
	}
	return ts.ID()
}

type runInfoKey struct{}

// WithRunInfo attaches run attribution to ctx.
func WithRunInfo(ctx context.Context, ri RunInfo) context.Context {
	return context.WithValue(ctx, runInfoKey{}, ri)
}

// RunInfoFrom reads the RunInfo (zero value if none attached).
func RunInfoFrom(ctx context.Context) RunInfo {
	if v, ok := ctx.Value(runInfoKey{}).(RunInfo); ok {
		return v
	}
	return RunInfo{}
}

// taskToolEnv adds the task's mark (sandbox.EnvToolTask) to a task run's Bash environment (#940). The root stage of
// the drop chain turns it into the task's supplementary group, which lets Pause and Stop in ARTEX_SANDBOX=off end the
// task's processes, including those that left their process group. Runs that are not a task's are not marked, and
// neither is any run with ARTEX_SANDBOX=required, where the runner ends the task's worker container instead.
func taskToolEnv(ctx context.Context, env []string) []string {
	id := RunInfoFrom(ctx).TaskID
	if id <= 0 || SandboxRequired() {
		return env
	}
	return append(env[:len(env):len(env)], sandbox.EnvToolTask+"="+strconv.FormatInt(id, 10))
}
