package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// A finding retest runs as a conversation turn, not as a task worker, so it carries no
// task sandbox context of its own and, with ARTEX_SANDBOX=required, every Bash and
// WebFetch call was refused ("missing task sandbox context", #774).
//
// The retest gets its own runner sandbox, keyed retest-<retest id>: its own worker
// container, egress proxy and internal network, with the egress scope of the task that
// filed the finding. It never uses the task's own worker. The runner removes a worker
// on purpose when one of its execs times out or is cancelled, which ends every other
// exec in it; with a shared worker, stopping a retest would interrupt the task.
//
//   - Workspace: the retest's Bash runs in /workspace = <data>/tasks/retest-<id>, and its
//     file tools are confined to that same directory. The task's workspace is neither
//     readable nor writable from a retest.
//   - Admission: every exec and every panel-side fetch is checked again (admit). It is
//     refused once the turn ended, when the task is paused, deleted or being deleted, when the
//     finding no longer belongs to the task, or when the task's egress scope changed or
//     cannot be resolved since the retest started (start a new retest then).
//   - Teardown: when the turn ends, new calls are refused, calls already at the runner
//     are waited for, and the runner's worker, proxy and network of the key are removed.
//     Retests a previous server process left running are removed at start.
//   - Authorization (#673/#674) is unchanged: a retest has no initiator, so it holds
//     tools only while isolation is enforced, also for an administrator in LAB mode.

// retestSandboxKey is the runner key of a retest's sandbox. It is not a number, so it
// can never name a task's own sandbox.
func retestSandboxKey(retestID int64) string { return "retest-" + strconv.FormatInt(retestID, 10) }

// retestSandboxTeardown bounds the runner Delete of a retest's sandbox at turn end.
const retestSandboxTeardown = 30 * time.Second

type retestSandbox struct {
	s         *Server
	key       string
	taskID    int64
	findingID int64
	scope     string // the task's scope when the retest started

	mu     sync.RWMutex // read-held by every call at the runner; close takes it
	closed bool
}

func scopeFingerprintOf(info agent.SandboxRunInfo) string {
	d, c := slices.Clone(info.ScopeDomains), slices.Clone(info.ScopeCIDRs)
	slices.Sort(d)
	slices.Sort(c)
	return strings.Join(d, ",") + "|" + strings.Join(c, ",")
}

// withRetestSandbox attaches the retest's sandbox to ctx for the turn that executes the
// retest. The returned func ends it and must be called when the turn ends. Outside
// required mode, and for a finding without a task, ctx is returned unchanged: the
// tools then stay refused in required mode (no local fallback).
func (s *Server) withRetestSandbox(ctx context.Context, r *db.FindingRetest) (context.Context, func()) {
	e := s.engine
	if e == nil || e.sandboxMode != sandbox.ModeRequired || r == nil {
		return ctx, func() {}
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil {
		log.Printf("[retest %d] sandbox for finding %d: %v", r.ID, r.FindingID, err)
		return ctx, func() {}
	}
	if f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return ctx, func() {}
	}
	taskID := strconv.FormatInt(*f.TaskID, 10)
	info := taskSandboxRunInfo(s.m.pg, e.sandboxDataDir, taskID)
	sb := &retestSandbox{s: s, key: retestSandboxKey(r.ID), taskID: *f.TaskID, findingID: r.FindingID, scope: scopeFingerprintOf(info)}
	info.TaskID = sb.key
	info.TaskDir = filepath.Join(e.sandboxDataDir, "tasks", sb.key)
	info.Admit = sb.admit
	return agent.WithSandboxRunInfo(ctx, info), sb.close
}

func (sb *retestSandbox) admit(ctx context.Context) (func(), error) {
	sb.mu.RLock()
	err := sb.check(ctx)
	if err != nil {
		sb.mu.RUnlock()
		return nil, err
	}
	return sb.mu.RUnlock, nil
}

func (sb *retestSandbox) check(ctx context.Context) error {
	if sb.closed {
		return errors.New("the retest has ended")
	}
	pg, e := sb.s.m.pg, sb.s.engine
	tid := strconv.FormatInt(sb.taskID, 10)
	if e.IsDeleting(tid) {
		return fmt.Errorf("task %s is being deleted", tid)
	}
	var paused bool
	switch err := pg.QueryRowContext(ctx, `SELECT paused FROM tasks WHERE id=$1 AND deleted_at IS NULL`, sb.taskID).Scan(&paused); {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("task %s no longer exists", tid)
	case err != nil:
		return fmt.Errorf("check task %s: %w", tid, err)
	}
	if paused || e.IsPaused(tid) {
		return fmt.Errorf("task %s is paused; resume it to run the retest's tools", tid)
	}
	f, err := pg.GetFinding(sb.findingID)
	if err != nil {
		return fmt.Errorf("check finding %d: %w", sb.findingID, err)
	}
	if f == nil || f.TaskID == nil || *f.TaskID != sb.taskID {
		return fmt.Errorf("finding %d no longer belongs to task %s", sb.findingID, tid)
	}
	cur := taskSandboxRunInfo(pg, e.sandboxDataDir, tid)
	if cur.ScopeErr != nil {
		return cur.ScopeErr
	}
	if scopeFingerprintOf(cur) != sb.scope {
		return fmt.Errorf("the egress scope of task %s changed since the retest started; start a new retest", tid)
	}
	return nil
}

// removeRetestSandboxes removes, best effort, the runner sandboxes of retests that a
// previous server process left running (the runner adopted their containers on start).
func (s *Server) removeRetestSandboxes(ids []int64) {
	client := s.engine.sandboxClient
	if client == nil || s.engine.sandboxMode != sandbox.ModeRequired {
		return
	}
	for _, id := range ids {
		ctx, cancel := context.WithTimeout(context.Background(), retestSandboxTeardown)
		_, err := client.Delete(ctx, retestSandboxKey(id))
		cancel()
		if err != nil && !errors.Is(err, sandbox.ErrNotFound) {
			log.Printf("[retest] remove sandbox %s left by the restart: %v; remove its containers by hand", retestSandboxKey(id), err)
		}
	}
}

// close refuses new calls, waits for the calls at the runner, then removes the retest's
// worker, proxy and network. The runner keeps the workspace directory.
func (sb *retestSandbox) close() {
	sb.mu.Lock()
	sb.closed = true
	sb.mu.Unlock()
	client := sb.s.engine.sandboxClient
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), retestSandboxTeardown)
	defer cancel()
	if _, err := client.Delete(ctx, sb.key); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		log.Printf("[retest] remove sandbox %s: %v", sb.key, err)
	}
}
