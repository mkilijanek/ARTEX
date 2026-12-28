package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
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
//     The removal is retried a bounded number of times; at the next start every retest
//     sandbox whose retest is not running is removed again (by its workspace). Deleting a
//     task removes the sandboxes and the workspaces of its findings' retests.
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

// retestTeardownBackoff spaces the attempts to remove a retest's sandbox: one attempt,
// then one more after each pause. Each attempt is bounded by retestSandboxTeardown.
var retestTeardownBackoff = []time.Duration{2 * time.Second, 5 * time.Second}

// deleteRetestSandbox removes the runner's worker, proxy and network of key, retrying a
// bounded number of times. A key the runner does not know is already removed.
func (s *Server) deleteRetestSandbox(key string) error {
	client := s.engine.sandboxClient
	if client == nil || s.engine.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	var err error
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), retestSandboxTeardown)
		_, err = client.Delete(ctx, key)
		cancel()
		if err == nil || errors.Is(err, sandbox.ErrNotFound) {
			return nil
		}
		if attempt >= len(retestTeardownBackoff) {
			return err
		}
		time.Sleep(retestTeardownBackoff[attempt])
	}
}

// retestWorkspaceIDs lists the retests that have a workspace, <data>/tasks/retest-<id>.
// The runner creates it with the retest's first sandbox, so it marks every retest whose
// sandbox may still exist.
func retestWorkspaceIDs(dataDir string) []int64 {
	entries, err := os.ReadDir(filepath.Join(dataDir, "tasks"))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[retest] list retest workspaces: %v", err)
		}
		return nil
	}
	var ids []int64
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), "retest-")
		if !ok || !e.IsDir() {
			continue
		}
		if id, err := strconv.ParseInt(rest, 10, 64); err == nil && id > 0 && retestSandboxKey(id) == e.Name() {
			ids = append(ids, id)
		}
	}
	return ids
}

// sweepRetestSandboxes runs at start. It removes the runner sandbox of every retest that is
// not running: those a previous server process left running (interrupted) and those whose
// turn-end removal failed, found by their workspace. A key the runner does not know costs
// one call that answers not found.
func (s *Server) sweepRetestSandboxes(interrupted []int64) {
	if s.engine.sandboxClient == nil || s.engine.sandboxMode != sandbox.ModeRequired {
		return
	}
	ids := append(slices.Clone(interrupted), retestWorkspaceIDs(s.engine.sandboxDataDir)...)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	running := map[int64]bool{}
	if s.m != nil && s.m.pg != nil {
		active, err := s.m.pg.ListActiveFindingRetests(context.Background())
		if err != nil {
			log.Printf("[retest] sweep retest sandboxes: %v; skipped until the next start", err)
			return
		}
		for _, r := range active {
			running[r.ID] = true
		}
	}
	for _, id := range ids {
		if running[id] {
			continue
		}
		if err := s.deleteRetestSandbox(retestSandboxKey(id)); err != nil {
			log.Printf("[retest] remove sandbox %s: %v; retried at the next start, or remove artex-worker-%[1]s and artex-egress-%[1]s by hand", retestSandboxKey(id), err)
			continue
		}
		s.removeOrphanRetestWorkspace(id)
	}
}

// removeOrphanRetestWorkspace removes tasks/retest-<id> once the retest's sandbox is gone and
// the retest no longer belongs to a task row (a task delete kept it because the runner was
// down). A retest of an existing or archived task keeps its workspace. The path is built from
// the canonical key only and must be a directory directly under the tasks root, not a link.
func (s *Server) removeOrphanRetestWorkspace(id int64) {
	if s.m == nil || s.m.pg == nil || id <= 0 {
		return
	}
	hasTask, err := s.m.pg.FindingRetestHasTask(id)
	if err != nil {
		log.Printf("[retest] check the task of retest %d: %v; its workspace is kept", id, err)
		return
	}
	if hasTask {
		return
	}
	root := filepath.Join(s.engine.sandboxDataDir, "tasks")
	dir := filepath.Join(root, retestSandboxKey(id))
	if filepath.Dir(dir) != root {
		return
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return
	}
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("[retest] remove the workspace of retest %d of a deleted task: %v; remove %s by hand", id, err, dir)
		return
	}
	log.Printf("[retest] removed the workspace of retest %d of a deleted task", id)
}

// retestTaskDeleteTimeout bounds the removal of all of a task's retest sandboxes in a task
// delete, so a hung runner cannot stall the DELETE request.
var retestTaskDeleteTimeout = 10 * time.Second

// removeTaskRetestSandboxes removes the runner sandboxes of the retests of a task's findings
// before the task is deleted. It makes one attempt per retest, bounded by ctx and
// retestTaskDeleteTimeout, and stops at the first error other than not found. It returns the
// retests whose sandbox may still exist, or keepAll when it could not list them: their
// workspaces must stay so the start-time sweep still finds and removes those sandboxes.
func (s *Server) removeTaskRetestSandboxes(ctx context.Context, taskID string) (keep map[int64]bool, keepAll bool) {
	client := s.engine.sandboxClient
	if client == nil || s.engine.sandboxMode != sandbox.ModeRequired {
		return nil, false
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || s.m == nil || s.m.pg == nil {
		return nil, false
	}
	ids, err := s.m.pg.FindingRetestIDsForTask(tid)
	if err != nil {
		log.Printf("[retest] list the retests of task %s: %v; their workspaces are kept and their sandboxes removed at the next start", taskID, err)
		return nil, true
	}
	ctx, cancel := context.WithTimeout(ctx, retestTaskDeleteTimeout)
	defer cancel()
	for i, id := range ids {
		key := retestSandboxKey(id)
		_, err := client.Delete(ctx, key)
		if err == nil || errors.Is(err, sandbox.ErrNotFound) {
			continue
		}
		keep = map[int64]bool{}
		for _, k := range ids[i:] {
			keep[k] = true
		}
		log.Printf("[retest] remove sandbox %s of task %s: %v; kept the workspaces of %d retest(s) for the sweep at the next start, or remove it by hand: docker rm -f artex-worker-%[1]s artex-egress-%[1]s", key, taskID, err, len(keep))
		return keep, false
	}
	return nil, false
}

// close refuses new calls, waits for the calls at the runner, then removes the retest's
// worker, proxy and network. The runner keeps the workspace directory.
func (sb *retestSandbox) close() {
	sb.mu.Lock()
	sb.closed = true
	sb.mu.Unlock()
	if err := sb.s.deleteRetestSandbox(sb.key); err != nil {
		log.Printf("[retest] remove sandbox %s: %v; retried at the next start", sb.key, err)
	}
}
