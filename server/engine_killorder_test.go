package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/sandbox"
)

// #940: a kill takes seconds. The server must not wait for the reload kills before it listens, a bulk pause runs
// several kills at once, and neither lets a task be admitted before its kill has returned.

// heldIso keeps every kill running until release is closed.
type heldIso struct {
	release chan struct{}

	mu            sync.Mutex
	calls         []string
	running, peak int
}

func newHeldIso(t *testing.T) *heldIso {
	h := &heldIso{release: make(chan struct{})}
	t.Cleanup(h.open)
	return h
}

func (h *heldIso) open() {
	defer func() { _ = recover() }() // already open
	close(h.release)
}
func (h *heldIso) On() bool                 { return true }
func (h *heldIso) TaskGroupsUnmapped() bool { return false }
func (h *heldIso) Layout() sandbox.Layout   { return sandbox.Layout{} }
func (h *heldIso) KillTask(ctx context.Context, key string) error {
	h.mu.Lock()
	h.calls = append(h.calls, key)
	h.running++
	h.peak = max(h.peak, h.running)
	h.mu.Unlock()
	defer func() { h.mu.Lock(); h.running--; h.mu.Unlock() }()
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *heldIso) stats(task string) (calls, peak int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, k := range h.calls {
		if k == task {
			calls++
		}
	}
	return calls, h.peak
}

// beforeKillReturns fails the test when f has not returned after d; the held kills are then released so nothing leaks.
func beforeKillReturns(t *testing.T, h *heldIso, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		h.open()
		<-done
		t.Fatalf("%s waited for the kill", what)
	}
}

func heldTasks(t *testing.T, n int, paused bool) (*Server, *heldIso, []*Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	tasks := make([]*Task, n)
	for i := range tasks {
		task, err := m.CreateTask("kill order", "pause me", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		if paused {
			if err := m.SetTaskPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
		}
		tasks[i] = task
	}
	s := newAdmissionTestServer(m, nil)
	s.engine.SetSandbox(nil, sandbox.ModeOff, "")
	h := newHeldIso(t)
	s.engine.offIso = h
	return s, h, tasks
}

// restarted is a server as after a process restart: a new manager that has not loaded the tasks yet.
func restarted(t *testing.T, h *heldIso) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := newAdmissionTestServer(m, nil)
	s.engine.SetSandbox(nil, sandbox.ModeOff, "")
	s.engine.offIso = h
	return s
}

// restoreTaskRuntimes is what New runs before the server listens.
func TestOffModeStartupDoesNotWaitForTheReloadKills(t *testing.T) {
	_, h, tasks := heldTasks(t, 3, true)
	s := restarted(t, h)
	beforeKillReturns(t, h, 10*time.Second, "startup", s.restoreTaskRuntimes)
	// Between listen and the kill: the barrier is up, nothing of the task can run or start a process.
	for _, task := range tasks {
		if !s.engine.IsPaused(task.ID) || s.engine.execContextFor(context.Background(), task.ID).Err() == nil {
			t.Errorf("task %s can run before its reload kill returned", task.ID)
		}
	}
	// A resume in that window admits nothing until the kill has returned.
	reloaded, ok := s.m.Task(tasks[0].ID)
	if !ok {
		h.open()
		t.Fatal("the task was not reloaded")
	}
	resumed := make(chan error, 1)
	go func() {
		_, err := s.applyTaskControl(reloaded, "resume")
		resumed <- err
	}()
	select {
	case err := <-resumed:
		h.open()
		t.Fatalf("resume admitted the task while its kill was running (%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if !s.engine.IsPaused(tasks[0].ID) {
		t.Error("the barrier was lifted while the kill was running")
	}
	h.open()
	if err := <-resumed; err != nil {
		t.Fatal(err)
	}
	s.startWG.Wait()
	for i, task := range tasks {
		if calls, _ := h.stats(task.ID); calls != 1 {
			t.Errorf("task %d: %d kills, want exactly 1", i, calls)
		}
	}
	if s.engine.IsPaused(tasks[0].ID) {
		t.Error("the resumed task is still paused")
	}
}

func TestOffModeBulkPauseKillsInBoundedParallel(t *testing.T) {
	s, h, tasks := heldTasks(t, stopKillParallelism+4, false)
	ids := make([]string, len(tasks))
	for i, task := range tasks {
		ids[i] = `"` + task.ID + `"`
	}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.controlTasksBatch(w, httptest.NewRequest(http.MethodPost, "/api/tasks/control/batch",
			strings.NewReader(`{"task_ids":[`+strings.Join(ids, ",")+`],"action":"pause"}`)))
	}()
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, peak := h.stats(""); peak >= stopKillParallelism {
			break
		}
	}
	time.Sleep(200 * time.Millisecond) // a ninth kill would show up now
	_, peak := h.stats("")
	h.open()
	<-done
	if peak != stopKillParallelism {
		t.Errorf("%d kills ran at once, want %d", peak, stopKillParallelism)
	}
	var got struct{ Items []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Items) != len(tasks) {
		t.Fatalf("%v: %s", err, w.Body)
	}
	for i, item := range got.Items {
		ts, _ := item["tool_stop"].(map[string]any)
		if item["id"] != tasks[i].ID || item["ok"] != true || ts["state"] != "none_found" {
			t.Errorf("item %d: %v, want task %s paused with its outcome, in request order", i, item, tasks[i].ID)
		}
	}
}

// A resume that follows a pause does not run the kill again under the lifecycle lock; a resume while the pause's kill
// still runs waits for it.
func TestOffModeResumeSettlesThePauseKill(t *testing.T) {
	s, h, tasks := heldTasks(t, 1, false)
	task := tasks[0]
	paused := make(chan error, 1)
	go func() { _, err := s.applyTaskControl(task, "pause"); paused <- err }()
	for calls := 0; calls == 0; calls, _ = h.stats(task.ID) {
		time.Sleep(10 * time.Millisecond)
	}
	// The kill runs outside the lifecycle lock.
	beforeKillReturns(t, h, 5*time.Second, "another lifecycle request", func() { s.concMu.Lock(); defer s.concMu.Unlock() })
	resumed := make(chan error, 1)
	go func() { _, err := s.applyTaskControl(task, "resume"); resumed <- err }()
	select {
	case err := <-resumed:
		h.open()
		t.Fatalf("resume admitted the task while the pause's kill was running (%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	h.open()
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
	if err := <-resumed; err != nil {
		t.Fatal(err)
	}
	if calls, _ := h.stats(task.ID); calls != 1 || s.engine.IsPaused(task.ID) {
		t.Errorf("%d kills, paused %v; want the pause's one kill and a resumed task", calls, s.engine.IsPaused(task.ID))
	}
}
