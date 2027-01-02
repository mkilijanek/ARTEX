package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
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

// panicIso panics in the kill of one task.
type panicIso struct {
	*heldIso
	task string
}

func (p panicIso) KillTask(ctx context.Context, key string) error {
	if key == p.task {
		panic("injected kill panic")
	}
	return p.heldIso.KillTask(ctx, key)
}

// panicRunner panics in the required-mode kill of one task.
type panicRunner struct {
	SandboxClient
	task string
}

func (p panicRunner) Kill(_ context.Context, task string) (sandbox.KillResponse, error) {
	if task == p.task {
		panic("injected runner panic")
	}
	return sandbox.KillResponse{}, nil
}

func batchItems(t *testing.T, s *Server, tasks []*Task) []map[string]any {
	t.Helper()
	ids := make([]string, len(tasks))
	for i, task := range tasks {
		ids[i] = `"` + task.ID + `"`
	}
	w := httptest.NewRecorder()
	s.controlTasksBatch(w, httptest.NewRequest(http.MethodPost, "/api/tasks/control/batch",
		strings.NewReader(`{"task_ids":[`+strings.Join(ids, ",")+`],"action":"pause"}`)))
	var got struct{ Items []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Items) != len(tasks) {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return got.Items
}

// A panic in one bulk-control goroutine is that task's failure, never a success and never the end of the server.
func TestBulkPausePanicIsThatTasksError(t *testing.T) {
	for _, mode := range []string{sandbox.ModeOff, sandbox.ModeRequired} {
		t.Run(mode, func(t *testing.T) {
			s, h, tasks := heldTasks(t, 2, false)
			h.open()
			if mode == sandbox.ModeOff {
				s.engine.offIso = panicIso{h, tasks[0].ID}
			} else {
				s.engine.SetSandbox(panicRunner{task: tasks[0].ID}, mode, "")
			}
			items := batchItems(t, s, tasks)
			if items[0]["ok"] != false || items[0]["error"] == nil || items[0]["id"] != tasks[0].ID {
				t.Errorf("the panicked task: %v, want its error", items[0])
			}
			ts, has := items[0]["tool_stop"].(map[string]any)
			if mode == sandbox.ModeOff && ts["state"] != "not_confirmed" || mode == sandbox.ModeRequired && has {
				t.Errorf("the panicked task's tool_stop: %v", items[0])
			}
			if items[1]["ok"] != true {
				t.Errorf("the other task: %v, want paused", items[1])
			}
			// Nothing is left locked behind the panic.
			s.concMu.Lock()
			s.concMu.Unlock() //nolint:staticcheck // only proves the lock is free
		})
	}
}

// A pause that cannot be saved still runs its kill and reports both; the barrier is lifted again, as the task stays
// not paused.
func TestOffModeUnsavedPauseStillKillsAndReports(t *testing.T) {
	s, h, tasks := heldTasks(t, 1, false)
	h.open()
	task := tasks[0]
	// The row cannot be paused any more, while this process still holds the task as running: the save fails.
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	items := batchItems(t, s, tasks)
	ts, _ := items[0]["tool_stop"].(map[string]any)
	msg, _ := items[0]["error"].(string)
	if items[0]["ok"] != false || !strings.Contains(msg, "not saved") || !strings.Contains(msg, "not a confirmation") || ts["state"] != "none_found" {
		t.Errorf("item %v, want the save error with the kill's outcome", items[0])
	}
	if calls, _ := h.stats(task.ID); calls != 1 {
		t.Errorf("%d kills, want 1", calls)
	}
	if s.engine.IsPaused(task.ID) {
		t.Error("the barrier stayed up for a pause that was not saved")
	}
}

// Pauses queued behind a running kill share the next one, so a resume does not wait for one kill per pause.
func TestOffModeQueuedRePausesShareOneKill(t *testing.T) {
	s, h, tasks := heldTasks(t, 1, false)
	task := tasks[0]
	const repeats = 8
	var wg sync.WaitGroup
	pause := func() {
		defer wg.Done()
		res, err := s.applyTaskControl(task, "pause")
		if err != nil || res.ToolStop == nil || res.ToolStop.State != StopNoneFound {
			t.Errorf("pause: %+v %v", res, err)
		}
	}
	wg.Add(1)
	go pause()
	for calls := 0; calls == 0; calls, _ = h.stats(task.ID) {
		time.Sleep(10 * time.Millisecond)
	}
	for range repeats {
		wg.Add(1)
		go pause()
	}
	for s.engine.killState(task.ID).asked.Load() < 1+repeats {
		time.Sleep(10 * time.Millisecond)
	}
	h.open()
	wg.Wait()
	if calls, _ := h.stats(task.ID); calls != 2 {
		t.Errorf("%d kills for a running one and %d queued pauses, want 2", calls, repeats)
	}
}

// startStampIso answers each kill with the logical time it started at; the first one runs until release.
type startStampIso struct {
	*heldIso
	clock, kills atomic.Int64
}

func (s *startStampIso) KillTask(ctx context.Context, _ string) error {
	start := s.clock.Add(1)
	if s.kills.Add(1) == 1 {
		select {
		case <-s.release:
		case <-ctx.Done():
		}
	}
	return errors.New(strconv.FormatInt(start, 10))
}

// A pause that does not hold concMu, made while an admission runs an owed kill, is not answered by that older kill.
func TestOffModePauseDuringAdmissionKillGetsItsOwn(t *testing.T) {
	iso := &startStampIso{heldIso: newHeldIso(t)}
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeOff, "")
	e.offIso = iso
	e.pauseKillLater("1", agent.AbortPausedByUser) // owed
	admitted := make(chan struct{})
	go func() { defer close(admitted); e.holdForAdmission("1", agent.AbortPausedByUser) }()
	for iso.kills.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	requested := iso.clock.Add(1)
	got := make(chan ToolStop, 1)
	go func() { got <- e.Pause("1", agent.AbortPausedByUser) }()
	for e.killState("1").asked.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	iso.open()
	stop := <-got
	<-admitted
	if started, _ := strconv.ParseInt(stop.Detail, 10, 64); started <= requested || iso.kills.Load() != 2 {
		t.Errorf("pause requested at %d answered by the kill started at %d (%d kills), want its own", requested, started, iso.kills.Load())
	}
}
