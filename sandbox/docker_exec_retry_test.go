package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// lifecycleDocker is a stateful Docker Engine stub for the shared-worker race (#780). A
// removed container is gone (404), a stopped one refuses an exec (409), and every exec
// start is recorded with the container it ran in, so a test can count executions.
type lifecycleDocker struct {
	mu         sync.Mutex
	containers map[string]string // id -> "running" | "stopped"
	created    []string          // ids of the containers created
	execs      map[string]string // exec id -> container id
	execCmds   map[string][]string
	starts     []string // container id of every user exec start (a command that may have run)
	execCreate int      // user POST /containers/{id}/exec calls
	refused    chan int // receives the status of every refused user exec create, if set
	// startMode shapes every user exec start: "" runs it (exit 0, "ok"); "oci" answers with
	// the runtime's text and exit 126, as a started process could; "cut" breaks the stream;
	// "running" ends the stream while inspect still reports the exec running.
	startMode string
	killFails bool // the kill-uid scan exits 1, so Kill force-removes the worker
}

func newLifecycleDocker() *lifecycleDocker {
	return &lifecycleDocker{containers: map[string]string{}, execs: map[string]string{}, execCmds: map[string][]string{}}
}

func dockerFrame(stream byte, s string) []byte {
	b := make([]byte, 8+len(s))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:8], uint32(len(s)))
	copy(b[8:], s)
	return b
}

func isKill(cmd []string) bool { return len(cmd) > 1 && cmd[1] == "--kill-uid" }

func (d *lifecycleDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		name := strings.TrimPrefix(p, "/networks/")
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": strings.HasPrefix(name, "artex-task-"),
			"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(name, "artex-task-")}})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/create":
		id := r.URL.Query().Get("name") + "-" + strconv.Itoa(len(d.created))
		d.created = append(d.created, id)
		d.containers[id] = "stopped"
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		if _, ok := d.containers[id]; !ok {
			http.Error(w, `{"message":"No such container"}`, http.StatusNotFound)
			return
		}
		d.containers[id] = "running"
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		id := strings.TrimPrefix(p, "/containers/")
		if _, ok := d.containers[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(d.containers, id)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec")
		var body struct{ Cmd []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		kill := isKill(body.Cmd)
		if !kill {
			d.execCreate++
		}
		code := 0
		if state, ok := d.containers[id]; !ok {
			code = http.StatusNotFound
		} else if state != "running" {
			code = http.StatusConflict
		}
		if code != 0 {
			if d.refused != nil && !kill {
				d.refused <- code
			}
			http.Error(w, `{"message":"container `+id+` is not running"}`, code)
			return
		}
		eid := "exec-" + strconv.Itoa(len(d.execs))
		d.execs[eid] = id
		d.execCmds[eid] = body.Cmd
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": eid})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		eid := strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/start")
		if isKill(d.execCmds[eid]) {
			w.WriteHeader(http.StatusOK)
			return
		}
		d.starts = append(d.starts, d.execs[eid])
		switch d.startMode {
		case "oci":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dockerFrame(1, "OCI runtime exec failed: exec failed: cannot exec in a stopped container: unknown\r\n"))
		case "cut":
			// A header and a fragment of its frame, then the connection ends.
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dockerFrame(1, "partial")[:10])
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(dockerFrame(1, "ok"))
		}
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		eid := strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/json")
		exit, running := any(0), false
		switch {
		case isKill(d.execCmds[eid]):
			if d.killFails {
				exit = 1
			}
		case d.startMode == "oci":
			exit = 126
		case d.startMode == "running":
			exit, running = nil, true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": exit, "Running": running})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *lifecycleDocker) set(f func(d *lifecycleDocker)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

type dockerState struct {
	created    []string
	starts     []string
	execCreate int
	alive      map[string]string
}

func (d *lifecycleDocker) snapshot() dockerState {
	d.mu.Lock()
	defer d.mu.Unlock()
	alive := map[string]string{}
	for k, v := range d.containers {
		alive[k] = v
	}
	return dockerState{append([]string(nil), d.created...), append([]string(nil), d.starts...), d.execCreate, alive}
}

func (s dockerState) workerCreates() int {
	n := 0
	for _, id := range s.created {
		if strings.HasPrefix(id, "artex-worker-") {
			n++
		}
	}
	return n
}

const raceTask = "task-1"

// raceBackend returns a backend whose task already has a running worker: the first exec
// creates the proxy and the worker and runs once on it.
func raceBackend(t *testing.T) (*DockerBackend, *lifecycleDocker, *taskContainers, string) {
	t.Helper()
	d := newLifecycleDocker()
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot = t.TempDir()
	b.cfg.AuditRoot = t.TempDir()
	if _, err := b.Exec(t.Context(), raceTask, recoverExecReq); err != nil {
		t.Fatalf("first exec: %v", err)
	}
	b.mu.Lock()
	tc := b.tasks[raceTask]
	b.mu.Unlock()
	if tc == nil || tc.workerID == "" {
		t.Fatal("first exec left no worker")
	}
	return b, d, tc, tc.workerID
}

func currentWorker(b *DockerBackend, tc *taskContainers) string {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	return tc.workerID
}

// onFirstCreate runs f once, in the window after an exec picked its worker and before it
// asks Docker to create the exec.
func onFirstCreate(b *DockerBackend, f func(workerID string)) {
	var once sync.Once
	b.beforeExecCreate = func(_, workerID string) { once.Do(func() { f(workerID) }) }
}

// #780: a sibling exec's timeout cleanup removes the shared worker after this exec picked
// it. Docker refuses the exec create (no such container), so the command never ran: it runs
// exactly once, on a new worker. On main this exec failed with "create exec: HTTP 404".
func TestExecIsRetriedOnceWhenTheWorkerIsGone(t *testing.T) {
	b, d, tc, old := raceBackend(t)
	onFirstCreate(b, func(workerID string) {
		if err := b.removeExecWorker(context.Background(), tc, workerID); err != nil { // the sibling's cleanup
			t.Errorf("sibling cleanup: %v", err)
		}
	})
	resp, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err != nil || resp.Stdout != "ok" {
		t.Fatalf("exec after the sibling removed the worker: %+v, %v", resp, err)
	}
	st, now := d.snapshot(), currentWorker(b, tc)
	if len(st.starts) != 2 || st.starts[0] != old || st.starts[1] != now || now == old {
		t.Fatalf("starts=%v: want the first exec on %s and exactly one run of this exec on the new worker %s", st.starts, old, now)
	}
	if _, alive := st.alive[old]; alive || st.workerCreates() != 2 || st.execCreate != 3 {
		t.Fatalf("old worker alive=%v, created=%v, exec creates=%d", alive, st.created, st.execCreate)
	}
}

// The sibling's removal can still be running when Docker refuses the exec (409, the
// container is stopping). The renewal waits for it on the lifecycle lock, with no sleep.
func TestExecRetryWaitsForTheSiblingRemovalInProgress(t *testing.T) {
	b, d, tc, _ := raceBackend(t)
	refused := make(chan int, 4)
	d.set(func(d *lifecycleDocker) { d.refused = refused })
	done := make(chan struct{})
	onFirstCreate(b, func(workerID string) {
		tc.cleanupMu.Lock() // the sibling holds the lock while Docker removes the worker
		d.set(func(d *lifecycleDocker) { d.containers[workerID] = "stopped" })
		go func() {
			defer close(done)
			if code := <-refused; code != http.StatusConflict {
				t.Errorf("refusal %d, want 409", code)
			}
			d.set(func(d *lifecycleDocker) { delete(d.containers, workerID) })
			b.clearWorkerID(tc, workerID)
			tc.cleanupMu.Unlock()
		}()
	})
	if _, err := b.Exec(t.Context(), raceTask, recoverExecReq); err != nil {
		t.Fatalf("exec: %v", err)
	}
	<-done
	if st := d.snapshot(); len(st.starts) != 2 || st.workerCreates() != 2 {
		t.Fatalf("starts=%v created=%v", st.starts, st.created)
	}
}

// A second refusal is the result: no third attempt and no third worker.
func TestExecSecondRefusalIsReturned(t *testing.T) {
	b, d, tc, _ := raceBackend(t)
	b.beforeExecCreate = func(_, workerID string) {
		if err := b.removeExecWorker(context.Background(), tc, workerID); err != nil {
			t.Errorf("sibling cleanup: %v", err)
		}
	}
	_, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err == nil || !errors.Is(err, errExecNotCreated) || !strings.Contains(err.Error(), "create exec: HTTP 404") {
		t.Fatalf("err=%v, want the second refusal", err)
	}
	if st := d.snapshot(); len(st.starts) != 1 || st.execCreate != 3 || st.workerCreates() != 2 {
		t.Fatalf("starts=%v exec creates=%d created=%v: want no run, two attempts, one renewal", st.starts, st.execCreate, st.created)
	}
}

// Review F1: a started command can print the runtime's "stopped container" text and exit
// 126. Output and exit codes come from the process, not proof that it never ran: no rerun.
func TestExecIsNotRetriedOnOutputThatLooksLikeANotStartedExec(t *testing.T) {
	b, d, _, _ := raceBackend(t)
	d.set(func(d *lifecycleDocker) { d.startMode = "oci" })
	resp, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err != nil || resp.ExitCode != 126 {
		t.Fatalf("resp=%+v err=%v, want the command's own result", resp, err)
	}
	if st := d.snapshot(); len(st.starts) != 2 || st.workerCreates() != 1 {
		t.Fatalf("starts=%v created=%v: the command ran twice or the worker was recreated", st.starts, st.created)
	}
}

// After exec start, a broken stream or an exec that cannot be proven finished is an unknown
// execution state: reported, never retried, and the worker is still removed.
func TestExecIsNotRetriedAfterStartWithAnUnknownOutcome(t *testing.T) {
	for _, mode := range []string{"cut", "running"} {
		t.Run(mode, func(t *testing.T) {
			b, d, tc, old := raceBackend(t)
			d.set(func(d *lifecycleDocker) { d.startMode = mode })
			if _, err := b.Exec(t.Context(), raceTask, recoverExecReq); err == nil {
				t.Fatal("an exec with an unknown outcome reported success")
			}
			st := d.snapshot()
			if len(st.starts) != 2 || st.workerCreates() != 1 {
				t.Fatalf("starts=%v created=%v: retried after start", st.starts, st.created)
			}
			if _, alive := st.alive[old]; alive || currentWorker(b, tc) != "" {
				t.Fatalf("cleanup guarantee lost: worker alive=%v", alive)
			}
		})
	}
}

// Review F2: a Delete between the attempts is a deleted task, not a stale worker. Nothing is
// created after it and the task does not come back into the runner's map.
func TestExecIsNotRetriedAfterTheTaskWasDeleted(t *testing.T) {
	b, d, _, _ := raceBackend(t)
	var before dockerState
	onFirstCreate(b, func(string) {
		if err := b.Delete(context.Background(), raceTask); err != nil {
			t.Errorf("delete: %v", err)
		}
		before = d.snapshot()
	})
	_, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err == nil || !strings.Contains(err.Error(), "not retried: ") || !strings.Contains(err.Error(), "was deleted") {
		t.Fatalf("err=%v", err)
	}
	after := d.snapshot()
	b.mu.Lock()
	_, back := b.tasks[raceTask]
	b.mu.Unlock()
	if len(after.created) != len(before.created) || len(after.starts) != 1 || back || len(after.alive) != 0 {
		t.Fatalf("resurrected: created %v -> %v, starts=%v, in map=%v, containers=%v", before.created, after.created, after.starts, back, after.alive)
	}
}

// A Kill (pause or stop) between the attempts that force-removed the worker: no renewal.
func TestExecIsNotRetriedAfterAKill(t *testing.T) {
	b, d, _, _ := raceBackend(t)
	d.set(func(d *lifecycleDocker) { d.killFails = true })
	onFirstCreate(b, func(string) {
		if err := b.Kill(context.Background(), raceTask); err != nil {
			t.Errorf("kill: %v", err)
		}
	})
	_, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err == nil || !strings.Contains(err.Error(), "stopped or deleted meanwhile") {
		t.Fatalf("err=%v", err)
	}
	if st := d.snapshot(); st.workerCreates() != 1 || len(st.starts) != 1 {
		t.Fatalf("worker recreated after Kill: created=%v starts=%v", st.created, st.starts)
	}
}

// Review F3: a caller cancelled while the sibling's removal runs gets no renewal and no new
// container.
func TestExecIsNotRetriedWhenTheCallerIsCancelled(t *testing.T) {
	b, d, tc, _ := raceBackend(t)
	refused := make(chan int, 4)
	d.set(func(d *lifecycleDocker) { d.refused = refused })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	onFirstCreate(b, func(workerID string) {
		tc.cleanupMu.Lock()
		d.set(func(d *lifecycleDocker) { d.containers[workerID] = "stopped" })
		go func() {
			defer close(done)
			<-refused
			time.Sleep(20 * time.Millisecond) // let the refused exec reach the lifecycle lock
			cancel()
			d.set(func(d *lifecycleDocker) { delete(d.containers, workerID) })
			b.clearWorkerID(tc, workerID)
			tc.cleanupMu.Unlock()
		}()
	})
	_, err := b.Exec(ctx, raceTask, recoverExecReq)
	<-done
	if err == nil || !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "not retried: context canceled") {
		t.Fatalf("err=%v", err)
	}
	if st := d.snapshot(); st.workerCreates() != 1 || len(st.starts) != 1 {
		t.Fatalf("created=%v starts=%v after cancellation", st.created, st.starts)
	}
}

// Docker refuses the exec but the runner did not remove that worker (stopped from outside
// the runner): not the sibling race, so it is not renewed here.
func TestExecIsNotRetriedWhenTheRunnerDidNotRemoveTheWorker(t *testing.T) {
	b, d, _, _ := raceBackend(t)
	onFirstCreate(b, func(workerID string) {
		d.set(func(d *lifecycleDocker) { d.containers[workerID] = "stopped" })
	})
	_, err := b.Exec(t.Context(), raceTask, recoverExecReq)
	if err == nil || !strings.Contains(err.Error(), "create exec: HTTP 409") || !strings.Contains(err.Error(), "was not removed by the runner") {
		t.Fatalf("err=%v", err)
	}
	if st := d.snapshot(); st.workerCreates() != 1 || len(st.starts) != 1 || st.execCreate != 2 {
		t.Fatalf("created=%v starts=%v exec creates=%d", st.created, st.starts, st.execCreate)
	}
}
