package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const dockerRefusal = "OCI runtime exec failed: exec failed: cannot exec in a stopped container"

// raceDocker is an engine with state: every container has its own ID, a name is free again only after the removal, an
// exec belongs to one container, and a command is logged when it starts. The command name picks its behaviour:
// "hang*" runs until its container is removed, "forge" ran but looks like a refused exec, "refused" gets 409 on its
// start request, "dying" gets 200 and the refusal in the output stream, as a container that is just being removed gives.
type raceDocker struct {
	mu         sync.Mutex
	n          int
	containers map[string]chan struct{} // ID -> closed on removal
	names      map[string]string        // name -> ID
	execs      map[string][2]string     // exec ID -> container ID, command
	created    map[string]int           // command -> exec create requests
	startReqs  map[string]int           // command -> exec start requests
	ran        map[string][]string      // command -> container IDs it started in
	begun      map[string]bool          // exec ID -> Docker has handled its start request
	running    map[string]bool          // exec ID -> its "hang" command is still running
	workers    []string                 // IDs of all workers ever created
	execStatus int                      // answer exec creates with this status
	hook       func(event string)       // called before the request is handled, without the lock
	hanging    chan struct{}            // one value per started "hang"
}

func (d *raceDocker) alive(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.containers[id] != nil
}

func (d *raceDocker) event(e string) {
	if d.hook != nil {
		d.hook(e)
	}
}

func (d *raceDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	part := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	id, op := "", r.Method+" "+part[0]
	if len(part) > 1 {
		id = part[1]
	}
	if len(part) > 2 {
		op += " " + part[2]
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/networks": // the list of networks (the host gateways the proxy never reaches)
		_, _ = w.Write([]byte("[]"))
	case op == "GET networks":
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{
			LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(id, DefaultTaskNetPrefix)}})
	case part[0] == "networks":
		w.WriteHeader(http.StatusNoContent)
	case op == "POST containers" && id == "create":
		d.mu.Lock()
		defer d.mu.Unlock()
		name := r.URL.Query().Get("name")
		if d.names[name] != "" {
			http.Error(w, "name in use", http.StatusConflict)
			return
		}
		d.n++
		cid := fmt.Sprintf("%s#%d", name, d.n)
		d.names[name], d.containers[cid] = cid, make(chan struct{})
		if strings.HasPrefix(name, "artex-worker-") {
			d.workers = append(d.workers, cid)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": cid})
	case op == "POST containers start":
		d.event("check " + id)
		if !d.alive(id) {
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case op == "DELETE containers":
		d.event("remove " + id)
		d.mu.Lock()
		defer d.mu.Unlock()
		if cid := d.names[id]; cid != "" {
			id = cid
		}
		if d.containers[id] == nil {
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		close(d.containers[id])
		delete(d.containers, id)
		delete(d.names, id[:strings.Index(id, "#")])
		w.WriteHeader(http.StatusNoContent)
	case op == "POST containers exec":
		var spec struct{ Cmd []string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		cmd := spec.Cmd[len(spec.Cmd)-1]
		d.mu.Lock()
		d.created[cmd]++
		d.mu.Unlock()
		d.event("create " + cmd)
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.execStatus != 0 && !strings.HasPrefix(cmd, "hang") {
			http.Error(w, "refused", d.execStatus)
			return
		}
		if d.containers[id] == nil {
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		d.n++
		eid := fmt.Sprintf("exec-%d", d.n)
		d.execs[eid] = [2]string{id, cmd}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": eid})
	case op == "POST exec start":
		d.mu.Lock()
		cmd := d.execs[id][1]
		d.mu.Unlock()
		d.event("start " + cmd) // the request has reached Docker, which has not started anything yet
		d.mu.Lock()
		cid := d.execs[id][0]
		removed := d.containers[cid]
		d.startReqs[cmd]++
		if removed != nil && cmd != "refused" && cmd != "dying" {
			d.ran[cmd] = append(d.ran[cmd], cid)
			d.begun[id] = true
		}
		if removed != nil && strings.HasPrefix(cmd, "hang") {
			d.running[id] = true
		}
		d.mu.Unlock()
		switch {
		case removed == nil:
			http.Error(w, "no such exec instance", http.StatusNotFound)
			return
		case cmd == "refused":
			http.Error(w, "container is not running", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusOK)
		if cmd == "forge" || cmd == "dying" {
			_, _ = w.Write(append(binary.BigEndian.AppendUint32([]byte{2, 0, 0, 0}, uint32(len(dockerRefusal))), dockerRefusal...))
		}
		if cmd == "cut" { // the stream ends inside a frame header
			_, _ = w.Write([]byte{1, 0, 0, 0})
		}
		if strings.HasPrefix(cmd, "hang") {
			w.(http.Flusher).Flush()
			if cmd == "hang" {
				d.hanging <- struct{}{}
			}
			d.event("run " + cmd)
			select {
			case <-removed:
			case <-r.Context().Done():
			}
			d.mu.Lock()
			d.running[id] = false
			d.mu.Unlock()
		}
	case op == "GET exec json":
		d.mu.Lock()
		cid, cmd := d.execs[id][0], d.execs[id][1]
		begun, running := d.begun[id], d.running[id]
		d.mu.Unlock()
		d.event("inspect " + cmd)
		if !d.alive(cid) || cmd == "dying" {
			http.Error(w, "no such exec instance", http.StatusNotFound)
			return
		}
		if !begun || running || cmd == "still-running" { // as Docker: created only, or running: no exit code
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": nil, "Running": begun && (running || cmd == "still-running")})
			return
		}
		code := 0
		if cmd == "forge" {
			code = 128
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": code, "Running": false})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newRace(t *testing.T) (*DockerBackend, *raceDocker) {
	t.Helper()
	d := &raceDocker{containers: map[string]chan struct{}{}, names: map[string]string{}, execs: map[string][2]string{},
		created: map[string]int{}, startReqs: map[string]int{}, ran: map[string][]string{}, begun: map[string]bool{},
		running: map[string]bool{}, hanging: make(chan struct{}, 100)}
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	return b, d
}

func raceExec(ctx context.Context, b *DockerBackend, id, cmd string) (ExecResponse, error) {
	return b.Exec(ctx, id, ExecRequest{Argv: []string{cmd}, TimeoutMS: 60000, Workdir: "/workspace"})
}

// cancelSibling runs a sibling command in the task's worker and cancels it. It returns when the runner has removed the
// worker for it.
func cancelSibling(b *DockerBackend, d *raceDocker, id string) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = raceExec(ctx, b, id, "hang")
	}()
	select {
	case <-d.hanging:
	case <-done: // it lost both attempts to other cancelled siblings
	}
	cancel()
	<-done
}

// The race itself: a cancelled sibling takes the worker away between the victim's worker check and its start request.
// The victim runs exactly once, on a new worker. Docker answers the victim's exec create with 404 when the removal is
// over, and still with 201 while it is running.
func TestExecMovesToANewWorkerWhenASiblingRemovedItsWorker(t *testing.T) {
	for _, id := range []string{"7", "retest-7"} {
		for _, dying := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s dying=%v", id, dying), func(t *testing.T) {
				b, d := newRace(t)
				var first, begun sync.Once
				removing, answered := make(chan struct{}), make(chan struct{})
				d.hook = func(e string) {
					if dying && strings.HasPrefix(e, "remove artex-worker-"+id+"#") {
						begun.Do(func() { close(removing) })
						<-answered
					}
					if e == "create victim" {
						first.Do(func() {
							if !dying {
								cancelSibling(b, d, id)
								return
							}
							go cancelSibling(b, d, id)
							<-removing
							close(answered)
						})
					}
				}
				if _, err := raceExec(t.Context(), b, id, "victim"); err != nil {
					t.Fatalf("the exec failed because of its sibling: %v", err)
				}
				if len(d.workers) != 2 || d.alive(d.workers[0]) || !d.alive(d.workers[1]) {
					t.Fatalf("workers %v, want the first removed and the second in use", d.workers)
				}
				if got := d.ran["victim"]; !slices.Equal(got, d.workers[1:]) {
					t.Fatalf("the command ran in %v, want once in %s", got, d.workers[1])
				}
				// The Docker calls of the renewal: two exec creates (one per worker), one start request.
				if d.created["victim"] != 2 || d.startReqs["victim"] != 1 {
					t.Fatalf("%d exec creates, %d start requests; want 2 and 1", d.created["victim"], d.startReqs["victim"])
				}
			})
		}
	}
}

// Once the start request is sent the command may have run, whatever it printed or returned: it is never repeated, and
// an unproven end still removes the worker.
func TestExecIsNeverRepeatedAfterItsStartRequest(t *testing.T) {
	for _, c := range []struct {
		name, cmd, siblingAt string
		ran                  int
		wantErr              bool
	}{
		{"ran, looks like a refusal", "forge", "", 1, false},
		{"ran, looks like a refusal, worker removed afterwards", "forge", "inspect forge", 1, true},
		{"worker removed while it runs", "hang-victim", "run hang-victim", 1, true},
		{"start refused", "refused", "", 0, true},
		{"start accepted by a dying container", "dying", "", 0, true},
		// The outcome after the start request is unknown: never retried, the worker is removed.
		{"stream cut", "cut", "", 1, true},
		{"still running after its stream ended", "still-running", "", 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, d := newRace(t)
			d.hook = func(e string) {
				if e == c.siblingAt {
					cancelSibling(b, d, "7")
				}
			}
			resp, err := raceExec(t.Context(), b, "7", c.cmd)
			if (err != nil) != c.wantErr || (err == nil && (resp.ExitCode != 128 || resp.Stderr != dockerRefusal)) {
				t.Fatalf("response %+v, error %v", resp, err)
			}
			if d.created[c.cmd] != 1 || d.startReqs[c.cmd] != 1 || len(d.ran[c.cmd]) != c.ran {
				t.Fatalf("%d creates, %d start requests, ran in %v", d.created[c.cmd], d.startReqs[c.cmd], d.ran[c.cmd])
			}
			if d.alive(d.workers[0]) == c.wantErr {
				t.Fatalf("worker alive = %v after error %v", !c.wantErr, err)
			}
		})
	}
}

// A cancel, Kill or Delete that comes while Docker answers the exec create wins: the command does not start, nothing is
// created for it, and a deleted task does not come back.
func TestExecDoesNotStartAfterCancelKillOrDelete(t *testing.T) {
	type env struct {
		b       *DockerBackend
		sibling func()
		cancel  func()
	}
	kill := func(e env) { _ = e.b.Kill(context.Background(), "7") }
	del := func(e env) { _ = e.b.Delete(context.Background(), "7") }
	for name, c := range map[string]struct {
		do         func(env)
		want       string
		keepWorker bool
	}{
		"sibling, then cancel": {func(e env) { e.sibling(); e.cancel() }, "context canceled", false},
		"sibling, then Kill":   {func(e env) { e.sibling(); kill(e) }, "was stopped", false},
		"Kill, then sibling":   {func(e env) { kill(e); e.sibling() }, "was stopped", false},
		"sibling, then Delete": {func(e env) { e.sibling(); del(e) }, "was deleted", false},
		"Delete":               {del, "was deleted", false},
		"cancel":               {func(e env) { e.cancel() }, "context canceled", true},
		"Kill":                 {kill, "was stopped", true},
		// The exec is created and waits for the lifecycle lock: nothing runs yet, so the siblings keep their worker.
		"cancel during the wait": {func(e env) {
			e.b.mu.Lock()
			tc := e.b.tasks["7"]
			e.b.mu.Unlock()
			tc.cleanupMu.Lock()
			go func() {
				time.Sleep(50 * time.Millisecond)
				e.cancel()
				tc.cleanupMu.Unlock()
			}()
		}, "context canceled", true},
	} {
		t.Run(name, func(t *testing.T) {
			b, d := newRace(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d.hook = func(e string) {
				if e == "create victim" {
					c.do(env{b, func() { cancelSibling(b, d, "7") }, cancel})
				}
			}
			_, err := raceExec(ctx, b, "7", "victim")
			if err == nil || !strings.Contains(err.Error(), c.want) || d.startReqs["victim"] != 0 || d.created["victim"] != 1 {
				t.Fatalf("error %v, %d creates, %d start requests", err, d.created["victim"], d.startReqs["victim"])
			}
			if len(d.workers) != 1 || d.alive(d.workers[0]) != c.keepWorker {
				t.Fatalf("workers %v, first alive = %v", d.workers, d.alive(d.workers[0]))
			}
			if deleted := strings.Contains(name, "Delete"); (b.WorkerCount() == 0) != deleted || (deleted && len(d.containers) != 0) {
				t.Fatalf("%d tracked tasks, containers %v", b.WorkerCount(), d.names)
			}
			if _, err := raceExec(t.Context(), b, "7", "later"); err != nil {
				t.Fatalf("a new exec after it: %v", err)
			}
		})
	}
}

// The second attempt is the last one, and its own failure is what the caller gets.
func TestExecGivesUpAfterTheSecondAttempt(t *testing.T) {
	for _, c := range []struct {
		name              string
		siblings, status  int
		creates, workers  int
		want              string
		wantWorkerMissing bool
	}{
		{"worker removed twice", 2, 0, 2, 2, "HTTP 404", true},
		{"second attempt fails for another reason", 1, 500, 2, 2, "HTTP 500", false},
		{"refused although the worker is still there", 0, 409, 1, 1, "HTTP 409", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, d := newRace(t)
			left := c.siblings
			d.hook = func(e string) {
				if e != "create victim" {
					return
				}
				if left > 0 {
					left--
					cancelSibling(b, d, "7")
					return
				}
				d.mu.Lock()
				d.execStatus = c.status
				d.mu.Unlock()
			}
			_, err := raceExec(t.Context(), b, "7", "victim")
			if err == nil || !strings.Contains(err.Error(), c.want) || errors.Is(err, ErrNotFound) != c.wantWorkerMissing {
				t.Fatalf("error %v, want %s", err, c.want)
			}
			if d.created["victim"] != c.creates || len(d.workers) != c.workers || d.startReqs["victim"] != 0 {
				t.Fatalf("%d creates, workers %v, %d start requests", d.created["victim"], d.workers, d.startReqs["victim"])
			}
		})
	}
}

// An exec cancelled before or during the check of its containers must not make the runner forget them: the next exec
// would replace the worker under its siblings, and Kill would find nothing to kill.
func TestCancelledExecKeepsTheRunningContainers(t *testing.T) {
	for _, at := range []string{"", "check artex-egress-", "check artex-worker-"} {
		b, d := newRace(t)
		if _, err := raceExec(t.Context(), b, "7", "first"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		if at == "" {
			cancel()
		}
		d.hook = func(e string) {
			if at != "" && strings.HasPrefix(e, at) {
				cancel()
				<-ctx.Done()
			}
		}
		if _, err := raceExec(ctx, b, "7", "victim"); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled at %q: %v", at, err)
		}
		if tc := b.tasks["7"]; tc.workerID != d.workers[0] || tc.proxyID == "" {
			t.Fatalf("cancelled at %q: the runner forgot its containers: %+v", at, tc)
		}
		cancel()
	}
}

// Many execs of one task, a third of them cancelled: no command starts twice, and Delete leaves nothing behind.
func TestParallelExecsStartAtMostOnce(t *testing.T) {
	b, d := newRace(t)
	var wg sync.WaitGroup
	for i := range 45 {
		wg.Go(func() {
			if i%3 == 0 {
				cancelSibling(b, d, "7")
				return
			}
			_, _ = raceExec(t.Context(), b, "7", fmt.Sprintf("cmd-%d", i))
		})
	}
	wg.Wait()
	for cmd, ids := range d.ran {
		if cmd != "hang" && len(ids) > 1 {
			t.Errorf("%s ran %d times", cmd, len(ids))
		}
	}
	if err := b.Delete(t.Context(), "7"); err != nil || len(d.containers) != 0 {
		t.Fatalf("delete: %v, containers left: %v", err, d.names)
	}
}

// #780 owner review P1: an exec that passed its last check before a Kill or Delete, and whose start request has not
// been handled by Docker yet, must not run after Kill or Delete returned. Kill cannot see it in its process scan, so it
// must remove the worker; Delete removes it anyway. A cancel in the same place removes the worker before Exec returns.
func TestNoCommandRunsAfterKillOrDeleteBetweenTheLastCheckAndStart(t *testing.T) {
	for _, stop := range []string{"Kill", "Delete", "cancel"} {
		t.Run(stop, func(t *testing.T) {
			b, d := newRace(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var stopErr error
			stopped := false
			d.hook = func(e string) {
				if e != "start victim" || stopped {
					return
				}
				switch stop {
				case "Kill":
					stopErr = b.Kill(context.Background(), "7")
				case "Delete":
					stopErr = b.Delete(context.Background(), "7")
				case "cancel":
					cancel()
				}
				stopped = true
				// Kill or Delete has returned: from here on the command must not run in the task's worker.
				if stop != "cancel" && d.alive(d.workers[0]) {
					t.Errorf("%s returned with the worker alive and the start request on its way", stop)
				}
			}
			_, err := raceExec(ctx, b, "7", "victim")
			if stopErr != nil {
				t.Fatalf("%s: %v", stop, stopErr)
			}
			if err == nil || d.created["victim"] != 1 || d.startReqs["victim"] != 1 {
				t.Fatalf("exec error %v, %d creates, %d start requests: want an error, no retry", err, d.created["victim"], d.startReqs["victim"])
			}
			if stop != "cancel" && len(d.ran["victim"]) != 0 {
				t.Fatalf("the command ran after %s returned: %v", stop, d.ran["victim"])
			}
			// Whatever Docker did with the start request, the worker it went to is gone once Exec returned.
			if len(d.workers) != 1 || d.alive(d.workers[0]) {
				t.Fatalf("workers %v, first alive = %v", d.workers, d.alive(d.workers[0]))
			}
			if deleted := stop == "Delete"; (b.WorkerCount() == 0) != deleted {
				t.Fatalf("%d tracked tasks after %s", b.WorkerCount(), stop)
			}
			if _, err := raceExec(t.Context(), b, "7", "later"); err != nil || len(d.ran["later"]) != 1 {
				t.Fatalf("a new exec after %s: %v, ran %v", stop, err, d.ran["later"])
			}
		})
	}
}

// Kill while a command runs: Docker may report an exec running before its process exists, so Kill does not trust the
// scan while an exec is past its last check. The worker is removed, the command ends with an error and is not retried;
// a Kill with no exec in flight still scans and keeps the worker.
func TestKillRemovesTheWorkerWhileAnExecIsPastItsCheck(t *testing.T) {
	b, d := newRace(t)
	done := make(chan error, 1)
	go func() {
		_, err := raceExec(t.Context(), b, "7", "hang")
		done <- err
	}()
	<-d.hanging
	if err := b.Kill(context.Background(), "7"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if err := <-done; err == nil {
		t.Fatal("the killed command reported success")
	}
	kill := strconv.Itoa(WorkerUID)
	d.mu.Lock()
	first, scans, hangCreates := d.workers[0], d.startReqs[kill], d.created["hang"]
	d.mu.Unlock()
	if d.alive(first) || scans != 0 || hangCreates != 1 {
		t.Fatalf("worker alive = %v, %d kill-uid scans, %d creates: want removal, no scan, no retry", d.alive(first), scans, hangCreates)
	}

	// Nothing in flight: the scan, and the new worker stays.
	if _, err := raceExec(t.Context(), b, "7", "later"); err != nil {
		t.Fatal(err)
	}
	if err := b.Kill(context.Background(), "7"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	d.mu.Lock()
	second, scans2 := d.workers[1], d.startReqs[kill]
	d.mu.Unlock()
	if !d.alive(second) || scans2 != 1 {
		t.Fatalf("worker alive = %v, %d kill-uid scans: want the scan and the worker kept", d.alive(second), scans2)
	}
}

// lastCheck registers the exec iff it passes, under the lifecycle lock: while Kill holds the lock the exec neither
// passes nor registers, and after Kill's stop it is refused with nothing registered.
func TestLastCheckRegistersOnlyUnderTheLockAndOnlyWhenItPasses(t *testing.T) {
	b, d := newRace(t)
	if _, err := raceExec(t.Context(), b, "7", "first"); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	tc := b.tasks["7"]
	stops := tc.stops
	b.mu.Unlock()
	registered := func() int {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(tc.starting)
	}

	f, err := b.lastCheck(t.Context(), tc, stops, d.workers[0], "exec-x", nil)
	if err != nil || f == nil || registered() != 1 {
		t.Fatalf("passing check: flight %v, error %v, %d registered", f, err, registered())
	}
	b.mu.Lock()
	delete(tc.starting, f)
	b.mu.Unlock()

	// Kill's stop comes while the exec waits for the lock (held as Kill holds it): refused, nothing registered.
	tc.cleanupMu.Lock()
	type res struct {
		f   *execFlight
		err error
	}
	out := make(chan res, 1)
	go func() {
		f, err := b.lastCheck(t.Context(), tc, stops, d.workers[0], "exec-y", nil)
		out <- res{f, err}
	}()
	if n := registered(); n != 0 {
		t.Fatalf("%d registered while the lock was held", n)
	}
	b.stopTask("7")
	tc.cleanupMu.Unlock()
	r := <-out
	if r.err == nil || !strings.Contains(r.err.Error(), "was stopped") || r.f != nil || registered() != 0 {
		t.Fatalf("after a stop: flight %v, error %v, %d registered", r.f, r.err, registered())
	}

	// A failed create and a changed worker are refused without registration; only the removal is renewable.
	if _, err := b.lastCheck(t.Context(), tc, tc.stops, d.workers[0], "exec-z", errors.New("create exec: HTTP 500")); err == nil || errors.Is(err, errWorkerRemoved) || registered() != 0 {
		t.Fatalf("create failure: %v, %d registered", err, registered())
	}
	if _, err := b.lastCheck(t.Context(), tc, tc.stops, "another-worker", "exec-w", nil); !errors.Is(err, errWorkerRemoved) || registered() != 0 {
		t.Fatalf("changed worker: %v, %d registered", err, registered())
	}
}
