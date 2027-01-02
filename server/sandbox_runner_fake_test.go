package server

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/sandbox"
)

// fakeEngine is a stateful Docker Engine stub behind the real runner chain (sandbox.Client
// -> RunnerServer -> DockerBackend). It models what the retest lifecycle depends on:
// removing a container ends every exec running in it, an exec in a removed container is
// refused (404) and in a stopped one 409. The command of a user exec selects its behaviour:
//
//	hold:<k>         runs until Release(k) (exit 0, "released:<k>") or until its container
//	                 is removed (exit 137, killed with the container)
//	sleep124:<ms>    the exec wrapper's timeout: exit 124 after <ms>
//	late:<k>         its first exec create waits until its container is removed, then is
//	                 refused (404): the exec picked a worker that a sibling's cleanup removes
//	                 (#780); later creates and the run behave as "anything else"
//	anything else    exit 0, "ran:<container name>"
type fakeEngine struct {
	mu        sync.Mutex
	byID      map[string]*fakeContainer
	byName    map[string]string
	execs     map[string]*fakeExec
	release   map[string]chan struct{}
	created   []string // container names, in order
	removed   []string // container names, in order
	execRuns  []string // "<container name> <command>" of every user exec start
	stop      chan struct{}
	late      map[string]chan struct{} // closed when the first create of late:<k> is waiting
	createEnv map[string][]string      // container name -> Env of its latest create
	netList   string                   // answer of GET /networks; "" = no networks
}

type fakeContainer struct {
	id, name string
	running  bool
	gone     chan struct{}
}

type fakeExec struct {
	c       *fakeContainer
	argv    []string
	exit    *int
	running bool
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{byID: map[string]*fakeContainer{}, byName: map[string]string{}, execs: map[string]*fakeExec{}, release: map[string]chan struct{}{}, stop: make(chan struct{}), late: map[string]chan struct{}{}, createEnv: map[string][]string{}}
}

func (f *fakeEngine) holdChan(k string) chan struct{} {
	ch := f.release[k]
	if ch == nil {
		ch = make(chan struct{})
		f.release[k] = ch
	}
	return ch
}

// Release ends the exec running hold:<k> with exit 0.
func (f *fakeEngine) Release(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(f.holdChan(k))
}

func (f *fakeEngine) lookup(idOrName string) *fakeContainer {
	if c := f.byID[idOrName]; c != nil {
		return c
	}
	return f.byID[f.byName[idOrName]]
}

func (f *fakeEngine) snapshot() (created, removed, runs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.created...), append([]string(nil), f.removed...), append([]string(nil), f.execRuns...)
}

func (f *fakeEngine) alive(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byName[name] != ""
}

// waitRun waits until an exec of cmd has started in container name.
func (f *fakeEngine) waitRun(t *testing.T, name, cmd string) {
	t.Helper()
	want := name + " " + cmd
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		_, _, runs := f.snapshot()
		for _, r := range runs {
			if r == want {
				return
			}
		}
	}
	_, _, runs := f.snapshot()
	t.Fatalf("exec %q never started; runs=%v", want, runs)
}

func dockerStreamFrame(s string) []byte {
	b := make([]byte, 8+len(s))
	b[0] = 1
	binary.BigEndian.PutUint32(b[4:8], uint32(len(s)))
	copy(b[8:], s)
	return b
}

func (f *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		list := f.netList
		f.mu.Unlock()
		if list == "" {
			list = "[]"
		}
		_, _ = w.Write([]byte(list))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		name := strings.TrimPrefix(p, "/networks/")
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": strings.HasPrefix(name, sandbox.DefaultTaskNetPrefix),
			"Labels": map[string]string{sandbox.LabelManagedBy: sandbox.ManagedByRunner, sandbox.LabelTask: strings.TrimPrefix(name, sandbox.DefaultTaskNetPrefix)}})
	case strings.HasPrefix(p, "/networks/"):
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/create":
		name := r.URL.Query().Get("name")
		var spec struct{ Env []string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.createEnv[name] = spec.Env
		c := &fakeContainer{id: name + "#" + strconv.Itoa(len(f.created)), name: name, gone: make(chan struct{})}
		f.byID[c.id], f.byName[name] = c, c.id
		f.created = append(f.created, name)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": c.id})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		c := f.lookup(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start"))
		if c != nil {
			c.running = true
		}
		f.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		c := f.lookup(strings.TrimPrefix(p, "/containers/"))
		if c != nil {
			delete(f.byID, c.id)
			delete(f.byName, c.name)
			f.removed = append(f.removed, c.name)
			close(c.gone)
		}
		f.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		c := f.lookup(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec"))
		var body struct{ Cmd []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case c == nil:
			f.mu.Unlock()
			http.Error(w, `{"message":"No such container"}`, http.StatusNotFound)
			return
		case !c.running:
			f.mu.Unlock()
			http.Error(w, `{"message":"container is not running"}`, http.StatusConflict)
			return
		}
		if n := len(body.Cmd); n > 0 {
			if k, ok := strings.CutPrefix(body.Cmd[n-1], "late:"); ok && f.late[k] == nil {
				waiting := make(chan struct{})
				f.late[k] = waiting
				f.mu.Unlock()
				close(waiting)
				select {
				case <-c.gone:
				case <-f.stop:
				}
				http.Error(w, `{"message":"No such container"}`, http.StatusNotFound)
				return
			}
		}
		eid := "exec-" + strconv.Itoa(len(f.execs))
		f.execs[eid] = &fakeExec{c: c, argv: body.Cmd}
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": eid})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		e := f.execs[strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/start")]
		if e == nil {
			f.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		cmd := ""
		if n := len(e.argv); n > 0 {
			cmd = e.argv[n-1]
		}
		kill := len(e.argv) > 1 && e.argv[1] == "--kill-uid"
		if !kill {
			f.execRuns = append(f.execRuns, e.c.name+" "+cmd)
		}
		e.running = true
		var hold chan struct{}
		if k, ok := strings.CutPrefix(cmd, "hold:"); ok && !kill {
			hold = f.holdChan(k)
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		out, exit := "", 0
		switch {
		case kill:
		case hold != nil:
			select {
			case <-hold:
				out = "released:" + strings.TrimPrefix(cmd, "hold:")
			case <-e.c.gone:
				exit = 137
			case <-r.Context().Done(): // the runner dropped the stream; the process lives until its container goes
				select {
				case <-e.c.gone:
				case <-f.stop:
				}
				exit = 137
			case <-f.stop:
			}
		case strings.HasPrefix(cmd, "sleep124:"):
			ms, _ := strconv.Atoi(strings.TrimPrefix(cmd, "sleep124:"))
			time.Sleep(time.Duration(ms) * time.Millisecond)
			exit = 124
		default:
			out = "ran:" + e.c.name
		}
		if out != "" {
			_, _ = w.Write(dockerStreamFrame(out))
		}
		f.mu.Lock()
		e.running, e.exit = false, &exit
		f.mu.Unlock()
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		e := f.execs[strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/json")]
		if e == nil {
			f.mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body := map[string]any{"ExitCode": e.exit, "Running": e.running}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(body)
	default:
		f.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}
}

// lateWaiting waits until the first exec create of late:<k> is held.
func (f *fakeEngine) lateWaiting(t *testing.T, k string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		f.mu.Lock()
		ch := f.late[k]
		f.mu.Unlock()
		if ch != nil {
			<-ch
			return
		}
	}
	t.Fatalf("exec create of late:%s never arrived", k)
}

// newFakeRunner serves the real runner (RunnerServer over DockerBackend) against a fakeEngine
// and returns the panel's client for it.
func newFakeRunner(t *testing.T) (*sandbox.Client, *fakeEngine) {
	t.Helper()
	eng := newFakeEngine()
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ds := &http.Server{Handler: eng}
	go func() { _ = ds.Serve(ln) }()
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{SocketPath: sock, WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	rs, err := sandbox.NewRunnerServer("test-runner-token", "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(rs.Handler())
	t.Cleanup(func() {
		close(eng.stop)
		hs.Close()
		_ = ds.Close()
		_ = ln.Close()
	})
	return sandbox.NewClient(hs.URL, "test-runner-token"), eng
}

// proxyScope returns the ARTEX_SCOPE_CIDRS the latest egress proxy of task was created with.
func (f *fakeEngine) proxyScope(task string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	env, ok := f.createEnv["artex-egress-"+task]
	for _, kv := range env {
		if v, found := strings.CutPrefix(kv, "ARTEX_SCOPE_CIDRS="); found {
			return v, ok
		}
	}
	return "", ok
}
