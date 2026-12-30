package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Tests of the staged ASM run-files ZIP (issue 239, D8).

type asmZipEnv struct {
	t       *testing.T
	s       *Server
	token   string
	run     *db.ASMRun
	rbase   string
	staging string
}

func newASMZipEnv(t *testing.T, name string, files map[string]string) *asmZipEnv {
	t.Helper()
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-zip-%'`) })
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-zip-"+name))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	run, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	for n, body := range files {
		if _, err := pg.PutASMRunArtifact(context.Background(), run.ID, n, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &asmZipEnv{t: t, s: s, token: token, run: run, rbase: "/api/asm/runs/" + strconv.FormatInt(run.ID, 10), staging: filepath.Join(s.m.dir, reportStagingDir)}
}

func (e *asmZipEnv) get(ctx context.Context, path, token string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	return w
}

func (e *asmZipEnv) assertNoStaging() {
	e.t.Helper()
	entries, err := os.ReadDir(e.staging)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		e.t.Fatal(err)
	}
	if len(entries) != 0 {
		e.t.Fatalf("staging directory holds %d leftover entries", len(entries))
	}
}

func (e *asmZipEnv) stagedNow() int {
	entries, _ := os.ReadDir(e.staging)
	return len(entries)
}

var asmZipSampleFiles = map[string]string{
	"actions.log": "line <script>alert(1)</script> www.example.test 192.0.2.7\n", "assets.json": `[{"host":"www.example.test"}]`,
	"findings.json": "[]", "changes.json": `{"new_findings":[]}`, "summary.md": "# s\n2001:db8::1\n", "coverage.json": `{"schema":"asm-coverage/1"}`,
}

// The staged archive has the bytes the in-memory build gave: same entries, same order, same time, same digests.
func TestASMZipStagedBytesUnchanged(t *testing.T) {
	e := newASMZipEnv(t, "bytes", asmZipSampleFiles)
	pg := e.s.m.pg
	var staged string
	asmZipObserver = func(path string, size int64) { staged = path }
	t.Cleanup(func() { asmZipObserver = nil })
	w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("zip = %d %v", w.Code, w.Header())
	}
	if got := w.Header().Get("Content-Length"); got != strconv.Itoa(w.Body.Len()) {
		t.Errorf("Content-Length %q, body %d bytes", got, w.Body.Len())
	}
	list, err := pg.ListASMRunArtifacts(context.Background(), e.run.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range list {
		names = append(names, l.Name)
		if w.Header().Get("X-Artifact-SHA256-"+l.Name) != l.SHA256 {
			t.Errorf("header for %s = %q, want %s", l.Name, w.Header().Get("X-Artifact-SHA256-"+l.Name), l.SHA256)
		}
	}
	var want bytes.Buffer
	load := func(n string) (*db.ASMArtifact, error) {
		return &db.ASMArtifact{Name: n, Content: []byte(asmZipSampleFiles[n])}, nil
	}
	if err := writeASMZip(&want, names, load, e.run.StartedAt); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Body.Bytes(), want.Bytes()) {
		t.Fatalf("staged archive differs from the reference build (%d vs %d bytes)", w.Body.Len(), want.Len())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range zr.File {
		if f.Name != names[i] {
			t.Errorf("entry %d = %s, want %s", i, f.Name, names[i])
		}
	}
	if staged == "" {
		t.Fatal("the archive was not staged on disk")
	}
	if _, err := os.Stat(staged); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staging file still there after the response: %v", err)
	}
	e.assertNoStaging()
}

// Nothing is staged for a request that is refused or has nothing to serve.
func TestASMZipNoStagingBeforeChecks(t *testing.T) {
	e := newASMZipEnv(t, "auth", nil)
	if w := e.get(context.Background(), e.rbase+"/artifacts.zip", ""); w.Code != 401 {
		t.Errorf("no token = %d, want 401", w.Code)
	}
	if w := e.get(context.Background(), e.rbase+"/artifacts.zip", "not-a-token"); w.Code != 401 {
		t.Errorf("bad token = %d, want 401", w.Code)
	}
	e.assertNoStaging()
	if w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token); w.Code != 404 {
		t.Errorf("run without files = %d, want 404", w.Code)
	}
	if w := e.get(context.Background(), "/api/asm/runs/999999999/artifacts.zip", e.token); w.Code != 404 {
		t.Errorf("missing run = %d, want 404", w.Code)
	}
	e.assertNoStaging()
}

// A failure while the archive is built is an error answer with no archive, and nothing stays on disk.
func TestASMZipBuildFailureLeavesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		point string
		after int32 // calls of the point that succeed first
	}{{"first write", "write", 0}, {"first read", "read", 0}, {"read of the third file", "read", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newASMZipEnv(t, "fail", asmZipSampleFiles)
			var calls, sawFile int32
			asmZipHook = func(point string) error {
				if e.stagedNow() > 0 {
					atomic.StoreInt32(&sawFile, 1)
				}
				if point != tc.point {
					return nil
				}
				if atomic.AddInt32(&calls, 1) > tc.after {
					return errors.New("injected failure")
				}
				return nil
			}
			t.Cleanup(func() { asmZipHook = nil })
			w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token)
			if w.Code != 500 || w.Header().Get("Content-Type") == "application/zip" || w.Header().Get("X-Artifact-SHA256-actions.log") != "" {
				t.Fatalf("answer = %d %v %q", w.Code, w.Header(), w.Body)
			}
			if _, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len())); err == nil {
				t.Error("a partial archive was sent")
			}
			if strings.Contains(w.Body.String(), "injected") {
				t.Errorf("the internal error text reached the client: %s", w.Body)
			}
			if tc.point == "read" && tc.after > 0 && atomic.LoadInt32(&sawFile) == 0 {
				t.Error("the build never had a staging file, so the cleanup was not exercised")
			}
			e.assertNoStaging()
		})
	}
}

// A request cancelled in the middle of the build leaves no staging file.
func TestASMZipCancelledRequestLeavesNothing(t *testing.T) {
	e := newASMZipEnv(t, "cancel", asmZipSampleFiles)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var reads int32
	asmZipHook = func(point string) error {
		if point == "read" && atomic.AddInt32(&reads, 1) == 3 {
			cancel()
		}
		return nil
	}
	t.Cleanup(func() { asmZipHook = nil })
	w := e.get(ctx, e.rbase+"/artifacts.zip", e.token)
	if w.Code == 200 {
		t.Fatalf("a cancelled request got 200")
	}
	if w.Header().Get("Content-Type") == "application/zip" {
		t.Fatalf("a cancelled request got an archive")
	}
	e.assertNoStaging()
}

// Only asmZipMaxActive builds run at once; the next request is answered 503 with Retry-After, and the slot is free again
// when a build is done. Barriers order the requests, no sleeps.
func TestASMZipConcurrencyBound(t *testing.T) {
	e := newASMZipEnv(t, "slots", asmZipSampleFiles)
	oldSlots := asmZipSlots
	asmZipSlots = make(chan struct{}, 1)
	t.Cleanup(func() { asmZipSlots = oldSlots })
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	asmZipHook = func(point string) error {
		if point == "read" {
			once.Do(func() { close(entered); <-release })
		}
		return nil
	}
	t.Cleanup(func() { asmZipHook = nil })
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- e.get(context.Background(), e.rbase+"/artifacts.zip", e.token) }()
	<-entered
	w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || w.Header().Get("Content-Type") == "application/zip" {
		t.Errorf("second request while the slot is taken = %d %v", w.Code, w.Header())
	}
	close(release)
	if w := <-first; w.Code != 200 {
		t.Errorf("first request = %d", w.Code)
	}
	if w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token); w.Code != 200 {
		t.Errorf("request after the slot was released = %d", w.Code)
	}
	e.assertNoStaging()
}

// Opt-in (ARTEX_ASM_ZIP_MAX=1): every file at its cap, with content that does not compress, so the archive is as large as
// it gets. Reports the peak Go heap and the staged size.
func TestASMZipMaximumFixtureMeasured(t *testing.T) {
	if os.Getenv("ARTEX_ASM_ZIP_MAX") != "1" {
		t.Skip("set ARTEX_ASM_ZIP_MAX=1 to run the maximum-size measurement")
	}
	e := newASMZipEnv(t, "max", nil)
	rng := rand.New(rand.NewSource(1))
	total := 0
	for _, n := range db.ASMArtifactNames {
		size := db.ASMJSONArtifactMaxBytes
		if n == "actions.log" {
			size = db.ASMActionsLogMaxBytes
		}
		buf := make([]byte, size)
		rng.Read(buf)
		if _, err := e.s.m.pg.PutASMRunArtifact(context.Background(), e.run.ID, n, buf); err != nil {
			t.Fatal(err)
		}
		total += size
	}
	var staged int64
	asmZipObserver = func(_ string, size int64) { staged = size }
	t.Cleanup(func() { asmZipObserver = nil })
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()
	// A writer that drops the body, so the recorder does not count the archive as heap.
	r := httptest.NewRequest(http.MethodGet, e.rbase+"/artifacts.zip", nil)
	r.Header.Set("Authorization", "Bearer "+e.token)
	rw := &discardResponse{h: http.Header{}}
	e.s.Handler().ServeHTTP(rw, r)
	close(stop)
	<-done
	if rw.code != 200 {
		t.Fatalf("answer = %d", rw.code)
	}
	if rw.n != staged {
		t.Errorf("sent %d bytes, staged %d", rw.n, staged)
	}
	t.Logf("stored artifacts %d MiB; staged archive %d MiB; heap before %d MiB, peak during the request %d MiB",
		total>>20, staged>>20, base.HeapAlloc>>20, peak.Load()>>20)
	e.assertNoStaging()
}

type discardResponse struct {
	h    http.Header
	code int
	n    int64
}

func (d *discardResponse) Header() http.Header { return d.h }
func (d *discardResponse) WriteHeader(c int)   { d.code = c }
func (d *discardResponse) Write(p []byte) (int, error) {
	if d.code == 0 {
		d.code = 200
	}
	d.n += int64(len(p))
	return len(p), nil
}

// A file deleted between the list and the read gives the 404 of a missing file, not a 500, and leaves nothing behind.
func TestASMZipFileDeletedDuringBuild(t *testing.T) {
	e := newASMZipEnv(t, "gone", asmZipSampleFiles)
	var once sync.Once
	asmZipHook = func(point string) error {
		var err error
		if point == "read" {
			once.Do(func() {
				_, err = e.s.m.pg.Exec(`DELETE FROM asm_run_artifacts WHERE run_id=$1 AND name='summary.md'`, e.run.ID)
			})
		}
		return err
	}
	t.Cleanup(func() { asmZipHook = nil })
	w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token)
	if w.Code != 404 || w.Header().Get("Content-Type") == "application/zip" {
		t.Fatalf("answer = %d %v %q", w.Code, w.Header(), w.Body)
	}
	e.assertNoStaging()
}

// A build that overruns its deadline while the client is still connected is a 503 with nothing left on disk.
func TestASMZipDeadlineExceeded(t *testing.T) {
	e := newASMZipEnv(t, "deadline", asmZipSampleFiles)
	old := asmZipDeadline
	asmZipDeadline = time.Millisecond
	t.Cleanup(func() { asmZipDeadline = old })
	asmZipHook = func(point string) error {
		if point == "read" {
			time.Sleep(20 * time.Millisecond) // longer than the deadline, so the next read sees it
		}
		return nil
	}
	t.Cleanup(func() { asmZipHook = nil })
	w := e.get(context.Background(), e.rbase+"/artifacts.zip", e.token)
	if w.Code != 503 || w.Header().Get("Content-Type") == "application/zip" {
		t.Fatalf("answer = %d %v %q", w.Code, w.Header(), w.Body)
	}
	e.assertNoStaging()
}

// Opt-in (ARTEX_ASM_ZIP_MAX=1): two maximum-size exports at once (issue 603). Both builds hold their slot and are past
// their first read before either goes on, so they overlap; a third request during the overlap is answered 503. Reports
// the peak Go heap (sampled every 20 ms) and the peak RSS of the test process (VmHWM, reset after the fixture is stored).
func TestASMZipTwoMaximumExportsMeasured(t *testing.T) {
	if os.Getenv("ARTEX_ASM_ZIP_MAX") != "1" {
		t.Skip("set ARTEX_ASM_ZIP_MAX=1 to run the maximum-size measurement")
	}
	e := newASMZipEnv(t, "max2", nil)
	rng := rand.New(rand.NewSource(1))
	total := 0
	for _, n := range db.ASMArtifactNames {
		size := db.ASMJSONArtifactMaxBytes
		if n == "actions.log" {
			size = db.ASMActionsLogMaxBytes
		}
		buf := make([]byte, size)
		rng.Read(buf)
		if _, err := e.s.m.pg.PutASMRunArtifact(context.Background(), e.run.ID, n, buf); err != nil {
			t.Fatal(err)
		}
		total += size
	}
	var mu sync.Mutex
	var staged []int64
	asmZipObserver = func(_ string, size int64) { mu.Lock(); staged = append(staged, size); mu.Unlock() }
	t.Cleanup(func() { asmZipObserver = nil })
	// Rendezvous at the first read of each build.
	var entered atomic.Int32
	both := make(chan struct{})
	asmZipHook = func(point string) error {
		if point != "read" {
			return nil
		}
		if entered.Add(1) == 2 {
			close(both)
		}
		<-both
		return nil
	}
	t.Cleanup(func() { asmZipHook = nil })

	debug.FreeOSMemory()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	rssReset := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0) == nil
	rssBase := procStatusKiB(t, "VmRSS")
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()
	serve := func() *discardResponse {
		r := httptest.NewRequest(http.MethodGet, e.rbase+"/artifacts.zip", nil)
		r.Header.Set("Authorization", "Bearer "+e.token)
		rw := &discardResponse{h: http.Header{}}
		e.s.Handler().ServeHTTP(rw, r)
		return rw
	}
	results := make(chan *discardResponse, 2)
	start := time.Now()
	for i := 0; i < 2; i++ {
		go func() { results <- serve() }()
	}
	<-both
	if third := serve(); third.code != http.StatusServiceUnavailable {
		t.Errorf("third request during the overlap = %d, want 503", third.code)
	}
	for i := 0; i < 2; i++ {
		if rw := <-results; rw.code != 200 {
			t.Errorf("export %d answer = %d", i, rw.code)
		}
	}
	elapsed := time.Since(start)
	close(stop)
	<-done
	if len(staged) != 2 {
		t.Fatalf("staged %d archives, want 2", len(staged))
	}
	hwm := procStatusKiB(t, "VmHWM")
	t.Logf("two concurrent exports: stored artifacts %d MiB per run; staged archives %d MiB and %d MiB; heap before %d MiB, peak heap during the requests %d MiB (20 ms sampling); RSS before %d MiB, peak RSS %d MiB (VmHWM, reset=%v); %s",
		total>>20, staged[0]>>20, staged[1]>>20, base.HeapAlloc>>20, peak.Load()>>20, rssBase>>10, hwm>>10, rssReset, elapsed.Round(time.Millisecond))
	e.assertNoStaging()
}

// procStatusKiB returns a kB field of /proc/self/status, or 0 where there is none.
func procStatusKiB(t *testing.T, field string) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			return n
		}
	}
	return 0
}
