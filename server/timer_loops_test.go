package server

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"
)

// timerLoopsDefault is the value of timerLoopsAtStart before TestMain turned it off: the production default.
var timerLoopsDefault bool

// withTimerLoops lets New start the Scheduler and the Notifier for the rest of the calling test. A test that opts in
// must cancel its server's context before it ends (newLiveTestServer does), or the loops outlive it.
func withTimerLoops(t *testing.T) {
	t.Helper()
	prev := timerLoopsAtStart.Load()
	timerLoopsAtStart.Store(true)
	t.Cleanup(func() { timerLoopsAtStart.Store(prev) })
}

// newLiveTestServer starts a server whose context stays live for the test and is cancelled when the test ends, after
// which it waits for the startup and archive goroutines that read the server's context. Use it in place of
// New(context.Background(), ...): such a server's loops would keep running against the shared database for the rest of
// the test binary (#719). Register the manager's Close before calling it, so the server stops while the pool is open.
func newLiveTestServer(t *testing.T, m *Manager, skillDir, dataDir, keyDir string, opts ...Option) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, skillDir, dataDir, keyDir, opts...)
	t.Cleanup(func() {
		cancel()
		s.archiveWG.Wait()
		if s.side != nil {
			<-s.side.done
		}
		s.startWG.Wait()
	})
	return s
}

// timerLoopFrames are the entry frames of the loops timerLoopsAtStart governs.
var timerLoopFrames = [][]byte{[]byte("server.(*Scheduler).Run("), []byte("server.(*Notifier).Run(")}

// liveTimerLoops counts the goroutines of this binary that run the Scheduler or the Notifier loop. A goroutine that
// was started but has not run yet is listed at its entry function, so a count taken right after New already sees it.
func liveTimerLoops() (scheduler, notifier int) {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		switch {
		case bytes.Contains(g, timerLoopFrames[0]):
			scheduler++
		case bytes.Contains(g, timerLoopFrames[1]):
			notifier++
		}
	}
	return scheduler, notifier
}

// waitTimerLoops waits until the counts are what the test expects; the loops leave at their next select once the
// context is cancelled.
func waitTimerLoops(t *testing.T, when string, wantScheduler, wantNotifier int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sc, nt := liveTimerLoops()
		if sc == wantScheduler && nt == wantNotifier {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d scheduler and %d notifier loops running, want %d and %d", when, sc, nt, wantScheduler, wantNotifier)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The production default: a server started by main runs the Scheduler and the Notifier.
func TestTimerLoopsStartByDefault(t *testing.T) {
	if !timerLoopsDefault {
		t.Fatal("timerLoopsAtStart is off by default: production New would not start the Scheduler and the Notifier")
	}
}

// With the switch on, as in production, New starts one Scheduler and one Notifier, and both stop with the server's
// context.
func TestNewStartsTimerLoopsWhenOn(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	withTimerLoops(t)
	sc0, nt0 := liveTimerLoops()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	waitTimerLoops(t, "after New", sc0+1, nt0+1)
	cancel()
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	waitTimerLoops(t, "after cancel", sc0, nt0)
}

// In the server test binary New leaves both loops off, also for a server whose context stays live, so no test server
// steps the schedules or the deliveries of another test (#719).
func TestNewLeavesTimerLoopsOffInTestBinary(t *testing.T) {
	if timerLoopsAtStart.Load() {
		t.Fatal("timerLoopsAtStart is on in the server test binary: TestMain must turn it off")
	}
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	sc0, nt0 := liveTimerLoops()
	td := t.TempDir()
	newLiveTestServer(t, m, td, td, td)
	if sc, nt := liveTimerLoops(); sc != sc0 || nt != nt0 {
		t.Fatalf("New started timer loops with the switch off: scheduler %d→%d, notifier %d→%d", sc0, sc, nt0, nt)
	}
}
