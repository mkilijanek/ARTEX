package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
)

// Runs of the server that write under the data directory outside the task loops: Manager.Close cancels them and waits.

func closeWaitsForRun(t *testing.T, f *shutdownFixture, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	awaitSignal(t, f.prov.entered, "the model call")
	closed := make(chan error, 1)
	go func() { closed <- f.m.Close() }()
	awaitSignal(t, f.prov.cancelled, "Close to cancel the run")
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while the run was still in its model call", err)
	case <-time.After(500 * time.Millisecond):
	}
	f.prov.open()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(engineCloseTestWait):
		t.Fatal("Close did not return after the run ended")
	}
	awaitSignal(t, done, "the run to return")
}

// newShutdownServer is a Server on the fixture's Manager and Engine with the held provider as its model. It is built
// without New, so that no loop of another test's task starts.
func newShutdownServer(f *shutdownFixture) *Server {
	s := &Server{ctx: context.Background(), m: f.m, engine: f.e, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, llmOn: true, llmProv: f.prov}
	tx := transcript.NewStore(filepath.Join(f.m.dir, "transcripts"))
	s.chatAgent = agent.NewChatAgent(f.prov, "held", f.m.dir, tx, 10000)
	s.taskAgents = map[string]*taskAgentBundle{f.task.ID: {
		runtime: &taskLLMRuntime{s: s, taskID: f.task.ID, agentKey: "goals"},
		main:    agent.NewMainAgent(f.prov, "held", f.m.dir, tx, 10000, 1),
	}}
	return s
}

func TestManagerCloseWaitsForGoalDecomposition(t *testing.T) {
	f := newShutdownFixture(t)
	s := newShutdownServer(f)
	closeWaitsForRun(t, f, func() { s.startTaskEngine(f.task) })
	// Nothing starts after Close.
	s.startTaskEngine(f.task)
	if c := f.prov.calls.Load(); c != 1 {
		t.Errorf("%d model calls, want 1", c)
	}
}

func TestManagerCloseWaitsForConversationTurn(t *testing.T) {
	f := newShutdownFixture(t)
	s := newShutdownServer(f)
	c, err := f.m.pg.CreateConversation("mainagent", "engine shutdown", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.check.DeleteConversation(c.ID) })
	closeWaitsForRun(t, f, func() { s.runConversationSync(c, "hi", s.convBusyKey(c.ID)) })
	s.runConversationSync(c, "again", s.convBusyKey(c.ID))
	if calls := f.prov.calls.Load(); calls != 1 {
		t.Errorf("%d model calls, want 1", calls)
	}
}

func TestManagerCloseWaitsForTaskChatTurn(t *testing.T) {
	f := newShutdownFixture(t)
	s := newShutdownServer(f)
	turnDone := make(chan error, 1)
	closeWaitsForRun(t, f, func() {
		turn := taskChatTurn{Message: "hi", Done: func(_ string, err error) { turnDone <- err }}
		if mode, _, err := s.startTaskChat(f.task, turn); err != nil || mode != "llm" {
			t.Errorf("startTaskChat: mode %q, %v", mode, err)
			return
		}
		if err := <-turnDone; err != error(agent.AbortShutdown) {
			t.Errorf("the turn ended with %v, want %v", err, agent.AbortShutdown)
		}
	})
}
