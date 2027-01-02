package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// A cached per-profile chat agent holds the proxy address it was built with, so a change of the
// capture switch or the global proxy must drop it (F1 of the review of #1036).

const chatRebindProfile = int64(987654321) // no such row: the provider cache answers for it

// fetchModel answers each chat turn with one WebFetch of url, then keeps the tool's result.
type fetchModel struct {
	mu      sync.Mutex
	url     string
	results []string
	hold    chan struct{} // when set, the first request of a turn waits on it
	holding chan struct{}
}

func (f *fetchModel) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	done := func(text string) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, "end_turn", llm.Usage{}, nil
	}
	if len(req.Tools) == 0 || len(req.Messages) == 0 {
		return done("ok")
	}
	for _, b := range req.Messages[len(req.Messages)-1].Content {
		if b.Type == llm.BlockToolResult {
			raw, _ := json.Marshal(b.Content)
			f.mu.Lock()
			f.results = append(f.results, string(raw))
			f.mu.Unlock()
			return done("done")
		}
	}
	f.mu.Lock()
	url, hold, holding := f.url, f.hold, f.holding
	f.hold = nil
	f.mu.Unlock()
	if hold != nil {
		close(holding)
		<-hold
	}
	in, _ := json.Marshal(map[string]any{"url": url})
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call1", Name: "WebFetch", Input: in}}}, "tool_use", llm.Usage{}, nil
}

func (f *fetchModel) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, _, err := f.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, b := range msg.Content {
			switch b.Type {
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
					return
				}
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) ||
					!yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil)
	}
}

// turn runs one chat turn of ca and returns what its WebFetch call got.
func (f *fetchModel) turn(t *testing.T, ca *agent.ChatAgent, url string) string {
	t.Helper()
	f.mu.Lock()
	f.url = url
	before := len(f.results)
	f.mu.Unlock()
	session := fmt.Sprintf("rebind-%d", time.Now().UnixNano())
	if _, err := ca.Chat(context.Background(), "auto", session, "fetch", 4, time.Minute, false, func(db.Activity) {}); err != nil {
		t.Errorf("chat turn: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.results) != before+1 {
		t.Errorf("tool results: %v", f.results[before:])
		return ""
	}
	return f.results[before]
}

func chatRebindFixture(t *testing.T) (*Server, func(string), *fakeRecorder, *fetchModel) {
	t.Helper()
	s, put, rec := fakeRecorderServer(t)
	model := &fetchModel{}
	s.provCacheMu.Lock()
	s.provByProfile[chatRebindProfile] = &provEntry{prov: model, cfg: agent.ConfigFromEndpoint("anthropic", "m", "", "k", "", "")}
	s.provCacheMu.Unlock()
	return s, put, rec, model
}

const chatRebindName = "http://" + rebindName + "/chat"

func TestRecorderPathCachedChatAgentIsRebuiltOnCaptureOff(t *testing.T) {
	s, put, rec, model := chatRebindFixture(t)
	global := newFakeRecorder(t) // a global proxy: what a fetch by name uses once the recorder is out of the path
	put(`{"traffic_capture":true,"global_proxy":"http://` + global.addr + `"}`)
	old := s.chatAgentForProfile(chatRebindProfile)
	if out := model.turn(t, old, chatRebindName); !strings.Contains(out, "TARGET_RECORDER_NAME") {
		t.Fatalf("capture on: %s", out)
	}
	if s.chatAgentForProfile(chatRebindProfile) != old {
		t.Fatal("fixture: the agent is not cached")
	}
	put(`{"traffic_capture":false}`)
	fresh := s.chatAgentForProfile(chatRebindProfile)
	if fresh == old {
		t.Fatal("capture off kept the cached chat agent")
	}
	if out := model.turn(t, fresh, chatRebindName); !strings.Contains(out, "recorder-ok") {
		t.Fatalf("capture off: a host name was not fetched: %s", out)
	}
	if len(rec.seen()) != 0 || len(global.seen()) != 1 {
		t.Fatalf("recorder %v, global proxy %v", rec.seen(), global.seen())
	}
}

func TestRecorderPathCachedChatAgentFollowsTheGlobalProxy(t *testing.T) {
	s, put, _, model := chatRebindFixture(t)
	first, second := newFakeRecorder(t), newFakeRecorder(t)
	put(`{"traffic_capture":false,"global_proxy":"http://` + first.addr + `"}`)
	old := s.chatAgentForProfile(chatRebindProfile)
	model.turn(t, old, chatRebindName)
	put(`{"global_proxy":"http://` + second.addr + `"}`)
	fresh := s.chatAgentForProfile(chatRebindProfile)
	if fresh == old {
		t.Fatal("a new global proxy kept the cached chat agent")
	}
	model.turn(t, fresh, chatRebindName)
	if len(first.seen()) != 1 || len(second.seen()) != 1 {
		t.Fatalf("first %v, second %v", first.seen(), second.seen())
	}
}

// A turn in flight keeps its agent, ends normally and is still refused on the recorder path;
// the next turn gets the new agent.
func TestRecorderPathChatTurnInFlightDuringCaptureOff(t *testing.T) {
	s, put, rec, model := chatRebindFixture(t)
	global := newFakeRecorder(t)
	put(`{"traffic_capture":true,"global_proxy":"http://` + global.addr + `"}`)
	old := s.chatAgentForProfile(chatRebindProfile)
	model.mu.Lock()
	model.hold, model.holding = make(chan struct{}), make(chan struct{})
	hold, holding := model.hold, model.holding
	model.mu.Unlock()
	var got string
	done := make(chan struct{})
	go func() { defer close(done); got = model.turn(t, old, chatRebindName) }()
	<-holding
	put(`{"traffic_capture":false}`)
	close(hold)
	<-done
	if !strings.Contains(got, "TARGET_RECORDER_NAME") || len(rec.seen()) != 0 || len(global.seen()) != 0 {
		t.Fatalf("turn in flight: %s; recorder %v, global %v", got, rec.seen(), global.seen())
	}
	if out := model.turn(t, s.chatAgentForProfile(chatRebindProfile), chatRebindName); !strings.Contains(out, "recorder-ok") || len(global.seen()) != 1 {
		t.Fatalf("next turn: %s", out)
	}
}

// A settings request that fails on a later field still rebuilds the global chat agent.
func TestRecorderPathGlobalChatAgentRebuiltWhenALaterFieldIsRefused(t *testing.T) {
	s, put, _ := fakeRecorderServer(t)
	put(`{"traffic_capture":true}`)
	s.cfgMu.Lock()
	s.llmCfg, s.llmOn = agent.ConfigFromEndpoint("anthropic", "m", "", "k", "", ""), true
	s.cfgMu.Unlock()
	before := s.chatAgentRef()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"traffic_capture":false,"global_proxy":"nonsense"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || s.m.TrafficEnabled() {
		t.Fatalf("fixture: %d %s", w.Code, w.Body.String())
	}
	if s.chatAgentRef() == before {
		t.Fatal("the global chat agent kept the recorder after capture was switched off")
	}
}
