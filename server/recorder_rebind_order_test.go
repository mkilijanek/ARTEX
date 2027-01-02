package server

import (
	"strings"
	"testing"
	"time"
)

// A global proxy is changed while its predecessor was verified remote: at the moment the
// recorder switches upstream, names are refused already, and no other registration can restore
// the previous state until the change has been registered.
func TestRecorderPathRefusedWhileTheGlobalProxyChanges(t *testing.T) {
	s, put, rec := fakeRecorderServer(t)
	recorder := "http://" + rec.addr
	name := "http://" + rebindName + "/"
	put(`{"traffic_capture":true,"global_proxy":"` + rebindRemoteProxy + `"}`)
	if err := checkAt(recorder, name); err != nil {
		t.Fatalf("verified remote proxy: %v", err)
	}
	prev := applyGlobalProxy
	t.Cleanup(func() { applyGlobalProxy = prev })
	registered := make(chan struct{})
	applyGlobalProxy = func(m *Manager, raw string) error {
		go func() { s.registerTargetPolicy(); close(registered) }()
		select {
		case <-registered:
			t.Error("another registration ran while the proxy was being changed")
		case <-time.After(500 * time.Millisecond):
		}
		if err := checkAt(recorder, name); err == nil || !strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
			t.Errorf("while the proxy is being changed: %v", err)
		}
		return prev(m, raw)
	}
	put(`{"global_proxy":""}`)
	<-registered
	if err := checkAt(recorder, name); err == nil || !strings.Contains(err.Error(), "TARGET_RECORDER_NAME") {
		t.Errorf("after the change: %v", err)
	}
}

// An agent being built while the switch changes is not cached with what it read before.
func TestRecorderPathChatAgentBuiltAcrossAChangeIsDiscarded(t *testing.T) {
	s, put, rec, model := chatRebindFixture(t)
	global := newFakeRecorder(t)
	put(`{"traffic_capture":true,"global_proxy":"http://` + global.addr + `"}`)
	prev := chatAgentBuilt
	t.Cleanup(func() { chatAgentBuilt = prev })
	builds := 0
	chatAgentBuilt = func() {
		if builds++; builds == 1 {
			put(`{"traffic_capture":false}`)
		}
	}
	ca := s.chatAgentForProfile(chatRebindProfile)
	if builds != 2 || s.chatAgentForProfile(chatRebindProfile) != ca {
		t.Fatalf("builds = %d", builds)
	}
	if out := model.turn(t, ca, chatRebindName); !strings.Contains(out, "recorder-ok") || len(rec.seen()) != 0 {
		t.Fatalf("stale agent cached: %s", out)
	}
}
