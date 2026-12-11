package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"sync"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/db"
)

type agentProfileView struct {
	ToolProfile *struct {
		Restricted      bool     `json:"restricted"`
		ReadOnly        bool     `json:"read_only"`
		Tools           []string `json:"tools"`
		IgnoredBindings []string `json:"ignored_bindings"`
	} `json:"tool_profile"`
}

func getAgentProfile(t *testing.T, h *detHarness, key string) agentProfileView {
	t.Helper()
	w := h.a.get("/api/agents/" + key)
	if w.Code != 200 {
		t.Fatalf("GET agent %s: %d %s", key, w.Code, w.Body)
	}
	var v agentProfileView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Issue 97, decision 2: Agent management shows the detector's real tool list read-only, and nothing an operator
// binds changes it; a stale binding is listed and refuses a start (decision 3).
func TestAgentManagementShowsTheDetectorProfileReadOnly(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	want := append([]string(nil), detectorToolNames...)
	sort.Strings(want)

	v := getAgentProfile(t, h, db.FindingDetectionAgentKey)
	if v.ToolProfile == nil || !v.ToolProfile.Restricted || !v.ToolProfile.ReadOnly || !slices.Equal(v.ToolProfile.Tools, want) || len(v.ToolProfile.IgnoredBindings) != 0 {
		t.Fatalf("detector profile view: %+v", v.ToolProfile)
	}

	const toolKey = "zz_profile_view_tool"
	if err := h.a.s.m.pg.UpsertToolForce(toolKey, "bound by a test", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["detector"]`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.a.s.m.pg.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })
	v = getAgentProfile(t, h, db.FindingDetectionAgentKey)
	if !slices.Equal(v.ToolProfile.Tools, want) || !slices.Contains(v.ToolProfile.IgnoredBindings, toolKey) {
		t.Fatalf("a bound tool widened the profile or was not listed: %+v", v.ToolProfile)
	}
	if w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), `{"path":"agent"}`); w.Code != http.StatusConflict {
		t.Fatalf("a stale binding must still refuse the start: %d %s", w.Code, w.Body)
	}
}

func TestAgentWithoutAProfileHasNoProfileView(t *testing.T) {
	h := agentHarness(t, &agentScript{steps: func(int) []llm.ContentBlock { return nil }})
	if v := getAgentProfile(t, h, "worker"); v.ToolProfile != nil {
		t.Fatalf("worker got a profile view: %+v", v.ToolProfile)
	}
}

// Issue 89 acceptance: starting twice returns the same run (202 then 200), on the agent path too.
func TestDetectorAgentStartTwiceReturnsTheSameRun(t *testing.T) {
	// The scripted model blocks on its first call, so the run stays active while the second start arrives.
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	h := agentHarness(t, &agentScript{steps: func(int) []llm.ContentBlock { <-gate; return nil }})
	t.Cleanup(release)
	id, _ := startAgentRun(t, h, `{"path":"agent"}`)
	w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), `{"path":"agent"}`)
	var again db.FindingDetection
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &again) != nil || again.ID != id {
		t.Fatalf("second start: %d %s (first run %d)", w.Code, w.Body, id)
	}
	release()
	waitStatus(t, h, id, "completed", "failed", "stopped")
}
