package server

import (
	"fmt"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// A profile with an unusable proxy is unavailable to the resolution view and to task admission
// alike, whether it reaches the role through a binding, the task chain or the active profile.
func TestTaskAdmissionRefusesAnUnusableProfileProxy(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	var ids []int64
	save := func(name, proxy string) int64 {
		id, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "admission-" + name, Format: "ollama", Model: name, Proxy: proxy})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		return id
	}
	good := save("good", "http://proxy.example:3128")
	bad := save("bad", "invalid-proxy-without-scheme")
	prev, err := s.m.pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	unbind := func() { _, _ = s.m.pg.Exec(`UPDATE agents SET llm_profile_id=NULL WHERE key IN ('planner','worker')`) }
	t.Cleanup(func() {
		unbind()
		if prev != nil {
			_ = s.m.pg.SetActiveProfile(prev.ID)
		}
		for _, id := range ids {
			_ = s.m.pg.DeleteProfile(id)
		}
	})
	n := 0
	check := func(name string, active, bound int64, chain []int64, want bool) {
		t.Helper()
		unbind()
		if err := s.m.pg.SetActiveProfile(active); err != nil {
			t.Fatal(err)
		}
		s.reapplyActiveProfile()
		if bound != 0 {
			if _, err := s.m.pg.Exec(`UPDATE agents SET llm_profile_id=$1 WHERE key='worker'`, bound); err != nil {
				t.Fatal(err)
			}
		}
		n++
		task, err := s.m.CreateTaskWithOptions(fmt.Sprintf("admission %d", n), "local", db.TaskCreateOptions{LLMProfileIDs: chain})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		view, err := s.resolveTaskRoleLLM(task, "worker")
		if err != nil {
			t.Fatal(err)
		}
		if got := s.taskRuntimeAvailable(task, "planner", "worker"); got != want || view.Available != want {
			t.Errorf("%s: admitted %v, view available %v (%s), want %v", name, got, view.Available, view.Reason, want)
		}
	}
	check("usable binding", good, good, nil, true)
	check("usable chain", good, 0, []int64{good}, true)
	check("usable active profile", good, 0, nil, true)
	check("unusable binding, usable chain", good, bad, []int64{good}, false)
	check("unusable binding, usable active profile", good, bad, nil, false)
	check("unusable chain head", good, 0, []int64{bad}, false)
	check("unusable active profile", bad, 0, nil, false)
}
