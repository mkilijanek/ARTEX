package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A judge profile that is selected but cannot be read never means "follow the active profile", and never allows the
// call (#1024). An unset selection still follows the active profile.
func TestUnreadableJudgeProfileSelectionNeverFallsBackOrAllows(t *testing.T) {
	for _, c := range []struct{ mode, failAction, want string }{
		{"unset", "allow", "allow"}, // control: the active profile judges; its error applies the failure policy
		{"readfail", "allow", "ask"},
		{"readfail", "ask", "ask"},
		{"readfail", "deny", "deny"},
		{"garbage", "allow", "ask"},
	} {
		t.Run(c.mode+"/"+c.failAction, func(t *testing.T) {
			f := newNokeyFix(t, "judge"+c.mode+c.failAction)
			active, activeEP := f.profile("active", "k-active")
			f.activate(active)
			judge, judgeEP := f.profile("judge", "k-judge")
			s := f.start(false)
			set := func(key, value string) {
				if err := f.m.pg.SetSetting(key, value); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.m.pg.SetBool("llm_judge_enabled", true); err != nil {
				t.Fatal(err)
			}
			set("llm_judge_fail_action", c.failAction)
			switch c.mode {
			case "readfail":
				set("llm_judge_profile_id", fmt.Sprint(judge))
				// only this one setting becomes unreadable
				f.exec(`ALTER TABLE settings RENAME TO settings_real`)
				f.exec(`CREATE VIEW settings AS SELECT key, CASE WHEN key='llm_judge_profile_id' THEN (length(value)/0)::text ELSE value END AS value FROM settings_real`)
			case "garbage":
				set("llm_judge_profile_id", "7x")
			}
			dec, judged := s.m.interceptor.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
			if !judged || dec.Action != c.want {
				t.Errorf("verdict: judged=%v action=%q (%s), want %q", judged, dec.Action, dec.Message, c.want)
			}
			if c.mode == "unset" {
				if activeEP.hits.Load() != 1 {
					t.Errorf("control: the active profile got %d requests, want 1", activeEP.hits.Load())
				}
				return
			}
			f.noRequests(map[string]*llmEP{"active": activeEP, "judge": judgeEP})
		})
	}
}

// spawn_task refuses an llm_profile_id that is present but is not a profile id; only an absent or empty one inherits.
func TestSpawnTaskRefusesAnUnparseableProfileID(t *testing.T) {
	f := newNokeyFix(t, "spawnid")
	s := f.start(false)
	count := func() (n int) {
		if err := f.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, id := range []any{"abc", "5x", 1.5, -1, "-1", true, []int{1}, map[string]int{"id": 1}} {
		before := count()
		out, isErr := delegateScopeCall(t, context.Background(), s.toolSpawnTask(), map[string]any{"description": "d", "goal": "g", "llm_profile_id": id})
		if !isErr || !strings.Contains(out, "llm_profile_id") {
			t.Errorf("%#v: error=%v out=%s", id, isErr, out)
		}
		if count() != before {
			t.Errorf("%#v: a task was created", id)
		}
	}
	for _, id := range []any{nil, "", 0, "0"} { // not given
		before := count()
		out, isErr := delegateScopeCall(t, context.Background(), s.toolSpawnTask(), map[string]any{"description": "d", "goal": "g", "llm_profile_id": id})
		if isErr || count() != before+1 {
			t.Errorf("%#v: error=%v out=%s", id, isErr, out)
		}
	}
}
