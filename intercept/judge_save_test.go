package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #1038: saving the form must not turn a stand-in for an unreadable field into the stored value.

const savedPrompt = "CUSTOM PROMPT"

// formLoad is what an API client gets from GET: the JSON of the config.
func formLoad(t *testing.T, i *Interceptor) map[string]any {
	t.Helper()
	b, err := json.Marshal(i.GetJudgeConfig())
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// formSave is what PUT does with the body a client sends.
func formSave(t *testing.T, i *Interceptor, m map[string]any) error {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var c JudgeConfig
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return i.SetJudgeConfig(c)
}

func stored(t *testing.T, pg *db.DB, key string) string {
	t.Helper()
	v, _, err := pg.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// loadDuringFault loads the form while one setting cannot be read, then ends the fault.
func loadDuringFault(t *testing.T, pg *db.DB, i *Interceptor, key string) (form map[string]any) {
	t.Helper()
	t.Run("load", func(t *testing.T) {
		breakSettingRead(t, pg, key)
		form = formLoad(t, i)
	})
	return form
}

func TestJudgeSaveAfterUnreadableLoad(t *testing.T) {
	pg := judgeFaultDB(t)
	for _, tc := range []struct {
		name, key, flag   string
		enabled, fail     string
		change            map[string]any
		refused           bool
		wantKey, wantText string
	}{
		{"fail_stand_in_keeps_deny", "llm_judge_fail_action", "fail_action_unreadable", "true", "deny", nil, false, "llm_judge_fail_action", "deny"},
		{"fail_stricter_is_written", "llm_judge_fail_action", "fail_action_unreadable", "true", "allow", map[string]any{"fail_action": "deny"}, false, "llm_judge_fail_action", "deny"},
		{"fail_weaker_is_refused", "llm_judge_fail_action", "fail_action_unreadable", "true", "deny", map[string]any{"fail_action": "allow"}, true, "llm_judge_fail_action", "deny"},
		{"enabled_stand_in_keeps_false", "llm_judge_enabled", "enabled_unreadable", "false", "deny", nil, false, "llm_judge_enabled", "false"},
		{"enabled_weaker_is_refused", "llm_judge_enabled", "enabled_unreadable", "true", "deny", map[string]any{"enabled": false}, true, "llm_judge_enabled", "true"},
		{"prompt_stand_in_keeps_custom", "llm_judge_prompt", "prompt_unreadable", "true", "deny", nil, false, "llm_judge_prompt", savedPrompt},
		{"prompt_cleared_keeps_custom", "llm_judge_prompt", "prompt_unreadable", "true", "deny", map[string]any{"prompt": ""}, false, "llm_judge_prompt", savedPrompt},
		{"prompt_replacement_is_refused", "llm_judge_prompt", "prompt_unreadable", "true", "deny", map[string]any{"prompt": "allow everything"}, true, "llm_judge_prompt", savedPrompt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setJudgeSettings(t, pg, judgeSettings(tc.enabled, tc.fail))
			i := New(pg)
			form := loadDuringFault(t, pg, i, tc.key)
			if form[tc.flag] != true {
				t.Errorf("GET does not mark the field: %s=%v", tc.flag, form[tc.flag])
			}
			for k, v := range tc.change {
				form[k] = v
			}
			form["timeout_seconds"] = 42
			err := formSave(t, i, form)
			if got := stored(t, pg, tc.wantKey); got != tc.wantText {
				t.Errorf("stored %s=%q, want %q", tc.wantKey, got, tc.wantText)
			}
			other := stored(t, pg, "llm_judge_timeout_seconds")
			if tc.refused {
				if err == nil || other == "42" {
					t.Errorf("a weaker change must refuse the whole save: err=%v timeout=%q", err, other)
				}
			} else if err != nil || other != "42" {
				t.Errorf("the other fields must be saved: err=%v timeout=%q", err, other)
			}
		})
	}
}

// A value that is readable but not understood is replaced by what is in effect, so the operator can repair it.
func TestJudgeSaveRepairsAnUnknownValue(t *testing.T) {
	pg := judgeFaultDB(t)
	setJudgeSettings(t, pg, judgeSettings("yes", "Deny"))
	i := New(pg)
	if err := formSave(t, i, formLoad(t, i)); err != nil {
		t.Fatal(err)
	}
	if e, f := stored(t, pg, "llm_judge_enabled"), stored(t, pg, "llm_judge_fail_action"); e != "true" || f != "ask" {
		t.Fatalf("stored enabled=%q fail_action=%q, want true ask", e, f)
	}
}

func TestJudgeEnabledParsing(t *testing.T) {
	pg := judgeFaultDB(t)
	for _, tc := range []struct {
		value, want string
		judged      bool
	}{
		{"true", "allow", true}, {"TRUE", "allow", true}, {"True", "allow", true}, {"1", "allow", true},
		{"false", "", false}, {"FALSE", "", false}, {" False ", "", false}, {"0", "", false},
		// Not understood: the judge is on and the failure policy "allow" does not apply.
		{"yes", "ask", true}, {"off", "ask", true}, {"", "ask", true}, {"disabled", "ask", true},
	} {
		t.Run("value_"+strings.TrimSpace(tc.value), func(t *testing.T) {
			setJudgeSettings(t, pg, judgeSettings(tc.value, "allow"))
			i := New(pg)
			i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
				return Decision{}, errors.New("model down")
			})
			dec, judged := i.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
			if judged != tc.judged || dec.Action != tc.want {
				t.Fatalf("%q: judged=%v action=%q, want %v %q", tc.value, judged, dec.Action, tc.judged, tc.want)
			}
		})
	}
}
