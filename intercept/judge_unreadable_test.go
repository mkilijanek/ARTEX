package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #1038: a judge setting that cannot be read must not switch the judge off or make it allow.
// The fault injection replaces the settings table, so these tests use a database of their own. It is opened once per
// test function (migrations are slow) and its judge settings are reset for each case.

func judgeFaultDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		t.Skip("the fault tests need a postgres:// DSN")
	}
	u.Path = "/artex_j1038"
	pg, err := db.Open(u.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func setJudgeSettings(t *testing.T, pg *db.DB, settings map[string]string) {
	t.Helper()
	judgeExec(t, pg, `DELETE FROM settings WHERE key LIKE 'llm_judge%'`)
	for k, v := range settings {
		if err := pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func judgeExec(t *testing.T, pg *db.DB, q string) {
	t.Helper()
	if _, err := pg.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// breakSettingRead makes every read of one setting fail; other keys stay readable.
func breakSettingRead(t *testing.T, pg *db.DB, key string) {
	t.Helper()
	judgeExec(t, pg, `ALTER TABLE settings RENAME TO settings_real`)
	judgeExec(t, pg, `CREATE VIEW settings AS SELECT key, CASE WHEN key='`+key+`' THEN (length(value)/0)::text ELSE value END AS value, updated_at FROM settings_real`)
	t.Cleanup(func() {
		judgeExec(t, pg, `DROP VIEW settings`)
		judgeExec(t, pg, `ALTER TABLE settings_real RENAME TO settings`)
	})
	if _, _, err := pg.GetSetting(key); err == nil {
		t.Fatalf("fault injection did not break the read of %s", key)
	}
}

func judgeSettings(enabled, failAction string) map[string]string {
	return map[string]string{
		"llm_judge_enabled":            enabled,
		"llm_judge_fail_action":        failAction,
		"llm_judge_ask_timeout_action": "allow",
		"llm_judge_prompt":             "CUSTOM PROMPT",
	}
}

func TestJudgeUnreadableSettings(t *testing.T) {
	const (
		enabled = "llm_judge_enabled"
		fail    = "llm_judge_fail_action"
		prompt  = "llm_judge_prompt"
	)
	modelDown := func() (Decision, error) { return Decision{}, errors.New("model down") }
	verdict := func(a string) func() (Decision, error) {
		return func() (Decision, error) { return Decision{Action: a}, nil }
	}
	pg := judgeFaultDB(t)
	for _, tc := range []struct {
		name, broken, failAction string
		reply                    func() (Decision, error)
		want                     string
		asked                    int
	}{
		{"enabled_allow_model_down", enabled, "allow", modelDown, "ask", 1},
		{"enabled_ask_model_down", enabled, "ask", modelDown, "ask", 1},
		{"enabled_deny_model_down", enabled, "deny", modelDown, "deny", 1},
		{"enabled_allow_unparsable", enabled, "allow", verdict(""), "ask", 1},
		{"enabled_model_allows", enabled, "allow", verdict("allow"), "allow", 1},
		{"enabled_model_denies", enabled, "allow", verdict("deny"), "deny", 1},
		{"fail_stored_allow", fail, "allow", modelDown, "ask", 1},
		{"fail_stored_deny", fail, "deny", modelDown, "ask", 1},
		{"fail_unparsable", fail, "allow", verdict(""), "ask", 1},
		{"fail_model_denies", fail, "allow", verdict("deny"), "deny", 1},
		{"fail_invalid_value", "", "Deny", modelDown, "ask", 1},
		{"prompt_allow", prompt, "allow", verdict("allow"), "ask", 0},
		{"prompt_deny", prompt, "deny", verdict("allow"), "deny", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setJudgeSettings(t, pg, judgeSettings("true", tc.failAction))
			logs := captureLog(t)
			if tc.broken != "" {
				breakSettingRead(t, pg, tc.broken)
			}
			i := New(pg)
			asked := 0
			i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
				asked++
				return tc.reply()
			})
			dec, judged := i.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
			if !judged || dec.Action != tc.want || asked != tc.asked {
				t.Fatalf("judged=%v action=%q asked=%d, want true %q %d", judged, dec.Action, asked, tc.want, tc.asked)
			}
			// An unanswered ask born from an unreadable setting must not end as allow.
			if dec.Action == "ask" && (!dec.TimeoutEnabled || dec.TimeoutAction != "deny") {
				t.Fatalf("ask timeout: enabled=%v action=%q, want deny", dec.TimeoutEnabled, dec.TimeoutAction)
			}
			key := tc.broken
			if key == "" {
				key = fail
			}
			if !strings.Contains(logs(), key) {
				t.Fatalf("the reason is not logged: %q", logs())
			}
		})
	}
}

// What the operator stored keeps its meaning while it can be read.
func TestJudgeReadableSettingsUnchanged(t *testing.T) {
	pg := judgeFaultDB(t)
	for _, tc := range []struct {
		name, enabled, failAction, reply string
		judged                           bool
		want, timeout                    string
	}{
		{"allow_on_failure", "true", "allow", "", true, "allow", ""},
		{"ask_on_failure_keeps_timeout", "true", "ask", "", true, "ask", "allow"},
		{"deny_on_failure", "true", "deny", "", true, "deny", ""},
		{"model_ask_keeps_timeout", "true", "allow", "ask", true, "ask", "allow"},
		{"disabled", "false", "allow", "", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setJudgeSettings(t, pg, judgeSettings(tc.enabled, tc.failAction))
			i := New(pg)
			i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
				if tc.reply == "" {
					return Decision{}, errors.New("model down")
				}
				return Decision{Action: tc.reply}, nil
			})
			dec, judged := i.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
			if judged != tc.judged || dec.Action != tc.want || dec.TimeoutAction != tc.timeout {
				t.Fatalf("judged=%v action=%q timeout=%q", judged, dec.Action, dec.TimeoutAction)
			}
		})
	}
}

// The config a form loads and saves back never turns the judge off or loosens it by itself.
func TestJudgeConfigWhenUnreadable(t *testing.T) {
	pg := judgeFaultDB(t)
	t.Run("enabled", func(t *testing.T) {
		setJudgeSettings(t, pg, judgeSettings("true", "allow"))
		breakSettingRead(t, pg, "llm_judge_enabled")
		c := New(pg).GetJudgeConfig()
		// The stored, readable fail action is reported as stored: saving the form keeps it.
		if !c.Enabled || c.FailAction != "allow" {
			t.Fatalf("enabled=%v fail_action=%q, want true allow", c.Enabled, c.FailAction)
		}
	})
	t.Run("fail_action", func(t *testing.T) {
		setJudgeSettings(t, pg, judgeSettings("false", "allow"))
		breakSettingRead(t, pg, "llm_judge_fail_action")
		c := New(pg).GetJudgeConfig()
		if c.Enabled || c.FailAction != "ask" {
			t.Fatalf("enabled=%v fail_action=%q, want false ask", c.Enabled, c.FailAction)
		}
	})
}
