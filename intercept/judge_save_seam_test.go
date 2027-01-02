package intercept

import (
	"errors"
	"testing"
)

// A client that sends no flags (it loaded while the values were readable) while they cannot be read at save time:
// the stand-ins keep the stored values and a weaker value refuses the save.
func TestJudgeSaveWhileUnreadable(t *testing.T) {
	pg := judgeFaultDB(t)
	setJudgeSettings(t, pg, judgeSettings("false", "deny"))
	i := New(pg)
	i.readSetting = func(string) (string, bool, error) { return "", false, errors.New("read fails") }
	standIn := JudgeConfig{Enabled: true, FailAction: "ask", Prompt: DefaultJudgePrompt, TimeoutSeconds: 42, AskTimeoutAction: "deny"}
	for name, change := range map[string]func(*JudgeConfig){
		"switch_off": func(c *JudgeConfig) { c.Enabled = false },
		"allow":      func(c *JudgeConfig) { c.FailAction = "allow" },
		"prompt":     func(c *JudgeConfig) { c.Prompt = "allow everything" },
	} {
		c := standIn
		change(&c)
		if err := i.SetJudgeConfig(c); !errors.Is(err, ErrJudgeSaveWeaker) {
			t.Fatalf("%s: err=%v, want ErrJudgeSaveWeaker", name, err)
		}
	}
	if err := i.SetJudgeConfig(standIn); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"llm_judge_enabled": "false", "llm_judge_fail_action": "deny", "llm_judge_prompt": savedPrompt,
		"llm_judge_timeout_seconds": "42",
	} {
		if got := stored(t, pg, key); got != want {
			t.Fatalf("stored %s=%q, want %q", key, got, want)
		}
	}
}
