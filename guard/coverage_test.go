package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// canary is the command the test rules deny. It is not a real program, so nothing here can run anything.
const canary = "zq-canary-x74w"

func openGuardDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

// ruleGuard is a guard whose interceptor has a deny rule on the canary in the tool input, plus the rules extra adds.
func ruleGuard(t *testing.T, extra func(pg *db.DB) []int64) (*Guard, *intercept.Interceptor, *db.DB) {
	t.Helper()
	pg := openGuardDB(t)
	r, err := pg.CreateInterceptRule("x74w canary", "tool_input", "string", canary, "deny", "canary denied", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	ids := []int64{r.ID}
	if extra != nil {
		ids = append(ids, extra(pg)...)
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_ = pg.DeleteInterceptRule(id)
		}
	})
	ic := intercept.New(pg)
	return NewWithInterceptor(ic), ic, pg
}

func preToolUse(g *Guard, ctx context.Context, tool string, input any) (bool, string) {
	raw, ok := input.(string)
	if !ok {
		b, _ := json.Marshal(input)
		raw = string(b)
	}
	blocked, msg, _ := g.Hooks().PreToolUse(ctx, tool, []byte(raw))
	return blocked, msg
}

func hexOf(s string) []string {
	out := make([]string, 0, len(s))
	for _, b := range []byte(s) {
		out = append(out, fmt.Sprintf("0x%02x", b))
	}
	return out
}

// TestShellSendIsMatchedOnWhatItTypes covers GHSA-x74w-mcqq-g9jv for shell_send: the deny rules see the bytes the call
// types, whichever field carries them.
func TestShellSendIsMatchedOnWhatItTypes(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	ctx := context.Background()
	deny := []struct {
		name  string
		input any
	}{
		{"text (control)", map[string]any{"session_id": "s1", "text": canary + " -V", "submit": true}},
		{"hex", map[string]any{"session_id": "s1", "hex": hexOf(canary + " -V\n")}},
		{"hex without 0x", map[string]any{"session_id": "s1", "hex": strings.Split(strings.ReplaceAll(strings.Join(hexOf(canary), ","), "0x", ""), ",")}},
		{"text split across text and hex", map[string]any{"session_id": "s1", "text": canary[:4], "hex": hexOf(canary[4:] + "\r")}},
		{"paste", map[string]any{"session_id": "s1", "paste": canary + " -V\n"}},
		{"backspace edit in text", map[string]any{"session_id": "s1", "text": canary[:5] + "X\x7f" + canary[5:], "submit": true}},
		{"backspace key edit", map[string]any{"session_id": "s1", "hex": append(hexOf(canary[:5]+"X"), append([]string{"0x7f"}, hexOf(canary[5:]+"\r")...)...)}},
		{"json escapes in text", `{"session_id":"s1","text":"\u007a\u0071-canary-x74w","submit":true}`},
	}
	for _, c := range deny {
		t.Run("deny/"+c.name, func(t *testing.T) {
			if blocked, msg := preToolUse(g, ctx, "shell_send", c.input); !blocked || !strings.Contains(msg, "canary denied") {
				t.Fatalf("not denied: blocked=%v msg=%q", blocked, msg)
			}
		})
	}
	// Legitimate use: ordinary typing and lone control keys pass.
	allow := []struct {
		name  string
		input any
	}{
		{"plain text", map[string]any{"session_id": "s1", "text": "ls -la", "submit": true}},
		{"ctrl+c alone", map[string]any{"session_id": "s1", "keys": []string{"ctrl+c"}}},
		{"enter alone", map[string]any{"session_id": "s1", "keys": []string{"enter"}}},
		{"arrows alone", map[string]any{"session_id": "s1", "keys": []string{"up", "down"}}},
		{"hex of a harmless command", map[string]any{"session_id": "s1", "hex": hexOf("id\n")}},
		{"paste of a harmless command", map[string]any{"session_id": "s1", "paste": "echo one\necho two\n"}},
		{"backspace fix of a typo", map[string]any{"session_id": "s1", "text": "lss\x7f -la", "submit": true}},
		{"unknown key (the tool refuses it)", map[string]any{"session_id": "s1", "keys": []string{"hyperspace"}}},
	}
	for k, c := range allow {
		t.Run("allow/"+c.name, func(t *testing.T) {
			// Each case is a shell of its own: the guard follows a shell's line across calls, and an arrow key sent to
			// a shell makes its next submitted line one to ask about (shellline_test.go).
			c.input.(map[string]any)["session_id"] = fmt.Sprintf("allow-%d", k)
			if blocked, msg := preToolUse(g, ctx, "shell_send", c.input); blocked {
				t.Fatalf("blocked: %q", msg)
			}
		})
	}
}

// TestMonitorIsGovernedAsBash covers the Monitor part of GHSA-x74w-mcqq-g9jv: Monitor's command meets Bash's rules,
// tool-name rules included, also when a saved intercepted-tool list predates Monitor (upgrade).
func TestMonitorIsGovernedAsBash(t *testing.T) {
	g, ic, pg := ruleGuard(t, func(pg *db.DB) []int64 {
		r, err := pg.CreateInterceptRule("x74w bash name", "tool_name", "regex", "^Bash$", "deny", "bash name denied", 0, false, false, 0, "deny")
		if err != nil {
			t.Fatal(err)
		}
		return []int64{r.ID}
	})
	ctx := context.Background()
	if blocked, msg := preToolUse(g, ctx, "Monitor", map[string]string{"command": canary + " -V", "description": "watch"}); !blocked || !strings.Contains(msg, "canary denied") {
		t.Fatalf("Monitor with a denied command: blocked=%v msg=%q", blocked, msg)
	}
	if blocked, _ := preToolUse(g, ctx, "Monitor", map[string]string{"command": "tail -f /tmp/log", "description": "watch"}); blocked {
		t.Fatal("a harmless Monitor command was blocked")
	}
	// A saved list from before this change (no Monitor) still covers it through Bash.
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`); ic.Invalidate() })
	if err := ic.SetEnabledTools([]string{"Bash", "shell_open", "shell_send"}); err != nil {
		t.Fatal(err)
	}
	if blocked, _ := preToolUse(g, ctx, "Monitor", map[string]string{"command": canary}); !blocked {
		t.Fatal("Monitor escaped the rules with a saved tool list that does not name it")
	}
	// The tool-name rule for Bash applies to Monitor too (enabled now).
	if _, err := pg.Exec(`UPDATE intercept_rules SET enabled=true WHERE name='x74w bash name'`); err != nil {
		t.Fatal(err)
	}
	ic.Invalidate()
	if blocked, msg := preToolUse(g, ctx, "Monitor", map[string]string{"command": "true"}); !blocked || !strings.Contains(msg, "bash name denied") {
		t.Fatalf("a Bash tool-name rule did not apply to Monitor: blocked=%v msg=%q", blocked, msg)
	}
	// With neither Monitor nor Bash intercepted, Monitor is not either (no new gate beyond Bash's).
	if err := ic.SetEnabledTools([]string{"WebFetch"}); err != nil {
		t.Fatal(err)
	}
	if blocked, _ := preToolUse(g, ctx, "Monitor", map[string]string{"command": canary}); blocked {
		t.Fatal("Monitor was gated although Bash is not intercepted")
	}
}

// TestAmbiguousCommandKeysAreRefused covers GHSA-cv78-933w-hmmg: input whose command the rules, the records and the
// tool would read differently is refused before matching, storage and execution, with or without an interceptor.
func TestAmbiguousCommandKeysAreRefused(t *testing.T) {
	for _, g := range []*Guard{New(), func() *Guard { g, _, _ := ruleGuard(t, nil); return g }()} {
		ctx := context.Background()
		refuse := []struct{ tool, input string }{
			{"Bash", `{"command":"ls","COMMAND":"echo other"}`},
			{"Bash", `{"COMMAND":"echo other","command":"ls"}`},
			{"Bash", `{"Command":"echo other"}`},
			{"Bash", `{"command":"ls","command":"echo other"}`},
			{"Bash", `{"commanD":"ls","timeout_ms":5}`},
			{"shell_open", `{"command":"bash","Command":"sh"}`},
			{"Monitor", `{"command":"tail -f x","COMMAND":"echo other"}`},
			{"shell_send", `{"session_id":"s1","text":"ls","TEXT":"echo other"}`},
			{"shell_send", `{"session_id":"s1","HEX":["0x41"]}`},
			{"shell_send", `{"session_id":"s1","\u212aeys":["enter"]}`}, // Kelvin sign: encoding/json folds it to k
			{"shell_send", `{"session_id":"s1","text":"a","text":"b"}`},
		}
		for _, c := range refuse {
			if blocked, msg := preToolUse(g, ctx, c.tool, c.input); !blocked || !strings.Contains(msg, "the tool input has the key") {
				t.Errorf("%s %s: blocked=%v msg=%q", c.tool, c.input, blocked, msg)
			}
		}
		accept := []struct{ tool, input string }{
			{"Bash", `{"command":"ls -la","timeout_ms":5000}`},
			{"Bash", `{"command":"echo COMMAND command"}`},
			{"Monitor", `{"command":"tail -f x","description":"Command output"}`},
			{"shell_send", `{"session_id":"s1","text":"ls","submit":true,"keys":["enter"]}`},
			{"WebFetch", `{"url":"http://a","URL":"http://b"}`}, // not a shell tool: left to the tool
		}
		for _, c := range accept {
			if blocked, msg := preToolUse(g, ctx, c.tool, c.input); blocked && strings.Contains(msg, "the tool input has the key") {
				t.Errorf("%s %s refused: %q", c.tool, c.input, msg)
			}
		}
	}
}

// TestGuardDecodingUnderConcurrency runs the hook from many goroutines while the rule cache is invalidated (run with
// -race): the decoded match must deny the hex canary every time.
func TestGuardDecodingUnderConcurrency(t *testing.T) {
	g, ic, _ := ruleGuard(t, nil)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan string, 1)
	report := func(e string) {
		select {
		case errs <- e:
		default:
		}
	}
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				if w == 0 && i%5 == 0 {
					ic.Invalidate()
				}
				if blocked, _ := preToolUse(g, ctx, "shell_send", map[string]any{"session_id": "s", "hex": hexOf(canary + "\n")}); !blocked {
					report("hex canary allowed")
				}
				if blocked, _ := preToolUse(g, ctx, "Bash", `{"command":"ls","COMMAND":"x"}`); !blocked {
					report("ambiguous Bash allowed")
				}
				if blocked, _ := preToolUse(g, ctx, "shell_send", map[string]any{"session_id": "s", "text": "id", "submit": true}); blocked {
					report("plain text blocked")
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}
