package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/Norma/hook"
)

// decideSend advances the session's line as the hook does and returns the shell_send decision, without waiting for a
// person on an ask (the hook itself would wait for the approval); an ask is taken as approved.
func decideSend(g *Guard, ctx context.Context, input map[string]any) (action string, matched bool) {
	raw, _ := json.Marshal(input)
	p, ok := shellSendPayload(raw)
	if !ok {
		return "", false
	}
	lines, undo := g.lines.advance(shellKey(ctx, raw), p)
	dec, matched := g.shellSendDecision(hook.Event{ToolName: "shell_send", Input: raw}, lines)
	if matched && dec.Action == "deny" {
		undo() // as the hook does for a refused call
	}
	return dec.Action, matched
}

// A line edited by cursor or history keys, in this call or an earlier one, cannot be reconstructed: at submit it goes
// to a person. Lines typed plainly, and key-only calls that submit nothing typed, are not asked about.
func TestShellSendUncertainLineAsks(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	type step struct {
		input map[string]any
		want  string // "", "ask" or "deny"
	}
	long := strings.Repeat("a", maxLineRunes+1)
	cases := map[string][]step{
		"cursor keys only, then the rest": {
			{map[string]any{"text": "-x74w"}, ""},
			{map[string]any{"keys": []string{"home"}}, ""},
			{map[string]any{"text": "zq-canary", "submit": true}, "ask"},
		},
		"history recall": {
			{map[string]any{"keys": []string{"up"}}, ""},
			{map[string]any{"keys": []string{"enter"}}, "ask"},
		},
		"Ctrl+R search": {
			{map[string]any{"keys": []string{"ctrl+r"}}, ""},
			{map[string]any{"text": "zz", "submit": true}, "ask"},
		},
		"Tab completion": {
			{map[string]any{"text": "zq-can", "keys": []string{"tab"}}, "ask"}, // per call: text with an editing key
			{map[string]any{"keys": []string{"enter"}}, "ask"},
		},
		"edited then killed with Ctrl+U": {
			{map[string]any{"text": canary}, "deny"}, // refused and set back
			{map[string]any{"text": "x"}, ""},
			{map[string]any{"keys": []string{"left"}}, ""},
			{map[string]any{"keys": []string{"ctrl+u"}}, ""},
			{map[string]any{"keys": []string{"enter"}}, "ask"},
		},
		"too long a line": {
			{map[string]any{"text": long}, ""},
			{map[string]any{"keys": []string{"enter"}}, "ask"},
		},
		"Ctrl+C discards the edited line": {
			{map[string]any{"text": "zq"}, ""},
			{map[string]any{"keys": []string{"left"}}, ""},
			{map[string]any{"keys": []string{"ctrl+c"}}, ""},
			{map[string]any{"text": "ls -la", "submit": true}, ""},
		},
		"plain lines": {
			{map[string]any{"text": "ls -la", "submit": true}, ""},
			{map[string]any{"text": "cat notes.txt\nwc -l notes.txt\n"}, ""},
			{map[string]any{"keys": []string{"left", "right", "enter"}}, ""}, // nothing typed: the shell runs an empty line
		},
		"backspace is followed": {
			{map[string]any{"text": canary + "x"}, "deny"},
			{map[string]any{"text": "zq-canary-x74wq"}, "deny"}, // the rule matches the text typed in this call already
			{map[string]any{"text": "zq-canary-x7"}, ""},
			{map[string]any{"text": "4wq", "keys": []string{"backspace", "enter"}}, "deny"},
		},
	}
	n := 0
	for name, steps := range cases {
		n++
		id := fmt.Sprintf("sh_%d", n)
		for i, s := range steps {
			in := map[string]any{"session_id": id}
			for k, v := range s.input {
				in[k] = v
			}
			action, matched := decideSend(g, context.Background(), in)
			if s.want == "" && matched {
				t.Errorf("%s: step %d: got %s, want no decision", name, i, action)
			}
			if s.want != "" && (!matched || action != s.want) {
				t.Errorf("%s: step %d: got matched=%v %q, want %s", name, i, matched, action, s.want)
			}
		}
	}
}

// A refused call is not typed, so it is not part of the line afterwards; Ctrl+C starts a fresh line.
func TestRefusedSendIsSetBack(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	ctx := context.Background()
	runSends(t, g, ctx, "set back", []sendCall{
		{id: "sh_1", input: map[string]any{"text": canary}, deny: true},
		{id: "sh_1", input: map[string]any{"text": "ls", "submit": true}},
		{id: "sh_1", input: map[string]any{"text": canary[:6]}},
		{id: "sh_1", input: map[string]any{"keys": []string{"ctrl+c"}}},
		{id: "sh_1", input: map[string]any{"text": canary[6:], "submit": true}},
	})
}

// The same shell id in two agent sessions sharing the task's guard are two shells.
func TestShellScopesAreSeparate(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	a := WithShellScope(context.Background(), "1")
	b := WithShellScope(context.Background(), "2")
	runSends(t, g, a, "scope a", []sendCall{{id: "sh_1", input: map[string]any{"text": canary[:6]}}})
	runSends(t, g, b, "scope b", []sendCall{{id: "sh_1", input: map[string]any{"text": canary[6:], "submit": true}}})
	runSends(t, g, a, "scope a", []sendCall{{id: "sh_1", input: map[string]any{"text": canary[6:], "submit": true}, deny: true}})
}

// shell_close forgets the shell; a shell evicted from a full table with a line in progress comes back as not
// reconstructable, never silently clean.
func TestShellLineTableBounds(t *testing.T) {
	var l shellLines
	key := func(i int) lineKey { return lineKey{scope: "s", id: fmt.Sprintf("sh_%d", i)} }
	l.advance(key(0), []byte("half-typed"))
	for i := 1; i <= maxTrackedShells; i++ {
		l.advance(key(i), []byte("ls\r")) // clean after Enter: evicting these loses nothing
	}
	if _, ok := l.m[key(0)]; ok {
		t.Fatal("the least recently used shell was not evicted")
	}
	if lines, _ := l.advance(key(0), []byte("\r")); len(lines) != 1 || !lines[0].uncertain {
		t.Fatalf("an evicted shell with a line in progress came back as %+v", lines)
	}
	if lines, _ := l.advance(key(1), []byte("\r")); len(lines) != 1 || lines[0].uncertain {
		t.Fatalf("a clean shell: %+v", lines)
	}
	if len(l.m) > maxTrackedShells {
		t.Fatalf("%d shells tracked, limit %d", len(l.m), maxTrackedShells)
	}
	// Past the lost-set limit every untracked shell starts as not reconstructable.
	l.lost = map[lineKey]bool{}
	for i := 0; i < maxLostShells; i++ {
		l.lost[lineKey{scope: "x", id: fmt.Sprint(i)}] = true
	}
	for k := range l.m {
		l.m[k].buf = []rune("x")
	}
	l.advance(lineKey{scope: "new", id: "sh_1"}, []byte("a"))
	if !l.lostAll {
		t.Fatal("a full lost set did not switch to treating every untracked shell as unknown")
	}
	if lines, _ := l.advance(lineKey{scope: "never-seen", id: "sh_9"}, []byte("\r")); !lines[0].uncertain {
		t.Fatal("an untracked shell after the lost set filled started clean")
	}

	g, _, _ := ruleGuard(t, nil)
	ctx := context.Background()
	runSends(t, g, ctx, "before close", []sendCall{{id: "sh_1", input: map[string]any{"text": "zz"}}})
	g.Hooks().PostToolUse(ctx, "shell_close", []byte(`{"session_id":"sh_1"}`), []byte(`"closed"`), false)
	g.lines.mu.Lock()
	_, tracked := g.lines.m[lineKey{id: "sh_1"}]
	g.lines.mu.Unlock()
	if tracked {
		t.Fatal("shell_close did not forget the shell")
	}
}

// Concurrent calls into many shells: each shell's line is its own, and every assembled canary is refused.
func TestShellLineTrackingUnderConcurrency(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			ctx := WithShellScope(context.Background(), fmt.Sprint(w))
			for k := 0; k < 10; k++ {
				id := fmt.Sprintf("sh_%d", k)
				if blocked, _ := preToolUse(g, ctx, "shell_send", map[string]any{"session_id": id, "text": canary[:6]}); blocked {
					t.Errorf("worker %d shell %s: a piece was refused", w, id)
				}
				if blocked, _ := preToolUse(g, ctx, "shell_send", map[string]any{"session_id": id, "text": canary[6:], "submit": true}); !blocked {
					t.Errorf("worker %d shell %s: the assembled line ran", w, id)
				}
				if blocked, _ := preToolUse(g, ctx, "shell_send", map[string]any{"session_id": id, "keys": []string{"ctrl+c"}}); blocked {
					t.Errorf("worker %d shell %s: Ctrl+C refused", w, id)
				}
			}
		}(w)
	}
	wg.Wait()
}
