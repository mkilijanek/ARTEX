package guard

import (
	"context"
	"strings"
	"testing"
)

type sendCall struct {
	id    string
	input map[string]any
	deny  bool
}

func runSends(t *testing.T, g *Guard, ctx context.Context, name string, calls []sendCall) {
	t.Helper()
	for i, c := range calls {
		in := map[string]any{"session_id": c.id}
		for k, v := range c.input {
			in[k] = v
		}
		blocked, msg := preToolUse(g, ctx, "shell_send", in)
		if blocked != c.deny {
			t.Errorf("%s: call %d %v: blocked=%v (%s), want %v", name, i, c.input, blocked, msg, c.deny)
		}
		if c.deny && !strings.Contains(msg, "canary denied") {
			t.Errorf("%s: call %d: blocked by %q, want the canary rule", name, i, msg)
		}
	}
}

// TestShellSendLineIsCheckedAcrossCalls: a command typed over several shell_send calls into one shell is matched as
// the line the shell runs (GHSA-x74w-mcqq-g9jv across calls). On the per-call check each piece passed.
func TestShellSendLineIsCheckedAcrossCalls(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	ctx := context.Background()
	half, rest := canary[:6], canary[6:]
	cases := map[string][]sendCall{
		"pieces": {
			{id: "sh_1", input: map[string]any{"text": half}},
			{id: "sh_1", input: map[string]any{"text": rest, "submit": true}, deny: true},
		},
		"pieces then Enter key": {
			{id: "sh_2", input: map[string]any{"text": half}},
			{id: "sh_2", input: map[string]any{"text": rest}},
			{id: "sh_2", input: map[string]any{"keys": []string{"enter"}}, deny: true},
		},
		"pieces as hex": {
			{id: "sh_3", input: map[string]any{"hex": hexOf(half)}},
			{id: "sh_3", input: map[string]any{"hex": hexOf(rest + "\r")}, deny: true},
		},
		"rest in a multi-line paste": {
			{id: "sh_4", input: map[string]any{"text": half}},
			{id: "sh_4", input: map[string]any{"paste": rest + "\nls\n"}, deny: true},
		},
		"interleaved shells": {
			{id: "sh_5", input: map[string]any{"text": half}},
			{id: "sh_6", input: map[string]any{"text": "ls", "submit": true}},
			{id: "sh_6", input: map[string]any{"text": rest, "submit": true}},
			{id: "sh_5", input: map[string]any{"text": rest, "submit": true}, deny: true},
		},
	}
	for name, calls := range cases {
		runSends(t, g, ctx, name, calls)
	}
}
