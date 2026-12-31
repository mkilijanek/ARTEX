package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/hook"
)

func hookEvent(tool, input string) hook.Event {
	return hook.Event{ToolName: tool, Input: json.RawMessage(input)}
}

// TestShellSendWithLineEditingFailsClosed: text typed together with keys that edit the line in ways the decoding cannot
// follow goes to a person (ask, denied when nobody answers) whenever a rule or the judge could stop a call.
func TestShellSendWithLineEditingFailsClosed(t *testing.T) {
	g, _, _ := ruleGuard(t, nil)
	cases := []struct {
		name  string
		input any
	}{
		{"left arrow reorders", map[string]any{"session_id": "s1", "text": canary[1:], "keys": []string{"home"}, "hex": hexOf(canary[:1] + "\r")}},
		{"escape sequence in hex", map[string]any{"session_id": "s1", "hex": append(hexOf("x-canary"), append([]string{"0x1b", "0x5b", "0x44"}, hexOf("\r")...)...)}},
		{"tab completion", map[string]any{"session_id": "s1", "text": "zq-can\t", "submit": true}},
		{"ctrl+u kill line", map[string]any{"session_id": "s1", "text": "echo \x15zq", "submit": true}},
		{"control byte in text via json", `{"session_id":"s1","text":"ab\u001b[Dc","submit":true}`},
		{"invalid utf-8 byte", map[string]any{"session_id": "s1", "hex": append(hexOf("ab"), "0x9b", "0x44")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, _ := c.input.(string)
			if raw == "" {
				b, _ := json.Marshal(c.input)
				raw = string(b)
			}
			dec, matched := g.shellSendDecision(hookEvent("shell_send", raw), nil)
			if !matched || dec.Action != "ask" || dec.TimeoutAction != "deny" || !dec.TimeoutEnabled {
				t.Fatalf("decision %+v matched=%v, want ask with timeout deny", dec, matched)
			}
			// Through the hook, with the work already cancelled, the ask ends as a block without a pending row.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if blocked, msg := preToolUse(g, ctx, "shell_send", raw); !blocked || !strings.Contains(msg, "work cancelled") {
				t.Fatalf("not routed to ask: blocked=%v msg=%q", blocked, msg)
			}
		})
	}
}

// TestShellSendPayloadFollowsNorma pins the decoding to Norma v0.23.0's order and key table, so a change there that
// this copy misses shows up here.
func TestShellSendPayloadFollowsNorma(t *testing.T) {
	cases := []struct {
		input string
		want  string
		ok    bool
	}{
		{`{"text":"ab","submit":true,"keys":["tab","ctrl+c","Up"],"hex":["0x41","42","zz"],"paste":"p"}`, "ab\r\t\x03\x1b[AAB\x1b[200~p\x1b[201~", true},
		{`{"keys":["ctrl+["]}`, "\x1b", true},
		{`{"keys":["nope"]}`, "", false},
		{`[1]`, "", false},
	}
	for _, c := range cases {
		got, ok := shellSendPayload([]byte(c.input))
		if ok != c.ok || string(got) != c.want {
			t.Errorf("%s: %q %v, want %q %v", c.input, got, ok, c.want, c.ok)
		}
	}
	text, checkable := typedText([]byte("ab\x7fc\rnext\n"))
	if text != "ac\nnext\n" || !checkable {
		t.Errorf("typedText = %q %v", text, checkable)
	}
	if _, checkable := typedText([]byte("\x03")); !checkable {
		t.Error("a lone Ctrl+C is not checkable")
	}
	if _, checkable := typedText([]byte("ab\x1b[Dc")); checkable {
		t.Error("text with a cursor key is checkable")
	}
	for _, keysOnly := range []string{"\x1b[A\x1b[B", "\x1bOA", "\x1b[5~", "\x1b", "\x03\x04"} {
		if text, checkable := typedText([]byte(keysOnly)); !checkable {
			t.Errorf("keys alone %q are not checkable (text %q)", keysOnly, text)
		}
	}
	if text, checkable := typedText([]byte("\x1b[200~echo a\necho b\x1b[201~")); !checkable || text != "echo a\necho b" {
		t.Errorf("bracketed paste = %q %v", text, checkable)
	}
	if _, checkable := typedText([]byte("\x1b[200~ab\x1b[201~\x1b[Dc")); checkable {
		t.Error("a paste followed by a cursor key and text is checkable")
	}
	if !strings.Contains(ambiguousInput("Bash", []byte(`{"command":"a","COMMAND":"b"}`)), "COMMAND") {
		t.Error("ambiguousInput missed a case variant")
	}
}
