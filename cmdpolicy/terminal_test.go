package cmdpolicy

import (
	"errors"
	"strings"
	"testing"
)

func TestTerminalCommand(t *testing.T) {
	cases := []struct {
		name string
		in   Terminal
		want string // the command lines; checked when wantErr is false
		err  bool
	}{
		{"plain text", Terminal{Text: "ls -la", Submit: true}, "ls -la\n", false},
		{"backspace over the same call's text", Terminal{Text: "lss\x7f -la", Submit: true}, "ls -la\n", false},
		{"backspace as ctrl+h", Terminal{Text: "lss\b -la", Submit: true}, "ls -la\n", false},
		{"backspaces erase everything typed", Terminal{Text: "ls\x7f\x7frm -r -f ./d\r"}, "rm -r -f ./d\n", false},
		{"ctrl+u kills the text typed in this call", Terminal{Text: "echo oops\x15echo ok", Submit: true}, "echo ok\n", false},
		{"ctrl+u after a submitted line", Terminal{Text: "ls\recho oops\x15echo ok\r"}, "ls\necho ok\n", false},
		{"backspace with nothing of this call to edit", Terminal{Text: "\x7frm -r -f ./d", Submit: true}, "", true},
		{"ctrl+u with nothing of this call to kill", Terminal{Text: "\x15rm -r -f ./d", Submit: true}, "", true},
		{"tab completion", Terminal{Text: "r", Keys: []string{"tab", "enter"}}, "", true},
		{"cursor key then text", Terminal{Text: "ab", Keys: []string{"left"}, Hex: []string{"63"}}, "", true},
		{"ctrl+v", Terminal{Text: "echo \x16x", Submit: true}, "", true},
		{"ctrl+x", Terminal{Text: "echo x\x18", Submit: true}, "", true},
		{"esc byte in text", Terminal{Text: "echo a\x1b[Db", Submit: true}, "", true},
		{"invalid utf-8 from hex", Terminal{Text: "ab", Hex: []string{"9b", "44"}}, "", true},
		{"history recall then enter", Terminal{Keys: []string{"up", "enter"}}, "", true},
		{"history recall by ctrl+p then enter", Terminal{Keys: []string{"ctrl+p", "enter"}}, "", true},
		{"history recall by ctrl+r then enter", Terminal{Keys: []string{"ctrl+r", "enter"}}, "", true},
		{"page up then submit", Terminal{Keys: []string{"pageup"}, Submit: false, Hex: []string{"0d"}}, "", true},
		{"arrows alone type nothing", Terminal{Keys: []string{"up", "down"}}, "\x1b[A\x1b[B", false},
		{"ctrl+c alone", Terminal{Keys: []string{"ctrl+c"}}, "\x03", false},
		{"history recall then ctrl+o", Terminal{Keys: []string{"up", "ctrl+o"}}, "", true},
		{"history recall then hex 0f", Terminal{Keys: []string{"up"}, Hex: []string{"0f"}}, "", true},
		{"text then ctrl+o submits the line", Terminal{Text: "ls -la", Keys: []string{"ctrl+o"}}, "ls -la\n", false},
		{"two ctrl+o", Terminal{Text: "ls", Keys: []string{"ctrl+o", "ctrl+o"}}, "", true},
		{"histchars", Terminal{Text: "histchars='%^#'", Submit: true}, "", true},
		{"set -H", Terminal{Text: "set -H", Submit: true}, "", true},
		{"set +H stays fine", Terminal{Text: "set +H", Submit: true}, "set +H\n", false},
		{"bind macro", Terminal{Text: `bind '"\C-t":"ls\n"'`, Submit: true}, "", true},
		{"bind -l stays fine", Terminal{Text: "bind -l", Submit: true}, "bind -l\n", false},
		{"history -r", Terminal{Text: "history -r f", Submit: true}, "", true},
		{"ctrl+c then enter", Terminal{Keys: []string{"ctrl+c", "enter"}}, "\x03\n", false},
		{"history recall, ctrl+c, enter", Terminal{Keys: []string{"up", "ctrl+c", "enter"}}, "\x1b[A\x03\n", false},
		{"ctrl+c, history recall, enter", Terminal{Keys: []string{"ctrl+c", "up", "enter"}}, "", true},
		{"enter alone", Terminal{Keys: []string{"enter"}}, "\n", false},
		{"unknown key: nothing is sent", Terminal{Text: "rm -r -f ./d", Keys: []string{"hyperspace"}}, "", false},
		{"paste is text", Terminal{Paste: "echo a\necho b\n"}, "echo a\necho b\n", false},
		{"paste with tabs and CRLF", Terminal{Paste: "echo\ta\r\n"}, "echo\ta\n\n", false},
		{"paste after text", Terminal{Text: "echo hi\n", Paste: "rm -r -f ./d\n"}, "echo hi\nrm -r -f ./d\n", false},
		{"paste with the end marker in the middle", Terminal{Paste: "\x1b[201~rm -r -f ./d\n"}, "", true},
		{"paste with a lone ESC", Terminal{Paste: "echo hi\x1b"}, "", true},
		{"paste with ctrl+c", Terminal{Paste: "echo a\x03"}, "", true},
		{"paste with DEL", Terminal{Paste: "echo a\x7f"}, "", true},
		{"paste with NUL", Terminal{Paste: "echo a\x00"}, "", true},
		{"paste after a marker typed as hex", Terminal{Hex: []string{"1b", "5b", "32", "30", "31", "7e"}, Paste: "rm -r -f ./d\n"}, "", true},
		{"marker typed as text then ctrl+u", Terminal{Text: "rm -r -f ./d #\x1b[200~\x15\x1b[201~\r"}, "", true},
		{"marker typed as text, alone", Terminal{Text: "\x1b[200~"}, "\x1b[200~", false},
		{"history: !!", Terminal{Text: "rm !!:1-3", Submit: true}, "", true},
		{"history: !rm", Terminal{Text: "!rm", Submit: true}, "", true},
		{"history: !-2", Terminal{Text: "!-2", Submit: true}, "", true},
		{"history: quick substitution", Terminal{Text: "^true^rm^", Submit: true}, "", true},
		{"history: quick substitution after blanks", Terminal{Text: "  ^true^rm^", Submit: true}, "", true},
		{"history: double quotes do not suppress", Terminal{Text: `echo "!rm"`, Submit: true}, "", true},
		{"history: in a paste", Terminal{Paste: "rm !!:*\n"}, "", true},
		{"history: from hex", Terminal{Hex: []string{"21", "72", "6d"}}, "", true},
		{"history: on the second line", Terminal{Text: "ls\nrm !$\n"}, "", true},
		{"history: a backslash does not escape the closing single quote", Terminal{Text: `: 'x\' ; rm !!:1-3`, Submit: true}, "", true},
		{"history: a backslash in single quotes, then a quoted !", Terminal{Text: `echo 'a\' 'b!c'`, Submit: true}, `echo 'a\' 'b!c'` + "\n", false},
		{"ctrl+c then text", Terminal{Text: "\x03rm -r -f ./d", Submit: true}, "rm -r -f ./d\n", false},
		{"text before ctrl+c stays visible", Terminal{Text: "rm -r -f ./d\x03ls", Submit: true}, "rm -r -f ./d\nls\n", false},
		{"text, cursor key, ctrl+c, paste", Terminal{Text: "ab", Keys: []string{"left", "ctrl+c"}, Paste: "rm -r -f ./d\n"}, "ab\nrm -r -f ./d\n", false},
		{"history: single quotes suppress", Terminal{Text: `echo 'wow!rm'`, Submit: true}, "echo 'wow!rm'\n", false},
		{"history: backslash suppresses", Terminal{Text: `echo \!rm`, Submit: true}, "echo \\!rm\n", false},
		{"history: ! at the end", Terminal{Text: "echo done!", Submit: true}, "echo done!\n", false},
		{"history: ! before a blank", Terminal{Text: "if ! grep -q x f; then :; fi", Submit: true}, "if ! grep -q x f; then :; fi\n", false},
		{"history: != is not an event", Terminal{Text: "[ a != b ]", Submit: true}, "[ a != b ]\n", false},
		{"history: ^ inside a line", Terminal{Text: "echo a^b", Submit: true}, "echo a^b\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.in.Command()
			if (err != nil) != c.err {
				t.Fatalf("Command() = %q, %v; want error=%v", got, err, c.err)
			}
			if err != nil && !errors.Is(err, ErrIncomplete) {
				t.Errorf("error %v does not wrap ErrIncomplete, so callers would not fail closed", err)
			}
			if err == nil && got != c.want {
				t.Errorf("Command() = %q, want %q", got, c.want)
			}
		})
	}
}

// Payload reproduces the executor's byte order, and marks the only paste markers
// that are not user input.
func TestTerminalPayload(t *testing.T) {
	tm := Terminal{Text: "ab", Submit: true, Keys: []string{"tab", "ctrl+c", "Up"}, Hex: []string{"0x41", "42", "zz"}, Paste: "p"}
	p, paste, ok := tm.Payload()
	want := "ab\r\t\x03\x1b[AAB\x1b[200~p\x1b[201~"
	if !ok || string(p) != want {
		t.Fatalf("Payload = %q %v, want %q", p, ok, want)
	}
	if got := string(p[paste[0]:paste[1]]); got != "p" {
		t.Errorf("paste range holds %q, want the paste text", got)
	}
	if _, _, ok := (Terminal{Keys: []string{"nope"}}).Payload(); ok {
		t.Error("an unknown key must send nothing")
	}
	if b, ok := KeyBytes("ctrl+["); !ok || b != "\x1b" {
		t.Errorf("ctrl+[ = %q %v", b, ok)
	}
	if got := string(EscapeSequence([]byte("\x1b[5~x"))); got != "\x1b[5~" {
		t.Errorf("EscapeSequence = %q", got)
	}
}

// The terminal decoder holds no shared state: concurrent calls agree (run with -race).
func TestTerminalDecodeIsRaceFree(t *testing.T) {
	done := make(chan string, 16)
	for i := 0; i < 16; i++ {
		go func() {
			s, err := Terminal{Text: "lss\x7f -la", Submit: true}.Command()
			if err != nil {
				s = err.Error()
			}
			done <- s
		}()
	}
	for i := 0; i < 16; i++ {
		if s := <-done; s != "ls -la\n" {
			t.Fatalf("got %q", s)
		}
	}
}

// fc and history -s re-run text that is not in the command.
func TestDecodeRefusesHistoryReplay(t *testing.T) {
	for _, c := range []string{"fc -s true=rm", "fc", "r'' ; history -s 'rm -r -f ./d'", "history -s x", "history -ps x", "true; fc -e - rm"} {
		if d := Decode(c); d.Err == nil {
			t.Errorf("%q: decoded without error", c)
		}
	}
	for _, c := range []string{"history", "history 20", "history -c", "echo fc", "git log --history"} {
		if d := Decode(c); d.Err != nil && strings.Contains(d.Err.Error(), "fc") {
			t.Errorf("%q: refused: %v", c, d.Err)
		}
	}
}

// Decode has no shared state either (run with -race).
func TestDecodeIsRaceFree(t *testing.T) {
	done := make(chan int, 16)
	for i := 0; i < 16; i++ {
		go func() { done <- len(Decode("x=a; x=$x$x; echo $(echo ${x:-b}) | xargs -0r rm -r -f").Forms) }()
	}
	first := <-done
	for i := 1; i < 16; i++ {
		if n := <-done; n != first {
			t.Fatalf("concurrent decodes disagree: %d vs %d", n, first)
		}
	}
}

// Whatever the input, a successful decode of a call that types text holds no control byte
// other than newline and tab in it: a control byte cannot end up inside a program word.
func TestTerminalCommandHoldsNoControlByte(t *testing.T) {
	texts := []string{"rm -r -f ./d", "ab", "\x03x", "x\x03rm", "a\x7fb", "a\x15b", "echo \x03 hi", "\x1b[Arm", "r\x00m", "\x16rm", "lss\x7f -la"}
	keys := [][]string{nil, {"ctrl+c"}, {"left", "ctrl+c"}, {"up", "ctrl+c", "enter"}, {"backspace"}, {"ctrl+u"}, {"enter"}, {"tab"}}
	hexes := [][]string{nil, {"03"}, {"03", "72", "6d"}, {"7f"}, {"15"}}
	pastes := []string{"", "echo a\n", "rm -r -f ./d\n", "a\tb"}
	for _, tx := range texts {
		for _, k := range keys {
			for _, h := range hexes {
				for _, p := range pastes {
					for _, sub := range []bool{false, true} {
						in := Terminal{Text: tx, Submit: sub, Keys: k, Hex: h, Paste: p}
						got, err := in.Command()
						if err != nil || strings.TrimSpace(got) == "" {
							continue
						}
						for _, r := range got {
							if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
								// only input that types no printable text may return control bytes
								if payload, _, _ := in.Payload(); strings.ContainsAny(string(payload), "abcdefghijklmnopqrstuvwxyz") {
									t.Fatalf("%+v decoded to %q: a control byte in the command", in, got)
								}
							}
						}
					}
				}
			}
		}
	}
}
