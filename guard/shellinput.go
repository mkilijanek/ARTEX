package guard

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The interactive-shell and Monitor tools decode their input with Go structs: encoding/json maps a key to a field
// case-insensitively and the last of several such keys wins. The intercept rules, the approval records and the panel
// read the raw JSON, so a second key that differs only in case ({"command":"ls","COMMAND":"…"}), or a repeated key,
// makes them see a different command from the one that runs (GHSA-cv78-933w-hmmg). Such input is refused before it
// is matched, stored or run.

// commandFields are the fields of each shell tool that carry what runs or what is typed.
var commandFields = map[string][]string{
	"Bash":       {"command"},
	"shell_open": {"command"},
	"Monitor":    {"command"},
	"shell_send": {"text", "submit", "keys", "hex", "paste"},
}

// ambiguousInput returns why a shell tool's input is refused, or "" when it is unambiguous: a top-level key repeated,
// or a key that equals one of the tool's command fields only when case is ignored (strings.EqualFold also folds the
// Kelvin sign and the long s, as encoding/json does). Other tools and input that is not a JSON object are left to the
// tool.
func ambiguousInput(tool string, input []byte) string {
	fields, ok := commandFields[tool]
	if !ok {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return ""
		}
		key, _ := t.(string)
		if seen[key] {
			return "the tool input has the key " + strconv.Quote(key) + " more than once"
		}
		seen[key] = true
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return "the tool input has the key " + strconv.Quote(key) + "; write it as " + strconv.Quote(f)
			}
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return ""
		}
	}
	return ""
}

// shellSendPayload is the byte sequence shell_send writes to the session, built as Norma v0.23.0 builds it
// (tool/shell_tools.go NewShellSend): text, then Enter when submit is set, then the named keys, then the hex bytes,
// then the paste in bracketed-paste markers. An unknown key makes the tool send nothing; ok is then false.
func shellSendPayload(input []byte) (payload []byte, ok bool) {
	var a struct {
		Text   string   `json:"text"`
		Paste  string   `json:"paste"`
		Submit bool     `json:"submit"`
		Keys   []string `json:"keys"`
		Hex    []string `json:"hex"`
	}
	if json.Unmarshal(input, &a) != nil {
		return nil, false
	}
	payload = append(payload, a.Text...)
	if a.Submit {
		payload = append(payload, '\r')
	}
	for _, k := range a.Keys {
		b, known := shellKeyBytes(k)
		if !known {
			return nil, false
		}
		payload = append(payload, b...)
	}
	for _, h := range a.Hex {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
		if v, err := strconv.ParseUint(h, 16, 8); err == nil {
			payload = append(payload, byte(v))
		}
	}
	if a.Paste != "" {
		payload = append(payload, "\x1b[200~"...)
		payload = append(payload, a.Paste...)
		payload = append(payload, "\x1b[201~"...)
	}
	return payload, true
}

// shellNamedKeys is Norma v0.23.0's key table (tool/shell_session.go namedKeys).
var shellNamedKeys = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~", "insert": "\x1b[2~",
}

func shellKeyBytes(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if v, ok := shellNamedKeys[k]; ok {
		return v, true
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == 6 {
		c := k[5]
		switch {
		case c >= 'a' && c <= 'z':
			return string([]byte{c & 0x1f}), true
		case c == '[':
			return "\x1b", true
		case c == '\\':
			return "\x1c", true
		}
	}
	return "", false
}

// typedText is what a payload types as lines of text, for the intercept rules: backspace (DEL and BS) removes the
// character before it, Enter (CR or LF) ends a line. checkable is false when the payload types text and also holds a
// byte that edits the line in ways this cannot follow (cursor and history keys, escape sequences, Tab completion,
// line-kill keys, other control characters, bytes that are not UTF-8): the text the shell runs is then unknown. A
// payload of such keys alone (Ctrl+C, an arrow) types no text and stays checkable.
func typedText(payload []byte) (text string, checkable bool) {
	var lines []string
	var cur []rune
	editing, typed := false, false
	for len(payload) > 0 {
		if payload[0] == 0x1b {
			// An escape sequence moves the cursor, recalls history or edits the line, except the bracketed-paste
			// markers around a paste, whose text the shell inserts as typed.
			seq := escapeSequence(payload)
			payload = payload[len(seq):]
			if s := string(seq); s != "\x1b[200~" && s != "\x1b[201~" {
				editing = true
			}
			continue
		}
		r, n := utf8.DecodeRune(payload)
		payload = payload[n:]
		switch {
		case r == utf8.RuneError && n <= 1:
			editing = true
		case r == '\r' || r == '\n':
			lines = append(lines, string(cur))
			cur = cur[:0]
		case r == 0x7f || r == '\b':
			if len(cur) > 0 {
				cur = cur[:len(cur)-1]
			}
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			editing = true
		default:
			cur = append(cur, r)
			if !unicode.IsSpace(r) {
				typed = true
			}
		}
	}
	lines = append(lines, string(cur))
	return strings.Join(lines, "\n"), !(editing && typed)
}

// escapeSequence is the escape sequence at the start of p (p[0] is ESC): a CSI sequence (ESC [ parameters
// intermediates final byte), an SS3 sequence (ESC O and one byte), or ESC and the next byte (Alt+key).
func escapeSequence(p []byte) []byte {
	if len(p) < 2 {
		return p
	}
	switch p[1] {
	case '[':
		i := 2
		for i < len(p) && p[i] >= 0x20 && p[i] <= 0x3f {
			i++
		}
		if i < len(p) && p[i] >= 0x40 && p[i] <= 0x7e {
			i++
		}
		return p[:i]
	case 'O':
		return p[:min(3, len(p))]
	default:
		return p[:2]
	}
}
