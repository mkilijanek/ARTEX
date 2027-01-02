package cmdpolicy

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The terminal decoder: one place that turns what a shell_send call types into the
// command lines an interactive shell will read, shared by the intercept rules and the
// guard's line trackers. It follows the deterministic subset of a readline line editor
// and refuses the rest:
//
//   - printable text is appended to the line; CR or LF submits it;
//   - Backspace removes the last character typed in the same call, and Ctrl-U kills
//     the text typed in the same call (nothing else is followed: with nothing of this
//     call on the line they would edit text the call does not contain);
//   - Ctrl-C discards the line, so a line submitted after it is the empty line;
//   - every other control byte or escape sequence (Tab completion, cursor keys,
//     history recall, Ctrl-V/X/R/..., Esc, Alt-keys, bytes that are not UTF-8) makes
//     the line unknowable: the call is refused when it types text as well, and when
//     it submits a line after such a key;
//   - a bracketed paste is inserted literally, so it must be plain text: an ESC or
//     another control byte (other than newline, tab and carriage return) in it is
//     refused outright, whatever else the call holds. The end marker ESC[201~ inside
//     a paste would end it early, and the rest would be typed as ordinary input;
//   - history expansion is on in an interactive bash: an unquoted ! followed by a
//     character other than a blank or =, a line starting with ^, fc and history -s
//     re-run text the call does not contain, so they are refused.
//
// Paste markers are never exempt where they appear: the only markers that are not
// an escape sequence are the ones Payload adds around the paste field itself.

// Terminal is what one shell_send call types: the tool's text, submit, keys, hex and
// paste fields.
type Terminal struct {
	Text   string
	Submit bool
	Keys   []string
	Hex    []string
	Paste  string
}

// ErrTerminalInput is wrapped by every error of the terminal decoder; it wraps
// ErrIncomplete, so callers fail closed on it.
var ErrTerminalInput = fmt.Errorf("%w: terminal input", ErrIncomplete)

func terminalErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrTerminalInput, fmt.Sprintf(format, a...))
}

// Named keys, as the shell_send executor writes them (Norma v0.23.0 namedKeys).
var namedKeys = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~", "insert": "\x1b[2~",
}

// KeyBytes returns the bytes the executor writes for a key name; known is false for
// a name the executor refuses (it then sends nothing).
func KeyBytes(k string) (b string, known bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if v, ok := namedKeys[k]; ok {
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

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

// typed returns the bytes written before the paste: text, Enter when submit is set,
// the named keys, then the hex bytes. ok is false when a key is unknown: the
// executor then sends nothing at all.
func (t Terminal) typed() (b []byte, ok bool) {
	b = append(b, t.Text...)
	if t.Submit {
		b = append(b, '\r')
	}
	for _, k := range t.Keys {
		kb, known := KeyBytes(k)
		if !known {
			return nil, false
		}
		b = append(b, kb...)
	}
	for _, h := range t.Hex {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
		if v, err := strconv.ParseUint(h, 16, 8); err == nil {
			b = append(b, byte(v))
		}
	}
	return b, true
}

// Payload returns the byte sequence the executor writes to the session: the typed
// bytes, then the paste in bracketed-paste markers. paste is the byte range of the
// paste text between the markers the executor added (both offsets are len(payload)
// when there is no paste); an escape sequence that looks like a marker anywhere else
// is user input and must not be exempt. ok is false when the executor sends nothing.
func (t Terminal) Payload() (payload []byte, paste [2]int, ok bool) {
	payload, ok = t.typed()
	if !ok {
		return nil, paste, false
	}
	paste = [2]int{len(payload), len(payload)}
	if t.Paste != "" {
		payload = append(payload, pasteStart...)
		paste[0] = len(payload)
		payload = append(payload, t.Paste...)
		paste[1] = len(payload)
		payload = append(payload, pasteEnd...)
	}
	return payload, paste, true
}

// EscapeSequence is the escape sequence at the start of p (p[0] is ESC): a CSI
// sequence (ESC [ parameters intermediates final byte), an SS3 sequence (ESC O and
// one byte), or ESC and the next byte (Alt+key).
func EscapeSequence(p []byte) []byte {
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

// Command rebuilds the command lines the call types, joined by newlines, or an error
// (wrapping ErrIncomplete) when they cannot be known. The text is returned with the
// error too: the typed text without the bytes that could not be followed, for
// messages.
func (t Terminal) Command() (string, error) {
	typed, ok := t.typed()
	if !ok {
		return "", nil // the executor refuses an unknown key and sends nothing
	}
	var lines []string
	var cur []rune
	editing, printable, edited, recalled := false, false, false, false
	var err error
	for len(typed) > 0 {
		if typed[0] == 0x1b {
			seq := EscapeSequence(typed)
			typed = typed[len(seq):]
			editing = true
			continue
		}
		r, n := utf8.DecodeRune(typed)
		typed = typed[n:]
		switch {
		case r == utf8.RuneError && n <= 1:
			editing = true
		case r == '\r' || r == '\n':
			if (editing || recalled) && err == nil {
				err = terminalErr("a line is submitted after keys that edit it in ways that cannot be followed (cursor, history, completion or control keys)")
			}
			lines = append(lines, string(cur))
			cur = cur[:0]
		case r == 0x0f:
			// Ctrl-O (operate-and-get-next) accepts the line like Enter and then puts the
			// next history entry into the buffer: the line is submitted, and what the
			// buffer holds afterwards is not the typed text.
			if (editing || recalled) && err == nil {
				err = terminalErr("a line is submitted (Ctrl-O) after keys that edit it, or after another Ctrl-O")
			}
			lines = append(lines, string(cur))
			cur = cur[:0]
			recalled = true
		case r == 0x7f || r == '\b':
			if len(cur) > 0 {
				cur = cur[:len(cur)-1]
				edited = true
			} else {
				editing = true // it would edit text this call does not contain
			}
		case r == 0x03:
			// Ctrl-C discards the line: whatever editing came before, the line is empty and
			// known again (the text typed before it is still matched, never dropped).
			if len(cur) > 0 {
				lines = append(lines, string(cur))
			}
			cur = cur[:0]
			editing = false
		case r == 0x15:
			if len(cur) > 0 {
				cur = cur[:0]
				edited = true
			} else {
				editing = true
			}
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			editing = true
		default:
			if recalled && err == nil {
				err = terminalErr("text is typed after Ctrl-O, which left the next history entry in the line")
			}
			cur = append(cur, r)
			if !unicode.IsSpace(r) {
				printable = true
			}
		}
	}
	if t.Paste != "" {
		if perr := pasteError(t.Paste); perr != nil {
			return "", perr
		}
		printable = printable || strings.TrimSpace(t.Paste) != ""
	}
	if editing && printable && err == nil {
		err = terminalErr("terminal input mixes command text with line-editing keys")
	}
	var out string
	if edited || err != nil || printable {
		// The lines as the shell reads them (Backspace and Ctrl-U followed), built from
		// the printable text only: no control byte can end up in a program word. With an
		// error, the same lines without the bytes that could not be followed. Only input
		// that types no text at all (control keys alone) is returned as it is.
		out = strings.Join(append(lines, string(cur)), "\n")
	} else {
		raw, _ := t.typed()
		out = strings.ReplaceAll(string(raw), "\r", "\n")
	}
	if t.Paste != "" {
		// A bracketed paste is inserted literally into the line being edited.
		out += strings.ReplaceAll(t.Paste, "\r", "\n")
	}
	if err == nil && t.historyRisk(out) {
		err = terminalErr("the text may be changed by history expansion (an unquoted ! followed by a character other than a blank or =, a line starting with ^, fc, history -s)")
	}
	if err == nil && strings.TrimSpace(out) != "" {
		if d := Decode(out); d.Readline {
			err = terminalErr("the text changes how an interactive shell reads its input (histchars, set -H or -o history, bind, history -r or -n), so later input cannot be followed")
		}
	}
	return out, err
}

// pasteError refuses a paste that is not plain text.
func pasteError(paste string) error {
	if !utf8.ValidString(paste) {
		return terminalErr("the paste is not valid UTF-8")
	}
	for _, r := range paste {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return terminalErr("the paste holds a control character (U+%04X), such as the ESC of an end marker that would end it early", r)
		}
	}
	return nil
}

// historyRisk reports whether text typed into an interactive bash may be rewritten
// by history expansion: an unquoted ! followed by a character that is not a blank or
// =, or a line that starts with ^. Single quotes and a backslash suppress it; double
// quotes do not.
func (Terminal) historyRisk(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "^") {
			return true
		}
		sq, dq := false, false
		rs := []rune(line)
		for i := 0; i < len(rs); i++ {
			c := rs[i]
			switch {
			case sq:
				// Inside single quotes only the closing quote counts: a backslash does not
				// escape it (readline may treat $'...' otherwise; closing at the first quote
				// can only refuse more).
				sq = c != '\''
			case c == '\\':
				i++
			case c == '\'' && !dq:
				sq = true
			case c == '"':
				dq = !dq
			case c == '!':
				if i+1 < len(rs) && rs[i+1] != ' ' && rs[i+1] != '\t' && rs[i+1] != '=' {
					return true
				}
			}
		}
	}
	return false
}
