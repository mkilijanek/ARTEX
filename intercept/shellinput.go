package intercept

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/cmdpolicy"
)

// shellFields are the input fields whose text reaches a shell or a terminal, per
// tool, as the Norma executors read them (encoding/json structs: keys match case-
// insensitively, the last match wins, unknown keys are ignored).
var shellFields = map[string][]string{
	"Bash":       {"command"},
	"Monitor":    {"command"},
	"shell_open": {"command"},
	"shell_send": {"text", "submit", "keys", "hex", "paste"},
}

// shellInput returns the text a shell tool call hands to a shell or terminal, read
// the way its executor reads it. ok is false for other tools and for inputs the
// executor cannot read (not a JSON object, a field of the wrong type): those run
// nothing and are matched on the raw input only. err is set when the input is
// ambiguous: a shell field spelled with other letter case than the executor's tag,
// or given twice. The policy and the executor could then read different values, so
// the call fails closed.
func shellInput(toolName string, input []byte) (text string, ok bool, err error) {
	fields, isShell := shellFields[toolName]
	if !isShell {
		return "", false, nil
	}
	keys, valid := objectKeys(input)
	if !valid {
		return "", false, nil
	}
	seen := map[string]bool{}
	for _, k := range keys {
		for _, f := range fields {
			if !strings.EqualFold(k, f) {
				continue
			}
			if k != f {
				return "", true, fmt.Errorf("input field %q differs from %q only in letter case", trunc(k, 40), f)
			}
			if seen[f] {
				return "", true, fmt.Errorf("input field %q is given more than once", f)
			}
			seen[f] = true
		}
	}
	if toolName != "shell_send" {
		var a struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &a) != nil {
			return "", false, nil
		}
		return a.Command, true, nil
	}
	var a struct {
		Text   string   `json:"text"`
		Submit bool     `json:"submit"`
		Keys   []string `json:"keys"`
		Hex    []string `json:"hex"`
		Paste  string   `json:"paste"`
	}
	if json.Unmarshal(input, &a) != nil {
		return "", false, nil
	}
	return terminalText(a.Text, a.Submit, a.Keys, a.Hex, a.Paste)
}

// terminalText rebuilds the line(s) a shell_send writes to the terminal: text,
// then Enter if submit, then keys, then the hex bytes, then the bracketed paste.
// Carriage returns become line ends. Keys and bytes that edit the line or trigger
// completion (Tab, Backspace, Ctrl-U, arrows, ...) make the resulting command
// unknowable from the input, so they are an error when there is text to run; on
// their own (Ctrl-C to interrupt, Enter) they run nothing new.
func terminalText(text string, submit bool, keys, hex []string, paste string) (string, bool, error) {
	var typed bytes.Buffer // text the line editor sees, keystroke by keystroke
	typed.WriteString(text)
	if submit {
		typed.WriteByte('\r')
	}
	for _, k := range keys {
		b, known := terminalKey(k)
		if !known {
			return "", false, nil // the executor refuses unknown keys and sends nothing
		}
		typed.WriteString(b)
	}
	for _, h := range hex {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
		if v, err := strconv.ParseUint(h, 16, 8); err == nil {
			typed.WriteByte(byte(v))
		}
	}
	editing := false
	printable := false
	for _, c := range typed.Bytes() {
		switch {
		case c == '\r' || c == '\n':
		case c < 0x20 || c == 0x7f:
			editing = true
		case c != ' ':
			printable = true
		}
	}
	if paste != "" {
		printable = printable || strings.TrimSpace(paste) != ""
	}
	if editing && printable {
		return "", true, errors.New("terminal input mixes command text with line-editing keys")
	}
	out := strings.ReplaceAll(typed.String(), "\r", "\n")
	if paste != "" {
		// A bracketed paste is inserted literally into the line being edited.
		out += strings.ReplaceAll(paste, "\r", "\n")
	}
	return out, true, nil
}

// terminalKey mirrors the executor's key names (Norma keyToBytes).
func terminalKey(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	switch k {
	case "enter", "return":
		return "\r", true
	case "tab":
		return "\t", true
	case "space":
		return " ", true
	case "esc", "escape", "up", "down", "right", "left", "home", "end", "pageup", "pagedown", "delete", "insert":
		return "\x1b", true
	case "backspace":
		return "\x7f", true
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == 6 {
		switch c := k[5]; {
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

// objectKeys returns the top-level keys of a JSON object in order, duplicates
// included; valid is false when input is not a JSON object.
func objectKeys(input []byte) (keys []string, valid bool) {
	d := json.NewDecoder(bytes.NewReader(input))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, false
		}
		k, isKey := t.(string)
		if !isKey {
			return nil, false
		}
		keys = append(keys, k)
		var skip json.RawMessage
		if d.Decode(&skip) != nil {
			return nil, false
		}
	}
	return keys, true
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// decodeShell extracts the text a shell tool call runs (see shellInput) and decodes
// it. Other tools, and inputs their executor cannot read, yield no forms and no
// error: they are matched on the raw input only.
func decodeShell(toolName string, input []byte) *shellForms {
	cmd, ok, err := shellInput(toolName, input)
	if err != nil {
		return &shellForms{err: fmt.Errorf("%w: %v", cmdpolicy.ErrIncomplete, err)}
	}
	if !ok {
		return &shellForms{}
	}
	d := cmdpolicy.Decode(cmd)
	return &shellForms{forms: d.Forms, wild: d.Wild, err: d.Err}
}
