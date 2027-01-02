package intercept

import (
	"bytes"
	"encoding/json"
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
	t, ok := ShellSendTerminal(input)
	if !ok {
		return "", false, nil
	}
	text, terr := t.Command()
	if terr != nil {
		return text, true, terr
	}
	return text, true, nil
}

// ShellSendTerminal reads a shell_send input the way the executor does (encoding/json
// into a struct); ok is false when the executor cannot read it or refuses a key, and
// so types nothing. It is the one place the guard and the rules read that input.
func ShellSendTerminal(input []byte) (t cmdpolicy.Terminal, ok bool) {
	var a struct {
		Text   string   `json:"text"`
		Submit bool     `json:"submit"`
		Keys   []string `json:"keys"`
		Hex    []string `json:"hex"`
		Paste  string   `json:"paste"`
	}
	if json.Unmarshal(input, &a) != nil {
		return t, false
	}
	t = cmdpolicy.Terminal{Text: a.Text, Submit: a.Submit, Keys: a.Keys, Hex: a.Hex, Paste: a.Paste}
	if _, _, known := t.Payload(); !known {
		return t, false
	}
	return t, true
}

// InputAmbiguity returns why a shell tool's input is refused before it is matched,
// stored or run, or "" when it is unambiguous: a top-level key repeated, or a key that
// equals one of the tool's shell fields only when case is ignored (strings.EqualFold
// also folds the Kelvin sign and the long s, as encoding/json does). The guard asks it
// first, with or without rules; Match fails closed on the same inputs (shellInput).
// Other tools and input that is not a JSON object are left to the tool.
func InputAmbiguity(toolName string, input []byte) string {
	fields, ok := shellFields[toolName]
	if !ok {
		return ""
	}
	keys, valid := objectKeys(input)
	if !valid {
		return ""
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if seen[key] {
			return "the tool input has the key " + strconv.Quote(key) + " more than once"
		}
		seen[key] = true
		for _, f := range fields {
			if key != f && strings.EqualFold(key, f) {
				return "the tool input has the key " + strconv.Quote(key) + "; write it as " + strconv.Quote(f)
			}
		}
	}
	return ""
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

// decode is cmdpolicy.Decode; tests replace it to check that a panic in it is a refusal.
var decode = cmdpolicy.Decode

// decodeShell extracts the text a shell tool call runs (see shellInput) and decodes
// it. Other tools, and inputs their executor cannot read, yield no forms and no
// error: they are matched on the raw input only.
func decodeShell(toolName string, input []byte) (f *shellForms) {
	// A panic while reading or decoding the input is a refusal, never an allow and
	// never a crash of the tool loop that runs this hook.
	defer func() {
		if p := recover(); p != nil {
			f = &shellForms{err: fmt.Errorf("%w: internal decoder error: %v", cmdpolicy.ErrIncomplete, p)}
		}
	}()
	cmd, ok, err := shellInput(toolName, input)
	if err != nil {
		return &shellForms{err: fmt.Errorf("%w: %v", cmdpolicy.ErrIncomplete, err)}
	}
	if !ok {
		return &shellForms{}
	}
	d := decode(cmd)
	return &shellForms{forms: d.Forms, wild: d.Wild, err: d.Err}
}
