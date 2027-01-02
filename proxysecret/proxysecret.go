// Package proxysecret finds the secrets of stored proxy URLs and removes them from text
// (GHSA-vh6w-8q8w-qc48). It reads the value as text as well as with url.Parse: the values that
// leak are the ones url.Parse refuses or reads differently than the operator meant.
package proxysecret

import (
	"encoding/base64"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// minPiece is the shortest fragment Scrub replaces on its own; a shorter one is still removed
// wherever the whole value or its userinfo is quoted.
const minPiece = 3

const redacted = "[redacted]"

// userinfo returns the text between "://" (if any) and the last "@": what the operator meant as
// user:password, whatever url.Parse makes of it.
func userinfo(raw string) string {
	if _, after, ok := strings.Cut(raw, "://"); ok {
		raw = after
	}
	i := strings.LastIndex(raw, "@")
	if i < 0 {
		return ""
	}
	return raw[:i]
}

// both returns v as written and, if it differs, percent-decoded.
func both(v string) []string {
	if d, err := url.PathUnescape(v); err == nil && d != v {
		return []string{v, d}
	}
	return []string{v}
}

// Secrets returns the user name of raw and its secrets, as written and decoded: the password, or
// the user name when there is no password (a token). A password holding "/", "?" or "#" (so that
// the URL does not mean what it says) is also returned in pieces.
func Secrets(raw string) (user string, secrets []string) {
	ui := userinfo(strings.TrimSpace(raw))
	if ui == "" {
		return "", nil
	}
	name, pw, _ := strings.Cut(ui, ":")
	user = both(name)[len(both(name))-1]
	if pw == "" {
		pw, user = name, ""
	}
	seen := map[string]bool{}
	add := func(v string) {
		for _, f := range both(v) {
			if f != "" && !seen[f] {
				seen[f] = true
				secrets = append(secrets, f)
			}
		}
	}
	add(pw)
	for _, piece := range strings.FieldsFunc(pw, func(r rune) bool { return strings.ContainsRune("/?#", r) }) {
		add(piece)
	}
	return user, secrets
}

// Scrub removes from msg every secret of the given stored proxy values, in the forms an error
// quotes them. It is meant for error texts: it prefers removing too much.
func Scrub(msg string, raws ...string) string {
	var forms []string
	add := func(v string, min int) {
		if len(v) < min {
			return
		}
		q := strconv.Quote(v)
		for _, f := range []string{v, q[1 : len(q)-1], url.QueryEscape(v), url.PathEscape(v), strings.ToLower(v)} {
			forms = append(forms, f)
		}
	}
	for _, raw := range raws {
		raw = strings.TrimSpace(raw)
		ui := userinfo(raw)
		if ui == "" {
			continue
		}
		add(raw, 1)
		add(ui+"@", 1)
		add(ui, minPiece)
		user, secrets := Secrets(raw)
		name, _, _ := strings.Cut(ui, ":")
		add(user, minPiece)
		add(name, minPiece)
		for _, s := range secrets {
			add(s, minPiece)
			add(base64.StdEncoding.EncodeToString([]byte(user+":"+s)), 1)
		}
		for _, piece := range strings.FieldsFunc(ui, func(r rune) bool { return strings.ContainsRune(":/?#@", r) }) {
			add(piece, minPiece)
		}
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	for _, f := range forms {
		msg = strings.ReplaceAll(msg, f, redacted)
	}
	return msg
}
