package guard

import (
	"context"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Per-shell-session line tracking (GHSA-x74w-mcqq-g9jv, across calls). shell_send types into a PTY whose line editor
// keeps what earlier calls typed: a command can be typed in pieces over several calls, or edited by a call that sends
// only cursor keys. The guard therefore keeps, per interactive shell session, the line typed so far and whether it was
// edited in a way it cannot follow; every line a call submits (Enter, or a newline inside the text or a paste) is
// matched in full against the deny and ask rules, and a submitted line the guard cannot reconstruct goes to a person.

const (
	// maxTrackedShells bounds the tracked sessions per guard. Evicting a session whose line is empty and clean loses
	// nothing; evicting any other one marks the session lost, so its next call starts as not reconstructable.
	maxTrackedShells = 512
	// maxLostShells bounds the lost set; past it every session the guard does not track starts as not reconstructable.
	maxLostShells = 4096
	// maxLineRunes bounds a tracked line; a longer line is marked not reconstructable.
	maxLineRunes = 4096
)

type shellScopeKey struct{}

// WithShellScope names the agent session a tool call belongs to. Interactive shell ids (sh_1, sh_2, …) are numbered
// per agent session, so the guard of a task, shared by its agents, keys its line state by scope and id.
func WithShellScope(ctx context.Context, scope string) context.Context {
	return context.WithValue(ctx, shellScopeKey{}, scope)
}

func shellScopeFrom(ctx context.Context) string {
	s, _ := ctx.Value(shellScopeKey{}).(string)
	return s
}

type lineKey struct{ scope, id string }

// lineState is the line a shell session has been typed so far.
type lineState struct {
	buf []rune
	// edited: a key moved the cursor, completed or otherwise changed the line in a way not followed, or the start of
	// the line is unknown. recalled: a history key may have replaced the line. typed: text was typed into the line
	// (or may have been, when its start is unknown), so an edit can have left some of it in place.
	edited, recalled, typed bool
	ver, used               uint64
}

func (s lineState) trivial() bool { return len(s.buf) == 0 && !s.edited && !s.recalled && !s.typed }

// submittedLine is a line a call submits, as the guard reconstructs it.
type submittedLine struct {
	text      string
	uncertain bool // the shell may run something other than text
}

type shellLines struct {
	mu      sync.Mutex
	m       map[lineKey]*lineState
	lost    map[lineKey]bool
	lostAll bool
	tick    uint64
}

// advance applies a shell_send payload to the session's line and returns the lines it submits, with a function that
// undoes the change if the call is then refused (unless another call changed the line since).
func (l *shellLines) advance(k lineKey, payload []byte) ([]submittedLine, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[lineKey]*lineState{}
		l.lost = map[lineKey]bool{}
	}
	l.tick++
	st, ok := l.m[k]
	if !ok {
		st = &lineState{}
		if l.lostAll || l.lost[k] {
			st.edited, st.typed = true, true
			delete(l.lost, k)
		}
		l.evictLocked()
		l.m[k] = st
	}
	prev := *st
	prev.buf = append([]rune(nil), st.buf...)
	lines := feedLine(st, payload)
	st.ver++
	st.used = l.tick
	ver := st.ver
	return lines, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if cur, ok := l.m[k]; ok && cur == st && cur.ver == ver {
			*cur = prev
		}
	}
}

// evictLocked makes room for one more session: the least recently used one goes, and is marked lost unless its line
// was empty and clean.
func (l *shellLines) evictLocked() {
	if len(l.m) < maxTrackedShells {
		return
	}
	var victim lineKey
	var oldest uint64
	first := true
	for k, s := range l.m {
		if first || s.used < oldest {
			victim, oldest, first = k, s.used, false
		}
	}
	if !l.m[victim].trivial() {
		if len(l.lost) >= maxLostShells {
			l.lostAll = true
		} else {
			l.lost[victim] = true
		}
	}
	delete(l.m, victim)
}

// forget drops a closed session.
func (l *shellLines) forget(k lineKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, k)
	delete(l.lost, k)
}

// feedLine applies payload to st and returns the submitted lines. It follows a readline-like line editor: printable
// text is appended, Backspace removes the last character, Ctrl+C discards the line, Ctrl+U kills it, CR or LF submits
// it. Cursor, completion and other editing keys mark the line edited; history keys mark it recalled.
func feedLine(st *lineState, payload []byte) []submittedLine {
	var out []submittedLine
	for len(payload) > 0 {
		if payload[0] == 0x1b {
			seq := escapeSequence(payload)
			payload = payload[len(seq):]
			switch string(seq) {
			case "\x1b[200~", "\x1b[201~": // bracketed paste: the text between is inserted as typed
			case "\x1b[A", "\x1b[B", "\x1bOA", "\x1bOB", "\x1b[5~", "\x1b[6~":
				st.recalled = true
			default:
				st.edited = true
			}
			continue
		}
		r, n := utf8.DecodeRune(payload)
		payload = payload[n:]
		switch {
		case r == utf8.RuneError && n <= 1:
			st.edited = true
		case r == '\r' || r == '\n':
			text := string(st.buf)
			out = append(out, submittedLine{text: text, uncertain: st.recalled || (st.edited && (st.typed || strings.TrimSpace(text) != ""))})
			st.buf, st.edited, st.recalled, st.typed = nil, false, false, false
		case r == 0x7f || r == '\b':
			if len(st.buf) > 0 {
				st.buf = st.buf[:len(st.buf)-1]
			}
		case r == 0x03: // Ctrl+C: the line is discarded
			st.buf, st.edited, st.recalled, st.typed = nil, false, false, false
		case r == 0x15: // Ctrl+U: kills the text before the cursor, all of it unless the cursor moved
			st.buf = nil
		case r == 0x10 || r == 0x0e || r == 0x12: // Ctrl+P, Ctrl+N, Ctrl+R: history
			st.recalled = true
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			st.edited = true
		default:
			if len(st.buf) >= maxLineRunes {
				st.edited = true
				continue
			}
			st.buf = append(st.buf, r)
			st.typed = true
		}
	}
	return out
}
