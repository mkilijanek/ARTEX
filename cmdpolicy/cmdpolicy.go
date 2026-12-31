// Package cmdpolicy turns a shell command string into canonical text forms that
// command-policy rules (the regex/string intercept rules on tool_input) are matched
// against in addition to the raw tool input.
//
// The intercept rules are plain regexes written against command text. Matched only
// against the raw JSON tool input, they are defeated by shell constructs that change
// the text but not the command bash runs: brace expansion ({r,}m), quote and escape
// splitting (r""m, "r"m, \rm, $'\x72m'), padding operands that push a flag past a
// fixed {0,N} window, split or long-prefix flags (rm -r -f, --recur), JSON-escaped
// quotes inside an earlier argument, wrappers (sudo rm, bash -c '...', find -exec,
// xargs) and $(...) substitutions. Forms decodes the command the way the shell would
// (a conservative subset of bash; no dependency) and renders, for every simple
// command it finds:
//
//   - the whole command with the program name reduced to its base name;
//   - the program followed by each single argument and each adjacent argument pair,
//     so a regex window sized for "prog flag" or "prog flag value" always fits;
//   - for rm, the flags merged into one short cluster (long options and unique long
//     prefixes mapped to their short letter) followed by each operand.
//
// Every form is emitted twice: once as the argv the program receives (quotes removed
// after shell unquoting, words joined with single spaces), and once with the
// arguments that were quoted in the source kept in single quotes. A rule matching
// either rendering applies. The program word is always rendered bare.
//
// Forms never removes anything: callers keep matching the raw input too. Forms
// returns an error (alongside the forms it could build) when it cannot decode the
// command completely — unbalanced quotes or substitutions, an expansion or nesting
// limit, or a program name whose base name is only known at run time ($x, $(...),
// globs). Callers that gate a host shell treat that error as fail-closed.
package cmdpolicy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits on the work Forms does for one command; exceeding any is ErrIncomplete.
const (
	MaxInput      = 256 << 10 // bytes of command text
	MaxDepth      = 8         // nested $(...), bash -c, eval, find -exec, wrappers
	MaxWords      = 4096      // words of one simple command after brace expansion
	MaxForms      = 50000     // rendered forms for the whole command
	MaxTotalWords = 16384     // words of all simple commands together
	maxSeqItems   = 256       // items of one {a..b} sequence
)

// ErrIncomplete reports that Forms could not decode the whole command, so a rule
// that matched none of the returned forms is not evidence that the command is safe.
var ErrIncomplete = errors.New("command could not be fully decoded for policy evaluation")

func incomplete(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrIncomplete, fmt.Sprintf(format, a...))
}

// Forms returns the canonical forms of the shell command cmd (see package doc).
// The forms are valid even when err != nil; err is always ErrIncomplete-wrapped.
func Forms(cmd string) ([]string, error) {
	r := &renderer{seen: map[string]bool{}, done: map[*string]bool{}}
	if len(cmd) > MaxInput {
		return nil, incomplete("command longer than %d bytes", MaxInput)
	}
	r.script(cmd, 0)
	return r.out, r.err
}

type renderer struct {
	out   []string
	seen  map[string]bool
	err   error
	stop  bool             // a work limit was hit: return what was built so far
	words int              // words rendered so far, against MaxTotalWords
	done  map[*string]bool // command suffixes already rendered (wrapper fan-out)
}

func (r *renderer) fail(err error) {
	if r.err == nil && err != nil {
		r.err = err
	}
}

// limit records a work-limit error and stops further work.
func (r *renderer) limit(err error) {
	r.fail(err)
	r.stop = true
}

func (r *renderer) emit(s string) {
	if len(r.out) >= MaxForms {
		r.limit(incomplete("more than %d forms", MaxForms))
		return
	}
	if s == "" || r.seen[s] {
		return
	}
	r.seen[s] = true
	r.out = append(r.out, s)
}

// script parses and renders a command string at the given nesting depth.
func (r *renderer) script(src string, depth int) {
	if r.stop {
		return
	}
	if depth > MaxDepth {
		r.fail(incomplete("nesting deeper than %d", MaxDepth))
		return
	}
	l := &lexer{src: []rune(src), vars: map[string]string{}}
	cmds, err := l.parse()
	r.fail(err)
	for _, sub := range l.nested {
		r.script(sub, depth+1)
	}
	var prev []string
	var prevBodies []string
	for _, c := range cmds {
		if r.stop {
			return
		}
		words, err := c.expand()
		r.fail(err) // per-command word cap: render what was expanded
		if r.words += len(words); r.words > MaxTotalWords {
			r.limit(incomplete("more than %d words in total", MaxTotalWords))
			return
		}
		var stdin func() ([]string, error)
		if c.piped {
			pw, pb := prev, prevBodies
			stdin = func() ([]string, error) { return stdinScript(pw, pb) }
		}
		r.command(words, c.bodies, stdin, depth)
		prev, prevBodies = words, c.bodies
	}
}

// ---------------------------------------------------------------------------
// Lexer

// ch is one character of a word. q marks characters that were quoted or escaped
// (no brace expansion, globbing or splitting); dyn marks characters whose value is
// only known at run time (unresolved $var, $(...), `...`); split marks an unquoted
// field separator produced by an $IFS expansion.
type ch struct {
	r     rune
	q     bool
	dyn   bool
	split bool
}

type word []ch

type simpleCmd struct {
	words  []word
	bodies []string // heredoc / here-string bodies fed to the command
	piped  bool     // stdin comes from the previous command through |
}

type pendingDoc struct {
	delim string
	strip bool // <<- strips leading tabs
	owner int  // index the owning command gets in cmds
}

type lexer struct {
	src    []rune
	i      int
	vars   map[string]string // literal assignments seen so far
	nested []string          // command strings from $(...), `...`, <(...), >(...)
	cmds   []simpleCmd
	cur    simpleCmd
	docs   []pendingDoc
	redir  bool // next word is a redirection target
	hsWord bool // next word is a here-string
	docOp  bool // next word is a heredoc delimiter
	docTab bool
	piped  bool // the command being read follows a |
}

func (l *lexer) peek(off int) rune {
	if l.i+off < len(l.src) {
		return l.src[l.i+off]
	}
	return 0
}

func (l *lexer) endCmd() {
	if len(l.cur.words) > 0 || len(l.cur.bodies) > 0 {
		l.cur.piped = l.piped
		l.cmds = append(l.cmds, l.cur)
	}
	l.cur = simpleCmd{}
	l.piped = false
}

func (l *lexer) parse() ([]simpleCmd, error) {
	var w word
	inWord := false
	flush := func() error {
		if !inWord {
			return nil
		}
		inWord = false
		cw := w
		w = nil
		switch {
		case l.docOp:
			l.docOp = false
			l.docs = append(l.docs, pendingDoc{delim: plain(cw), strip: l.docTab, owner: len(l.cmds)})
		case l.hsWord:
			l.hsWord = false
			l.cur.bodies = append(l.cur.bodies, plain(cw))
		case l.redir:
			l.redir = false
		default:
			l.addWord(cw)
		}
		return nil
	}
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch {
		case c == '\\' && l.peek(1) == '\n':
			l.i += 2
		case c == '\\':
			if l.i+1 >= len(l.src) {
				l.i++
				continue
			}
			w = append(w, ch{r: l.src[l.i+1], q: true})
			inWord = true
			l.i += 2
		case c == '\'':
			end := indexRune(l.src, l.i+1, '\'')
			if end < 0 {
				return l.finish(incomplete("unterminated single quote"))
			}
			for _, x := range l.src[l.i+1 : end] {
				w = append(w, ch{r: x, q: true})
			}
			if end == l.i+1 {
				w = append(w, ch{r: 0, q: true}) // '' marks an (empty) quoted word
			}
			inWord = true
			l.i = end + 1
		case c == '"':
			l.i++
			seg, err := l.dquote()
			if err != nil {
				return l.finish(err)
			}
			if len(seg) == 0 {
				seg = word{{r: 0, q: true}}
			}
			w = append(w, seg...)
			inWord = true
		case c == '$' && l.peek(1) == '\'':
			seg, err := l.ansiC()
			if err != nil {
				return l.finish(err)
			}
			if len(seg) == 0 {
				seg = word{{r: 0, q: true}}
			}
			w = append(w, seg...)
			inWord = true
		case c == '$' && l.peek(1) == '"':
			l.i += 2
			seg, err := l.dquote()
			if err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case c == '$':
			seg, err := l.dollar(false)
			if err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case c == '`':
			seg, err := l.backtick()
			if err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case (c == '<' || c == '>') && l.peek(1) == '(':
			_ = flush()
			end, err := matchParen(l.src, l.i+2)
			if err != nil {
				return l.finish(err)
			}
			l.nested = append(l.nested, string(l.src[l.i+2:end]))
			l.i = end + 1
			// The process substitution is an argument whose value is a path.
			l.addWord(word{{r: '/', dyn: true}})
		case c == '#' && !inWord:
			for l.i < len(l.src) && l.src[l.i] != '\n' {
				l.i++
			}
		case c == ' ' || c == '\t' || c == '\r':
			_ = flush()
			l.i++
		case c == '\n':
			_ = flush()
			l.i++
			l.endCmd()
			l.readHeredocs()
		case c == '|' && l.peek(1) != '|':
			_ = flush()
			l.endCmd()
			l.i++
			if l.peek(0) == '&' { // |& pipes stderr too
				l.i++
			}
			l.piped = true
		case c == '|':
			_ = flush()
			l.endCmd()
			l.i += 2
		case c == ';' || c == '(' || c == ')':
			_ = flush()
			l.endCmd()
			l.i++
		case c == '&':
			if l.peek(1) == '>' { // &> / &>> redirect stdout+stderr
				_ = flush()
				l.i += 2
				if l.peek(0) == '>' {
					l.i++
				}
				l.redir = true
				continue
			}
			_ = flush()
			l.endCmd()
			l.i++
		case c == '<' || c == '>':
			// A word of only unquoted digits directly before the operator is an fd number.
			if inWord && allDigits(w) {
				w = nil
				inWord = false
			}
			_ = flush()
			l.redirOp()
		default:
			w = append(w, ch{r: c})
			inWord = true
			l.i++
		}
	}
	_ = flush()
	l.endCmd()
	return l.finish(nil)
}

func (l *lexer) finish(err error) ([]simpleCmd, error) {
	if err != nil {
		l.endCmd()
	}
	return l.cmds, err
}

// redirOp consumes a redirection operator starting at l.i and arranges for the
// following word to be treated as its target (or heredoc delimiter / here-string).
func (l *lexer) redirOp() {
	c := l.src[l.i]
	switch {
	case c == '<' && l.peek(1) == '<' && l.peek(2) == '<':
		l.i += 3
		l.hsWord = true
	case c == '<' && l.peek(1) == '<':
		l.i += 2
		l.docTab = false
		if l.peek(0) == '-' {
			l.docTab = true
			l.i++
		}
		l.docOp = true
	default:
		l.i++
		// >>, >|, >&, <&, <>
		if n := l.peek(0); n == '>' || n == '|' || n == '&' || (c == '<' && n == '>') {
			l.i++
		}
		// >&- closes a descriptor and takes no target word.
		if l.peek(0) == '-' && (l.src[l.i-1] == '&') {
			l.i++
			return
		}
		l.redir = true
	}
}

// readHeredocs consumes the bodies of heredocs whose operators appeared on the line
// just ended. An unterminated body runs to the end of input, as in bash.
func (l *lexer) readHeredocs() {
	for _, d := range l.docs {
		var body strings.Builder
		for l.i < len(l.src) {
			end := indexRune(l.src, l.i, '\n')
			if end < 0 {
				end = len(l.src)
			}
			line := string(l.src[l.i:end])
			l.i = end
			if l.i < len(l.src) {
				l.i++
			}
			cmp := line
			if d.strip {
				cmp = strings.TrimLeft(cmp, "\t")
			}
			if cmp == d.delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		if d.owner < len(l.cmds) {
			l.cmds[d.owner].bodies = append(l.cmds[d.owner].bodies, body.String())
		}
	}
	l.docs = nil
}

// addWord appends a finished word to the current command, recording literal
// variable assignments so later $name references resolve.
func (l *lexer) addWord(w word) {
	assignPos := len(l.cur.words) == 0 || allAssign(l.cur.words)
	if !assignPos && len(l.cur.words) > 0 {
		switch plain(l.cur.words[0]) {
		case "export", "declare", "local", "readonly", "typeset":
			assignPos = true
		}
	}
	if assignPos {
		if name, val, ok := assignment(w); ok {
			if hasDyn(val) {
				delete(l.vars, name)
			} else {
				l.vars[name] = plain(val)
			}
		}
	}
	l.cur.words = append(l.cur.words, w)
}

// dquote reads a double-quoted segment; l.i is just past the opening quote.
func (l *lexer) dquote() (word, error) {
	var w word
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch {
		case c == '"':
			l.i++
			return w, nil
		case c == '\\' && l.i+1 < len(l.src):
			n := l.src[l.i+1]
			switch n {
			case '\n':
			case '"', '\\', '$', '`':
				w = append(w, ch{r: n, q: true})
			default:
				w = append(w, ch{r: '\\', q: true}, ch{r: n, q: true})
			}
			l.i += 2
		case c == '$' && l.peek(1) != '"' && l.peek(1) != 0:
			seg, err := l.dollar(true)
			if err != nil {
				return nil, err
			}
			w = append(w, seg...)
		case c == '`':
			seg, err := l.backtick()
			if err != nil {
				return nil, err
			}
			w = append(w, seg...)
		default:
			w = append(w, ch{r: c, q: true})
			l.i++
		}
	}
	return nil, incomplete("unterminated double quote")
}

// ansiC decodes $'...'; l.i is at the '$'.
func (l *lexer) ansiC() (word, error) {
	l.i += 2
	var w word
	add := func(r rune) { w = append(w, ch{r: r, q: true}) }
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\'' {
			l.i++
			return w, nil
		}
		if c != '\\' || l.i+1 >= len(l.src) {
			add(c)
			l.i++
			continue
		}
		n := l.src[l.i+1]
		l.i += 2
		switch n {
		case 'a':
			add('\a')
		case 'b':
			add('\b')
		case 'e', 'E':
			add(0x1b)
		case 'f':
			add('\f')
		case 'n':
			add('\n')
		case 'r':
			add('\r')
		case 't':
			add('\t')
		case 'v':
			add('\v')
		case 'x':
			add(rune(l.digits(16, 2)))
		case 'u':
			add(rune(l.digits(16, 4)))
		case 'U':
			add(rune(l.digits(16, 8)))
		case 'c':
			if l.i < len(l.src) {
				add(l.src[l.i] & 0x1f)
				l.i++
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			l.i--
			add(rune(l.digits(8, 3)))
		default: // \\ \' \" \? and unknown escapes
			if n == '\\' || n == '\'' || n == '"' || n == '?' {
				add(n)
			} else {
				add('\\')
				add(n)
			}
		}
	}
	return nil, incomplete("unterminated $'...' quote")
}

func (l *lexer) digits(base, max int) int {
	start := l.i
	for l.i < len(l.src) && l.i-start < max {
		if _, err := strconv.ParseInt(string(l.src[l.i]), base, 8); err != nil {
			break
		}
		l.i++
	}
	v, _ := strconv.ParseInt(string(l.src[start:l.i]), base, 32)
	if v < 0 || v > utf8.MaxRune {
		v = utf8.RuneError
	}
	return int(v)
}

// dollar expands a $ reference; l.i is at the '$'. Literal assignments seen
// earlier in the same command string resolve; $IFS becomes a field separator
// (unquoted) or a space (quoted); everything else is kept as text marked dyn.
func (l *lexer) dollar(quoted bool) (word, error) {
	start := l.i
	l.i++
	dynText := func(s string) word {
		w := make(word, 0, len(s))
		for _, r := range s {
			w = append(w, ch{r: r, q: true, dyn: true})
		}
		return w
	}
	resolve := func(name string) word {
		if name == "IFS" {
			if quoted {
				return word{{r: ' ', q: true}}
			}
			return word{{r: ' ', split: true}}
		}
		if v, ok := l.vars[name]; ok {
			w := make(word, 0, len(v))
			for _, r := range v {
				w = append(w, ch{r: r, q: true})
			}
			if len(w) == 0 {
				w = word{{r: 0, q: true}}
			}
			return w
		}
		return dynText(string(l.src[start:l.i]))
	}
	c := l.peek(0)
	switch {
	case c == '(' && l.peek(1) == '(':
		end, err := matchParen(l.src, l.i+1)
		if err != nil {
			return nil, err
		}
		if l.peek(end-l.i+1) != ')' {
			return nil, incomplete("unterminated $((...))")
		}
		l.i = end + 2
		return dynText(string(l.src[start:l.i])), nil
	case c == '(':
		end, err := matchParen(l.src, l.i+1)
		if err != nil {
			return nil, err
		}
		l.nested = append(l.nested, string(l.src[l.i+1:end]))
		l.i = end + 1
		return dynText(string(l.src[start:l.i])), nil
	case c == '{':
		end := indexRune(l.src, l.i+1, '}')
		if end < 0 {
			return nil, incomplete("unterminated ${...}")
		}
		inner := string(l.src[l.i+1 : end])
		l.i = end + 1
		if isName(inner) {
			return resolve(inner), nil
		}
		// ${IFS:0:1}, ${IFS%?} and similar still yield separator characters.
		if strings.HasPrefix(inner, "IFS") && !isNameRune(rune(inner[min(3, len(inner)-1)]), true) {
			return resolve("IFS"), nil
		}
		return dynText(string(l.src[start:l.i])), nil
	case isNameRune(c, false):
		for l.i < len(l.src) && isNameRune(l.src[l.i], true) {
			l.i++
		}
		return resolve(string(l.src[start+1 : l.i])), nil
	case c == '[':
		end := indexRune(l.src, l.i+1, ']')
		if end < 0 {
			return nil, incomplete("unterminated $[...]")
		}
		l.i = end + 1
		return dynText(string(l.src[start:l.i])), nil
	case strings.ContainsRune("@*#?$!-0123456789", c) && c != 0:
		l.i++
		return dynText(string(l.src[start:l.i])), nil
	}
	return word{{r: '$', q: quoted}}, nil
}

// backtick reads `...`; l.i is at the opening backtick.
func (l *lexer) backtick() (word, error) {
	start := l.i
	var inner strings.Builder
	l.i++
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\\' && l.i+1 < len(l.src) {
			n := l.src[l.i+1]
			if n == '`' || n == '\\' || n == '$' {
				inner.WriteRune(n)
			} else {
				inner.WriteRune(c)
				inner.WriteRune(n)
			}
			l.i += 2
			continue
		}
		if c == '`' {
			l.i++
			l.nested = append(l.nested, inner.String())
			w := word{}
			for _, r := range l.src[start:l.i] {
				w = append(w, ch{r: r, q: true, dyn: true})
			}
			return w, nil
		}
		inner.WriteRune(c)
		l.i++
	}
	return nil, incomplete("unterminated backtick substitution")
}

// matchParen returns the index of the ')' closing a group whose body starts at i,
// skipping quoted text and nested groups.
func matchParen(src []rune, i int) (int, error) {
	depth := 1
	for i < len(src) {
		switch src[i] {
		case '\\':
			i++
		case '\'':
			end := indexRune(src, i+1, '\'')
			if end < 0 {
				return 0, incomplete("unterminated single quote in substitution")
			}
			i = end
		case '"':
			j := i + 1
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(src) {
				return 0, incomplete("unterminated double quote in substitution")
			}
			i = j
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return 0, incomplete("unterminated substitution")
}

// ---------------------------------------------------------------------------
// Word expansion

// expand applies brace expansion and $IFS field splitting to the command's words.
func (c simpleCmd) expand() ([]string, error) {
	var out []string
	var err error
	for _, w := range c.words {
		parts, e := braceExpand(w, 0)
		if e != nil && err == nil {
			err = e
		}
		for _, p := range parts {
			for _, f := range splitFields(p) {
				out = append(out, render(f))
				if len(out) > MaxWords {
					return out, incomplete("more than %d words in one command", MaxWords)
				}
			}
		}
	}
	return out, err
}

// braceExpand expands the first valid unquoted brace expression in w and recurses.
func braceExpand(w word, n int) ([]word, error) {
	for i := 0; i < len(w); i++ {
		if w[i].r != '{' || w[i].q || w[i].split {
			continue
		}
		depth := 0
		var commas []int
		end := -1
	scan:
		for j := i; j < len(w); j++ {
			if w[j].q || w[j].split {
				continue
			}
			switch w[j].r {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j
					break scan
				}
			case ',':
				if depth == 1 {
					commas = append(commas, j)
				}
			}
		}
		if end < 0 {
			return []word{w}, nil
		}
		var alts []word
		if len(commas) > 0 {
			prev := i + 1
			for _, c := range append(commas, end) {
				alts = append(alts, w[prev:c])
				prev = c + 1
			}
		} else if seq, ok, err := sequence(w[i+1 : end]); err != nil {
			return []word{w}, err
		} else if ok {
			alts = seq
		} else {
			continue // {x} or {} stays literal; look for a later brace
		}
		var out []word
		for _, a := range alts {
			nw := make(word, 0, len(w))
			nw = append(nw, w[:i]...)
			nw = append(nw, a...)
			nw = append(nw, w[end+1:]...)
			sub, err := braceExpand(nw, n+len(out))
			out = append(out, sub...)
			if err != nil {
				return out, err
			}
			if n+len(out) > MaxWords {
				return out, incomplete("brace expansion yields more than %d words", MaxWords)
			}
		}
		return out, nil
	}
	return []word{w}, nil
}

// seqBound bounds the integers of a {a..b..step} sequence. Bash accepts larger ones,
// so a sequence outside it is reported as not decodable (fail closed) instead of
// being taken for literal text.
const seqBound = 1 << 30

// sequence expands the body of {a..b[..step]} for integers or single ASCII letters.
// ok is false when the body is not a sequence (it stays literal text); err is set
// when it is a numeric sequence whose values cannot be decoded safely.
func sequence(body word) (out []word, ok bool, err error) {
	if anyQuoted(body) {
		return nil, false, nil
	}
	parts := strings.Split(plain(body), "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, false, nil
	}
	isInt := func(s string) bool {
		s = strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
		if s == "" {
			return false
		}
		for _, c := range s {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	num := func(s string) (int64, error) {
		v, err := strconv.ParseInt(s, 10, 32)
		if err != nil || v < -seqBound || v > seqBound {
			return 0, incomplete("brace sequence value %q out of range", trunc(s))
		}
		return v, nil
	}
	var step int64 = 1
	if len(parts) == 3 {
		if !isInt(parts[2]) {
			return nil, false, nil
		}
		v, err := num(parts[2])
		if err != nil {
			return nil, true, err
		}
		if v < 0 {
			v = -v
		}
		if v != 0 {
			step = v
		}
	}
	if len(parts[0]) == 1 && len(parts[1]) == 1 && !isInt(parts[0]) && !isInt(parts[1]) {
		a, z := parts[0][0], parts[1][0]
		if a >= utf8.RuneSelf || z >= utf8.RuneSelf {
			return nil, false, nil
		}
		for k := 0; k < maxSeqItems; k++ {
			d := k * int(step)
			if d > 127 {
				break
			}
			var c int
			if a <= z {
				c = int(a) + d
				if c > int(z) {
					break
				}
			} else {
				c = int(a) - d
				if c < int(z) {
					break
				}
			}
			out = append(out, word{{r: rune(c)}})
		}
		return out, true, nil
	}
	var lo, hi int64
	switch {
	case isInt(parts[0]) && isInt(parts[1]):
		if lo, err = num(parts[0]); err != nil {
			return nil, true, err
		}
		if hi, err = num(parts[1]); err != nil {
			return nil, true, err
		}
	default:
		return nil, false, nil
	}
	dir := int64(1)
	if hi < lo {
		dir = -1
	}
	// |lo|, |hi|, step <= 2^30, so v stays far inside int64.
	for v := lo; (dir > 0 && v <= hi) || (dir < 0 && v >= hi); v += dir * step {
		if len(out) >= maxSeqItems {
			break
		}
		var w word
		for _, r := range strconv.FormatInt(v, 10) {
			w = append(w, ch{r: r})
		}
		out = append(out, w)
	}
	return out, true, nil
}

func splitFields(w word) []word {
	var out []word
	var cur word
	for _, c := range w {
		if c.split {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, c)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// Words are rendered to strings with a one-byte prefix carrying their flags:
// quoted (any quoted char) and dynamic base name. See wordInfo.
const (
	flagQuoted = 1 << iota
	flagDynBase
	flagGlobBase
)

func render(w word) string {
	var b strings.Builder
	flags := 0
	if anyQuoted(w) {
		flags |= flagQuoted
	}
	base := 0
	for i, c := range w {
		if c.r == '/' && !c.dyn {
			base = i + 1
		}
	}
	for _, c := range w[base:] {
		if c.dyn {
			flags |= flagDynBase
		}
		if !c.q && (c.r == '*' || c.r == '?' || c.r == '[') {
			flags |= flagGlobBase
		}
	}
	b.WriteByte(byte('0' + flags))
	for _, c := range w {
		if c.r != 0 {
			b.WriteRune(c.r)
		}
	}
	return b.String()
}

func wordInfo(s string) (text string, quoted, dynBase bool) {
	if s == "" {
		return "", false, false
	}
	f := int(s[0] - '0')
	return s[1:], f&flagQuoted != 0, f&(flagDynBase|flagGlobBase) != 0
}

// ---------------------------------------------------------------------------
// Rendering

var keywords = map[string]bool{
	"!": true, "{": true, "}": true, "then": true, "do": true, "else": true, "elif": true,
	"if": true, "while": true, "until": true, "time": true, "coproc": true, "done": true,
	"fi": true, "esac": true,
}

// wrappers run their remaining arguments as a command.
var wrappers = map[string]bool{
	"sudo": true, "doas": true, "env": true, "command": true, "builtin": true, "exec": true,
	"nice": true, "nohup": true, "time": true, "timeout": true, "stdbuf": true, "ionice": true,
	"setsid": true, "xargs": true, "busybox": true, "chroot": true, "unbuffer": true,
	"strace": true, "ltrace": true, "chrt": true, "taskset": true, "flock": true, "runuser": true,
	"fakeroot": true, "proot": true, "firejail": true, "nsenter": true, "unshare": true,
	"parallel": true, "watch": true, "caffeinate": true, "torsocks": true, "proxychains": true,
	"proxychains4": true,
}

var shells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "mksh": true,
	"su": true, "fish": true,
}

// maxWrapperOperands bounds how many positional operands of a wrapper (a timeout
// duration, a chroot directory, ...) are tried as the start of the wrapped command.
// Options, option values and assignments are skipped without counting, so padding
// them in cannot push the wrapped command out of reach.
const maxWrapperOperands = 3

// stdin, when non-nil, recovers the script text a shell in this command would read
// from the pipe it is the reader of.
func (r *renderer) command(words []string, bodies []string, stdin func() ([]string, error), depth int) {
	if depth > MaxDepth {
		r.fail(incomplete("nesting deeper than %d", MaxDepth))
		return
	}
	if r.stop || len(words) == 0 || r.done[&words[0]] {
		return
	}
	r.done[&words[0]] = true
	p := 0
	for p < len(words) {
		t, quoted, _ := wordInfo(words[p])
		if !quoted && keywords[t] {
			p++
			continue
		}
		if !quoted && isAssignmentText(t) {
			p++
			continue
		}
		break
	}
	if p >= len(words) {
		return
	}
	if t, quoted, _ := wordInfo(words[p]); !quoted {
		switch t {
		case "for", "select", "case", "function", "in":
			return // loop/case headers and function names run nothing themselves
		}
	}
	prog, _, dyn := wordInfo(words[p])
	if dyn {
		r.fail(incomplete("program name %q is only known at run time", trunc(prog)))
	}
	base := prog
	if i := strings.LastIndexByte(base, '/'); i >= 0 && i < len(base)-1 {
		base = base[i+1:]
	}
	args := words[p+1:]
	r.renderSimple(base, args, true)
	r.renderSimple(base, args, false)

	// Commands run by this command.
	switch {
	case shells[base]:
		if script, ok := shellScript(args); ok {
			r.script(script, depth+1)
		} else if stdin != nil && readsStdin(args) {
			scripts, err := stdin()
			r.fail(err)
			for _, s := range scripts {
				r.script(s, depth+1)
			}
		}
		for _, b := range bodies { // bash <<EOF / bash <<< '...'
			r.script(b, depth+1)
		}
	case base == "eval":
		var parts []string
		for _, a := range args {
			t, _, _ := wordInfo(a)
			parts = append(parts, t)
		}
		r.script(strings.Join(parts, " "), depth+1)
	case base == "find":
		for i := 0; i < len(args); i++ {
			t, _, _ := wordInfo(args[i])
			if t != "-exec" && t != "-execdir" && t != "-ok" && t != "-okdir" {
				continue
			}
			j := i + 1
			for j < len(args) {
				u, _, _ := wordInfo(args[j])
				if u == ";" || u == "+" {
					break
				}
				j++
			}
			r.command(args[i+1:j], nil, nil, depth+1)
			i = j
		}
	case wrappers[base]:
		operands := 0
		for k := 0; k < len(args) && operands < maxWrapperOperands && !r.stop; k++ {
			t, _, _ := wordInfo(args[k])
			if strings.HasPrefix(t, "-") || isAssignmentText(t) {
				continue
			}
			if r.words += len(args) - k; r.words > MaxTotalWords {
				r.limit(incomplete("more than %d words in total", MaxTotalWords))
				return
			}
			r.command(args[k:], bodies, stdin, depth+1)
			// A word right after an option may be that option's value (sudo -u root);
			// it is tried but does not use up an operand.
			if prev, _, _ := wordInfo(prevArg(args, k)); !strings.HasPrefix(prev, "-") || strings.Contains(prev, "=") {
				operands++
			}
		}
	}
}

func prevArg(args []string, k int) string {
	if k == 0 {
		return ""
	}
	return args[k-1]
}

// shellScript returns the -c script argument of a shell invocation.
// Quoting does not matter to the shell's option parser, so neither does it here.
func shellScript(args []string) (string, bool) {
	for i, a := range args {
		t, _, _ := wordInfo(a)
		if !strings.HasPrefix(t, "-") || t == "--" {
			return "", false
		}
		if strings.HasPrefix(t, "--") {
			continue
		}
		if strings.ContainsRune(t[1:], 'c') && i+1 < len(args) {
			s, _, _ := wordInfo(args[i+1])
			return s, true
		}
	}
	return "", false
}

// readsStdin reports whether a shell invocation without -c takes its script from
// standard input: no script-file operand, or an explicit - / -s.
func readsStdin(args []string) bool {
	for _, a := range args {
		t, _, _ := wordInfo(a)
		if t == "-" || t == "-s" {
			return true
		}
		if !strings.HasPrefix(t, "-") {
			return false
		}
	}
	return true
}

// stdinScript recovers what the previous pipeline stage writes to a shell's stdin.
// echo, printf and cat/heredoc producers are decoded; anything else is unknown.
func stdinScript(prev []string, prevBodies []string) ([]string, error) {
	if len(prev) == 0 {
		return prevBodies, nil
	}
	prog, _, _ := wordInfo(prev[0])
	if i := strings.LastIndexByte(prog, '/'); i >= 0 {
		prog = prog[i+1:]
	}
	var texts []string
	for _, a := range prev[1:] {
		t, _, _ := wordInfo(a)
		texts = append(texts, t)
	}
	switch prog {
	case "echo":
		escapes := false
		for len(texts) > 0 && len(texts[0]) > 1 && strings.Trim(texts[0], "-neE") == "" && texts[0][0] == '-' {
			escapes = escapes || strings.ContainsRune(texts[0], 'e')
			texts = texts[1:]
		}
		s := strings.Join(texts, " ")
		if escapes {
			s = decodeEscapes(s)
		}
		return append(prevBodies, s), nil
	case "printf":
		return append(prevBodies, decodeEscapes(strings.Join(texts, " "))), nil
	case "cat":
		if len(prevBodies) > 0 && len(texts) == 0 {
			return prevBodies, nil
		}
	}
	return prevBodies, incomplete("shell reads its script from the output of %q", trunc(prog))
}

// decodeEscapes applies $'...' escape decoding to s (echo -e / printf formats).
func decodeEscapes(s string) string {
	l := &lexer{src: []rune("$'" + strings.ReplaceAll(strings.ReplaceAll(s, `'`, `'`), "'", `'`) + "'")}
	w, err := l.ansiC()
	if err != nil {
		return s
	}
	return plain(w)
}

// rmLong maps rm's long options to the short letter they are equivalent to.
var rmLong = map[string]string{
	"recursive": "r", "force": "f", "dir": "d", "verbose": "v", "interactive": "i",
	"one-file-system": "", "no-preserve-root": "", "preserve-root": "",
}

// renderSimple emits the forms of one simple command. With keepQuotes, arguments
// that were quoted in the source keep single quotes (see package doc); without it,
// every argument is rendered exactly as the program receives it (the argv form), so
// a rule such as `-X\s*DELETE` sees `curl -X "DELETE"` as `curl -X DELETE`.
// Callers emit both renderings, so a rule matching either one applies.
func (r *renderer) renderSimple(prog string, args []string, keepQuotes bool) {
	texts := make([]string, len(args))
	for i, a := range args {
		t, quoted, _ := wordInfo(a)
		texts[i] = quoteIf(t, quoted && keepQuotes)
	}
	r.emit(strings.TrimSpace(prog + " " + strings.Join(texts, " ")))
	for i := range texts {
		r.emit(prog + " " + texts[i])
		if i+1 < len(texts) {
			r.emit(prog + " " + texts[i] + " " + texts[i+1])
		}
		// --opt=value also as "--opt value".
		if t, _, _ := wordInfo(args[i]); strings.HasPrefix(t, "--") {
			if k := strings.IndexByte(t, '='); k > 2 {
				r.emit(prog + " " + t[:k] + " " + t[k+1:])
			}
		}
	}
	if prog == "rm" {
		r.renderRm(args, keepQuotes)
	}
}

// renderRm emits "rm -<all flags> <long flags> <operand>" for every operand, so the
// flags and each operand are adjacent to the program name regardless of order,
// splitting or padding.
func (r *renderer) renderRm(args []string, keepQuotes bool) {
	var short strings.Builder
	var long []string
	var operands []string
	endOpts := false
	for _, a := range args {
		t, quoted, _ := wordInfo(a)
		switch {
		case endOpts || !strings.HasPrefix(t, "-") || t == "-": // quoting does not stop option parsing
			operands = append(operands, quoteIf(t, quoted && keepQuotes))
		case t == "--":
			endOpts = true
		case strings.HasPrefix(t, "--"):
			name := t[2:]
			if full, ok := uniquePrefix(name, rmLong); ok {
				name = full
			}
			long = append(long, "--"+name)
			short.WriteString(rmLong[name])
		default:
			short.WriteString(t[1:])
		}
	}
	head := "rm"
	if short.Len() > 0 {
		head += " -" + short.String()
	}
	if len(long) > 0 {
		head += " " + strings.Join(long, " ")
	}
	r.emit(head)
	for _, o := range operands {
		r.emit(head + " " + o)
	}
}

func uniquePrefix(p string, opts map[string]string) (string, bool) {
	if p == "" {
		return "", false
	}
	if _, ok := opts[p]; ok {
		return p, true
	}
	found := ""
	for k := range opts {
		if strings.HasPrefix(k, p) {
			if found != "" {
				return "", false
			}
			found = k
		}
	}
	return found, found != ""
}

// ---------------------------------------------------------------------------
// Helpers

func quoteIf(s string, quoted bool) string {
	if !quoted {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func indexRune(src []rune, from int, r rune) int {
	for i := from; i < len(src); i++ {
		if src[i] == r {
			return i
		}
	}
	return -1
}

func plain(w word) string {
	var b strings.Builder
	for _, c := range w {
		if c.r != 0 {
			b.WriteRune(c.r)
		}
	}
	return b.String()
}

func anyQuoted(w word) bool {
	for _, c := range w {
		if c.q {
			return true
		}
	}
	return false
}

func hasDyn(w word) bool {
	for _, c := range w {
		if c.dyn {
			return true
		}
	}
	return false
}

func allDigits(w word) bool {
	if len(w) == 0 {
		return false
	}
	for _, c := range w {
		if c.q || c.r < '0' || c.r > '9' {
			return false
		}
	}
	return true
}

func isNameRune(r rune, rest bool) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (rest && r >= '0' && r <= '9')
}

func isName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if !isNameRune(r, i > 0) {
			return false
		}
	}
	return true
}

func isAssignmentText(s string) bool {
	k := strings.IndexByte(s, '=')
	return k > 0 && isName(strings.TrimSuffix(s[:k], "+"))
}

// assignment splits NAME=value when NAME is unquoted.
func assignment(w word) (string, word, bool) {
	for i, c := range w {
		if c.r == '=' && !c.q {
			name := plain(w[:i])
			if i == 0 || anyQuoted(w[:i]) || !isName(name) {
				return "", nil, false
			}
			return name, w[i+1:], true
		}
	}
	return "", nil, false
}

func allAssign(ws []word) bool {
	for _, w := range ws {
		if _, _, ok := assignment(w); !ok {
			return false
		}
	}
	return true
}
