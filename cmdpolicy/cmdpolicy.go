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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on the work Forms does for one command; exceeding any is ErrIncomplete.
const (
	// MaxInput bounds the command text. The whole text is scanned, and re-scanned
	// for every nested substitution, so the work of one decode grows with it; an
	// agent shell command is a few hundred bytes to a few KB, and a script that
	// long is written to a file and run there. Longer text fails closed.
	MaxInput      = 32 << 10 // bytes of command text
	MaxDepth      = 8        // nested $(...), bash -c, eval, find -exec, wrappers
	MaxNest       = 24       // nested $(...), ${...}, (...), "..." in one text
	MaxVarLen     = 16 << 10 // bytes of one derived variable or substitution value
	MaxVars       = 256      // variables tracked per decode
	MaxExpansions = 4096     // $ expansions per decode
	MaxWords      = 4096     // words of one simple command after brace expansion
	MaxForms      = 50000    // rendered forms for the whole command
	MaxTotalWords = 16384    // words of all simple commands together
	maxSeqItems   = 256      // items of one {a..b} sequence
	// MaxBytes bounds the memory Decode builds (expanded words, rendered forms),
	// and MaxTime the wall-clock time it spends: decoding runs synchronously before
	// a tool call, so neither may grow with a crafted command. Exceeding either
	// fails closed.
	MaxBytes = 32 << 20
	MaxTime  = 500 * time.Millisecond
)

// limitTime and limitBytes are what newBudget uses; tests lower them to check that
// a budget that runs out never yields a quiet truncation (see budget_test.go).
var (
	limitTime  = MaxTime
	limitBytes = MaxBytes
)

// budget is the work allowance of one Decode call. Every step that builds text
// (a variable value, a rescanned substitution, a word, a form) charges it BEFORE
// the allocation, and every nesting level checks the clock, so a crafted command
// costs at most MaxBytes of charged work and about MaxTime, and then fails closed.
type budget struct {
	extglob    bool // extended globs may be on somewhere in the command
	deadline   time.Time
	bytes      int
	sinceClock int // bytes charged since the clock was last read
	calls      int
	expansions int
	err        error
}

func newBudget() *budget { return &budget{deadline: time.Now().Add(limitTime)} }

// chSize approximates the memory of one ch of an expanded word (a rune, three
// flags and a slice header on 64-bit).
const chSize = 40

// clockStride is how many charged bytes may pass between two reads of the clock.
const clockStride = 4 << 10

// spend charges n bytes of built text and reports a non-nil error once the bytes
// or the time are used up; after that every call fails. A nil budget is unlimited
// (helpers decoding a few literal characters).
func (b *budget) spend(n int) error {
	if b == nil {
		return nil
	}
	if b.err != nil {
		return b.err
	}
	b.bytes += n
	b.sinceClock += n
	b.calls++
	switch {
	case b.bytes > limitBytes:
		b.err = incomplete("decoding builds more than %d bytes", MaxBytes)
	case b.sinceClock >= clockStride || b.calls&15 == 0:
		b.sinceClock = 0
		if time.Now().After(b.deadline) {
			b.err = incomplete("decoding takes longer than %s", MaxTime)
		}
	}
	return b.err
}

// tick reads the clock; it is called at every nesting level and new scan.
func (b *budget) tick() error {
	if b == nil {
		return nil
	}
	if b.err == nil && time.Now().After(b.deadline) {
		b.err = incomplete("decoding takes longer than %s", MaxTime)
	}
	return b.err
}

// fatal records a limit error that stops all further work of this decode.
func (b *budget) fatal(format string, a ...any) error {
	if b == nil {
		return incomplete(format, a...)
	}
	if b.err == nil {
		b.err = incomplete(format, a...)
	}
	return b.err
}

// value checks the length of a derived value before it is built or stored.
func (b *budget) value(n int) error {
	if n > MaxVarLen {
		return b.fatal("a derived value is longer than %d bytes", MaxVarLen)
	}
	return b.spend(n)
}

// expansion counts one $ expansion.
func (b *budget) expansion() error {
	if b == nil {
		return nil
	}
	if b.expansions++; b.expansions > MaxExpansions {
		return b.fatal("more than %d expansions", MaxExpansions)
	}
	return b.err
}

// nestDepth returns the deepest nesting of $(...), ${...}, (...) and "..." in
// src, read in one linear pass that skips single quotes and backslash pairs the
// way the scanners below do. Recursion into these is only started when it is
// within MaxNest, so the nested rescans cannot multiply.
func nestDepth(src string) int {
	const (
		paren = iota
		brace
		dquote
	)
	var stack []byte
	maxd := 0
	push := func(k byte) {
		stack = append(stack, k)
		if len(stack) > maxd {
			maxd = len(stack)
		}
	}
	top := func() int {
		if len(stack) == 0 {
			return -1
		}
		return int(stack[len(stack)-1])
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\':
			i++
		case top() == dquote && c == '"':
			stack = stack[:len(stack)-1]
		case c == '\'' && top() != dquote:
			end := strings.IndexByte(src[i+1:], '\'')
			if end < 0 {
				return maxd
			}
			i += end + 1
		case c == '"':
			push(dquote)
		case c == '$' && i+1 < len(src) && src[i+1] == '(':
			push(paren)
			i++
		case c == '$' && i+1 < len(src) && src[i+1] == '{':
			push(brace)
			i++
		case c == '(' && top() != dquote:
			push(paren)
		case c == ')' && top() == paren:
			stack = stack[:len(stack)-1]
		case c == '}' && top() == brace:
			stack = stack[:len(stack)-1]
		}
	}
	return maxd
}

// ErrIncomplete reports that Forms could not decode the whole command, so a rule
// that matched none of the returned forms is not evidence that the command is safe.
var ErrIncomplete = errors.New("command could not be fully decoded for policy evaluation")

func incomplete(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrIncomplete, fmt.Sprintf(format, a...))
}

// Forms returns the concrete canonical forms of the shell command cmd (see package
// doc) and the structural decoding error, if any. Use Decode for the wildcard forms.
func Forms(cmd string) ([]string, error) {
	d := Decode(cmd)
	return d.Forms, d.Err
}

// Decoded is the result of Decode.
type Decoded struct {
	// Forms are concrete: text only known at run time is left out (the candidate
	// where it expands to nothing); every derivable value has its own form.
	Forms []string
	// Wild are the forms that contain run-time text, marked by the Wild rune. They
	// are non-empty exactly when some argument is not fully known; see MayMatch.
	Wild []string
	// Err is set (ErrIncomplete) when the command structure itself could not be
	// decoded: unbalanced quoting, a program or script only known at run time, a
	// shell fed by an unknown producer, or a work limit. Forms and Wild are partial.
	Err error
	// Readline is set when the command changes how an interactive shell reads what is
	// typed next: histchars, set -H / set -o history, bind, history -r / -n. It is of
	// no concern to a non-interactive shell; a terminal refuses such input.
	Readline bool
}

// decodeProbe is set by tests to make Decode panic (see TestDecodePanicIsRefusal).
var decodeProbe func(cmd string)

// Decode decodes the shell command cmd.
func Decode(cmd string) (d Decoded) {
	// A panic in the decoder must not become an allow (or take the tool loop
	// down): the command is reported as not decodable, which callers refuse.
	defer func() {
		if p := recover(); p != nil {
			d = Decoded{Err: incomplete("internal decoder error: %v", p)}
		}
	}()
	if decodeProbe != nil {
		decodeProbe(cmd)
	}
	r := &renderer{seen: map[string]bool{}, wildSeen: map[string]bool{}, done: map[*string]bool{}, b: newBudget()}
	if len(cmd) > MaxInput {
		return Decoded{Err: incomplete("command longer than %d bytes", MaxInput)}
	}
	r.script(cmd, 0)
	r.fail(r.b.err) // a limit hit anywhere, however late, makes the result incomplete
	return Decoded{Forms: r.out, Wild: r.wild, Err: r.err, Readline: r.readline}
}

type renderer struct {
	out      []string
	seen     map[string]bool
	wild     []string
	wildSeen map[string]bool
	err      error
	stop     bool             // a work limit was hit: return what was built so far
	words    int              // words rendered so far, against MaxTotalWords
	done     map[*string]bool // command suffixes already rendered (wrapper fan-out)
	b        *budget
	readline bool // see Decoded.Readline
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
	if err := r.b.spend(len(s)); err != nil {
		r.limit(err)
		return
	}
	if strings.ContainsRune(s, Wild) {
		if !r.wildSeen[s] && len(r.wild) < MaxForms {
			r.wildSeen[s] = true
			r.wild = append(r.wild, s)
		}
		s = strings.ReplaceAll(s, string(Wild), "")
	}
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
	if err := r.b.tick(); err != nil {
		r.limit(err)
		return
	}
	if len(src) > MaxInput {
		r.limit(incomplete("a nested script is longer than %d bytes", MaxInput))
		return
	}
	if nestDepth(src) > MaxNest {
		r.limit(incomplete("substitutions, expansions or quotes nested deeper than %d", MaxNest))
		return
	}
	if strings.ContainsRune(src, Wild) {
		r.fail(incomplete("a script is only known at run time"))
	}
	l := newLexer(src, nil, r.b)
	cmds, err := l.parse()
	r.fail(err)
	if r.b.err != nil {
		r.limit(r.b.err)
		return
	}
	for _, sub := range l.nested {
		r.script(sub, depth+1)
	}
	var prev [][]string
	var prevBodies []string
	for _, c := range cmds {
		if r.stop {
			return
		}
		combos, err := c.expand(r.b)
		r.fail(err) // word or combination cap: render what was expanded
		if r.b.err != nil {
			r.limit(r.b.err)
			return
		}
		var stdin func() ([]string, error)
		if c.piped {
			pw, pb := prev, prevBodies
			stdin = func() ([]string, error) {
				if len(pw) == 0 {
					return stdinScript(nil, pb)
				}
				var all []string
				for _, words := range pw { // every possible producer text
					t, err := stdinScript(words, pb)
					if err != nil {
						return nil, err
					}
					all = append(all, t...)
				}
				return all, nil
			}
		}
		for _, words := range combos {
			if r.words += len(words); r.words > MaxTotalWords {
				r.limit(incomplete("more than %d words in total", MaxTotalWords))
				return
			}
			r.command(words, c.bodies, stdin, depth)
		}
		prev, prevBodies = combos, c.bodies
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
	num   bool // a dyn char of a value that is always an integer ($((..)), $#, $?, ${#x})
	split bool
	// alts, when non-nil, makes this ch a placeholder for one of several possible
	// values of an expansion (a variable assigned more than once, ${v:-w}, ...).
	// expand enumerates every combination; r and the flags are unused.
	alts []word
}

type word []ch

type simpleCmd struct {
	words    []word
	bodies   []string   // heredoc / here-string bodies fed to the command (Wild marks unknown text)
	piped    bool       // stdin comes from the previous command through |
	cond     bool       // runs only conditionally (after &&, ||) or in a pipeline subshell
	certain  bool       // its variable assignments certainly take effect in this shell
	marks    []wordMark // words that expand a tainted value
	hereMark uint8      // the same, of a here-string
}

type pendingDoc struct {
	delim  string
	quoted bool // a quoted delimiter: the body is not expanded
	strip  bool // <<- strips leading tabs
	owner  int  // index the owning command gets in cmds
}

// varVal is what is statically known about a shell variable: the values it may
// hold, and whether it may also hold a value only known at run time (taken from
// the environment, read from a file, assigned from a substitution, ...).
type varVal struct {
	vals    []string
	unknown bool
	wild    bool // some value is only known at run time (a command's output, read, ...)
	integer bool // declare -i: assigned values are evaluated as arithmetic
	nameref bool // declare -n: what is assigned names another variable
	env     bool // it may still hold what it had before: from the environment
	lit     bool // an array literal of words that are all fully known and clean
	// Taint does not depend on the order of the text (loops, functions, traps):
	bad  bool     // it was ever given a value that is not known or may be code
	refs []string // the names any value it was ever given mentions
}

const (
	maxVarVals = 8  // values tracked per variable; more makes it unknown
	maxCombos  = 64 // value combinations rendered per simple command
)

type lexer struct {
	src        []rune
	i          int
	vars       map[string]*varVal // variables assigned so far in this shell
	nested     []string           // command strings from $(...), `...`, <(...), >(...)
	kwNest     int                // open if/while/until/for/select/case/{ ... blocks
	parens     int                // open ( ... ) subshells
	cond       bool               // the next command runs conditionally (after &&, ||, |)
	cmds       []simpleCmd
	cur        simpleCmd
	docs       []pendingDoc
	redir      bool // next word is a redirection target
	targets    int  // process substitutions that were targets in this command
	hsWord     bool // next word is a here-string
	docOp      bool // next word is a heredoc delimiter
	docTab     bool
	piped      bool // the command being read follows a |
	b          *budget
	docErr     error    // a heredoc body could not be decoded
	arrays     []int    // parens depth of the open array literals name=( ... ) being read
	arrayNames []string // and their names
	// amemo memoizes arithVar per variable (0 unknown, 1 in progress, 2 safe, 3 tainted);
	// it is dropped whenever a variable changes.
	amemo   map[string]int8
	numeric bool // the value being assigned is an integer whatever it is at run time
	// allUnknown: a command that changes variables in ways that are not followed ran.
	allUnknown bool
	mark       uint8            // taint of the word being read
	operand    bool             // lexing an operand or a substitution to derive its value
	inTest     bool             // between [[ and ]]
	namerefs   bool             // a nameref was declared: any name may write any variable
	aliases    bool             // an alias was defined
	used       map[string]uint8 // names read while their value was known, and how
	tmemo      map[string]bool  // isTainted, until a variable changes
	arrayDirty []bool           // of the open array literals: a word is not clean
}

func (l *lexer) peek(off int) rune {
	if l.i+off < len(l.src) {
		return l.src[l.i+off]
	}
	return 0
}

func newLexer(src string, vars map[string]*varVal, b *budget) *lexer {
	if vars == nil {
		vars = map[string]*varVal{"IFS": {vals: []string{" \t\n"}}} // bash ignores IFS from the environment
	}
	// One scan of src builds its runes and the words made from them (a ch is 32 bytes
	// and a growing slice of them can hold twice that); charged up front, so nested
	// rescans cannot multiply work past the budget.
	if b.spend(len(src)*(2*chSize+8)) != nil {
		return &lexer{vars: vars, b: b}
	}
	// extglob: the option may be on, however its name is quoted.
	if bare := strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(src); strings.Contains(bare, "extglob") || strings.Contains(bare, "shopt") || strings.Contains(bare, "BASHOPTS") {
		b.extglob = true
	}
	return &lexer{src: []rune(src), vars: vars, b: b}
}

// endCmd finishes the current simple command; sep is the operator that ended it
// ("" for end of line or input, ";", "&&", "||", "|", "&", "(", ")").
func (l *lexer) endCmd(sep string) {
	for ; l.targets > 0; l.targets-- {
		if len(l.cur.words) > 0 {
			l.addWord(quotedText(procSubPath))
		}
	}
	if len(l.cur.words) > 0 || len(l.cur.bodies) > 0 {
		c := l.cur
		c.piped = l.piped
		// Assignments of a pipeline stage or a background job happen in a subshell,
		// and those of a conditional command or inside a block may not happen at all.
		c.certain = l.kwNest == 0 && l.parens == 0 && !c.cond && sep != "|" && sep != "&"
		l.cmds = append(l.cmds, c)
		if len(l.arrays) > 0 {
			l.checkArrayKeys(c)
			l.checkIntArray(c)
			l.checkArrayClean(c)
		}
		l.checkEval(c)
		if !l.operand {
			l.checkTaint(c)
		}
		l.applyAssignments(c)
		l.taintFiles(c)
	}
	if n := len(l.arrays); n > 0 && sep == ")" && l.arrays[n-1] == l.parens {
		l.arrays = l.arrays[:n-1] // the array literal ended
		l.arrayNames, l.arrayDirty = l.arrayNames[:n-1], l.arrayDirty[:n-1]
	}
	l.cond = sep == "&&" || sep == "||" || sep == "|"
	l.cur = simpleCmd{cond: l.cond}
	l.piped = false
	switch sep {
	case "(":
		l.parens++
	case ")":
		if l.parens > 0 {
			l.parens--
		}
	}
}

// dead returns the error that stopped this decode, if any.
func (l *lexer) dead() error {
	if l.b == nil {
		return nil
	}
	return l.b.err
}

func (l *lexer) parse() ([]simpleCmd, error) {
	if err := l.dead(); err != nil {
		return l.finish(err)
	}
	var w word
	inWord := false
	flush := func() error {
		if !inWord {
			return nil
		}
		inWord = false
		cw := w
		w = nil
		mk := l.mark
		l.mark = 0
		if fileText(cw) {
			mk |= markFile
		}
		if !anyQuoted(cw) && !hasAlts(cw) && plain(cw) == "]]" {
			l.inTest = false
		}
		if mk&^markFile != 0 && (l.inTest || l.redir) {
			l.refuse("a value that is not known at decode time is used in [[ ]] or as the target of a redirection; write the operand or the file name literally")
		}
		if !anyQuoted(cw) && !hasAlts(cw) && plain(cw) == "[[" && l.onlyKeywords() {
			l.inTest = true
		}
		switch {
		case l.docOp:
			l.docOp = false
			l.docs = append(l.docs, pendingDoc{delim: plain(cw), quoted: anyQuoted(cw), strip: l.docTab, owner: len(l.cmds)})
		case l.hsWord:
			l.hsWord = false
			l.cur.hereMark |= mk
			for _, t := range l.wordTexts(cw) {
				l.cur.bodies = append(l.cur.bodies, t+"\n")
			}
		case l.redir:
			l.redir = false
		default:
			if l.loopHeader(cw) {
				l.endCmd(";") // for name do ...: as if written for name; do ...
			}
			l.addWord(cw)
			if mk != 0 {
				l.cur.marks = append(l.cur.marks, wordMark{len(l.cur.words) - 1, mk})
			}
		}
		return nil
	}
	for l.i < len(l.src) {
		if err := l.dead(); err != nil {
			return l.finish(err)
		}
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
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
				return l.finish(err)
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
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case c == '$' && l.peek(1) == '"':
			l.i += 2
			l.mark |= markFile // a translation may replace the text
			seg, err := l.dquote()
			if err != nil {
				return l.finish(err)
			}
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case c == '$':
			seg, err := l.dollar(false)
			if err != nil {
				return l.finish(err)
			}
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
				return l.finish(err)
			}
			w = append(w, seg...)
			inWord = true
		case c == '`':
			seg, err := l.backtick()
			if err != nil {
				return l.finish(err)
			}
			l.markTaint(false)
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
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
			if l.redir || l.hsWord {
				// > >(cmd): the substitution is the target. The word after it is not,
				// so its path goes after the command's words, wherever the
				// redirection stands.
				l.redir, l.hsWord = false, false
				l.targets++
				continue
			}
			// The process substitution is an argument whose value is a path.
			l.addWord(quotedText(procSubPath))
		case l.inTest && (c == '&' || c == '|' || c == '(' || c == ')' || c == '<' || c == '>' || c == '\n'):
			// Inside [[ ]] these are operators of the test, not of the shell: splitting
			// the command there would hide its operands from the rules of [[.
			_ = flush()
			if c != '\n' {
				op := word{{r: c}}
				if (c == '&' || c == '|') && l.peek(1) == c {
					op = append(op, ch{r: c})
					l.i++
				}
				l.addWord(op)
			}
			l.i++
		case c == '(' && inWord && l.b.extglob && !l.inTest && len(w) > 0 && !w[len(w)-1].q && strings.ContainsRune("?*+@!", w[len(w)-1].r):
			l.refuse("an extended glob pattern takes file names")
			_ = flush()
			l.endCmd("(")
			l.i++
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
			l.endCmd("")
			l.readHeredocs()
		case c == '|' && l.peek(1) != '|':
			_ = flush()
			l.endCmd("|")
			l.i++
			if l.peek(0) == '&' { // |& pipes stderr too
				l.i++
			}
			l.piped = true
		case c == '|':
			_ = flush()
			l.endCmd("||")
			l.i += 2
		case c == '(' && l.peek(1) == '(' && !inWord && l.onlyKeywords():
			// ((expr)) and for ((...)): arithmetic, unless it turns out to be nested subshells.
			_ = flush()
			if end, err := matchParen(l.src, l.i+2); err == nil && end+1 < len(l.src) && l.src[end+1] == ')' {
				if err := l.arith(l.src[l.i+2 : end]); err != nil {
					return l.finish(err)
				}
				l.i = end + 2
				if n := len(l.cur.words); n > 0 && plain(l.cur.words[n-1]) == "for" {
					l.endCmd(";") // for ((...)) do: the body follows
				}
				continue
			}
			l.endCmd("(")
			l.i++
		case c == ';' || c == '(' || c == ')':
			_ = flush()
			l.endCmd(string(c))
			if c == '(' {
				l.arrayAssign() // after the assignment name= was recorded
			}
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
			if l.peek(1) == '&' {
				l.endCmd("&&")
				l.i += 2
			} else {
				l.endCmd("&")
				l.i++
			}
		case c == '<' || c == '>':
			// A word of only unquoted digits directly before the operator is an fd number.
			if inWord && allDigits(w) {
				w = nil
				inWord = false
			}
			// {name}> stores the fd number in name; it is not a word either. A
			// subscript of name is arithmetic.
			if name, sub, ok := fdVariable(w); inWord && ok {
				if sub != "" && strings.Trim(sub, "0123456789") != "" {
					l.refuse("the subscript of a {name[...]} redirection is evaluated as arithmetic; use a plain name")
				}
				l.assign(name, []string{"10"}, false)
				w, inWord, l.mark = nil, false, 0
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
	if l.inTest {
		return l.finish(incomplete("unterminated [["))
	}
	l.endCmd("")
	return l.finish(nil)
}

func (l *lexer) finish(err error) ([]simpleCmd, error) {
	if err != nil {
		l.endCmd("")
	}
	if err == nil {
		err = l.docErr
	}
	return l.cmds, err
}

// bodySubstitutions records the command substitutions of an unquoted heredoc body
// as nested scripts.
func (l *lexer) bodySubstitutions(body string) error {
	src := []rune(body)
	const why = "a here-document expands a value that is not known at decode time"
	for i := 0; i < len(src); i++ {
		switch {
		case src[i] == '\\':
			i++
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '(':
			if i+2 < len(src) && src[i+2] == '(' { // $(( arithmetic ))
				end, err := matchParen(src, i+3)
				if err != nil {
					return err
				}
				if err := l.arith(src[i+3 : end]); err != nil {
					return err
				}
				i = end
				continue
			}
			end, err := matchParen(src, i+2)
			if err != nil {
				return err
			}
			l.refuse(why)
			l.nested = append(l.nested, string(src[i+2:end]))
			i = end
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '{':
			// ${!x}, ${y:x}, ${a[x]} evaluate in a body as they do in a word.
			end, err := matchBrace(src, i+2)
			if err != nil {
				return err
			}
			mark := l.mark
			l.mark = 0
			l.taintBraced(string(src[i+2:end]), true)
			if l.mark != 0 {
				l.refuse(why)
			}
			_, err = l.braced(string(src[i+2:end]), true, string(src[i:end+1]))
			l.mark = mark
			if err != nil {
				return err
			}
			i = end
		case src[i] == '$' && i+1 < len(src) && src[i+1] != '(' && src[i+1] != '[':
			if p := paramIn(string(src[i+1 : min(len(src), i+66)])); p != "" && (isName(p) || strings.ContainsAny(p, "0123456789@*-")) && l.isParam(p) {
				l.refuse(why)
			}
		case src[i] == '`':
			end := indexRune(src, i+1, '`')
			if end < 0 {
				return incomplete("unterminated backtick substitution in a heredoc")
			}
			l.refuse(why)
			l.nested = append(l.nested, string(src[i+1:end]))
			i = end
		}
	}
	return nil
}

// fdVariable splits the word of a {name}> or {name[sub]}> redirection.
func fdVariable(w word) (name, sub string, ok bool) {
	if len(w) < 3 || anyQuoted(w) || hasAlts(w) || w[0].r != '{' || w[len(w)-1].r != '}' {
		return "", "", false
	}
	name = plain(w[1 : len(w)-1])
	if i := strings.IndexByte(name, '['); i > 0 && strings.HasSuffix(name, "]") {
		name, sub = name[:i], name[i+1:len(name)-1]
	}
	return name, sub, isName(name)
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
			if d.strip {
				line = strings.TrimLeft(line, "\t") // <<- strips the leading tabs of every body line
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		text := body.String()
		if !d.quoted {
			// An unquoted body is expanded like a double-quoted string: its command
			// substitutions run, whatever the body is used for.
			if err := l.bodySubstitutions(text); err != nil {
				l.docErr = err
			}
			// ...and its backslashes are processed: \\ is one backslash, \$ \` a
			// literal, and backslash-newline a line continuation, so the shell
			// that reads the body sees "r\<newline>m" as rm.
			text = heredocBackslashes(text)
		}
		if d.owner < len(l.cmds) {
			l.cmds[d.owner].bodies = append(l.cmds[d.owner].bodies, text)
			if c := l.cmds[d.owner]; progName(c) == "read" {
				l.applyAssignments(c) // read <<EOF: the body is known only now
			}
		}
	}
	l.docs = nil
}

// heredocBackslashes applies the backslash rules of an unquoted here-document body.
func heredocBackslashes(body string) string {
	if !strings.Contains(body, "\\") {
		return body
	}
	var b strings.Builder
	rs := []rune(body)
	for i := 0; i < len(rs); i++ {
		if rs[i] == '\\' && i+1 < len(rs) {
			switch rs[i+1] {
			case '\n':
				i++
				continue
			case '\\', '$', '`':
				i++
			}
		}
		b.WriteRune(rs[i])
	}
	return b.String()
}

// addWord appends a finished word to the current command, recording literal
// variable assignments so later $name references resolve.
func (l *lexer) addWord(w word) {
	if len(l.cur.words) == 0 && !anyQuoted(w) && !hasAlts(w) {
		switch plain(w) {
		case "if", "while", "until", "for", "select", "case", "{":
			l.kwNest++
		case "fi", "done", "esac", "}":
			if l.kwNest > 0 {
				l.kwNest--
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
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
				return nil, err
			}
			w = append(w, seg...)
		case c == '`':
			seg, err := l.backtick()
			if err != nil {
				return nil, err
			}
			l.markTaint(true)
			if err := l.b.spend(len(seg) * 2 * chSize); err != nil {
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

// Wild marks, in a rendered form, text only known at run time (an unresolved
// variable, a substitution whose output cannot be derived statically). Concrete
// forms drop it (the "unset/empty" candidate); wildcard forms keep it.
const Wild = '\uFFFF'

// dynNum is dynWord for an expansion whose value is always an integer.
func (l *lexer) dynNum(text string) word {
	w := l.dynWord(text)
	for i := range w {
		w[i].num = true
	}
	return w
}

// allNumeric reports whether w is made only of integer-valued run-time text.
func allNumeric(w word) bool {
	if len(w) == 0 {
		return false
	}
	for _, c := range w {
		if c.alts != nil {
			for _, a := range c.alts {
				if !allNumeric(a) {
					return false
				}
			}
			continue
		}
		if !c.dyn || !c.num {
			return false
		}
	}
	return true
}

func (l *lexer) dynWord(text string) word {
	if text == "" {
		text = "$"
	}
	if l.b.spend(len(text)*chSize) != nil {
		text = "$" // the decode is over: a stand-in keeps the callers simple
	}
	w := make(word, 0, len(text))
	for _, r := range text {
		w = append(w, ch{r: r, q: true, dyn: true})
	}
	return w
}

// derived returns a word standing for the values derived statically, and also for
// dyn: a derivation models bash closely but not exactly (read's backslashes,
// printf's formats, ...), so its result never stands alone. The derived values
// are matched as concrete forms; the run-time alternative makes the argument
// incomplete (and a program word derived this way unknown).
func derived(alts []word, dyn word) word {
	return oneOf(append(alts, dyn))
}

// oneOf returns a word standing for any of alts.
func oneOf(alts []word) word {
	switch len(alts) {
	case 0:
		return word{}
	case 1:
		return alts[0]
	}
	return word{{alts: alts}}
}

// valueWords renders a known value as it appears after expansion: quoted, as is;
// unquoted, split at the characters of $IFS (one alternative per possible $IFS).
func (l *lexer) valueWords(v string, quoted bool) []word {
	if l.b.value(len(v)) != nil || l.b.spend(len(v)*chSize) != nil {
		return []word{l.dynWord("$")} // over the limit: the decode is over
	}
	if quoted {
		w := word{{r: 0, q: true}}
		for _, r := range v {
			w = append(w, ch{r: r, q: true})
		}
		return []word{w}
	}
	seps := []string{" \t\n"}
	var out []word
	if ifs := l.vars["IFS"]; ifs != nil {
		seps = ifs.vals
		if ifs.unknown || len(seps) != 1 || seps[0] != " \t\n" {
			// $IFS may hold anything, or something else than the default: the
			// fields are derived (see derived), besides the splits at the values
			// it is known to have.
			out = append(out, l.dynWord(v))
		}
	}
	for _, sep := range seps {
		if l.b.spend(len(v)*chSize) != nil {
			break
		}
		w := make(word, 0, utf8.RuneCountInString(v))
		for _, r := range v {
			if strings.ContainsRune(sep, r) {
				w = append(w, ch{r: ' ', split: true})
			} else {
				w = append(w, ch{r: r, q: true})
			}
		}
		out = append(out, w)
	}
	return out
}

// varWords returns the possible expansions of $name.
func (l *lexer) varWords(name string, quoted bool, text string) []word {
	v := l.vars[name]
	if v == nil {
		return []word{l.dynWord(text)} // from the environment, or unset (the empty candidate)
	}
	var out []word
	for _, val := range v.vals {
		out = append(out, l.valueWords(val, quoted)...)
	}
	if v.unknown {
		out = append(out, l.dynWord(text))
	}
	return out
}

// dollar expands a $ reference; l.i is at the '$'. Values derivable from the
// command text itself (variables assigned earlier, ${v:-w} operands, case
// conversion, indirection, $(echo|printf ...)) become alternatives; anything else
// becomes text marked dyn, which renders as Wild.
func (l *lexer) dollar(quoted bool) (word, error) {
	start := l.i
	l.i++
	if err := l.b.expansion(); err != nil {
		return nil, err
	}
	c := l.peek(0)
	switch {
	case c == '(' && l.peek(1) == '(':
		end, err := matchParen(l.src, l.i+2)
		if err != nil {
			return nil, err
		}
		if end+1 >= len(l.src) || l.src[end+1] != ')' {
			return nil, incomplete("unterminated $((...))")
		}
		// The arithmetic text is evaluated, and the substitutions in it run.
		if err := l.arith(l.src[l.i+2 : end]); err != nil {
			return nil, err
		}
		l.i = end + 2
		return l.dynNum(string(l.src[start:l.i])), nil
	case c == '(':
		end, err := matchParen(l.src, l.i+1)
		if err != nil {
			return nil, err
		}
		inner := string(l.src[l.i+1 : end])
		l.nested = append(l.nested, inner)
		l.i = end + 1
		l.markTaint(quoted)
		return l.substitution(inner, quoted, string(l.src[start:l.i])), nil
	case c == '{':
		end, err := matchBrace(l.src, l.i+1)
		if err != nil {
			return nil, err
		}
		inner := string(l.src[l.i+1 : end])
		l.i = end + 1
		// The operands of an operator are judged by taintBraced, not as words.
		mark := l.mark
		l.taintBraced(inner, quoted)
		own := l.mark
		w, err := l.braced(inner, quoted, string(l.src[start:l.i]))
		l.mark = mark | own
		return w, err
	case isNameRune(c, false):
		for l.i < len(l.src) && isNameRune(l.src[l.i], true) {
			l.i++
		}
		name := string(l.src[start+1 : l.i])
		if l.isTainted(name) {
			l.markTaint(quoted)
		}
		l.markGlobValue(name, quoted)
		return oneOf(l.varWords(name, quoted, string(l.src[start:l.i]))), nil
	case c == '[':
		end := matchBracket(l.src, l.i+1)
		if end < 0 {
			return nil, incomplete("unterminated $[...]")
		}
		if err := l.arith(l.src[l.i+1 : end]); err != nil {
			return nil, err
		}
		l.i = end + 1
		return l.dynNum(string(l.src[start:l.i])), nil
	case strings.ContainsRune("@*#?$!-0123456789", c) && c != 0:
		l.i++
		if strings.ContainsRune("#?$!", c) {
			return l.dynNum(string(l.src[start:l.i])), nil
		}
		l.markTaint(quoted)
		return l.dynWord(string(l.src[start:l.i])), nil
	}
	return word{{r: '$', q: quoted}}, nil
}

// braced expands ${inner}. Whatever the form (an index, a pattern, an offset, a
// replacement), the command substitutions in its operands run, so they are decoded
// as commands too.
func (l *lexer) braced(inner string, quoted bool, text string) (word, error) {
	if strings.HasSuffix(inner, "@P") {
		// ${x@P} expands x as a prompt string, and the command substitutions in the
		// value run: whatever x holds is code.
		return nil, incomplete("${...@P} expands its value as a prompt, running the command substitutions in it")
	}
	if strings.ContainsAny(inner, "$`") {
		if err := l.scanSubstitutions([]rune(inner)); err != nil {
			return nil, err
		}
	}
	// Any subscripted reference name[sub] inside the expansion, whatever the operator
	// (${#a[i]}, ${a[i]:-d}, ${a[i]#p}, ${!a[i]}, ${a[i]@Q}, a nested ${...}), has its
	// subscript evaluated as arithmetic: the same rule as for a name position.
	if err := l.subscriptRefs(inner); err != nil {
		return nil, err
	}
	// ${!x}, with any operator after it: the VALUE of x is taken as a variable
	// name, subscript included.
	if err := l.indirect(inner); err != nil {
		return nil, err
	}
	// ${!name} names a variable: a subscripted name is evaluated as arithmetic.
	if strings.HasPrefix(inner, "!") {
		if k := strings.IndexByte(inner, '['); k > 0 {
			if e := strings.IndexByte(inner[k:], ']'); e < 0 || !nameRe.MatchString(inner[1:k+e+1]) {
				return nil, incomplete("${!name[...]} evaluates a subscript that is not an integer literal")
			}
		}
	}
	// ${v:offset:length} and ${v[index]} evaluate their operands as arithmetic.
	n := 0
	for n < len(inner) && isNameRune(rune(inner[n]), n > 0) {
		n++
	}
	if rest := inner[n:]; (strings.HasPrefix(rest, ":") && len(rest) > 1 && !strings.ContainsRune("-=+?", rune(rest[1]))) || strings.HasPrefix(rest, "[") {
		l.taintArith(rest)
		for _, id := range identifiers(rest) {
			if l.arithVar(id) {
				return nil, incomplete("an offset or index evaluates %q, whose value holds a command substitution or is only known at run time", trunc(id))
			}
		}
	}
	return l.braced1(inner, quoted, text)
}

func (l *lexer) braced1(inner string, quoted bool, text string) (word, error) {
	dyn := l.dynWord(text)
	if strings.HasPrefix(inner, "#") && isName(inner[1:]) { // ${#v}
		dyn = l.dynNum(text)
		v := l.vars[inner[1:]]
		if v == nil || v.unknown {
			return dyn, nil
		}
		var alts []word
		for _, val := range v.vals {
			alts = append(alts, l.valueWords(strconv.Itoa(utf8.RuneCountInString(val)), quoted)...)
		}
		return derived(alts, dyn), nil
	}
	if strings.HasPrefix(inner, "!") { // ${!v}: the variable named by $v
		v := l.vars[inner[1:]]
		if !isName(inner[1:]) || v == nil {
			return dyn, nil
		}
		var alts []word
		for _, name := range v.vals {
			if !isName(name) {
				alts = append(alts, dyn)
				continue
			}
			alts = append(alts, l.varWords(name, quoted, text)...)
		}
		if v.unknown {
			alts = append(alts, dyn)
		}
		return derived(alts, dyn), nil
	}
	n := 0
	for n < len(inner) && isNameRune(rune(inner[n]), n > 0) {
		n++
	}
	name, rest := inner[:n], inner[n:]
	if name == "" {
		return dyn, nil
	}
	if rest == "" {
		return oneOf(l.varWords(name, quoted, text)), nil
	}
	v := l.vars[name]
	known := func() ([]string, bool) { // values, and whether a run-time value is possible
		if v == nil {
			return nil, true
		}
		return v.vals, v.unknown
	}
	for _, op := range []string{":-", ":=", ":+", ":?", "-", "=", "+", "?"} {
		if !strings.HasPrefix(rest, op) {
			continue
		}
		operand, err := l.subWords(rest[len(op):], quoted)
		if err != nil {
			return nil, err
		}
		vals, unk := known()
		var alts []word
		for _, val := range vals {
			switch {
			case op == ":?" || op == "?":
				alts = append(alts, l.valueWords(val, quoted)...)
			case op == ":+" && val == "":
				alts = append(alts, word{})
			case op == ":+" || op == "+":
				alts = append(alts, operand...)
			case (op == ":-" || op == ":=") && val == "":
				alts = append(alts, operand...)
			default:
				alts = append(alts, l.valueWords(val, quoted)...)
			}
		}
		if unk {
			switch op {
			case ":+", "+":
				alts = append(alts, operand...) // set: the operand; unset: empty
				alts = append(alts, word{})
			case ":?", "?":
				alts = append(alts, dyn)
			default:
				alts = append(alts, operand...) // unset: the operand; set: unknown
				alts = append(alts, dyn)
			}
		}
		if op == ":=" || op == "=" {
			for _, t := range l.wordTexts(oneOf(operand)) {
				if l.isInteger(name) && l.arithText(t) {
					return nil, incomplete("${%s:=...} assigns to an integer variable a value that may hold a command substitution", trunc(name))
				}
				l.assign(name, []string{t}, false)
			}
		}
		return derived(alts, dyn), nil
	}
	for _, op := range []string{"^^", ",,", "~~", "^", ",", "~"} {
		if rest != op {
			continue
		}
		vals, unk := known()
		var alts []word
		for _, val := range vals {
			alts = append(alts, l.valueWords(caseConvert(val, op), quoted)...)
		}
		if unk {
			alts = append(alts, dyn)
		}
		return derived(alts, dyn), nil
	}
	if strings.HasPrefix(rest, ":") { // ${v:offset[:length]} with literal integers
		parts := strings.SplitN(rest[1:], ":", 2)
		off, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		ln, err2 := -1, error(nil)
		if len(parts) == 2 {
			ln, err2 = strconv.Atoi(strings.TrimSpace(parts[1]))
		}
		vals, unk := known()
		if err1 == nil && err2 == nil && !unk && off >= 0 && (ln >= 0 || len(parts) == 1) {
			var alts []word
			for _, val := range vals {
				rs := []rune(val)
				a := min(off, len(rs))
				b := len(rs)
				if ln >= 0 {
					b = min(a+ln, len(rs))
				}
				alts = append(alts, l.valueWords(string(rs[a:b]), quoted)...)
			}
			return derived(alts, dyn), nil
		}
	}
	return dyn, nil
}

func caseConvert(s, op string) string {
	rs := []rune(s)
	conv := func(r rune) rune {
		switch op[0] {
		case '^':
			return unicode.ToUpper(r)
		case ',':
			return unicode.ToLower(r)
		}
		if unicode.IsUpper(r) {
			return unicode.ToLower(r)
		}
		return unicode.ToUpper(r)
	}
	for i := range rs {
		if i == 0 || len(op) == 2 {
			rs[i] = conv(rs[i])
		}
	}
	return string(rs)
}

// subWords lexes the operand of ${v:-word} and similar, in the quoting context of
// the expansion, into its possible values.
func (l *lexer) subWords(text string, quoted bool) ([]word, error) {
	sub := newLexer(text, l.copyVars(), l.b)
	sub.allUnknown, sub.operand = l.allUnknown, true
	if quoted {
		sub.src = append(sub.src, '"')
		w, err := sub.dquote()
		l.nested = append(l.nested, sub.nested...)
		if err != nil {
			return nil, err
		}
		return []word{w}, nil
	}
	cmds, err := sub.parse()
	l.nested = append(l.nested, sub.nested...)
	if err != nil {
		return nil, err
	}
	w := word{}
	for _, c := range cmds {
		for _, cw := range c.words {
			if len(w) > 0 {
				w = append(w, ch{r: ' ', split: true})
			}
			w = append(w, cw...)
		}
	}
	return []word{w}, nil
}

// substitution returns the expansion of $(inner) or `inner`: its output when it
// is a single echo, printf, cat or rev of text known statically, else unknown.
func (l *lexer) substitution(inner string, quoted bool, text string) word {
	if out, ok := l.staticOutput(inner); ok {
		var alts []word
		for _, o := range out {
			alts = append(alts, l.valueWords(strings.TrimRight(o, "\n"), quoted)...)
		}
		return derived(alts, l.dynWord(text))
	}
	return l.dynWord(text)
}

// staticOutput derives the output of a command substitution without running it.
func (l *lexer) staticOutput(inner string) ([]string, bool) {
	sub := newLexer(inner, l.copyVars(), l.b)
	sub.allUnknown, sub.operand = l.allUnknown, true
	cmds, err := sub.parse()
	if err != nil || len(cmds) != 1 || len(sub.nested) > 0 {
		return nil, false
	}
	combos, err := cmds[0].expand(l.b)
	if err != nil || len(combos) == 0 {
		return nil, false
	}
	var outs []string
	for _, words := range combos {
		var texts []string
		for _, w := range words {
			t, _, dyn := wordInfo(w)
			if dyn || strings.ContainsRune(t, Wild) {
				return nil, false
			}
			texts = append(texts, t)
		}
		if len(texts) == 0 {
			return nil, false
		}
		prog, args := texts[0], texts[1:]
		bodies := cmds[0].bodies
		for _, b := range bodies {
			if strings.ContainsRune(b, Wild) {
				return nil, false
			}
		}
		switch prog {
		case "echo":
			outs = append(outs, echoOutput(args))
		case "printf":
			if len(args) == 0 {
				return nil, false
			}
			o, ok := printfOutput(args[0], args[1:])
			if !ok {
				return nil, false
			}
			outs = append(outs, o)
		case "cat", "rev":
			if len(args) > 0 || len(bodies) == 0 {
				return nil, false
			}
			for _, b := range bodies {
				if prog == "rev" {
					lines := strings.Split(strings.TrimSuffix(b, "\n"), "\n")
					for i, ln := range lines {
						rs := []rune(ln)
						slices.Reverse(rs)
						lines[i] = string(rs)
					}
					b = strings.Join(lines, "\n")
				}
				outs = append(outs, b)
			}
		default:
			return nil, false
		}
		if len(outs) > 0 && l.b.value(len(outs[len(outs)-1])) != nil {
			return nil, false // over the limit: the decode is over
		}
	}
	return outs, true
}

func echoOutput(args []string) string {
	escapes, newline := false, true
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0][1:], "neE") == "" {
		escapes = escapes || strings.ContainsRune(args[0], 'e')
		if strings.ContainsRune(args[0], 'n') {
			newline = false
		}
		args = args[1:]
	}
	s := strings.Join(args, " ")
	if escapes {
		s = decodeEscapes(s)
	}
	if newline {
		s += "\n"
	}
	return s
}

// printfOutput formats like printf for %s / %b / %% formats; other conversions are
// not derived.
func printfOutput(format string, args []string) (string, bool) {
	var b strings.Builder
	for k := 0; ; k++ {
		used := 0
		rs := []rune(format)
		for i := 0; i < len(rs); i++ {
			if rs[i] != '%' {
				b.WriteRune(rs[i])
				continue
			}
			if i+1 >= len(rs) {
				return "", false
			}
			i++
			switch rs[i] {
			case '%':
				b.WriteRune('%')
			case 's', 'b':
				a := ""
				if used < len(args) {
					a = args[used]
				}
				used++
				if rs[i] == 'b' {
					a = decodeEscapes(a)
				}
				b.WriteString(a)
			default:
				return "", false
			}
		}
		args = args[min(used, len(args)):]
		if used == 0 || len(args) == 0 || k > 64 {
			break
		}
	}
	return decodeEscapes(b.String()), true
}

func (l *lexer) copyVars() map[string]*varVal {
	m := l.vars
	out := make(map[string]*varVal, len(m))
	for k, v := range m {
		size := 64 + len(k)
		for _, val := range v.vals {
			size += 16 + len(val)
		}
		if l.b.spend(size) != nil {
			break
		}
		c := *v
		c.vals = append([]string(nil), v.vals...)
		out[k] = &c
	}
	return out
}

// assign records that name may now hold vals (texts containing Wild are run-time
// values). A certain assignment replaces what was known; an uncertain one (in a
// block, after && or ||, in a pipeline) adds to it.
func (l *lexer) assign(name string, vals []string, certain bool) {
	if l.dead() != nil {
		return
	}
	if shellVariables[name] && !l.numeric && !(name == "IFS" && len(vals) == 1 && !dirty(vals[0])) {
		for _, val := range vals {
			if l.taintedValue(val) {
				l.refuse(name + " is a variable bash itself uses, and is given a value that is not known at decode time or may be code; use a variable name of your own, or a literal value")
			}
		}
	}
	// The text is read once and in order, but loops, functions and traps run it in
	// another: a name read as known may not be given a value that is not.
	if use := l.used[name]; use != 0 && !l.numeric {
		for _, val := range vals {
			if dirty(val) || l.findTaint(identifiers(val), true, use == usedArith) {
				l.refuse(name + " was used as a known value and is later given one that is not")
			}
		}
	}
	l.amemo, l.tmemo = nil, nil
	if _, ok := l.vars[name]; !ok && len(l.vars) >= MaxVars {
		l.b.fatal("more than %d variables", MaxVars)
		return
	}
	for _, val := range vals {
		if l.b.value(len(val)) != nil {
			return
		}
	}
	v := l.vars[name]
	if certain || v == nil {
		nv := &varVal{integer: v != nil && v.integer, nameref: v != nil && v.nameref}
		if v != nil {
			nv.bad, nv.refs = v.bad, v.refs
		}
		if !certain {
			nv.unknown, nv.env = true, true // the value it had before: from the environment, or unset
		}
		v = nv
		l.vars[name] = v
	}
	v.lit = false
	l.noteValues(v, vals)
	for _, val := range vals {
		if strings.ContainsRune(val, Wild) {
			v.unknown = true
			v.wild = v.wild || !l.numeric
			continue
		}
		if !slices.Contains(v.vals, val) {
			v.vals = append(v.vals, val)
		}
	}
	if len(v.vals) > maxVarVals {
		v.vals = v.vals[:maxVarVals]
		v.unknown, v.env = true, true
	}
}

// markAllUnknown records that any variable may have been changed in a way that is
// not tracked (eval, source, mapfile, ...).
func (l *lexer) markAllUnknown() {
	l.allUnknown = true
	l.amemo, l.tmemo = nil, nil
	for _, v := range l.vars {
		v.unknown = true
	}
}

// varMutators change shell variables; when one runs in a way applyAssignments does
// not model (behind a wrapper, with unsupported options), every variable becomes
// possibly unknown.
var varMutators = map[string]bool{
	"eval": true, "source": true, ".": true, "read": true, "mapfile": true, "readarray": true,
	"printf": true, "getopts": true, "let": true, "declare": true, "typeset": true, "local": true,
	"export": true, "readonly": true, "unset": true, "select": true, "builtin": true, "command": true,
}

func progName(c simpleCmd) string {
	for _, w := range c.words {
		if name, _, ok := assignment(w); ok && name != "" {
			continue
		}
		if hasAlts(w) || hasDyn(w) {
			return ""
		}
		return plain(w)
	}
	return ""
}

// applyAssignments records the variable assignments a finished simple command makes.
func (l *lexer) applyAssignments(c simpleCmd) {
	words := c.words
	// then x=1, do read y, time -p z=$(w): reserved words do not make it another command.
	for {
		next, ok, _ := skipKeyword(words, 0)
		if !ok {
			break
		}
		words = words[min(next, len(words)):]
	}
	p := 0
	for p < len(words) {
		if _, _, ok := assignment(words[p]); !ok {
			break
		}
		p++
	}
	if p == len(words) { // only assignments: they set shell variables
		for _, w := range words {
			name, val, _ := assignment(w)
			appendOp := strings.HasSuffix(name, "+")
			name = strings.TrimSuffix(name, "+")
			vals := l.wordTexts(val)
			if appendOp {
				vals = append(l.appendVals(name, vals), string(Wild)) // derived: see derived
			}
			l.numeric = !appendOp && allNumeric(val)
			l.assign(name, vals, c.certain)
			l.numeric = false
		}
		return
	}
	if hasAlts(words[p]) || hasDyn(words[p]) {
		l.markAllUnknown() // the program is only known at run time
		return
	}
	prog := plain(words[p])
	args := words[p+1:]
	switch prog {
	case "export", "declare", "local", "readonly", "typeset":
		upper, lower := false, false
		for _, a := range args {
			t := plain(a)
			if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+") {
				if strings.ContainsAny(t, "naAi") {
					l.markAllUnknown() // namerefs, arrays, integer evaluation
					return
				}
				upper = upper || strings.Contains(t, "u")
				lower = lower || strings.Contains(t, "l")
				continue
			}
			name, val, ok := assignment(a)
			if !ok {
				continue
			}
			vals := l.wordTexts(val)
			if strings.HasSuffix(name, "+") {
				name = strings.TrimSuffix(name, "+")
				vals = append(l.appendVals(name, vals), string(Wild)) // derived: see derived
			}
			for i := range vals {
				if upper {
					vals[i] = strings.ToUpper(vals[i])
				} else if lower {
					vals[i] = strings.ToLower(vals[i])
				}
			}
			if upper || lower {
				vals = append(vals, string(Wild)) // derived: see derived
			}
			l.assign(name, vals, c.certain)
		}
	case "unset":
		for _, a := range args {
			if t := plain(a); t == "IFS" {
				l.assign(t, []string{" \t\n"}, c.certain) // unset IFS splits as the default
			} else if !strings.HasPrefix(t, "-") {
				l.assign(t, []string{""}, c.certain)
			}
		}
	case "read":
		var names []string
		for k := 0; k < len(args); k++ {
			t := plain(args[k])
			if strings.HasPrefix(t, "-") {
				if strings.ContainsAny(t, "a") {
					l.markAllUnknown()
					return
				}
				if strings.ContainsAny(t[len(t)-1:], "dnNptui") {
					k++ // option with a value
				}
				continue
			}
			names = append(names, t)
		}
		if len(names) == 0 {
			names = []string{"REPLY"}
		}
		if len(c.bodies) == 0 {
			for _, n := range names {
				l.assign(n, []string{string(Wild)}, c.certain)
			}
			return
		}
		for i, n := range names {
			var vals []string
			for _, b := range c.bodies {
				line, _, _ := strings.Cut(b, "\n")
				vals = append(vals, l.readField(line, i, len(names))...)
			}
			l.assign(n, append(vals, string(Wild)), c.certain) // derived: see derived
		}
	case "mapfile", "readarray":
		// The array receives lines of run-time text; its elements can be evaluated as
		// arithmetic later.
		names := 0
		for _, a := range args {
			if t := plain(a); isName(t) {
				l.assign(t, []string{string(Wild)}, false)
				names++
			}
		}
		if names == 0 {
			l.assign("MAPFILE", []string{string(Wild)}, false)
		}
		l.markAllUnknown()
	case "printf":
		if len(args) >= 3 && plain(args[0]) == "-v" {
			name := plain(args[1])
			var vals []string
			for _, f := range l.wordTexts(args[2]) {
				var rest []string
				ok := !strings.ContainsRune(f, Wild)
				for _, a := range args[3:] {
					t := l.wordTexts(a)
					if len(t) != 1 || strings.ContainsRune(t[0], Wild) {
						ok = false
						break
					}
					rest = append(rest, t[0])
				}
				o, derived := printfOutput(f, rest)
				if !ok || !derived {
					o = string(Wild)
				}
				vals = append(vals, o)
			}
			l.assign(name, append(vals, string(Wild)), c.certain) // derived: see derived
		}
	case "for", "select":
		if len(args) >= 2 && plain(args[1]) == "in" {
			var vals []string
			for _, a := range args[2:] {
				vals = append(vals, l.wordTexts(a)...)
				if fileText(a) {
					vals = append(vals, string(Wild)) // file names
				}
			}
			// A top-level for over a non-empty list of known words gives the
			// variable one of those values; anything else may leave it as it was.
			certain := prog == "for" && len(vals) > 0 && l.kwNest == 1 && l.parens == 0 && !c.cond
			for _, v := range vals {
				certain = certain && !strings.ContainsRune(v, Wild)
			}
			l.assign(plain(args[0]), vals, certain)
		} else if len(args) > 0 {
			l.assign(plain(args[0]), []string{string(Wild)}, false)
		}
	default:
		for _, w := range words {
			if varMutators[plain(w)] {
				l.markAllUnknown()
				return
			}
		}
	}
}

// appendVals returns the values of name with each of suffixes appended (v+=x).
func (l *lexer) appendVals(name string, suffixes []string) []string {
	v := l.vars[name]
	prev := []string{""}
	if v != nil {
		prev = v.vals
		if v.unknown {
			prev = append(append([]string(nil), prev...), string(Wild))
		}
	} else {
		prev = []string{string(Wild)}
	}
	var out []string
	for _, p := range prev {
		for _, s := range suffixes {
			if l.b.value(len(p)+len(s)) != nil {
				return []string{string(Wild)}
			}
			out = append(out, p+s)
		}
	}
	return out
}

// readField returns what read assigns to the i-th of n names from line.
func (l *lexer) readField(line string, i, n int) []string {
	ifs := l.vars["IFS"]
	if ifs == nil || ifs.unknown {
		return []string{string(Wild)}
	}
	var out []string
	for _, sep := range ifs.vals {
		fields := strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(sep, r) })
		switch {
		case i < n-1 && i < len(fields):
			out = append(out, fields[i])
		case i == n-1 && i < len(fields):
			out = append(out, strings.Join(fields[i:], string([]rune(sep)[0])))
		default:
			out = append(out, "")
		}
	}
	return out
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
			return l.substitution(inner.String(), false, string(l.src[start:l.i])), nil
		}
		inner.WriteRune(c)
		l.i++
	}
	return nil, incomplete("unterminated backtick substitution")
}

// addNested records a command string to decode as a nested script, once.
func (l *lexer) addNested(s string) {
	for _, n := range l.nested {
		if n == s {
			return
		}
	}
	l.nested = append(l.nested, s)
}

// scanSubstitutions records the command substitutions $(...) and `...` found in
// src (the text of an arithmetic expression, an index, a pattern or an offset) as
// nested scripts. Single-quoted text is skipped; double quotes do not protect a
// substitution. Arithmetic $((...)) and $[...] inside are scanned as well.
func (l *lexer) scanSubstitutions(src []rune) error {
	if err := l.b.spend(len(src) * 4); err != nil {
		return err
	}
	for i := 0; i < len(src); i++ {
		switch {
		case src[i] == '\\':
			i++
		case src[i] == '\'':
			end := indexRune(src, i+1, '\'')
			if end < 0 {
				return nil // unbalanced: the enclosing scan reports it
			}
			i = end
		case src[i] == '$' && i+2 < len(src) && src[i+1] == '(' && src[i+2] == '(':
			end, err := matchParen(src, i+3)
			if err != nil {
				return err
			}
			if err := l.scanSubstitutions(src[i+3 : end]); err != nil {
				return err
			}
			i = end
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '(':
			end, err := matchParen(src, i+2)
			if err != nil {
				return err
			}
			l.addNested(string(src[i+2 : end]))
			i = end
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '[':
			end := matchBracket(src, i+2)
			if end < 0 {
				return incomplete("unterminated $[...]")
			}
			if err := l.scanSubstitutions(src[i+2 : end]); err != nil {
				return err
			}
			i = end
		case src[i] == '`':
			end := indexRune(src, i+1, '`')
			if end < 0 {
				return incomplete("unterminated backtick substitution")
			}
			l.addNested(string(src[i+1 : end]))
			i = end
		}
	}
	return nil
}

// matchBracket returns the index of the ']' closing a $[ whose body starts at i
// (nested brackets counted), or -1.
func matchBracket(src []rune, i int) int {
	depth := 1
	for ; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '[':
			depth++
		case ']':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// matchBrace returns the index of the '}' closing ${ whose body starts at i,
// skipping quoted text and nested ${...}.
func matchBrace(src []rune, i int) (int, error) {
	depth := 1
	for i < len(src) {
		switch src[i] {
		case '\\':
			i++
		case '\'':
			end := indexRune(src, i+1, '\'')
			if end < 0 {
				return 0, incomplete("unterminated single quote in ${...}")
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
				return 0, incomplete("unterminated double quote in ${...}")
			}
			i = j
		case '{':
			if i > 0 && src[i-1] == '$' {
				depth++
			}
		case '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return 0, incomplete("unterminated ${...}")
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
		case 'c':
			// A case statement's patterns end in an unbalanced ')': where the
			// substitution ends cannot be told by counting parentheses.
			if (i == 0 || strings.ContainsRune(" \t\n;(&|", src[i-1])) && i+4 <= len(src) &&
				string(src[i:i+4]) == "case" && (i+4 == len(src) || strings.ContainsRune(" \t\n", src[i+4])) {
				return 0, incomplete("a case statement inside a command substitution")
			}
		}
		i++
	}
	return 0, incomplete("unterminated substitution")
}

// ---------------------------------------------------------------------------
// Word expansion

// expand resolves value alternatives (one word list per combination), then applies
// brace expansion and $IFS field splitting to each.
func (c simpleCmd) expand(b *budget) ([][]string, error) {
	combos, err := resolveAlts(c.words, b)
	var out [][]string
	for _, words := range combos {
		var list []string
		for _, w := range words {
			parts, e := braceExpand(w, 0, b)
			if e != nil && err == nil {
				err = e
			}
			for _, p := range parts {
				// splitFields copies the word, render builds its string: charged first.
				if e := b.spend(len(p) * (2*chSize + 8)); e != nil {
					return out, e
				}
				for _, f := range splitFields(p) {
					list = append(list, render(f))
					if len(list) > MaxWords {
						return append(out, list), incomplete("more than %d words in one command", MaxWords)
					}
				}
			}
		}
		out = append(out, list)
	}
	return out, err
}

// resolveAlts enumerates the combinations of the alternatives in words, at most
// maxCombos of them; beyond that the command is incomplete.
func resolveAlts(words []word, b *budget) ([][]word, error) {
	var out [][]word
	var walk func(ws []word) bool
	walk = func(ws []word) bool {
		for i, w := range ws {
			for j, c := range w {
				if c.alts == nil {
					continue
				}
				for _, a := range c.alts {
					if b.spend((len(w)+len(a))*chSize+len(ws)*24) != nil {
						return false
					}
					nw := make(word, 0, len(w)+len(a))
					nw = append(nw, w[:j]...)
					nw = append(nw, a...)
					nw = append(nw, w[j+1:]...)
					next := append(append(append([]word(nil), ws[:i]...), nw), ws[i+1:]...)
					if !walk(next) {
						return false
					}
				}
				return true
			}
		}
		if len(out) >= maxCombos {
			return false
		}
		out = append(out, ws)
		return true
	}
	if !walk(words) {
		if b != nil && b.err != nil {
			return out, b.err
		}
		return out, incomplete("more than %d value combinations in one command", maxCombos)
	}
	return out, nil
}

// wordTexts returns the possible values of a single word (no field splitting),
// with text only known at run time replaced by Wild.
func (l *lexer) wordTexts(w word) []string {
	combos, _ := resolveAlts([]word{w}, l.b)
	var out []string
	for _, ws := range combos {
		var b strings.Builder
		inDyn := false
		if l.b.value(len(ws[0])) != nil {
			break
		}
		for _, c := range ws[0] {
			if c.dyn {
				if !inDyn {
					b.WriteRune(Wild)
				}
				inDyn = true
				continue
			}
			inDyn = false
			if c.r != 0 {
				b.WriteRune(c.r)
			}
		}
		if !slices.Contains(out, b.String()) {
			out = append(out, b.String())
		}
	}
	if len(combos) >= maxCombos {
		out = append(out, string(Wild))
	}
	return out
}

func hasAlts(w word) bool {
	for _, c := range w {
		if c.alts != nil {
			return true
		}
	}
	return false
}

// braceExpand expands the first valid unquoted brace expression in w and recurses.
// The braces and their top-level commas are matched in one pass, so a word with
// many (nested) braces costs linear time per expansion step; the text built is
// charged to b.
func braceExpand(w word, n int, b *budget) ([]word, error) {
	open := map[int]int{}     // index of '{' -> index of its matching '}'
	commas := map[int][]int{} // index of '{' -> its top-level commas
	var stack []int
	braces := 0
	for j, c := range w {
		if c.q || c.split {
			continue
		}
		switch c.r {
		case '{':
			if braces++; braces > maxBraces {
				return []word{w}, incomplete("more than %d braces in one word", maxBraces)
			}
			stack = append(stack, j)
		case '}':
			if len(stack) > 0 {
				open[stack[len(stack)-1]] = j
				stack = stack[:len(stack)-1]
			}
		case ',':
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				commas[top] = append(commas[top], j)
			}
		}
	}
	for i := 0; i < len(w); i++ {
		end, ok := open[i]
		if !ok {
			continue
		}
		var alts []word
		if cs := commas[i]; len(cs) > 0 {
			prev := i + 1
			for _, c := range append(cs, end) {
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
			need := len(w) - (end - i + 1) + len(a)
			if err := b.spend(need*2*chSize + 96); err != nil {
				return append(out, w), err
			}
			nw := make(word, 0, need)
			nw = append(nw, w[:i]...)
			nw = append(nw, a...)
			nw = append(nw, w[end+1:]...)
			sub, err := braceExpand(nw, n+len(out), b)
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

// maxBraces bounds the unquoted braces of one word; more fails closed.
const maxBraces = 1024

// seqBound bounds the integers of a {a..b..step} sequence. Bash accepts larger ones,
// so a sequence outside it is reported as not decodable (fail closed) instead of
// being taken for literal text.
const seqBound = 1 << 30

// sequence expands the body of {a..b[..step]} for integers or single ASCII letters.
// ok is false when the body is not a sequence (it stays literal text); err is set
// when it is a numeric sequence whose values cannot be decoded safely.
func sequence(body word) (out []word, ok bool, err error) {
	// The longest valid body is two 11-character integers and a step; checking
	// longer bodies is wasted work on every brace of a crafted word.
	if len(body) > 40 || anyQuoted(body) {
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
	flagAssign // an assignment word: unquoted NAME= or NAME+= prefix, any value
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
	for i, c := range w[base:] {
		if c.dyn {
			flags |= flagDynBase
		}
		if !c.q && (c.r == '*' || c.r == '?' || (c.r == '[' && closesBracket(w[base+i+1:]))) {
			flags |= flagGlobBase
		}
	}
	if _, _, ok := assignment(w); ok {
		flags |= flagAssign
	}
	b.WriteByte(byte('0' + flags))
	inDyn := false
	for _, c := range w {
		if c.dyn {
			if !inDyn {
				b.WriteRune(Wild)
			}
			inDyn = true
			continue
		}
		inDyn = false
		if c.r != 0 {
			b.WriteRune(c.r)
		}
	}
	return b.String()
}

// closesBracket reports whether rest holds an unquoted ']': only then is a '['
// a glob bracket expression (`[` and `[[` alone are the test commands).
func closesBracket(rest word) bool {
	for _, c := range rest {
		if c.r == ']' && !c.q {
			return true
		}
	}
	return false
}

// isAssignWord reports whether a rendered word is a shell assignment, judged by
// its unquoted NAME= prefix as bash does (A="1" and x=$(...) are assignments).
func isAssignWord(s string) bool {
	return s != "" && int(s[0]-'0')&flagAssign != 0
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
	"setarch": true, "linux32": true, "linux64": true, "prlimit": true, "setpriv": true,
	"sudo": true, "doas": true, "env": true, "command": true, "builtin": true, "exec": true,
	"nice": true, "nohup": true, "time": true, "timeout": true, "stdbuf": true, "ionice": true,
	"setsid": true, "busybox": true, "toybox": true, "sshpass": true, "chroot": true, "unbuffer": true,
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
	if err := r.b.spend(0); err != nil {
		r.limit(err)
		return
	}
	r.done[&words[0]] = true
	r.noteReadline(words)
	p := 0
	for p < len(words) {
		t, quoted, _ := wordInfo(words[p])
		if !quoted && t == "time" {
			p++
			for p < len(words) { // time -p, time --
				if u, q, _ := wordInfo(words[p]); !q && (u == "-p" || u == "--") {
					p++
					continue
				}
				break
			}
			continue
		}
		if !quoted && t == "function" {
			p += 2 // function NAME { body... }: the body follows
			continue
		}
		if !quoted && t == "coproc" {
			p++
			// coproc NAME { body; }: NAME is the coprocess's name, not a program.
			if p+1 < len(words) {
				n, nq, _ := wordInfo(words[p])
				b, bq, _ := wordInfo(words[p+1])
				if !nq && isName(n) && !bq && b == "{" {
					p++
				}
			}
			continue
		}
		if !quoted && keywords[t] {
			p++
			continue
		}
		if isAssignWord(words[p]) {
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
		case "for", "select", "case", "in":
			return // loop/case headers run nothing themselves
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
		script, cflag, operand := shellScript(base, args)
		switch {
		case cflag:
			r.script(script, depth+1)
		case operand == procSubPath:
			r.fail(incomplete("%s runs a script produced by a process substitution", base))
		case operand == "" || operand == "-" || operand == "/dev/stdin":
			if len(bodies) > 0 {
				break // bash <<EOF / bash <<< '...': below
			}
			if stdin == nil {
				r.fail(incomplete("%s reads its script from an unknown input", base))
				break
			}
			scripts, err := stdin()
			r.fail(err)
			for _, s := range scripts {
				r.script(s, depth+1)
			}
		}
		for _, b := range bodies {
			r.script(b, depth+1)
		}
	case base == "source" || base == ".":
		if len(args) == 0 {
			break
		}
		switch f, _, _ := wordInfo(args[0]); f {
		case procSubPath:
			r.fail(incomplete("%s runs a script produced by a process substitution", base))
		case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-":
			if stdin == nil && len(bodies) == 0 {
				r.fail(incomplete("%s reads its script from an unknown input", base))
				break
			}
			if stdin != nil {
				scripts, err := stdin()
				r.fail(err)
				for _, s := range scripts {
					r.script(s, depth+1)
				}
			}
			for _, b := range bodies {
				r.script(b, depth+1)
			}
		}
	case base == "eval":
		var parts []string
		for i, a := range args {
			t, _, _ := wordInfo(a)
			if i == 0 && t == "--" {
				continue // eval -- text
			}
			parts = append(parts, t)
		}
		r.script(strings.Join(parts, " "), depth+1)
	case base == "alias":
		for _, a := range args {
			if t, _, _ := wordInfo(a); strings.Contains(t, "=") {
				_, v, _ := strings.Cut(t, "=")
				r.script(v, depth+1) // what the alias runs when it is used
			}
		}
	case base == "fc":
		// fc -s re-runs an earlier line with a substitution, fc -e runs an edited one:
		// the text that runs is not in this command.
		r.fail(incomplete("fc re-runs earlier command lines"))
	case base == "trap":
		// trap [-p] ACTION SIGNAL...: the action is a command string that runs later in
		// this shell; decode it as a script (an empty action or - is not one).
		var ops []string
		for _, a := range args {
			if t, _, dyn := wordInfo(a); !dyn && (t == "-p" || t == "-l" || t == "--") {
				continue
			} else if dyn {
				r.fail(incomplete("a trap action is only known at run time"))
			} else {
				ops = append(ops, t)
			}
		}
		if len(ops) >= 2 && ops[0] != "" && ops[0] != "-" {
			r.script(ops[0], depth+1)
		}
	case base == "compgen" || base == "complete" || base == "mapfile" || base == "readarray":
		// -C runs a command (on a completion, or every N lines read).
		for _, a := range args {
			if t, _, _ := wordInfo(a); len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.ContainsRune(t, 'C') {
				r.fail(incomplete("%s -C runs a command", base))
			}
		}
	case base == "history":
		for _, a := range args {
			if t, _, _ := wordInfo(a); len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.ContainsRune(t, 's') {
				r.fail(incomplete("history -s plants a line to be re-run"))
			}
		}
	case base == "printf" || base == "echo":
		// The text it prints, for rules about content (SQL piped into a client).
		if out, ok := producerOutput(base, args); ok {
			r.emit(strings.TrimRight(out, "\n"))
		}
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
	case base == "xargs":
		r.xargs(args, stdin, depth)
	case runnerScript[base] != nil:
		if script, ok := runnerScript[base](args); ok {
			r.script(script, depth+1)
		}
		if wrappers[base] {
			r.wrapped(args, bodies, stdin, depth)
		}
	case sshLike[base]:
		if script, ok := sshRemote(args); ok {
			r.script(script, depth+1)
		}
	case containerTools[base]:
		r.container(args, bodies, stdin, depth)
	case wrappers[base]:
		r.wrapped(args, bodies, stdin, depth)
	}
}

// procSubPath is the argument a process substitution <(...) leaves in a command.
const procSubPath = "/dev/fd/63"

// wrapped renders the command a wrapper runs: each position after the wrapper's
// options is tried as the start of that command.
func (r *renderer) wrapped(args []string, bodies []string, stdin func() ([]string, error), depth int) {
	operands := 0
	for k := 0; k < len(args) && operands < maxWrapperOperands && !r.stop; k++ {
		t, _, _ := wordInfo(args[k])
		if strings.HasPrefix(t, "-") || isAssignWord(args[k]) || isAssignmentText(t) {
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

// containerTools run a command inside a container, pod or machine: docker, podman
// and nerdctl (exec, run, also as `container exec` and `compose exec|run`),
// docker-compose, kubectl and oc (exec, run, debug, rsh), lxc and incus (exec),
// machinectl (shell). The command is rendered like a wrapped one.
var containerTools = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "kubectl": true, "oc": true,
	"docker-compose": true, "podman-compose": true, "lxc": true, "incus": true, "machinectl": true}

// containerValued are the options of these tools (global or of the subcommand) that
// take a value in the next word: docker -H host, --context c; kubectl -n ns,
// --kubeconfig f, -s server; compose -f file, -p project; lxc/incus --project p.
var containerValued = map[string]bool{
	"-H": true, "--host": true, "--context": true, "-c": true, "--config": true, "-l": true, "--log-level": true,
	"--tlscacert": true, "--tlscert": true, "--tlskey": true, "--url": true, "--connection": true, "--identity": true,
	"-n": true, "--namespace": true, "--kubeconfig": true, "--cluster": true, "--user": true, "-s": true,
	"--server": true, "--as": true, "--as-group": true, "--token": true, "--request-timeout": true,
	"--certificate-authority": true, "--client-certificate": true, "--client-key": true, "--cache-dir": true,
	"-f": true, "--file": true, "-p": true, "--project-name": true, "--project-directory": true, "--env-file": true,
	"--profile": true, "--project": true, "--ansi": true, "--parallel": true,
}

// containerVerbs start a command in a container; containerGroups are subcommand
// groups in front of them (docker container exec, docker compose run).
var containerVerbs = map[string]bool{"exec": true, "run": true, "debug": true, "rsh": true, "shell": true}
var containerGroups = map[string]bool{"container": true, "compose": true}

func (r *renderer) container(args []string, bodies []string, stdin func() ([]string, error), depth int) {
	for k := 0; k < len(args); k++ {
		t, _, _ := wordInfo(args[k])
		switch {
		case strings.HasPrefix(t, "-"):
			if containerValued[t] {
				k++ // its value, whatever it looks like (tcp://host:2375, a namespace)
			}
			continue
		case containerGroups[t]:
			continue
		case !containerVerbs[t]:
			return // another subcommand (ps, logs, ...) runs no command of ours
		}
		rest := args[k+1:]
		for j, b := range rest {
			if u, _, _ := wordInfo(b); u == "--" { // kubectl exec POD -- CMD
				r.command(rest[j+1:], bodies, stdin, depth+1)
				return
			}
		}
		r.wrapped(rest, bodies, stdin, depth)
		return
	}
}

// xargs renders the command xargs runs with the words it reads: those of a known
// producer piped in (echo, printf, a heredoc), else run-time words (Wild).
func (r *renderer) xargs(args []string, stdin func() ([]string, error), depth int) {
	// Long options that require a value (given as --opt VALUE or --opt=VALUE); the
	// optional-value long options --eof, --replace and --max-lines take theirs with
	// "=" only, so a following word is the command.
	valuedLong := map[string]bool{"--arg-file": true, "--delimiter": true, "--max-args": true,
		"--max-procs": true, "--max-chars": true, "--process-slot-var": true}
	repl, fromFile, delim := "", false, ""
	k := 0
	for ; k < len(args); k++ {
		t, _, _ := wordInfo(args[k])
		if t == "--" {
			k++
			break
		}
		if !strings.HasPrefix(t, "-") || t == "-" {
			break
		}
		if strings.HasPrefix(t, "--") {
			name, val, hasVal := strings.Cut(t, "=")
			if valuedLong[name] && !hasVal && k+1 < len(args) {
				k++
				val, _, _ = wordInfo(args[k])
			}
			switch name {
			case "--replace":
				repl = val
				if !hasVal {
					repl = "{}"
				}
			case "--arg-file":
				fromFile = true
			case "--null":
				delim = "\x00"
			case "--delimiter":
				delim = decodeEscapes(val)
			}
			continue
		}
		// A cluster of short options. -I -a -d -E -L -n -P -s require a value (the rest
		// of the cluster, else the next word); -e -i -l take one only when attached.
		for c := 1; c < len(t); c++ {
			o := t[c]
			rest := t[c+1:]
			if strings.IndexByte("IadELnPs", o) >= 0 {
				val := rest
				if rest == "" && k+1 < len(args) {
					k++
					val, _, _ = wordInfo(args[k])
				}
				switch o {
				case 'I':
					repl = val
				case 'a':
					fromFile = true
				case 'd':
					delim = decodeEscapes(val)
				}
				break
			}
			if strings.IndexByte("eil", o) >= 0 {
				if o == 'i' {
					repl = rest
					if repl == "" {
						repl = "{}"
					}
				}
				break
			}
			if o == '0' {
				delim = "\x00"
			}
		}
	}
	cmd := args[k:]
	if len(cmd) == 0 {
		cmd = []string{"0echo"}
	}
	var inputs []string // what xargs reads
	known := false
	if stdin != nil && !fromFile {
		if texts, err := stdin(); err == nil {
			known = true
			inputs = texts
		}
	}
	wild := "2" + string(Wild)
	if !known {
		inputs = []string{string(Wild)}
	}
	for _, in := range inputs {
		if repl != "" {
			for _, line := range strings.Split(strings.TrimRight(in, "\n"), "\n") {
				out := make([]string, len(cmd))
				for i, c := range cmd {
					out[i] = c[:1] + strings.ReplaceAll(c[1:], repl, line)
				}
				r.command(out, nil, nil, depth+1)
			}
			continue
		}
		fields := strings.Fields(in)
		if delim != "" {
			// One item per delimiter, taken literally (no quote or blank handling).
			fields = strings.Split(strings.TrimSuffix(in, delim), delim)
		}
		if len(fields) > maxSeqItems {
			fields = []string{string(Wild)}
		}
		out := append([]string(nil), cmd...)
		for _, f := range fields {
			if strings.ContainsRune(f, Wild) {
				out = append(out, wild)
			} else {
				out = append(out, "0"+f)
			}
		}
		r.command(out, nil, nil, depth+1)
	}
}

func prevArg(args []string, k int) string {
	if k == 0 {
		return ""
	}
	return args[k-1]
}

// shellScript parses a shell's arguments as the shell does: options (clusters,
// +options, -o/-O/+o/+O NAME, --rcfile/--init-file FILE, other long options), then
// either the -c command string (the first operand after the options) or a script
// file operand. operand is that file ("" when the shell reads standard input).
// su takes the command string from -c/--command anywhere among its arguments.
func shellScript(base string, args []string) (script string, cflag bool, operand string) {
	text := func(i int) string { t, _, _ := wordInfo(args[i]); return t }
	if base == "su" {
		for i := 0; i < len(args); i++ {
			t := text(i)
			switch {
			case t == "-c" || t == "--command":
				if i+1 < len(args) {
					return text(i + 1), true, ""
				}
			case strings.HasPrefix(t, "--command="):
				return strings.TrimPrefix(t, "--command="), true, ""
			case strings.HasPrefix(t, "-c") && len(t) > 2:
				return t[2:], true, ""
			}
		}
		return "", false, "" // su without -c runs the shell on standard input
	}
	sflag := false // -s: the script comes from standard input; operands are $1...
	for i := 0; i < len(args); i++ {
		t := text(i)
		switch {
		case t == "--" || t == "-":
			if cflag && i+1 < len(args) {
				return text(i + 1), true, ""
			}
			if sflag {
				return "", false, ""
			}
			if t == "-" {
				return "", false, "-"
			}
			if i+1 < len(args) {
				return "", false, text(i + 1)
			}
			return "", false, ""
		case t == "--rcfile" || t == "--init-file":
			i++
		case strings.HasPrefix(t, "--"):
		case len(t) > 1 && (t[0] == '-' || t[0] == '+'):
			for _, o := range t[1:] {
				switch o {
				case 'c':
					if t[0] == '-' {
						cflag = true
					}
				case 's':
					if t[0] == '-' {
						sflag = true
					}
				case 'o', 'O':
					i++ // the option name
				}
			}
		default:
			if cflag {
				return t, true, ""
			}
			if sflag {
				return "", false, ""
			}
			return "", false, t
		}
	}
	return "", false, ""
}

// runnerScript extracts the command string a runner hands to sh -c.
var runnerScript = map[string]func(args []string) (string, bool){
	"env":    envSplitString,
	"flock":  func(args []string) (string, bool) { return optionValue(args, "-c", "--command") },
	"script": func(args []string) (string, bool) { return optionValue(args, "-c", "--command") },
	"watch":  watchCommand,
	// runuser [-l] [user] -c CMD and sg GROUP -c CMD hand CMD to a shell; sudo and
	// doas do too when they start a shell (-i, -s) with a command.
	"runuser": func(args []string) (string, bool) { return optionValue(args, "-c", "--command") },
	"sg":      func(args []string) (string, bool) { return optionValue(args, "-c", "--command") },
	"sudo":    sudoShellCommand,
	"doas":    sudoShellCommand,
}

// sudoShellCommand returns the command string sudo (or doas) hands to a shell when
// it is asked for one (-i, -s, --login, --shell) and given operands: they are
// joined with spaces and run by `$SHELL -c`.
func sudoShellCommand(args []string) (string, bool) {
	const valuedShort = "CDRTUgghpruct"
	valuedLong := map[string]bool{"--user": true, "--group": true, "--host": true, "--prompt": true, "--chdir": true,
		"--chroot": true, "--role": true, "--type": true, "--close-from": true, "--command-timeout": true, "--other-user": true}
	shell := false
	for i := 0; i < len(args); i++ {
		t, _, _ := wordInfo(args[i])
		switch {
		case t == "--":
			i++
		case strings.HasPrefix(t, "--"):
			if t == "--login" || t == "--shell" {
				shell = true
			}
			if valuedLong[t] {
				i++
			}
			continue
		case len(t) > 1 && t[0] == '-':
			for c := 1; c < len(t); c++ {
				if t[c] == 'i' || t[c] == 's' {
					shell = true
				}
				if strings.IndexByte(valuedShort, t[c]) >= 0 {
					if c == len(t)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		if !shell || i >= len(args) {
			return "", false
		}
		var parts []string
		for _, a := range args[i:] {
			u, _, _ := wordInfo(a)
			parts = append(parts, u)
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

// optionValue returns the value of a -c-style option, given separately, joined
// (-cCMD, --command=CMD) or at the end of a short-option cluster (-qc CMD).
func optionValue(args []string, short, long string) (string, bool) {
	for i, a := range args {
		t, _, _ := wordInfo(a)
		switch {
		case t == short || t == long:
			if i+1 < len(args) {
				v, _, _ := wordInfo(args[i+1])
				return v, true
			}
		case strings.HasPrefix(t, long+"="):
			return strings.TrimPrefix(t, long+"="), true
		case len(t) > 2 && t[0] == '-' && t[1] != '-':
			if k := strings.IndexByte(t, short[1]); k > 0 {
				if k < len(t)-1 {
					return t[k+1:], true
				}
				if i+1 < len(args) {
					v, _, _ := wordInfo(args[i+1])
					return v, true
				}
			}
		}
	}
	return "", false
}

// envSplitString returns env -S/--split-string's argument followed by the rest of
// the command line: env splits it into words and runs them.
func envSplitString(args []string) (string, bool) {
	for i, a := range args {
		t, _, _ := wordInfo(a)
		var v string
		switch {
		case t == "-S" || t == "--split-string":
			if i+1 >= len(args) {
				return "", false
			}
			v, _, _ = wordInfo(args[i+1])
			i++
		case strings.HasPrefix(t, "--split-string="):
			v = strings.TrimPrefix(t, "--split-string=")
		case strings.HasPrefix(t, "-S"):
			v = t[2:]
		case strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t, "S"):
			k := strings.IndexByte(t, 'S')
			v = t[k+1:]
			if v == "" && i+1 < len(args) {
				v, _, _ = wordInfo(args[i+1])
				i++
			}
		default:
			continue
		}
		var parts []string
		words := envSplitWords(v)
		// env's own options in the string ('-i cmd', '-u NAME cmd') are not the command.
		for len(words) > 0 && strings.HasPrefix(words[0], "-") && !strings.HasPrefix(words[0], "-S") {
			o := words[0]
			words = words[1:]
			if o == "--" {
				break // the end of env's options: the program follows
			}
			if (o == "-u" || o == "--unset" || o == "-C" || o == "--chdir") && len(words) > 0 {
				words = words[1:]
			}
		}
		for _, w := range words {
			// NAME=value words before the program are env's own assignments (not the
			// program): they stay assignments, with the value quoted. The same word as
			// an argument is an ordinary word either way.
			if name, val, ok := strings.Cut(w, "="); ok && isName(name) {
				parts = append(parts, name+"="+shQuote(val))
				continue
			}
			parts = append(parts, shQuote(w))
		}
		for _, rest := range args[i+1:] {
			u, _, _ := wordInfo(rest)
			parts = append(parts, shQuote(u))
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

// envSplitWords splits the argument of env -S as env does: blanks separate words
// (and so do the escapes \_ \t \n \f \r \v, taken as separators here, the
// over-approximation), single and double quotes group, \c ends the string, # at the
// start of a word starts a comment, and \ quotes the next character. ${VAR} is
// replaced from the environment, so its text is only known at run time (Wild).
func envSplitWords(v string) []string {
	var words []string
	var cur strings.Builder
	in := false // a word is being built
	flush := func() {
		if in {
			words = append(words, cur.String())
		}
		cur.Reset()
		in = false
	}
	rs := []rune(v)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r':
			flush()
		case c == '#' && !in:
			i = len(rs)
		case c == '\\' && i+1 < len(rs):
			i++
			switch e := rs[i]; e {
			case '_', 't', 'n', 'v', 'f', 'r':
				flush()
			case 'c':
				i = len(rs)
			default:
				cur.WriteRune(e)
				in = true
			}
		case c == '\'':
			in = true
			for i++; i < len(rs) && rs[i] != '\''; i++ {
				if rs[i] == '\\' && i+1 < len(rs) && (rs[i+1] == '\'' || rs[i+1] == '\\') {
					i++
				}
				cur.WriteRune(rs[i])
			}
		case c == '"':
			in = true
			for i++; i < len(rs) && rs[i] != '"'; i++ {
				switch {
				case rs[i] == '\\' && i+1 < len(rs):
					i++
					switch rs[i] {
					case '_':
						cur.WriteRune(' ')
					case 't':
						cur.WriteRune('\t')
					case 'n':
						cur.WriteRune('\n')
					case 'c':
						i = len(rs)
					default:
						cur.WriteRune(rs[i])
					}
				case rs[i] == '$' && i+1 < len(rs) && rs[i+1] == '{':
					cur.WriteRune(Wild)
					for i < len(rs) && rs[i] != '}' {
						i++
					}
				default:
					cur.WriteRune(rs[i])
				}
			}
		case c == '$' && i+1 < len(rs) && rs[i+1] == '{':
			in = true
			cur.WriteRune(Wild)
			for i < len(rs) && rs[i] != '}' {
				i++
			}
		default:
			cur.WriteRune(c)
			in = true
		}
	}
	flush()
	return words
}

// watchCommand returns the command watch runs through sh -c: its operands joined.
func watchCommand(args []string) (string, bool) {
	valued := map[string]bool{"-n": true, "--interval": true, "-d": false, "-q": true, "--equexit": true, "--errexit": false}
	for i := 0; i < len(args); i++ {
		t, _, _ := wordInfo(args[i])
		if t == "--" {
			i++
		} else if strings.HasPrefix(t, "-") {
			if strings.Contains(t, "x") && !strings.HasPrefix(t, "--") || t == "--exec" {
				return "", false // runs the operands directly: rendered as a wrapper
			}
			if valued[t] {
				i++
			}
			continue
		}
		var parts []string
		for _, a := range args[i:] {
			u, _, _ := wordInfo(a)
			parts = append(parts, u)
		}
		return strings.Join(parts, " "), len(parts) > 0
	}
	return "", false
}

// sshLike are the remote-shell clients whose operands after the destination are
// the command the remote shell runs.
var sshLike = map[string]bool{"ssh": true, "rsh": true, "mosh": true, "slogin": true}

// sshRemote returns the command ssh runs on the remote host: the operands after the
// destination, joined with spaces and parsed there by the remote shell. ssh reads
// options again after the destination (ssh host -t cmd, ssh host -l root cmd), up
// to the first operand or "--".
func sshRemote(args []string) (string, bool) {
	const valued = "BbcDEeFIiJLlmOoPpQRSWw"
	// option reads the option at args[i]; next is the index after it (and its value).
	option := func(i int) (next int, isOpt bool) {
		t, _, _ := wordInfo(args[i])
		if len(t) < 2 || t[0] != '-' || t == "--" {
			return i, false
		}
		for c := 1; c < len(t); c++ {
			if strings.IndexByte(valued, t[c]) >= 0 {
				if c == len(t)-1 {
					return i + 2, true // the value is the next word
				}
				return i + 1, true // the value is attached
			}
		}
		return i + 1, true
	}
	i := 0
	for i < len(args) { // options before the destination
		if next, isOpt := option(i); isOpt {
			i = next
			continue
		}
		break
	}
	if i < len(args) {
		if t, _, _ := wordInfo(args[i]); t == "--" {
			i++
		}
	}
	if i >= len(args) {
		return "", false
	}
	i++                 // the destination
	for i < len(args) { // options after it
		if next, isOpt := option(i); isOpt {
			i = next
			continue
		}
		break
	}
	if i < len(args) {
		if t, _, _ := wordInfo(args[i]); t == "--" {
			i++
		}
	}
	if i >= len(args) {
		return "", false
	}
	var parts []string
	for _, a := range args[i:] {
		u, _, _ := wordInfo(a)
		parts = append(parts, u)
	}
	return strings.Join(parts, " "), true
}

// shQuote quotes s as one shell word.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// producerOutput derives what echo or printf writes, when every argument is known.
func producerOutput(prog string, args []string) (string, bool) {
	var texts []string
	for _, a := range args {
		t, _, dyn := wordInfo(a)
		if dyn && strings.ContainsRune(t, Wild) {
			return "", false
		}
		texts = append(texts, t)
	}
	if prog == "echo" {
		return echoOutput(texts), true
	}
	if len(texts) > 0 && texts[0] == "--" {
		texts = texts[1:] // printf -- FORMAT ...: the end of the options
	}
	if len(texts) == 0 || strings.HasPrefix(texts[0], "-") {
		return "", false // an option (-v NAME) or nothing: what it writes is not known
	}
	return printfOutput(texts[0], texts[1:])
}

// stdinScript recovers what the previous pipeline stage writes to a reader's stdin.
// echo, printf and cat/heredoc producers are decoded; anything else is unknown.
func stdinScript(prev []string, prevBodies []string) ([]string, error) {
	if len(prev) == 0 {
		return prevBodies, nil
	}
	prog, _, _ := wordInfo(prev[0])
	if i := strings.LastIndexByte(prog, '/'); i >= 0 {
		prog = prog[i+1:]
	}
	switch prog {
	case "echo", "printf":
		out, ok := producerOutput(prog, prev[1:])
		if !ok {
			return prevBodies, incomplete("the output of %s is only known at run time", prog)
		}
		return append(prevBodies, out), nil
	case "cat":
		if len(prevBodies) > 0 && len(prev) == 1 {
			return prevBodies, nil
		}
	}
	return prevBodies, incomplete("the input comes from the output of %q", trunc(prog))
}

// decodeEscapes applies $'...' escape decoding to s (echo -e / printf formats).
func decodeEscapes(s string) string {
	l := &lexer{src: []rune("$'" + strings.ReplaceAll(strings.ReplaceAll(s, `'`, `'`), "'", `'`) + "'")}
	w, err := l.ansiC()
	if err != nil {
		return s
	}
	var b strings.Builder
	for _, c := range w {
		b.WriteRune(c.r) // a NUL (\0) is text here, not the marker of an empty word
	}
	return b.String()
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
		for _, a := range c.alts {
			if anyQuoted(a) {
				return true
			}
		}
	}
	return false
}

func hasDyn(w word) bool {
	for _, c := range w {
		if c.dyn {
			return true
		}
		for _, a := range c.alts {
			if hasDyn(a) {
				return true
			}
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
			if i == 0 || anyQuoted(w[:i]) || !isName(strings.TrimSuffix(name, "+")) {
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

// ---------------------------------------------------------------------------
// Arithmetic evaluation of data

// Bash evaluates arithmetic text by expanding it: an array subscript a[$(cmd)]
// runs cmd, wherever the text came from. So a value that holds $( or a backtick is
// code as soon as it is used in an arithmetic context ($((x)), ((x)), let, [[ -eq ]],
// declare -i, an index), even when it was quoted where it was assigned.

// identifiers returns the names that appear in s.
func identifiers(s string) []string {
	var out []string
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if isNameRune(rs[i], false) {
			j := i
			for j < len(rs) && isNameRune(rs[j], true) {
				j++
			}
			out = append(out, string(rs[i:j]))
			i = j
			continue
		}
		if unicode.IsDigit(rs[i]) {
			for i < len(rs) && isNameRune(rs[i], true) {
				i++
			}
			continue
		}
		i++
	}
	return out
}

// arithVar reports whether evaluating the variable name as arithmetic may run a
// command. The answer is memoized until a variable changes, and a variable that is
// reached again while it is being evaluated (a=b, b=a) is refused, so the work is
// linear in the size of the values, which are charged.
func (l *lexer) arithVar(name string) bool {
	switch l.amemo[name] {
	case 1, 3:
		return true // being evaluated (a cycle), or tainted
	case 2:
		return false
	}
	if l.amemo == nil {
		l.amemo = map[string]int8{}
	}
	v := l.vars[name]
	if v == nil {
		// From the environment, outside the policy's reach; unless a command that
		// sets variables in a way that is not followed may have defined it.
		res := l.allUnknown
		l.amemo[name] = map[bool]int8{false: 2, true: 3}[res]
		return res
	}
	l.amemo[name] = 1
	res := v.wild
	for _, val := range v.vals {
		if res {
			break
		}
		res = l.arithText(val)
	}
	l.amemo[name] = map[bool]int8{false: 2, true: 3}[res]
	return res
}

// arithText reports whether evaluating the (already expanded) text s as arithmetic
// may run a command.
func (l *lexer) arithText(s string) bool {
	if l.b.spend(len(s)*chSize) != nil {
		return true
	}
	if strings.ContainsRune(s, Wild) || strings.Contains(s, "$(") || strings.Contains(s, "`") {
		return true
	}
	for _, id := range identifiers(s) {
		if l.arithVar(id) {
			return true
		}
	}
	return false
}

// arith records the substitutions of an arithmetic expression, and refuses it when a
// variable it evaluates may hold code.
func (l *lexer) arith(src []rune) error {
	mark := l.mark
	defer func() { l.mark = mark }()
	if err := l.scanSubstitutions(src); err != nil {
		return err
	}
	l.loopInit(string(src))
	l.taintArith(string(src))
	if lhsSubscript(string(src)) {
		return incomplete("an arithmetic expression assigns to a subscripted name whose subscript is not an integer literal")
	}
	if err := l.b.spend(len(src) * chSize); err != nil {
		return err
	}
	for _, id := range identifiers(string(src)) {
		if l.arithVar(id) {
			return incomplete("an arithmetic expression evaluates %q, whose value is only known at run time or holds a command substitution", trunc(id))
		}
	}
	return nil
}

// evalBuiltins evaluate subscripts of their arguments: a name like a[$(cmd)] runs cmd.
var evalBuiltins = map[string]bool{
	"let": true, "declare": true, "typeset": true, "local": true, "readonly": true, "export": true,
	"unset": true, "read": true, "printf": true, "test": true, "[": true, "[[": true,
	"mapfile": true, "readarray": true, "getopts": true, "wait": true,
}

// checkEval refuses a command that evaluates data as arithmetic when that data may
// hold a command substitution: let, declare -i, [[ -eq ]], a subscripted name given to
// a builtin, or an assignment to an integer variable.
func (l *lexer) checkEval(c simpleCmd) {
	if l.docErr != nil || l.dead() != nil {
		return
	}
	refuse := func(why string) {
		if l.docErr == nil {
			l.docErr = incomplete("%s", why)
		}
	}
	p := 0
	var prefix []string // values assigned for this command only: x=... let x
	for p < len(c.words) {
		// name[subscript]=value: the subscript is evaluated as arithmetic.
		if sub, ok := l.subscriptAssign(c.words[p]); ok {
			if !literalSubscript(sub) || l.arithText(sub) {
				refuse("an assignment to a subscripted name whose subscript is not an integer literal evaluates the subscript as arithmetic")
				return
			}
			for _, t := range l.wordTexts(c.words[p]) {
				name, val, _ := strings.Cut(t, "=")
				if base, _, _ := strings.Cut(name, "["); l.isInteger(base) && l.arithText(val) {
					refuse("an assignment to an element of an integer array evaluates a value that may hold a command substitution")
					return
				}
			}
			p++
			continue
		}
		if name, val, ok := assignment(c.words[p]); ok {
			if v := l.vars[strings.TrimSuffix(name, "+")]; v != nil && v.nameref {
				for _, t := range l.wordTexts(val) {
					if t != "" && (!isName(t) || (l.vars[t] != nil && l.arithText(t))) {
						refuse("an assignment to a nameref names a target that is not a plain identifier")
						return
					}
				}
			}
			if v := l.vars[strings.TrimSuffix(name, "+")]; v != nil && v.integer {
				for _, t := range l.wordTexts(val) {
					if l.arithText(t) {
						refuse("an assignment to an integer variable evaluates a value that may hold a command substitution")
						return
					}
				}
			}
			prefix = append(prefix, l.wordTexts(val)...)
			p++
			continue
		}
		if next, ok, _ := skipKeyword(c.words, p); ok {
			p = next // if, while, then, do, !, {, time -p ...: the command follows
			continue
		}
		break
	}
	p = min(p, len(c.words))
	// command and builtin run the builtin that follows them; a program runs its own.
	if cw := commandWord(c.words, p); !cw.external {
		p = cw.i
	}
	prog0 := ""
	if p < len(c.words) && !hasAlts(c.words[p]) && !hasDyn(c.words[p]) {
		prog0 = plain(c.words[p])
	}
	if why := l.specialArith(c.words, p, prog0); why != "" {
		refuse(why)
		return
	}
	if p >= len(c.words) || hasAlts(c.words[p]) || hasDyn(c.words[p]) {
		return
	}
	prog := plain(c.words[p])
	if l.runsChildShell(c.words[p:]) {
		for _, w := range c.words[p+1:] { // env NAME=value sh -c ...
			if len(w) <= MaxVarLen {
				for _, t := range l.wordTexts(w) {
					if n, _, ok := strings.Cut(t, "="); ok && isName(n) {
						prefix = append(prefix, t)
					}
				}
			}
		}
	}
	if l.runsChildShell(c.words[p:]) && l.holdsCode(prefix) {
		// The child shell inherits the values set for it (a prefix assignment, an
		// exported variable) and may evaluate them as arithmetic; its script is decoded
		// without them.
		refuse("a shell is started while a value that holds a command substitution is in the environment")
		return
	}
	if why := l.intDestination(prog, c, p); why != "" {
		refuse(why)
		return
	}
	if !evalBuiltins[prog] {
		return
	}
	for _, t := range prefix {
		if strings.Contains(t, "$(") || strings.Contains(t, "`") || strings.ContainsRune(t, Wild) {
			refuse("a value assigned for " + prog + " alone is evaluated by it, and may hold a command substitution")
			return
		}
	}
	integer := prog == "let"
	numeric := false // [[ a -eq b ]]
	var texts []string
	for _, a := range c.words[p+1:] {
		for _, t := range l.wordTexts(a) {
			texts = append(texts, t)
			switch t {
			case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
				numeric = true
			}
			if (prog == "declare" || prog == "typeset" || prog == "local") && strings.HasPrefix(t, "-") && strings.Contains(t, "i") {
				integer = true
			}
		}
	}
	if why := l.nameOperands(prog, texts); why != "" {
		refuse(why)
		return
	}
	for _, t := range texts {
		if i := strings.IndexByte(t, '['); i >= 0 && (strings.Contains(t[i:], "$(") || strings.Contains(t[i:], "`")) {
			refuse("a subscripted name given to " + prog + " is evaluated, and its command substitution runs")
			return
		}
		name, val, ok := strings.Cut(t, "=")
		// export, readonly and local keep the integer attribute of the name.
		if ok && prog != "let" && l.isInteger(strings.TrimSuffix(name, "+")) && l.arithText(val) {
			refuse(prog + " assigns to an integer variable a value that may hold a command substitution")
			return
		}
		switch {
		case integer && !strings.HasPrefix(t, "-") && prog != "let":
			if ok && l.arithText(val) {
				refuse("declare -i evaluates a value that may hold a command substitution")
				return
			}
		case prog == "let" || (numeric && prog == "[[" && !strings.HasPrefix(t, "-") && t != "[[" && t != "]]"):
			for _, id := range identifiers(t) {
				if l.memoTaint(id, true) {
					l.refuse(prog + " evaluates " + trunc(id) + ", whose value is not known at decode time")
				}
			}
			if l.arithText(t) {
				refuse(prog + " evaluates a value that is only known at run time or holds a command substitution")
				return
			}
		}
	}
	if integer && prog != "let" {
		for _, t := range texts {
			if strings.HasPrefix(t, "-") {
				continue
			}
			name, _, _ := strings.Cut(t, "=")
			if isName(name) {
				if v := l.vars[name]; v != nil {
					v.integer = true
				} else if len(l.vars) < MaxVars {
					l.vars[name] = &varVal{unknown: true, integer: true}
				}
			}
		}
	}
}

// noteReadline records a command that changes how an interactive shell reads input.
func (r *renderer) noteReadline(words []string) {
	prog := ""
	var args []string
	for i, w := range words {
		t, _, _ := wordInfo(w)
		if strings.Contains(t, "histchars") {
			r.readline = true
		}
		// time -p set -H, command bind ...
		prefix := t == "-p" || t == "--" || t == "-pv" || t == "command" || t == "builtin"
		if prog == "" && !isAssignWord(w) && !prefix && !(keywords[t] && !quotedWord(w)) {
			prog = t
			args = words[i+1:]
		}
	}
	if k := strings.LastIndexByte(prog, '/'); k >= 0 {
		prog = prog[k+1:]
	}
	var texts []string
	for _, a := range args {
		t, _, _ := wordInfo(a)
		texts = append(texts, t)
	}
	switch prog {
	case "set":
		for i, t := range texts {
			if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t, "H") {
				r.readline = true
			}
			if t == "-o" && i+1 < len(texts) && (texts[i+1] == "history" || texts[i+1] == "histexpand") {
				r.readline = true
			}
		}
	case "bind":
		for _, t := range texts {
			switch t {
			case "-l", "-p", "-P", "-s", "-S", "-v", "-V":
			default:
				r.readline = true
			}
		}
	case "history":
		for _, t := range texts {
			if strings.HasPrefix(t, "-") && strings.ContainsAny(t, "rn") {
				r.readline = true
			}
		}
	}
}

// onlyKeywords is true when the command being read so far is empty or only reserved
// words (if, while, then, do, !, {, time) and assignments, or for: what follows is a command.
func (l *lexer) onlyKeywords() bool {
	words := l.cur.words
	for p := 0; p < len(words); {
		if _, _, ok := assignment(words[p]); ok {
			p++
			continue
		}
		if t, lit := literalWord(words[p]); lit && t == "for" {
			p++
			continue
		}
		next, ok, _ := skipKeyword(words, p)
		if !ok {
			return false
		}
		p = next
	}
	return true
}

// loopHeader reports whether the command so far is the header of a for or select
// loop without a word list, and next starts its body.
func (l *lexer) loopHeader(next word) bool {
	words := l.cur.words
	if t, lit := literalWord(next); !lit || (t != "do" && t != "{") || len(words) < 2 {
		return false
	}
	p := 0
	for p < len(words)-2 {
		n, ok, _ := skipKeyword(words, p)
		if !ok {
			return false
		}
		p = n
	}
	t, lit := literalWord(words[p])
	return p == len(words)-2 && lit && (t == "for" || t == "select")
}

func quotedText(s string) word {
	w := make(word, 0, len(s))
	for _, r := range s {
		w = append(w, ch{r: r, q: true})
	}
	return w
}

func quotedWord(w string) bool {
	_, q, _ := wordInfo(w)
	return q
}

// arrayAssign notes name=( ... ): the elements are data that arithmetic may later
// evaluate as a[$(cmd)], so the variable counts as holding run-time text.
func (l *lexer) arrayAssign() {
	j := l.i - 1
	if j < 0 || l.src[j] != '=' {
		return
	}
	j--
	if j >= 0 && l.src[j] == '+' {
		j--
	}
	e := j + 1
	for j >= 0 && isNameRune(l.src[j], true) {
		j--
	}
	if name := string(l.src[j+1 : e]); isName(name) {
		l.assign(name, []string{string(Wild)}, false)
		l.arrays = append(l.arrays, l.parens) // the words up to ) may be [key]=value
		l.arrayNames = append(l.arrayNames, name)
		l.arrayDirty = append(l.arrayDirty, false)
		if v := l.vars[name]; v != nil {
			v.lit = true // until a word of it is not clean
		}
	}
}

// subscriptAssign reports the subscript of name[subscript]=value (as expanded text).
func (l *lexer) subscriptAssign(w word) (string, bool) {
	// Only a word that starts with a name and a [ can be one (and a long value is not).
	i := 0
	for i < len(w) && w[i].alts == nil && !w[i].q && isNameRune(w[i].r, i > 0) {
		i++
	}
	if i == 0 || i >= len(w) || w[i].r != '[' || w[i].q || len(w) > MaxVarLen {
		return "", false
	}
	for _, t := range l.wordTexts(w) {
		i := strings.IndexByte(t, '[')
		if i <= 0 || !isName(t[:i]) {
			continue
		}
		j := strings.LastIndex(t, "]=")
		if k := strings.LastIndex(t, "]+="); k > j {
			j = k
		}
		if j > i {
			return t[i+1 : j], true
		}
	}
	return "", false
}

// runsChildShell reports whether the command (its words from the program on) starts
// a shell that reads a script of its own, directly or behind a wrapper such as env
// or sudo, or evaluates text (eval).
func (l *lexer) runsChildShell(words []word) bool {
	for _, w := range words {
		if hasAlts(w) || hasDyn(w) || anyQuoted(w) {
			continue
		}
		t := plain(w)
		if i := strings.LastIndexByte(t, '/'); i >= 0 {
			t = t[i+1:]
		}
		if shells[t] || t == "eval" || t == "trap" {
			return true
		}
	}
	return false
}

// holdsCode reports whether a value set for a command alone (prefix), or any variable,
// holds text that arithmetic would run as a command substitution.
func (l *lexer) holdsCode(prefix []string) bool {
	has := func(s string) bool { return strings.Contains(s, "$(") || strings.Contains(s, "`") }
	for _, t := range prefix {
		if has(t) {
			return true
		}
	}
	for _, v := range l.vars {
		for _, val := range v.vals {
			if has(val) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Names with subscripts

// A word in the position of a variable NAME (an operand of read, printf -v, declare,
// a nameref target, ...) is evaluated by bash as name[subscript], and the subscript
// is arithmetic: a[$(cmd)] and a[x] (x holding a[$(cmd)]) run cmd. One rule for the
// class: a name with [ is refused unless its subscript is a decimal integer, @ or *.
var nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[([0-9]+|@|\*)\])?$`)

// lhsRe finds an assignment to a subscripted name inside an arithmetic expression.
var lhsRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*\[([^\]]*)\]\s*(?:\*\*|<<|>>|[-+*/%&|^])?=(?:[^=]|$)`)

// literalSubscript reports whether sub is a decimal integer, @ or *.
func literalSubscript(sub string) bool {
	return nameRe.MatchString("a[" + sub + "]")
}

// lhsSubscript reports whether the arithmetic expression assigns to name[sub] with a
// sub that is not a literal.
func lhsSubscript(expr string) bool {
	if !strings.Contains(expr, "[") {
		return false
	}
	for _, m := range lhsRe.FindAllStringSubmatch(expr, -1) {
		if !literalSubscript(m[1]) {
			return true
		}
	}
	return false
}

func badName(t string) bool { return strings.Contains(t, "[") && !nameRe.MatchString(t) }

// optionValues lists the options of builtins that take a value (as the next word when
// they end a cluster, attached otherwise).
var optionValues = map[string]string{
	"read": "dnNptui", "mapfile": "dnOsuCc", "readarray": "dnOsuCc",
}

// nameOperands returns why a builtin's operands name a subscripted variable that
// cannot be accepted, or "".
func (l *lexer) nameOperands(prog string, texts []string) string {
	const why = " names a variable with a subscript that is not an integer literal, and bash evaluates it as arithmetic"
	// operands: the words that are not options (and not the values of options).
	var operands []string
	withVal := optionValues[prog]
	for i := 0; i < len(texts); i++ {
		t := texts[i]
		if t == "--" {
			operands = append(operands, texts[i+1:]...)
			break
		}
		if len(t) > 1 && t[0] == '-' {
			if k := strings.IndexAny(t[1:], withVal); withVal != "" && k >= 0 && k == len(t)-2 {
				i++ // the value is the next word
			}
			continue
		}
		operands = append(operands, t)
	}
	switch prog {
	case "read", "mapfile", "readarray":
		for _, o := range operands {
			if badName(o) {
				return prog + why
			}
		}
	case "printf":
		for i, t := range texts {
			n := ""
			if t == "-v" && i+1 < len(texts) {
				n = texts[i+1]
			} else if strings.HasPrefix(t, "-v") && len(t) > 2 {
				n = t[2:]
			}
			if badName(n) {
				return "printf -v" + why
			}
		}
	case "declare", "typeset", "local", "export", "readonly", "unset":
		nameref := false
		if prog == "declare" || prog == "typeset" || prog == "local" {
			for _, t := range texts {
				if len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.Contains(t, "n") {
					nameref = true
					l.namerefs, l.tmemo, l.amemo = true, nil, nil
				}
			}
		}
		for _, o := range operands {
			name, val, has := strings.Cut(o, "=")
			if badName(name) {
				return prog + why
			}
			if nameref {
				if has && val != "" && !isName(val) {
					return prog + " -n names a target that is not a plain identifier"
				}
				if isName(name) && len(l.vars) < MaxVars {
					if v := l.vars[name]; v != nil {
						v.nameref = true
					} else {
						l.vars[name] = &varVal{unknown: true, nameref: true}
					}
				}
			}
		}
	case "getopts":
		if len(operands) > 1 && badName(operands[1]) {
			return "getopts" + why
		}
	case "wait":
		for i, t := range texts {
			if t == "-p" && i+1 < len(texts) && badName(texts[i+1]) {
				return "wait -p" + why
			}
		}
	case "test", "[", "[[":
		for i, t := range texts {
			if (t == "-v" || t == "-R") && i+1 < len(texts) && badName(texts[i+1]) {
				return prog + " " + t + why
			}
		}
	case "let":
		for _, t := range texts {
			if lhsSubscript(t) {
				return "let assigns to a subscripted name whose subscript is not an integer literal"
			}
		}
	}
	return ""
}

// subscriptRefs refuses a parameter expansion that holds name[sub] with a sub that is
// not an integer literal, @ or * (a literal command substitution is decoded as a
// command instead). It looks at the text of the whole expansion, so it holds for
// every operator and for nested expansions.
func (l *lexer) subscriptRefs(inner string) error {
	rs := []rune(inner)
	for i := 1; i < len(rs); i++ {
		if rs[i] != '[' || !isNameRune(rs[i-1], true) {
			continue
		}
		j := i - 1
		for j > 0 && isNameRune(rs[j-1], true) {
			j--
		}
		if !isNameRune(rs[j], false) {
			continue // digits first: not a name (${10[x]} is no reference)
		}
		depth, end := 0, -1
		for k := i; k < len(rs); k++ {
			if rs[k] == '[' {
				depth++
			} else if rs[k] == ']' {
				if depth--; depth == 0 {
					end = k
					break
				}
			}
		}
		if end < 0 {
			return incomplete("an unterminated subscript in a parameter expansion")
		}
		sub := string(rs[i+1 : end])
		if l.taintedOperand(sub) {
			l.refuse("a subscript expands a value that is not known at decode time")
		}
		if strings.Contains(sub, "$(") || strings.Contains(sub, "`") {
			// A command substitution written in the subscript is decoded and matched as a
			// command (scanSubstitutions); what else it names must not hold code.
			for _, id := range identifiers(sub) {
				if l.arithVar(id) {
					return incomplete("a subscript evaluates %q, whose value holds a command substitution or is only known at run time", trunc(id))
				}
			}
		} else if !literalSubscript(sub) {
			return incomplete("a parameter expansion evaluates a subscript that is not an integer literal, @ or *")
		}
		i = end
	}
	return nil
}

// ---------------------------------------------------------------------------
// Array literals and variables whose assignment evaluates arithmetic

// checkArrayKeys applies the subscript rule to the key of every [key]=value word of
// an array literal name=( ... ): bash evaluates the key as arithmetic.
func (l *lexer) checkArrayKeys(c simpleCmd) {
	for _, w := range c.words {
		if len(w) > MaxVarLen {
			continue
		}
		for _, t := range l.wordTexts(w) {
			if !strings.HasPrefix(t, "[") {
				continue
			}
			depth, k := 0, -1
			for i, r := range t {
				if r == '[' {
					depth++
				} else if r == ']' {
					if depth--; depth == 0 {
						k = i
						break
					}
				}
			}
			if k < 0 || !(strings.HasPrefix(t[k+1:], "=") || strings.HasPrefix(t[k+1:], "+=")) {
				continue
			}
			if !literalSubscript(t[1:k]) && l.docErr == nil {
				l.docErr = incomplete("a key of an array literal is evaluated as arithmetic and is not an integer literal")
				return
			}
		}
	}
}

// specialArith are variables whose assignment bash evaluates as arithmetic (run in
// bash 5.2: OPTIND=$x, RANDOM=$x, SRANDOM=$x, declare SECONDS=$x, HISTCMD=$x, and through read,
// printf -v, mapfile and for).
var specialArith = map[string]bool{"OPTIND": true, "RANDOM": true, "SECONDS": true, "HISTCMD": true, "SRANDOM": true}

var decimalRe = regexp.MustCompile(`^[0-9]+$`)

// specialArith refuses an assignment of a value that is not an integer literal (or an
// integer-valued expansion) to one of those variables, and their use as a name
// operand (read RANDOM, printf -v OPTIND, for RANDOM in ...), other than declaring
// them (local OPTIND).
func (l *lexer) specialArith(words []word, p int, prog string) string {
	const why = " assigns to a variable whose assignment bash evaluates as arithmetic"
	for i, w := range words {
		if len(w) > MaxVarLen {
			continue
		}
		if name, val, ok := assignment(w); ok && specialArith[strings.TrimSuffix(name, "+")] {
			if strings.HasSuffix(name, "+") || !(allNumeric(val) || (!hasDyn(val) && !hasAlts(val) && decimalRe.MatchString(plain(val)))) {
				return name + why + " (a value that is not an integer literal)"
			}
			continue
		}
		for _, t := range l.wordTexts(w) {
			name, val, has := strings.Cut(t, "=")
			name = strings.TrimSuffix(name, "+")
			if !specialArith[name] {
				continue
			}
			switch {
			case has && decimalRe.MatchString(val) && !strings.HasSuffix(strings.SplitN(t, "=", 2)[0], "+"):
			case !has && i > p && (prog == "declare" || prog == "typeset" || prog == "local" || prog == "export" || prog == "readonly" || prog == "unset"):
			case i < p:
			default:
				return name + why
			}
		}
	}
	return ""
}

// isInteger reports whether name was given the integer attribute (declare -i).
func (l *lexer) isInteger(name string) bool {
	v := l.vars[name]
	return v != nil && v.integer
}

// intDestination returns why a builtin that writes a variable from its input (read,
// mapfile, for, select, getopts) writes to an integer one, or "". Bash evaluates
// what an integer variable receives as arithmetic, whoever assigns it.
func (l *lexer) intDestination(prog string, c simpleCmd, p int) string {
	const why = " assigns to an integer variable a value that may be evaluated as arithmetic and hold a command substitution"
	switch prog {
	case "read", "mapfile", "readarray", "for", "select", "getopts":
	default:
		return ""
	}
	var texts []string
	for _, a := range c.words[p+1:] {
		texts = append(texts, l.wordTexts(a)...)
	}
	isInt := func(t string) bool {
		base, _, _ := strings.Cut(t, "[")
		return l.isInteger(base)
	}
	switch prog {
	case "read", "mapfile", "readarray":
		def := "REPLY"
		if prog != "read" {
			def = "MAPFILE"
		}
		// The input is not known here unless it is a here-string that holds no code.
		safe := len(c.bodies) > 0
		for _, b := range c.bodies {
			safe = safe && !l.arithText(b)
		}
		if safe {
			return ""
		}
		for _, t := range append(texts, def) {
			if isInt(t) {
				return prog + why
			}
		}
	case "for", "select":
		if len(texts) == 0 || !(isInt(texts[0]) || (prog == "select" && isInt("REPLY"))) {
			return ""
		}
		if len(texts) < 2 || texts[1] != "in" || (prog == "select" && isInt("REPLY")) {
			return prog + why // the values are the positional parameters, or the input
		}
		for _, t := range texts[2:] {
			if l.arithText(t) {
				return prog + why
			}
		}
	case "getopts":
		for _, t := range append(texts, "OPTARG") {
			if isInt(t) {
				return prog + why
			}
		}
	}
	return ""
}

// checkIntArray applies the integer rule to the words of an array literal.
func (l *lexer) checkIntArray(c simpleCmd) {
	if !l.isInteger(l.arrayNames[len(l.arrayNames)-1]) {
		return
	}
	for _, w := range c.words {
		for _, t := range l.wordTexts(w) {
			if strings.HasPrefix(t, "[") {
				if _, val, ok := strings.Cut(t, "="); ok {
					t = val
				}
			}
			if l.arithText(t) && l.docErr == nil {
				l.docErr = incomplete("an element of an integer array is evaluated as arithmetic and may hold a command substitution")
				return
			}
		}
	}
}

// indirect applies the rule of ${!x} to every form of it: ${!x}, ${!x:-d}, ${!x#p},
// ${!x@Q}, and ${!1}, ${!@}, whose names come from the positional parameters.
// ${!prefix*}, ${!prefix@} and ${!a[@]} list names and keys.
func (l *lexer) indirect(inner string) error {
	if len(inner) < 2 || inner[0] != '!' {
		return nil
	}
	if c := inner[1]; c == '@' || c == '*' || (c >= '0' && c <= '9') {
		return incomplete("${!%s} takes a positional parameter as a variable name, and a subscript in it is evaluated as arithmetic", trunc(inner[1:]))
	}
	n := 1
	for n < len(inner) && isNameRune(rune(inner[n]), n > 1) {
		n++
	}
	name, rest := inner[1:n], inner[n:]
	if name == "" || rest == "*" || rest == "@" || strings.HasPrefix(rest, "[") {
		return nil
	}
	if v := l.vars[name]; v != nil {
		bad := v.wild
		for _, val := range v.vals {
			bad = bad || !nameRe.MatchString(val)
		}
		if bad {
			return incomplete("${!%s} takes the value of %s as a variable name, and a subscript in it is evaluated as arithmetic", trunc(name), trunc(name))
		}
	}
	return nil
}

// checkArrayClean notes whether the words of an array literal are all clean.
func (l *lexer) checkArrayClean(c simpleCmd) {
	n := len(l.arrays) - 1
	bad := len(c.marks) > 0
	for _, w := range c.words {
		if hasDyn(w) || hasAlts(w) || fileText(w) {
			bad = true
			continue
		}
		t := plain(w)
		bad = bad || strings.Contains(t, "$(") || strings.ContainsRune(t, '`') || l.findTaint(identifiers(t), true, false)
	}
	if bad {
		l.arrayDirty[n] = true
	}
	if v := l.vars[l.arrayNames[n]]; v != nil {
		v.lit = !l.arrayDirty[n]
		l.tmemo = nil
	}
}

var loopInitRe = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([0-9]+)\s*(;|,|$)`)

// loopInit records the integer assignments an arithmetic expression starts with
// (for ((i=0; ...))): the name holds an integer whatever the environment had.
func (l *lexer) loopInit(expr string) {
	for {
		m := loopInitRe.FindStringSubmatch(expr)
		if m == nil || shellVariables[m[1]] {
			return
		}
		if l.vars[m[1]] == nil { // an earlier value stays: this may not run
			l.assign(m[1], []string{m[2]}, true)
		}
		if m[3] != "," {
			return
		}
		expr = expr[len(m[0]):]
	}
}
