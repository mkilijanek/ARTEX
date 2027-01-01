package cmdpolicy

import (
	"errors"
	"slices"
	"strings"
)

// The taint rule. Bash evaluates data as code in more places than can be listed
// (arithmetic, subscripts, names, indirection, prompts), so the decoder does not
// list them: it lists the few places where a value it does not know may go, and
// refuses every other use.
//
// A value is tainted when it is not fully known at decode time (input of read and
// mapfile, the output of a command substitution, the environment, positional
// parameters, a bash shell variable), when it holds $(, a backtick or [, or when it
// names a tainted variable. A tainted value may only be
//
//   - a double-quoted bare expansion ("$x", "${x}", "$1", "$(cmd)") in an argument
//     of an external command, of echo, of the data of printf, of export NAME=, of
//     the list of for/select, or in a here-string of read;
//   - a bare expansion in the value of a scalar assignment to a name that is not a
//     bash shell variable.

// Taint marks of one word.
const (
	markQuoted uint8 = 1 << iota // a tainted bare expansion inside double quotes
	markBare                     // a tainted bare expansion outside quotes
)

type wordMark struct {
	i    int // index of the word in the command
	mark uint8
}

// shellVariables are the variables of the Bash Reference Manual ("Bourne Shell
// Variables" and "Bash Variables", 5.2 and 5.3), which bash reads, sets or
// interprets itself.
var shellVariables = wordSet(`CDPATH HOME IFS MAIL MAILPATH OPTARG OPTIND PATH PS1 PS2
	_ BASH BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND
	BASH_COMPAT BASH_ENV BASH_EXECUTION_STRING BASH_LINENO BASH_LOADABLES_PATH BASH_MONOSECONDS
	BASH_REMATCH BASH_SOURCE BASH_SUBSHELL BASH_TRAPSIG BASH_VERSINFO BASH_VERSION BASH_XTRACEFD
	CHILD_MAX COLUMNS COMP_CWORD COMP_KEY COMP_LINE COMP_POINT COMP_TYPE COMP_WORDBREAKS
	COMP_WORDS COMPREPLY COPROC DIRSTACK EMACS ENV EPOCHREALTIME EPOCHSECONDS EUID EXECIGNORE
	FCEDIT FIGNORE FUNCNAME FUNCNEST GLOBIGNORE GLOBSORT GROUPS histchars HISTCMD HISTCONTROL
	HISTFILE HISTFILESIZE HISTIGNORE HISTSIZE HISTTIMEFORMAT HOSTFILE HOSTNAME HOSTTYPE
	IGNOREEOF INPUTRC INSIDE_EMACS LANG LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES LC_NUMERIC
	LC_TIME LINENO LINES MACHTYPE MAILCHECK MAPFILE OLDPWD OPTERR OSTYPE PIPESTATUS
	POSIXLY_CORRECT PPID PROMPT_COMMAND PROMPT_DIRTRIM PS0 PS3 PS4 PWD RANDOM READLINE_ARGUMENT
	READLINE_LINE READLINE_MARK READLINE_POINT REPLY SECONDS SHELL SHELLOPTS SHLVL SRANDOM
	TIMEFORMAT TMOUT TMPDIR UID auto_resume`)

// integerShellVariables always hold an integer: bash evaluates what is assigned to
// them (which the rules above refuse) or does not let it be assigned.
var integerShellVariables = wordSet("RANDOM SECONDS SRANDOM OPTIND HISTCMD EUID UID PPID BASHPID")

// shellBuiltins are the builtins and compound-command words of bash: a tainted
// value given to one of them is refused unless a rule above allows it.
var shellBuiltins = wordSet(`. : [ [[ alias bg bind break builtin caller case cd command compgen
	complete compopt continue coproc declare dirs disown echo enable eval exec exit export
	false fc fg for function getopts hash help history jobs kill let local logout mapfile popd
	printf pushd pwd read readarray readonly return select set shift shopt source suspend test
	times trap true type typeset ulimit umask unalias unset wait`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// ErrTainted matches (errors.Is) the refusals of this rule: the command was
// decoded, but it uses a value that is not known where bash might evaluate it.
// Every such error is also an ErrIncomplete.
var ErrTainted = errors.New("a value that is not known at decode time is used")

type taintError string

func (e taintError) Error() string { return ErrIncomplete.Error() + ": " + string(e) }

func (e taintError) Is(target error) bool { return target == ErrTainted || target == ErrIncomplete }

// refuse records a refusal of the rule; lexing goes on, so the forms stay complete.
func (l *lexer) refuse(why string) {
	if l.docErr == nil {
		l.docErr = taintError(why)
	}
}

// taintArith refuses an arithmetic text that expands a value which is not known, or
// evaluates a name whose value is not: arithmetic evaluates what a variable holds,
// recursively, and an unassigned one holds what the environment says.
func (l *lexer) taintArith(expr string) {
	if l.taintedOperand(expr) {
		l.refuse("an arithmetic expression, offset or index expands a value that is not known at decode time")
		return
	}
	if l.b.spend(len(expr)*4) != nil {
		return
	}
	for _, id := range identifiers(expr) {
		if l.memoTaint(id, true) {
			l.refuse("an arithmetic expression, offset or index evaluates a name whose value is not known at decode time")
			return
		}
	}
}

// dirty reports whether the text itself makes a value tainted.
func dirty(s string) bool {
	return strings.Contains(s, "$(") || strings.ContainsAny(s, "`[") || strings.ContainsRune(s, Wild)
}

// isTainted reports whether the value of the variable name is tainted.
func (l *lexer) isTainted(name string) bool { return l.memoTaint(name, false) }

// memoTaint is findTaint for one name, kept until a variable changes. With arith,
// the name is evaluated as arithmetic (see findTaint).
func (l *lexer) memoTaint(name string, arith bool) bool {
	key := name
	if arith {
		key = "(" + name
	}
	if t, ok := l.tmemo[key]; ok {
		return t
	}
	if l.used == nil {
		l.used = map[string]uint8{}
	}
	t := l.findTaint([]string{name}, arith, arith)
	if !t {
		l.markUsed(name, arith)
	}
	if l.tmemo == nil {
		l.tmemo = map[string]bool{}
	}
	l.tmemo[key] = t
	return t
}

// findTaint walks the variables reachable from names through the identifiers of
// their values. A name that was never assigned comes from the environment: it
// taints when it is asked for itself, not when a value merely mentions it (bash
// evaluates such a mention only in arithmetic, which arithVar covers). mention says
// that names are mentions; strict (arithmetic) that an unassigned mention taints.
func (l *lexer) findTaint(names []string, mention, strict bool) bool {
	seen := map[string]bool{}
	first := !mention
	for len(names) > 0 {
		name := names[len(names)-1]
		names = names[:len(names)-1]
		if seen[name] {
			continue
		}
		seen[name] = true
		if strict && l.used != nil {
			l.markUsed(name, true) // read through another value
		}
		asked := first
		first = false
		v := l.vars[name]
		if v != nil && name == "IFS" && !asked {
			continue // the default the decoder starts with
		}
		switch {
		case integerShellVariables[name]:
			continue
		case shellVariables[name]:
			if asked {
				return true
			}
			if strict {
				return true
			}
			if v == nil {
				continue
			}
		case v == nil:
			if asked || strict || l.allUnknown {
				return true
			}
			continue
		}
		if l.namerefs || l.allUnknown {
			return true
		}
		if v.lit {
			continue
		}
		if v.bad || v.wild || v.env || v.nameref {
			return true
		}
		if l.b.spend(len(v.refs)*32) != nil {
			return true
		}
		names = append(names, v.refs...)
	}
	return false
}

// How a name was read while its value was known.
const (
	usedPlain uint8 = 1 + iota
	usedArith
)

func (l *lexer) markUsed(name string, arith bool) {
	use := usedPlain
	if arith {
		use = usedArith
	}
	l.used[name] = max(l.used[name], use)
}

// noteValues records what v was ever given.
func (l *lexer) noteValues(v *varVal, vals []string) {
	for _, val := range vals {
		if l.b.spend(len(val)*4) != nil {
			v.bad = true
			return
		}
		if l.numeric && strings.ContainsRune(val, Wild) {
			continue
		}
		if dirty(val) {
			v.bad = true
			continue
		}
		for _, id := range identifiers(val) {
			if !slices.Contains(v.refs, id) {
				if len(v.refs) >= maxRefs {
					v.bad = true
					return
				}
				v.refs = append(slices.Clip(v.refs), id)
			}
		}
	}
}

const maxRefs = 64

// taintedValue reports whether a value about to be assigned is tainted.
func (l *lexer) taintedValue(val string) bool {
	return dirty(val) || l.findTaint(identifiers(val), true, false)
}

// isParam reports whether the parameter p ($p) is tainted.
func (l *lexer) isParam(p string) bool {
	switch {
	case p == "#" || p == "?" || p == "$" || p == "!":
		return false // always an integer
	case isName(p):
		return l.isTainted(p)
	}
	return true // positional parameters, $@, $*, $-
}

// markParam marks the current word for a bare expansion of a tainted value.
func (l *lexer) markTaint(quoted bool) {
	if quoted {
		l.mark |= markQuoted
	} else {
		l.mark |= markBare
	}
}

// paramIn returns the parameter at the start of s.
func paramIn(s string) string {
	n := 0
	for n < len(s) && isNameRune(rune(s[n]), n > 0) {
		n++
	}
	if n > 0 {
		return s[:n]
	}
	if s == "" {
		return ""
	}
	if s[0] >= '0' && s[0] <= '9' {
		for n < len(s) && s[n] >= '0' && s[n] <= '9' {
			n++
		}
		return s[:n]
	}
	return s[:1]
}

// taintBraced applies the rule to ${inner}: a bare ${x} is marked like $x; with
// any operator, !, # or subscript, neither the parameter nor anything expanded in
// an operand may be tainted.
func (l *lexer) taintBraced(inner string, quoted bool) {
	if p := paramIn(inner); p == inner && p != "" {
		if l.isParam(p) {
			l.markTaint(quoted)
		}
		return
	}
	const why = "an expansion with an operator, !, # or a subscript uses a value that is not known, and bash may evaluate it; use the plain \"$VAR\" without an operator, or a literal value"
	head := inner
	for len(head) > 1 && (head[0] == '#' || head[0] == '!') {
		head = head[1:]
	}
	p := paramIn(head)
	if p == "" || l.isParam(p) || l.taintedOperand(inner[strings.Index(inner, p)+len(p):]) {
		l.refuse(why)
	}
}

// taintedOperand reports whether the text expands a tainted value.
func (l *lexer) taintedOperand(s string) bool {
	if strings.ContainsRune(s, '`') {
		return true
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		rest := s[i+1:]
		switch {
		case strings.HasPrefix(rest, "(("):
		case rest[0] == '(':
			return true
		case rest[0] == '{':
			r := strings.TrimLeft(rest[1:], "#!")
			if r == "" || r[0] == '}' {
				continue // ${#}, ${!}
			}
			if l.isParam(paramIn(r)) {
				return true
			}
		case isNameRune(rune(rest[0]), false):
			if l.isParam(paramIn(rest)) {
				return true
			}
		case strings.IndexByte("@*-0123456789", rest[0]) >= 0:
			return true
		}
	}
	return false
}

// checkTaint applies the rule to the words of a finished command.
func (l *lexer) checkTaint(c simpleCmd) {
	words := c.words
	p := 0
	for p < len(words) {
		if _, _, ok := assignment(words[p]); ok {
			p++
			continue
		}
		if _, ok := l.subscriptAssign(words[p]); ok {
			p++
			continue
		}
		if w := words[p]; !anyQuoted(w) && !hasAlts(w) && !hasDyn(w) && keywords[plain(w)] {
			p++
			continue
		}
		break
	}
	// The builtin behind command and builtin.
	j := p
	prog := ""
	for j < len(words) {
		prog = ""
		if !hasAlts(words[j]) && !hasDyn(words[j]) {
			prog = plain(words[j])
		}
		if prog != "command" && prog != "builtin" {
			break
		}
		j++
		for j < len(words) && strings.HasPrefix(plain(words[j]), "-") {
			j++
		}
	}
	builtin := shellBuiltins[prog]
	for _, w := range words {
		// BASH_FUNC_name%%=() {...} in the environment defines a function in every
		// bash started with it, and its body is not decoded here.
		if !hasDyn(w) && !hasAlts(w) && strings.HasPrefix(plain(w), "BASH_FUNC_") && strings.ContainsRune(plain(w), '=') {
			l.refuse("a BASH_FUNC_ variable defines a shell function that is not decoded")
		}
	}
	for _, w := range words[:p] {
		// A variable bash uses itself, set for one command or behind a keyword.
		if name, val, ok := assignment(w); ok && shellVariables[strings.TrimSuffix(name, "+")] && name != "IFS" {
			for _, t := range l.wordTexts(val) {
				if l.taintedValue(t) {
					l.refuse(trunc(name) + " is a variable bash itself uses, and is given a value that is not known at decode time or may be code; use a variable name of your own, or a literal value")
				}
			}
		}
	}
	l.checkBuiltinWords(prog, words, j)
	if c.hereMark != 0 && !(prog == "read" && c.hereMark == markQuoted) {
		l.refuse("a value that is not known is fed to a command as a here-string")
	}
	if len(c.marks) == 0 {
		return
	}
	if l.aliases {
		l.refuse("an alias is defined, so a word that takes a value may run anything")
		return
	}
	// printf: the words after the format are data.
	format := -1
	if prog == "printf" {
		k := j + 1
		for k < len(words) {
			t := plain(words[k])
			if t == "--" {
				k++
				break
			}
			if !strings.HasPrefix(t, "-") || len(t) < 2 {
				break
			}
			if t == "-v" {
				k++
			}
			k++
		}
		format = k
	}
	for _, m := range c.marks {
		quoted := m.mark == markQuoted
		ok := false
		switch {
		case m.i < p: // NAME=value
			name, _, is := assignment(words[m.i])
			ok = is && !shellVariables[strings.TrimSuffix(name, "+")]
		case m.i <= j && !(m.i == j && prog != ""):
			ok = false // a program name, or an option of command
		case !builtin:
			ok = quoted && m.i > j
		case prog == "echo":
			ok = quoted
		case prog == "printf":
			ok = quoted && m.i > format
		case prog == "export":
			name, _, is := assignment(words[m.i])
			name = strings.TrimSuffix(name, "+")
			ok = is && isName(name) && !shellVariables[name]
		case prog == "for" || prog == "select":
			ok = quoted && m.i >= j+3 && plain(words[j+2]) == "in"
		}
		if !ok {
			why := "a value that is not known at decode time is used where only a double-quoted argument of a command, echo, printf data, export or a plain assignment may take it; quote it as \"$VAR\" and pass it as an argument of a command"
			switch {
			case m.i < p:
				why = "a value that is not known at decode time is assigned to a variable bash itself uses; use a variable name of your own, or a literal value"
			case m.i <= j:
				why = "a value that is not known at decode time names the program to run; write the program name literally and pass the value as a quoted argument (\"$VAR\")"
			case prog == "export":
				why = "export takes a value that is not known at decode time only as NAME=\"$VAR\" with a name bash does not use itself; use a variable name of your own, or a literal value"
			case builtin:
				why = "a value that is not known at decode time is given to " + prog + ", which may evaluate it; pass it as a quoted argument (\"$VAR\") of an external command, or use a literal value"
			case !quoted:
				why = "a value that is not known at decode time is expanded outside quotes; quote it as \"$VAR\" (also \"$(cmd)\")"
			}
			l.refuse(why)
			return
		}
	}
}

// checkBuiltinWords refuses integer attributes, and a literal command substitution
// given to a builtin, which may run it (declare -a a='($(x))', compgen -W '$(x)').
func (l *lexer) checkBuiltinWords(prog string, words []word, j int) {
	switch prog {
	case "", "echo", "printf", "export", "trap", "eval", "alias", "for", "select", "case", "[[":
	default:
		if !shellBuiltins[prog] {
			return
		}
		for _, w := range words[j+1:] {
			if hasDyn(w) || hasAlts(w) {
				continue
			}
			if t := plain(w); strings.Contains(t, "$(") || strings.ContainsRune(t, '`') {
				l.refuse(prog + " is given text that holds a command substitution, which it may run")
				return
			}
		}
	}
	switch prog {
	case "declare", "typeset", "local":
		for _, w := range words[j+1:] {
			for _, t := range l.wordTexts(w) {
				if len(t) > 1 && t[0] == '-' && strings.ContainsAny(t, "iI{"+string(Wild)) {
					l.refuse(prog + " " + trunc(t) + ": the integer and inherit attributes make bash evaluate values")
					return
				}
			}
		}
	case "alias":
		if slices.ContainsFunc(words[j+1:], func(w word) bool { return strings.Contains(plain(w), "=") }) {
			l.aliases = true
		}
	}
}
