package cmdpolicy

import "strings"

// Words that stand before the command word. Bash's own (reserved words, command,
// builtin) leave the command in this shell, so the rules for builtins apply to it;
// programs that run their arguments (env, nice, ...) start another one. Every rule
// that asks "which command is this" goes through skipKeyword and commandWord.

// literalWord returns the text of a word that is known and unquoted.
func literalWord(w word) (string, bool) {
	if anyQuoted(w) || hasAlts(w) || hasDyn(w) {
		return "", false
	}
	return plain(w), true
}

// skipKeyword returns the index after the reserved word at p (with the options of
// time, the names of function and coproc), and whether there was one. bad reports
// an option that is not known, so that the command word is not known either.
func skipKeyword(words []word, p int) (next int, ok, bad bool) {
	if p >= len(words) {
		return p, false, false
	}
	t, lit := literalWord(words[p])
	switch {
	case !lit:
		return p, false, false
	case t == "time":
		p++
		for p < len(words) && (plain(words[p]) == "-p" || plain(words[p]) == "--") {
			p++
		}
		return p, true, p < len(words) && strings.HasPrefix(plain(words[p]), "-")
	case t == "function" && len(words) > p+1:
		return p + 2, true, false
	case t == "coproc":
		p++
		if p+1 < len(words) && isName(plain(words[p])) && plain(words[p+1]) == "{" {
			p++
		}
		return p, true, false
	case keywords[t]:
		return p + 1, true, false
	}
	return p, false, false
}

// prefixProgram describes the options of a program that runs the command given to it.
type prefixProgram struct {
	flags, valued, attached string // short options: alone, with a value, with an optional attached value
	long, longValued        string // long options, space separated
	operands                int    // operands before the command (timeout's duration)
	assignments             bool   // NAME=value words before the command
	script                  byte   // the option whose value is the command line itself
	leading                 bool   // a first argument that is not an option is consumed (setarch's arch)
}

const (
	setarchFlags = "BFILRSTXZv3"
	setarchLong  = "addr-no-randomize fdpic-funcptrs mmap-page-zero addr-compat-layout read-implies-exec 32bit short-inode whole-seconds sticky-timeouts 3gb 4gb uname-2.6 verbose"
)

var prefixPrograms = map[string]prefixProgram{
	"exec":  {flags: "cl", valued: "a"},
	"nohup": {long: "help version"},
	"env": {flags: "i0v", valued: "uC", assignments: true, script: 'S',
		long: "ignore-environment null debug", longValued: "unset chdir"},
	"nice":    {valued: "n", flags: "0123456789", longValued: "adjustment"},
	"timeout": {flags: "v", valued: "ks", operands: 1, long: "foreground preserve-status verbose", longValued: "kill-after signal"},
	"stdbuf":  {valued: "ioe", longValued: "input output error"},
	"setsid":  {flags: "cfw", long: "ctty fork wait"},
	"xargs": {flags: "0rtpxo", valued: "adEILnPs", attached: "iel",
		long: "null no-run-if-empty verbose interactive exit open-tty", longValued: "arg-file delimiter eof replace max-lines max-args max-procs max-chars"},
	"sudo": {flags: "nEHSkbAPeilsvKV", valued: "ughpCDRTrtU", assignments: true,
		long: "non-interactive preserve-env set-home stdin background", longValued: "user group host prompt chdir"},
	"setarch": {flags: setarchFlags, long: setarchLong, leading: true},
	"linux32": {flags: setarchFlags, long: setarchLong},
	"linux64": {flags: setarchFlags, long: setarchLong},
	"prlimit": {valued: "po", attached: "cdefilmnqrstuvxy",
		long:       "core data nice fsize sigpending memlock rss nofile msgqueue rtprio stack cpu nproc as locks rttime noheadings raw verbose",
		longValued: "pid output"},
	"setpriv": {flags: "d", long: "dump nnp no-new-privs clear-groups keep-groups init-groups reset-env list-caps",
		longValued: "ruid euid reuid rgid egid regid groups inh-caps ambient-caps bounding-set securebits pdeathsig selinux-label apparmor-profile"},
	"time": {flags: "pv", valued: "fo", long: "portability verbose"},
}

// options returns the index after the options of the prefix program at words[p].
func (pp prefixProgram) options(words []word, p int) (next int, bad bool) {
	operands := pp.operands
	if pp.leading && p < len(words) && !strings.HasPrefix(plain(words[p]), "-") {
		p++
	}
	for p < len(words) {
		t := plain(words[p])
		switch {
		case hasDyn(words[p]) || hasAlts(words[p]):
			return p, false // it is marked, or the command word itself
		case t == "--":
			return p + 1 + operands, false
		case strings.HasPrefix(t, "--"):
			name, _, attached := strings.Cut(t[2:], "=")
			switch {
			case pp.script != 0 && name == "split-string":
				if attached {
					return p, false
				}
				return p + 1, false
			case contains(pp.longValued, name):
				if !attached {
					p++
				}
			case !contains(pp.long, name):
				return p, true
			}
		case len(t) > 1 && t[0] == '-':
		cluster:
			for k := 1; k < len(t); k++ {
				switch {
				case pp.script != 0 && t[k] == pp.script:
					// env -S: this word, or the next, is the command.
					if k == len(t)-1 {
						return p + 1, false
					}
					return p, false
				case strings.IndexByte(pp.flags, t[k]) >= 0:
				case strings.IndexByte(pp.valued, t[k]) >= 0:
					if k == len(t)-1 {
						p++
					}
					break cluster
				case strings.IndexByte(pp.attached, t[k]) >= 0:
					break cluster
				default:
					return p, true
				}
			}
		case t == "-" && pp.assignments:
		case pp.assignments && isAssignmentText(t):
		case operands > 0:
			operands--
		default:
			return p, false
		}
		p++
	}
	return p, false
}

func contains(list, s string) bool {
	for _, w := range strings.Fields(list) {
		if w == s {
			return true
		}
	}
	return false
}

// command is the command word of a simple command.
type command struct {
	i        int  // its index (len(words) when there is none)
	external bool // it is run by a program, not by this shell
	unknown  bool // a prefix has an option that is not known, so i may be wrong
}

// commandWord finds the command word from p on, which is past the reserved words
// and assignments.
func commandWord(words []word, p int) command {
	c := command{i: p}
	for c.i < len(words) {
		w := words[c.i]
		if hasAlts(w) || hasDyn(w) {
			return c
		}
		t := plain(w)
		switch {
		case !c.external && (t == "command" || t == "builtin"):
			k := c.i + 1
			for ; k < len(words); k++ {
				o := plain(words[k])
				if o == "--" {
					k++
					break
				}
				if len(o) < 2 || o[0] != '-' {
					break
				}
				if t == "command" && strings.Trim(o[1:], "pvV") == "" {
					if strings.ContainsAny(o, "vV") {
						return c // command -v only looks the name up: command itself
					}
					continue
				}
				c.unknown = true
			}
			c.i = k
		default:
			base := t[strings.LastIndexByte(t, '/')+1:]
			pp, ok := prefixPrograms[base]
			if !ok {
				return c
			}
			c.external = true
			next, bad := pp.options(words, c.i+1)
			c.unknown = c.unknown || bad
			if bad {
				return c
			}
			c.i = min(next, len(words))
		}
	}
	return c
}
