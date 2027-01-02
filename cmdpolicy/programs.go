package cmdpolicy

import (
	"path"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

// RulePrograms returns the program names a rule regex is anchored on: for each
// top-level alternative, a literal word at its start (after empty-width assertions
// and groups) that must be followed by a word boundary, whitespace or the end of
// the alternative, as in `\bcurl\b...`, `\bkill\s+-9`, `\b(?:shred|wipe)\b`.
// Alternatives that start any other way (`\.drop\s*\(`, `/(?:clear|wipe)`,
// `(?i)\bDROP\s+TABLE`: a word in capitals) contribute nothing: the rule is
// matched as content there. A literal followed by a character
// that can continue it (`requests\.delete`) is not a program. Names are lower-cased
// when the regex folds case. A nil result means the rule names no program.
//
// This is a heuristic over the rule text; it can only add fail-closed refusals
// (programs whose wildcard arguments are refused), never remove a match.
func RulePrograms(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	var out []string
	for _, br := range alternatives(re) {
		for _, p := range branchPrograms(br) {
			// A case-insensitive word written in capitals (`(?i)\bDROP\s+TABLE`,
			// TRUNCATE) is a keyword of the text the rule looks for, not a program:
			// programs are written as they are run, in lower case.
			if !strings.Contains(pattern, p) {
				continue
			}
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func alternatives(re *syntax.Regexp) []*syntax.Regexp {
	switch re.Op {
	case syntax.OpAlternate:
		var out []*syntax.Regexp
		for _, s := range re.Sub {
			out = append(out, alternatives(s)...)
		}
		return out
	case syntax.OpCapture:
		return alternatives(re.Sub[0])
	}
	return []*syntax.Regexp{re}
}

// branchPrograms returns the program words one alternative starts with.
func branchPrograms(re *syntax.Regexp) []string {
	if re.Op == syntax.OpConcat {
		return seqPrograms(re.Sub)
	}
	return seqPrograms([]*syntax.Regexp{re})
}

func seqPrograms(seq []*syntax.Regexp) []string {
	for len(seq) > 0 && emptyWidth(seq[0]) {
		seq = seq[1:]
	}
	if len(seq) == 0 {
		return nil
	}
	head, rest := seq[0], seq[1:]
	switch head.Op {
	case syntax.OpCapture, syntax.OpAlternate, syntax.OpConcat:
		// A group at the start: each of its alternatives, followed by the rest.
		var out []string
		for _, a := range alternatives(head) {
			sub := []*syntax.Regexp{a}
			if a.Op == syntax.OpConcat {
				sub = a.Sub
			}
			out = append(out, seqPrograms(append(slices.Clone(sub), rest...))...)
		}
		return out
	case syntax.OpLiteral:
	default:
		return nil
	}
	name, tail := splitWord(literal(head))
	if name == "" {
		return nil
	}
	if tail != "" {
		// The literal goes on: a program only if a blank follows the word.
		if !unicode.IsSpace(rune(tail[0])) {
			return nil
		}
	} else if len(rest) > 0 && !separates(rest[0]) {
		return nil
	}
	return []string{name}
}

func literal(re *syntax.Regexp) string {
	s := string(re.Rune)
	if re.Flags&syntax.FoldCase != 0 {
		s = strings.ToLower(s)
	}
	return s
}

// splitWord splits a literal into a leading program-name word and the rest.
func splitWord(s string) (string, string) {
	i := strings.IndexFunc(s, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-')
	})
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func emptyWidth(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpWordBoundary, syntax.OpBeginLine, syntax.OpBeginText, syntax.OpEmptyMatch:
		return true
	}
	return false
}

// separates reports whether re can only start with a word boundary or a blank.
func separates(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpWordBoundary, syntax.OpEndLine, syntax.OpEndText:
		return true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if !unicode.IsSpace(r) {
					return false
				}
			}
		}
		return true
	case syntax.OpPlus, syntax.OpRepeat:
		if re.Op == syntax.OpRepeat && re.Min < 1 {
			return false
		}
		return separates(re.Sub[0])
	case syntax.OpLiteral:
		return len(re.Rune) > 0 && unicode.IsSpace(re.Rune[0])
	case syntax.OpConcat, syntax.OpCapture:
		return len(re.Sub) > 0 && separates(re.Sub[0])
	}
	return false
}

// FormProgram returns the program a canonical form runs: the base name of its
// first word, without the quoting the quoted rendering adds.
func FormProgram(form string) string {
	w, _, _ := strings.Cut(form, " ")
	w = strings.Trim(w, "'")
	return path.Base(w)
}

// NamesProgram reports whether prog is one of names, or a variant of one
// (`mkfs.ext4` for `mkfs`), comparing case-insensitively.
func NamesProgram(names []string, prog string) bool {
	prog = strings.ToLower(prog)
	for _, n := range names {
		if prog == n || strings.HasPrefix(prog, n+".") {
			return true
		}
	}
	return false
}
