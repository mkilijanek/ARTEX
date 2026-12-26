package catalog

import "strings"

// NormalizeAndNesting removes the parentheses of an AND chain that is a whole operand of another AND chain,
// in the deparsed text of a constraint (pg_get_constraintdef): "((a AND b) AND c)" and "(a AND (b AND c))"
// both become "(a AND b AND c)". AND is associative (in three-valued logic too) and the operand order is
// kept, so the two texts mean the same constraint.
//
// Why: PostgreSQL does not always deparse a constraint into a text that parses back into the same tree. The
// CHECK of migration 5024 is "x BETWEEN 1 AND 1024 AND y": the parser turns the BETWEEN into an AND of its
// own and nests it, which deparses as "((x >= 1) AND (x <= 1024)) AND y". pg_dump writes that text, and
// the restore parses it into one flat AND of three operands, "(x >= 1) AND (x <= 1024) AND y". Without
// this normalization every database restored from a dump of such a schema reports drift.
//
// It is conservative on purpose; drift detection must not get weaker:
//   - The only edit it ever makes is deleting a matching pair of parentheses; every other byte is kept.
//   - It deletes a pair only when the group is an entire operand of a group whose depth-0 content is
//     operands joined by " AND " and nothing else, and the group's own depth-0 content is of the same form.
//     An operand is one parenthesized group or a run of tokens without a space ("f(x)", "flag",
//     "'a'::text"). So OR, NOT, CASE, BETWEEN, IS, comparison operators written with spaces, a
//     function argument "f((a AND b))", a cast "(a AND b)::bool" and any group preceded by a keyword are
//     never touched.
//   - Text inside string literals and quoted identifiers is never read as SQL.
//   - On anything it does not fully understand it returns the input unchanged, so the comparison stays as
//     strict as a plain text hash: unbalanced parentheses or quotes, a prefixed literal (E”, B”, X”,
//     U&”), a backslash in a literal, '$', a comment, or a control character.
//
// OR nesting ("a OR (b OR c)", which a NOT BETWEEN can produce) is deliberately not normalized; the dump and
// restore round-trip test (db/restore_roundtrip_test.go) is the guard for that and any other case.
func NormalizeAndNesting(def string) string {
	toks, ok := tokenize(def)
	if !ok {
		return def
	}
	root, rest, ok := parseItems(toks, false)
	if !ok || len(rest) != 0 {
		return def
	}
	var b strings.Builder
	b.Grow(len(def))
	writeItems(&b, flattenItems(root))
	return b.String()
}

type tokKind int

const (
	tokLParen tokKind = iota
	tokRParen
	tokSpace // a run of spaces
	tokWord  // a run of [A-Za-z0-9_]
	tokOther // a literal, a quoted identifier, or one other character
)

type token struct {
	kind tokKind
	text string
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// tokenize splits s into tokens whose concatenation is s. ok is false for anything NormalizeAndNesting
// does not handle.
func tokenize(s string) ([]token, bool) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '(':
			out = append(out, token{tokLParen, "("})
			i++
		case c == ')':
			out = append(out, token{tokRParen, ")"})
			i++
		case c == ' ':
			j := i
			for j < len(s) && s[j] == ' ' {
				j++
			}
			out = append(out, token{tokSpace, s[i:j]})
			i = j
		case isWordByte(c):
			j := i
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			if j < len(s) && (s[j] == '\'' || s[j] == '&') {
				return nil, false // a prefixed literal: E'..', B'..', X'..', U&'..'
			}
			out = append(out, token{tokWord, s[i:j]})
			i = j
		case c == '\'' || c == '"':
			j := i + 1
			for {
				if j >= len(s) {
					return nil, false // unterminated
				}
				if c == '\'' && s[j] == '\\' {
					return nil, false
				}
				if s[j] == c {
					if j+1 < len(s) && s[j+1] == c {
						j += 2 // doubled quote
						continue
					}
					j++
					break
				}
				j++
			}
			out = append(out, token{tokOther, s[i:j]})
			i = j
		case c == '$' || c == '\\' || c < 0x20 || c == 0x7f:
			return nil, false
		case c == '-' && i+1 < len(s) && s[i+1] == '-', c == '/' && i+1 < len(s) && s[i+1] == '*':
			return nil, false // a comment
		default:
			out = append(out, token{tokOther, s[i : i+1]})
			i++
		}
	}
	return out, true
}

// item is a token or a parenthesized group.
type item struct {
	tok   token
	group []item // non-nil for a group (the items between its parentheses)
	isGrp bool
}

// parseItems reads items up to the closing parenthesis of the group (inGroup) or the end of the input.
func parseItems(toks []token, inGroup bool) ([]item, []token, bool) {
	items := []item{}
	for len(toks) > 0 {
		t := toks[0]
		toks = toks[1:]
		switch t.kind {
		case tokLParen:
			inner, rest, ok := parseItems(toks, true)
			if !ok {
				return nil, nil, false
			}
			items = append(items, item{group: inner, isGrp: true})
			toks = rest
		case tokRParen:
			if !inGroup {
				return nil, nil, false // unbalanced
			}
			return items, toks, true
		default:
			items = append(items, item{tok: t})
		}
	}
	if inGroup {
		return nil, nil, false // unbalanced
	}
	return items, toks, true
}

// andOperands splits the depth-0 content of a group into its AND operands. ok is false unless the content
// is at least two operands joined by exactly " AND ", and every operand is a run of items without a space.
func andOperands(items []item) ([][]item, bool) {
	var ops [][]item
	start := 0
	for i := 0; i < len(items); i++ {
		if items[i].isGrp || items[i].tok.kind != tokSpace {
			continue
		}
		// A space must be the first half of " AND ".
		if items[i].tok.text != " " || i+2 >= len(items) || items[i+1].isGrp || items[i+1].tok.kind != tokWord ||
			items[i+1].tok.text != "AND" || items[i+2].isGrp || items[i+2].tok.kind != tokSpace || items[i+2].tok.text != " " {
			return nil, false
		}
		if i == start {
			return nil, false // empty operand
		}
		ops = append(ops, items[start:i])
		i += 2
		start = i + 1
	}
	if start >= len(items) {
		return nil, false // empty last operand, or no content
	}
	ops = append(ops, items[start:])
	if len(ops) < 2 {
		return nil, false
	}
	return ops, true
}

// flattenItems normalizes every group, innermost first.
func flattenItems(items []item) []item {
	out := make([]item, len(items))
	for i, it := range items {
		if it.isGrp {
			it.group = flattenGroup(it.group)
		}
		out[i] = it
	}
	return out
}

// flattenGroup normalizes the content of one group: its nested groups first, then, if the group is an AND
// chain, every operand that is itself a parenthesized AND chain is spliced in without its parentheses.
func flattenGroup(content []item) []item {
	content = flattenItems(content)
	ops, ok := andOperands(content)
	if !ok {
		return content
	}
	and := []item{{tok: token{tokSpace, " "}}, {tok: token{tokWord, "AND"}}, {tok: token{tokSpace, " "}}}
	out := make([]item, 0, len(content))
	for i, op := range ops {
		if i > 0 {
			out = append(out, and...)
		}
		if len(op) == 1 && op[0].isGrp {
			if _, inner := andOperands(op[0].group); inner {
				out = append(out, op[0].group...)
				continue
			}
		}
		out = append(out, op...)
	}
	return out
}

func writeItems(b *strings.Builder, items []item) {
	for _, it := range items {
		if it.isGrp {
			b.WriteByte('(')
			writeItems(b, it.group)
			b.WriteByte(')')
			continue
		}
		b.WriteString(it.tok.text)
	}
}
