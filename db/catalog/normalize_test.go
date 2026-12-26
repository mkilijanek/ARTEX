package catalog

import (
	"strings"
	"testing"
)

// The constraint of migration 5024 as PostgreSQL 16 deparses it after the migration, and after pg_dump and a
// restore into a fresh database (gate scenario D, check D7b; the "c|...|true" frame is the catalog query's).
const (
	declMigrated = `c|CHECK (((description IS NULL) OR (((octet_length(description) >= 1) AND (octet_length(description) <= 1024)) AND (description !~ '[[:cntrl:]<>]'::text))))|true`
	declRestored = `c|CHECK (((description IS NULL) OR ((octet_length(description) >= 1) AND (octet_length(description) <= 1024) AND (description !~ '[[:cntrl:]<>]'::text))))|true`
)

func constraintHash(def string) string {
	return Entry{Kind: "constraint", Name: "t.c", Def: NormalizeAndNesting(def)}.Hash()
}

func TestNormalizeAndNestingBothDeparseFormsHashEqual(t *testing.T) {
	if NormalizeAndNesting(declMigrated) != declRestored {
		t.Fatalf("the migrated form normalizes to\n  %s\nwant the restored form\n  %s", NormalizeAndNesting(declMigrated), declRestored)
	}
	if NormalizeAndNesting(declRestored) != declRestored {
		t.Fatal("the restored (flat) form is not a fixed point")
	}
	if constraintHash(declMigrated) != constraintHash(declRestored) {
		t.Fatal("the two deparse forms of one constraint hash differently")
	}
}

func TestNormalizeAndNestingFlattensOnlyAndOperands(t *testing.T) {
	for in, want := range map[string]string{
		// inner AND chain on the left, right, in the middle, and nested several levels
		"CHECK (((a) AND (b)) AND (c))":                    "CHECK ((a) AND (b) AND (c))",
		"CHECK ((a) AND ((b) AND (c)))":                    "CHECK ((a) AND (b) AND (c))",
		"CHECK ((a) AND ((b) AND (c)) AND (d))":            "CHECK ((a) AND (b) AND (c) AND (d))",
		"CHECK ((((a) AND (b)) AND (c)) AND (d))":          "CHECK ((a) AND (b) AND (c) AND (d))",
		"CHECK (((a AND b) AND (c AND d)))":                "CHECK ((a AND b AND c AND d))",
		"CHECK ((f(x) AND (y AND z)))":                     "CHECK ((f(x) AND y AND z))",
		"CHECK (((x)::boolean AND ((y > 1) AND (z < 2))))": "CHECK (((x)::boolean AND (y > 1) AND (z < 2)))",
		// inside an OR operand: only the AND chain is flattened, the OR keeps its shape
		"CHECK (((a IS NULL) OR (((b) AND (c)) AND (d))))": "CHECK (((a IS NULL) OR ((b) AND (c) AND (d))))",
		// a literal inside an operand is copied verbatim
		"CHECK ((((s = 'x (y AND z)'::text) AND (t)) AND (u)))": "CHECK (((s = 'x (y AND z)'::text) AND (t) AND (u)))",
	} {
		if got := NormalizeAndNesting(in); got != want {
			t.Errorf("NormalizeAndNesting(%q)\n  = %q\nwant %q", in, got, want)
		}
	}
}

func TestNormalizeAndNestingLeavesEverythingElseAlone(t *testing.T) {
	for _, in := range []string{
		"CHECK (((a OR b) OR c))",                                     // OR nesting is not normalized
		"CHECK ((a OR (b OR c)))",                                     //
		"CHECK ((NOT (a AND b)))",                                     // NOT keeps its operand
		"CHECK ((NOT ((a AND b) AND c)))",                             // the NOT group is not an AND chain; its operand (a AND b) AND c ...
		"CHECK (((a AND b) OR c))",                                    // an AND chain as an OR operand
		"CHECK ((c OR (a AND b)))",                                    //
		"CHECK (('(x AND y) AND z'::text <> s))",                      // a literal that looks like an AND chain
		`CHECK (("(a AND b) AND c" IS NOT NULL))`,                     // a quoted identifier that looks like one
		`CHECK (("x"")y" AND z))`,                                     // a doubled quote and a parenthesis in a quoted identifier
		"CHECK ((CASE WHEN ((a AND b) AND c) THEN 1 ELSE 0 END = 1))", // only the WHEN condition could change, see below
		"CHECK ((f((a AND b)) AND c))",                                // a function argument
		"CHECK ((((a AND b))::boolean AND c))",                        // a cast operand
		"CHECK ((x BETWEEN 1 AND 2))",                                 // BETWEEN's AND
		"CHECK (((x BETWEEN 1 AND 2) AND y))",                         // the BETWEEN group is not an AND chain
		"CHECK ((a  AND  b))",                                         // not the deparse spacing
		"CHECK ((a and (b and c)))",                                   // lower case is not the deparse form
		"FOREIGN KEY (a, b) REFERENCES t(a, b) ON DELETE CASCADE",
		"UNIQUE (a, b)",
		"PRIMARY KEY (id)",
		"",
	} {
		got := NormalizeAndNesting(in)
		if strings.Contains(in, "CASE WHEN") || strings.HasPrefix(in, "CHECK ((NOT ((a AND b)") {
			// The inner chain of a WHEN or NOT operand is itself a group of AND chains and may be flattened,
			// but nothing outside it may change.
			if got != strings.Replace(in, "((a AND b) AND c)", "(a AND b AND c)", 1) && got != in {
				t.Errorf("NormalizeAndNesting(%q) = %q", in, got)
			}
			continue
		}
		if got != in {
			t.Errorf("NormalizeAndNesting(%q) = %q, want it unchanged", in, got)
		}
	}
}

func TestNormalizeAndNestingGivesUpOnWhatItDoesNotHandle(t *testing.T) {
	for _, in := range []string{
		"CHECK ((((a) AND (b)) AND (c))",                  // unbalanced
		"CHECK ((((a) AND (b)) AND (c)))) ",               // unbalanced the other way
		"CHECK ((((a) AND (b)) AND (s = E'\\n')))",        // prefixed literal
		"CHECK ((((a) AND (b)) AND (s = 'a\\b')))",        // backslash in a literal
		"CHECK ((((a) AND (b)) AND (s = 'unterminated)))", // unterminated literal
		"CHECK ((((a) AND (b)) AND (s = $$x$$)))",         // dollar quote
		"CHECK ((((a) AND (b)) AND (c))) -- x",            // comment
		"CHECK ((((a) AND (b)) /* x */ AND (c)))",         //
		"CHECK ((((a) AND (b))\nAND (c)))",                // control character
	} {
		if got := NormalizeAndNesting(in); got != in {
			t.Errorf("NormalizeAndNesting(%q) = %q, want it unchanged", in, got)
		}
	}
}

// Genuinely different constraints still hash differently, and so still show up as drift.
func TestNormalizeAndNestingKeepsDifferentConstraintsDifferent(t *testing.T) {
	other := strings.Replace(declMigrated, "<= 1024", "<= 2048", 1)
	for _, pair := range [][2]string{
		{declMigrated, other},
		{declRestored, strings.Replace(declRestored, "<= 1024", "<= 2048", 1)},
		{declMigrated, strings.Replace(declMigrated, "OR", "AND", 1)},
		{declMigrated, strings.Replace(declMigrated, "!~", "~", 1)},
		{declMigrated, strings.Replace(declMigrated, "|true", "|false", 1)},
		{"CHECK (((a) AND (b)) AND (c))", "CHECK (((a) AND (c)) AND (b))"}, // operand order is kept
		{"CHECK (((a) AND (b)) OR (c))", "CHECK ((a) AND ((b) OR (c)))"},
		{"CHECK (((a) AND (b)) AND (c))", "CHECK (((a) OR (b)) AND (c))"},
		{"CHECK (((a) AND (b)) AND (c))", "CHECK ((NOT ((a) AND (b))) AND (c))"},
	} {
		if constraintHash(pair[0]) == constraintHash(pair[1]) {
			t.Errorf("different constraints hash equal:\n  %s\n  %s", pair[0], pair[1])
		}
	}
}

// The only edit is the deletion of parentheses: with every parenthesis removed, input and output are equal,
// and the output is a fixed point.
func FuzzNormalizeAndNestingOnlyDeletesParentheses(f *testing.F) {
	for _, s := range []string{declMigrated, declRestored, "CHECK ((a) AND ((b) AND (c)))", "CHECK (('(' AND b))",
		"CHECK (((a OR b) AND c))", `CHECK ((("(" AND b) AND c))`, "((a AND b) AND (c AND (d AND e)))"} {
		f.Add(s)
	}
	strip := func(s string) string { return strings.NewReplacer("(", "", ")", "").Replace(s) }
	f.Fuzz(func(t *testing.T, in string) {
		out := NormalizeAndNesting(in)
		if strip(out) != strip(in) {
			t.Fatalf("more than parentheses changed:\n  in  %q\n  out %q", in, out)
		}
		if len(out) > len(in) {
			t.Fatalf("output longer than input")
		}
		if again := NormalizeAndNesting(out); again != out {
			t.Fatalf("not a fixed point:\n  %q\n  %q", out, again)
		}
	})
}
