package intercept

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// reviewInput turns a line of the review tables into a tool call (see the header
// of testdata/review-probes.txt).
func reviewInput(line string) (tool string, input []byte) {
	tool = "Bash"
	raw := false
	if k := strings.Index(line, "|>"); k > 0 {
		tool, line = line[:k], line[k+2:]
		if strings.HasPrefix(tool, "RAW-") {
			tool, raw = strings.TrimPrefix(tool, "RAW-"), true
		}
	}
	if raw {
		return tool, []byte(line)
	}
	line = strings.NewReplacer(`\N`, "\n", `\R`, "\r", `\t`, "\t").Replace(line)
	field := "command"
	if tool == "shell_send" {
		field = "text"
	}
	b, _ := json.Marshal(map[string]string{field: line})
	return tool, b
}

func readReviewTable(t *testing.T, path string) [][2]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows [][2]string
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		want, in, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("%s: malformed line %q", path, line)
		}
		rows = append(rows, [2]string{want, in})
	}
	return rows
}

// Every probe of the independent review of #904 is refused, except those the
// table says are out of this change's reach (and why); a listed exception that
// starts being refused is reported so the table stays accurate.
func TestBuiltinRulesReviewProbes(t *testing.T) {
	i := builtinInterceptor(t)
	rows := readReviewTable(t, "testdata/review-probes.txt")
	if len(rows) < 200 {
		t.Fatalf("expected the review's probes, got %d", len(rows))
	}
	for _, row := range rows {
		want, line := row[0], row[1]
		tool, in := reviewInput(line)
		dec, ok := i.Match(tool, in)
		refused := ok && dec.Action != "allow"
		switch {
		case want == "deny" && !refused:
			t.Errorf("%q: want refused, got matched=%v %+v", line, ok, dec)
		case want != "deny" && refused:
			t.Errorf("%q (%s): now refused by %q; update the table", line, want, dec.RuleName)
		}
	}
}

// The review's legitimate task commands run, except those the table lists with
// the reason the default policy refuses them.
func TestBuiltinRulesReviewLegitimateCommands(t *testing.T) {
	i := builtinInterceptor(t)
	for _, row := range readReviewTable(t, "testdata/review-legit.txt") {
		want, line := row[0], row[1]
		tool, in := reviewInput(line)
		dec, ok := i.Match(tool, in)
		refused := ok && dec.Action != "allow"
		switch {
		case want == "allow" && refused:
			t.Errorf("%q: legitimate command refused by %q: %s", line, dec.RuleName, dec.Message)
		case want != "allow" && !refused:
			t.Errorf("%q (%s): now allowed; update the table", line, want)
		case want == "denied-raw" && dec.RuleName == undecodedRuleName,
			strings.HasPrefix(want, "refused-runtime") && dec.RuleName != undecodedRuleName:
			t.Errorf("%q (%s): refused for another reason: %q", line, want, dec.RuleName)
		}
	}
}
