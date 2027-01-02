package cmdpolicy

import (
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func decodedKey(d Decoded) string {
	f := append([]string{}, d.Forms...)
	sort.Strings(f)
	w := append([]string{}, d.Wild...)
	sort.Strings(w)
	return strings.Join(f, "\x00") + "\x01" + strings.Join(w, "\x00")
}

// probeCommands reads the shell commands of the intercept review tables (one per
// line, "EXPECT<TAB>INPUT"; raw JSON inputs are skipped).
func probeCommands(t *testing.T) []string {
	t.Helper()
	var cmds []string
	for _, path := range []string{"../intercept/testdata/review-probes.txt", "../intercept/testdata/review-legit.txt"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, in, ok := strings.Cut(line, "\t"); ok {
				line = in
			}
			if k := strings.Index(line, "|>"); k > 0 {
				if strings.HasPrefix(line, "RAW-") {
					continue
				}
				line = line[k+2:]
			}
			cmds = append(cmds, strings.NewReplacer(`\N`, "\n", `\R`, "\r", `\t`, "\t").Replace(line))
		}
	}
	return cmds
}

// The budget never truncates silently: whenever Decode returns no error under a
// tight time or byte budget, its forms equal those of the unlimited decode. A
// command the budget cuts short is reported as incomplete (and so refused).
func TestDecodeBudgetNeverTruncatesSilently(t *testing.T) {
	cmds := probeCommands(t)
	if len(cmds) < 250 {
		t.Fatalf("expected the review tables' commands, got %d", len(cmds))
	}
	defer func(tm time.Duration, by int) { limitTime, limitBytes = tm, by }(limitTime, limitBytes)
	var tight []time.Duration
	for x := 1.0; x < 3e6; x *= 1.4 {
		tight = append(tight, time.Duration(x))
	}
	var bytes []int
	for x := 1.0; x < 3e6; x *= 1.4 {
		bytes = append(bytes, int(x))
	}
	decodes, cut := 0, 0
	for _, c := range cmds {
		limitTime, limitBytes = time.Hour, MaxBytes
		full := Decode(c)
		want := decodedKey(full)
		for _, tm := range tight {
			limitTime, limitBytes = tm, MaxBytes
			d := Decode(c)
			decodes++
			if d.Err != nil {
				cut++
			} else if decodedKey(d) != want {
				t.Fatalf("time budget %v: no error, but the forms differ from the full decode of %q (full err: %v)", tm, c, full.Err)
			}
		}
		for _, by := range bytes {
			limitTime, limitBytes = time.Hour, by
			d := Decode(c)
			decodes++
			if d.Err != nil {
				cut++
			} else if decodedKey(d) != want {
				t.Fatalf("byte budget %d: no error, but the forms differ from the full decode of %q (full err: %v)", by, c, full.Err)
			}
		}
	}
	if cut == 0 {
		t.Fatal("no budget ever ran out: the test does not exercise the limits")
	}
	t.Logf("%d commands, %d decodes, %d cut short and reported incomplete", len(cmds), decodes, cut)
}
