package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// ADR 0016 (issue 118, KATA-01) is the threat model for isolated execution. It stays useful only while what it says
// about the code can be found in the code. These tests pin the parts a reader follows: the tests it cites, the
// files and lines it points at, and the link from each invariant to its test mapping. They do not pin what a line
// says (that would break on every unrelated edit); the symbol name in the prose is the stable key.

const kataADRPath = "docs/adr/0016-isolated-execution-threat-model.md"

func readKataADR(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", kataADRPath))
	if err != nil {
		t.Fatalf("read %s: %v", kataADRPath, err)
	}
	return string(b)
}

// kataADRSection returns the text from the heading that starts with prefix up to the next "## " heading.
func kataADRSection(t *testing.T, doc, prefix string) string {
	t.Helper()
	i := strings.Index(doc, "\n## "+prefix)
	if i < 0 {
		t.Fatalf("%s has no section %q", kataADRPath, prefix)
	}
	rest := doc[i+1:]
	if j := strings.Index(rest[3:], "\n## "); j >= 0 {
		rest = rest[:j+3]
	}
	return rest
}

// TestKataADRCitedTestsExist: every `TestName` the ADR cites is declared in a _test.go file of this repository.
func TestKataADRCitedTestsExist(t *testing.T) {
	doc := readKataADR(t)
	cited := map[string]bool{}
	for _, m := range regexp.MustCompile("`(Test[A-Za-z0-9_]+)`").FindAllStringSubmatch(doc, -1) {
		cited[m[1]] = true
	}
	if len(cited) < 40 {
		t.Fatalf("expected the ADR to cite many tests, found %d", len(cited))
	}
	declared := declaredTestNames(t, filepath.Join(".."))
	for name := range cited {
		if !declared[name] {
			t.Errorf("%s cites %s, which is not declared in any _test.go file", kataADRPath, name)
		}
	}
	// a shorthand such as `...ScopedName` cannot be checked; the ADR must name tests in full
	if m := regexp.MustCompile("`\\.\\.\\.[A-Za-z0-9_]+`").FindString(doc); m != "" {
		t.Errorf("%s abbreviates a test name (%s); cite the full name", kataADRPath, m)
	}
}

// TestKataADRCodeReferencesResolve: every `dir/file.ext:N[-M]` reference names a file of this repository and a
// line that exists. References into the Norma SDK (`Norma/...`) are outside this repository and skipped. A
// reference without a directory (`customtool.go:153`) is refused: it cannot be followed.
func TestKataADRCodeReferencesResolve(t *testing.T) {
	doc := readKataADR(t)
	ref := regexp.MustCompile("`([A-Za-z0-9_./-]+\\.(?:go|md|yml|yaml|json)):(\\d+)(?:-(\\d+))?`")
	refs := ref.FindAllStringSubmatch(doc, -1)
	if len(refs) < 30 {
		t.Fatalf("expected the ADR to carry many code references, found %d", len(refs))
	}
	lines := map[string]int{}
	for _, m := range refs {
		path := m[1]
		if strings.HasPrefix(path, "Norma/") {
			continue
		}
		if !strings.Contains(path, "/") {
			// a file at the repository root (docker-compose.yml) is fine; a bare name such as customtool.go is not
			if _, err := os.Stat(filepath.Join("..", path)); err != nil {
				t.Errorf("reference %s:%s has no directory and is not a file at the repository root", path, m[2])
				continue
			}
		}
		n, ok := lines[path]
		if !ok {
			b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(path)))
			if err != nil {
				t.Errorf("reference %s:%s: %v", path, m[2], err)
				lines[path] = -1
				continue
			}
			n = strings.Count(string(b), "\n")
			lines[path] = n
		}
		if n < 0 {
			continue
		}
		for _, g := range m[2:] {
			if g == "" {
				continue
			}
			l, _ := strconv.Atoi(g)
			if l < 1 || l > n {
				t.Errorf("reference %s:%s: the file has %d lines", path, strings.Join(m[2:], "-"), n)
			}
		}
		if m[3] != "" {
			a, _ := strconv.Atoi(m[2])
			b, _ := strconv.Atoi(m[3])
			if b < a {
				t.Errorf("reference %s:%s-%s runs backwards", path, m[2], m[3])
			}
		}
	}
}

// TestKataADRInvariantsAreMapped: every ISO-NN invariant and FC requirement defined in the requirements section
// has a row in the requirement-to-test table, and the table names no identifier the requirements do not define.
func TestKataADRInvariantsAreMapped(t *testing.T) {
	doc := readKataADR(t)
	reqs := kataADRSection(t, doc, "6.")
	mapping := kataADRSection(t, doc, "9.")
	idRe := regexp.MustCompile(`(?m)^\| \*{0,2}((?:ISO-\d{2})|(?:FC\d+))\b`)
	defined := map[string]bool{}
	for _, m := range idRe.FindAllStringSubmatch(reqs, -1) {
		if defined[m[1]] {
			t.Errorf("%s defines %s twice", kataADRPath, m[1])
		}
		defined[m[1]] = true
	}
	iso := 0
	for id := range defined {
		if strings.HasPrefix(id, "ISO-") {
			iso++
		}
	}
	if iso < 10 || len(defined)-iso < 10 {
		t.Fatalf("expected the requirements section to define ISO and FC identifiers, found %d ISO and %d FC", iso, len(defined)-iso)
	}
	mapped := map[string]bool{}
	for _, m := range idRe.FindAllStringSubmatch(mapping, -1) {
		mapped[m[1]] = true
	}
	var missing, unknown []string
	for id := range defined {
		if !mapped[id] {
			missing = append(missing, id)
		}
	}
	for id := range mapped {
		if !defined[id] {
			unknown = append(unknown, id)
		}
	}
	sort.Strings(missing)
	sort.Strings(unknown)
	if len(missing) > 0 {
		t.Errorf("requirements without a row in the test mapping: %s", strings.Join(missing, ", "))
	}
	if len(unknown) > 0 {
		t.Errorf("test mapping rows for identifiers the requirements do not define: %s", strings.Join(unknown, ", "))
	}
}

// TestKataADRStatesWhatItDoesNotKnow: the ADR keeps its limits visible. It must still say that the isolation
// strength of Kata/KVM was not measured and must name the LAB exception; deleting either would turn it into a claim.
func TestKataADRStatesWhatItDoesNotKnow(t *testing.T) {
	doc := readKataADR(t)
	for _, want := range []string{"LAB", "hypervisor", "not measured", "mock"} {
		if !strings.Contains(doc, want) {
			t.Errorf("%s no longer mentions %q", kataADRPath, want)
		}
	}
	if !strings.Contains(doc, "Status:") || !strings.Contains(doc, "Proposed") {
		t.Errorf("%s lost its status line", kataADRPath)
	}
}

// declaredTestNames returns the Test functions declared under root.
func declaredTestNames(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, m := range decl.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
