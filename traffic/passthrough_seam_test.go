package traffic

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testing.Testing() is true in this process, so the guard is observed from a program built the
// way the product is: not as a test binary.
func TestPassthroughSeamPanicsOutsideTests(t *testing.T) {
	out, err := exec.Command("go", "run", "./testdata/passthroughseam").CombinedOutput()
	if err == nil {
		t.Fatalf("PassthroughHostForTest returned in a non-test binary: %s", out)
	}
	if !strings.Contains(string(out), "panic: traffic: PassthroughHostForTest is test-only") {
		t.Fatalf("non-test binary failed for another reason: %v\n%s", err, out)
	}
}

// No production file may call the seam.
func TestPassthroughSeamHasNoProductionCaller(t *testing.T) {
	scanned := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch n := d.Name(); {
			case n == "testdata", n == "node_modules", n != ".." && strings.HasPrefix(n, "."):
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			filepath.ToSlash(path) == "../traffic/passthrough_seam.go" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		if strings.Contains(string(b), "PassthroughHostForTest") {
			t.Errorf("%s refers to the test-only passthrough seam", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d Go files; the walk is not covering the module", scanned)
	}
}
