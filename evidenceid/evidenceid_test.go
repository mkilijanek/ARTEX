package evidenceid

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicIDs(t *testing.T) {
	key.Store(nil)
	raw := strings.Repeat("ab", 32)
	if got := Public(raw); got != "" {
		t.Fatalf("no key installed: want no ID, got %q", got)
	}
	SetKey([]byte(strings.Repeat("k", 32)))
	a := Public(raw)
	if !strings.HasPrefix(a, Prefix) || len(a) != len(Prefix)+32 || strings.Contains(a, raw) {
		t.Fatalf("malformed public ID %q", a)
	}
	if Public(raw) != a {
		t.Fatal("public ID is not deterministic")
	}
	if Public(strings.Repeat("cd", 32)) == a {
		t.Fatal("distinct raw IDs share a public ID")
	}
	if Public("") != "" {
		t.Fatal("empty raw ID must map to no ID")
	}
	SetKey([]byte(strings.Repeat("r", 32)))
	if Public(raw) == a {
		t.Fatal("rotating the key must change the public ID")
	}
	SetKey(nil)
	if Public(raw) != "" {
		t.Fatal("an uninstalled key must serve no ID")
	}
}

// TestKeyFiles: creation is atomic and exclusive, the file is 0600, an empty or
// short file reads as missing (never valid), and a replace is atomic.
func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, KeyFilename)
	if _, err := ReadKey(path); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("absent key: %v", err)
	}
	k1, _ := NewKey()
	if err := CreateKey(path, k1); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi.Mode(), err)
	}
	if got, err := ReadKey(path); err != nil || string(got) != string(k1) {
		t.Fatal("the key does not read back")
	}
	k2, _ := NewKey()
	if err := CreateKey(path, k2); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("a second create must not replace the key: %v", err)
	}
	if got, _ := ReadKey(path); string(got) != string(k1) {
		t.Fatal("the key changed under a second create")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "."+KeyFilename+".tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := ReplaceKey(path, k2); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadKey(path); string(got) != string(k2) {
		t.Fatal("replace did not take")
	}
	for name, body := range map[string]string{"empty": "", "short": "abcd", "garbage": "zz"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadKey(path); !errors.Is(err, ErrKeyMissing) {
			t.Errorf("%s key file must read as missing, got %v", name, err)
		}
	}
}
