package evidenceid

import (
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
}

func TestLoadOrCreateKey(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadOrCreateKey(dir)
	if err != nil || len(k1) != keyBytes {
		t.Fatalf("create: %v (%d bytes)", err, len(k1))
	}
	fi, err := os.Stat(filepath.Join(dir, KeyFilename))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi.Mode(), err)
	}
	k2, err := LoadOrCreateKey(dir)
	if err != nil || string(k1) != string(k2) {
		t.Fatal("the key is not persisted")
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFilename), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("a malformed key must be an error, not replaced")
	}
}
