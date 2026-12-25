package traffic

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// These tests pin the containment of the host name that DELETE
// /api/traffic/hosts passes to DeleteHostsExact (code-scanning alerts 29, 30,
// 31, 33, 34 and 35, refs #558): the name becomes legacyHostDir's directory,
// which stageTreesForArchive inspects and renames into the staging area, and
// restoreTrees (Rollback, or a failed Commit) inspects and renames back.

// withWindowsPathAliases runs the store with Windows' path rules switched on or
// off for the duration of the test, so the Windows-only refusals can be checked
// on any OS.
func withWindowsPathAliases(t *testing.T, on bool) {
	t.Helper()
	saved := windowsPathAliases
	windowsPathAliases = on
	t.Cleanup(func() { windowsPathAliases = saved })
}

// Win32 path normalisation drops trailing dots and spaces from a path element,
// and resolves an 8.3 short name to its long name. Each of these hosts would
// therefore name a store directory, the traffic root itself or another host's
// directory on Windows, so it must not get a legacy directory there. Device
// names are refused by filepath.IsLocal; see the Windows-only test.
func windowsAliasHosts() map[string]string {
	return map[string]string{
		"ca trailing dot":          "_ca.",
		"ca trailing dots":         "_ca...",
		"ca trailing dot space":    "_ca. .",
		"blobs trailing dot":       "_blobs.",
		"index trailing dot upper": "_INDEX.",
		"staging trailing dot":     "_delete_staging.",
		"staging short name":       "_DELET~1",
		"blobs short name":         "_BLOBS~1",
		"three dots is the root":   "...",
		"dots and spaces":          ". .",
		"host trailing dot":        "example.com.",
		"host short name":          "EXAMPL~1.COM",
		"short name lower":         "ab~12",
		"short name short ext":     "AB~1.C",
		"index dotless i":          "_ındex",
		"index dotless i upper":    "_ıNDEX",
		"staging dotless i":        "_delete_stagıng",
	}
}

func TestLegacyHostDirRefusesWindowsAliasesOnWindows(t *testing.T) {
	withWindowsPathAliases(t, true)
	f := newPathFixture(t)
	for name, host := range windowsAliasHosts() {
		t.Run(name, func(t *testing.T) {
			if dir, ok := f.tr.legacyHostDir(host); ok {
				t.Fatalf("legacyHostDir(%q)=%q; a Windows alias must have no legacy directory", host, dir)
			}
		})
	}
	// Ordinary hosts keep their trees.
	// "~" outside the 8.3 short-name shape is an ordinary long name.
	for _, host := range []string{"example.com", "api.example.com", "_private-host", "a.b-c_d", "1.2.3.4_8080",
		"a~b.example", "api~1.example.com", "longername~1", "ab~1.html5", "~1", "ab~"} {
		if _, ok := f.tr.legacyHostDir(host); !ok {
			t.Errorf("legacyHostDir(%q) refused an ordinary host", host)
		}
	}
}

// On other systems these names are plain, distinct directories, and deleting
// such a host keeps removing its tree as before.
func TestLegacyHostDirKeepsDistinctNamesElsewhere(t *testing.T) {
	withWindowsPathAliases(t, false)
	f := newPathFixture(t)
	for _, host := range []string{"_ca.", "_DELET~1", "example.com.", "EXAMPL~1.COM", "...", "_ındex"} {
		dir, ok := f.tr.legacyHostDir(host)
		if !ok {
			t.Errorf("legacyHostDir(%q) refused a name that is distinct on this system", host)
			continue
		}
		if filepath.Dir(dir) != filepath.Clean(f.root) || filepath.Base(dir) != host {
			t.Errorf("legacyHostDir(%q)=%q is not <root>/%s", host, dir, host)
		}
	}
}

// An NTFS alternate data stream ("name:stream") or a volume/UNC prefix needs a
// ":" or a separator, which sanitize replaces, so such a host is an ordinary,
// distinct name and never a store directory or a path outside the root.
func TestLegacyHostDirStreamAndPrefixNamesAreDistinctOnWindows(t *testing.T) {
	withWindowsPathAliases(t, true)
	f := newPathFixture(t)
	root := filepath.Clean(f.root)
	for _, host := range []string{"_ca:$DATA", "_ca::$INDEX_ALLOCATION", "_index:x", "_blobs::$DATA",
		`C:_ca`, `\\?\C:\x`, `\\server\share`, `\??\_ca`} {
		dir, ok := f.tr.legacyHostDir(host)
		if !ok {
			continue
		}
		base := filepath.Base(dir)
		if filepath.Dir(dir) != root || isStoreDirName(base) || strings.ContainsAny(base, `:\/?`) {
			t.Errorf("legacyHostDir(%q)=%q is not a distinct plain child of the root", host, dir)
		}
	}
}

// The 120-byte cut in sanitize can leave a trailing dot; the check runs on the
// name after the cut.
func TestLegacyHostDirRefusesTrailingDotLeftByTruncationOnWindows(t *testing.T) {
	withWindowsPathAliases(t, true)
	f := newPathFixture(t)
	host := strings.Repeat("a", 119) + ".bcd"
	if dir, ok := f.tr.legacyHostDir(host); ok {
		t.Fatalf("legacyHostDir(%q)=%q; the truncated name ends in a dot", host, dir)
	}
}

// storeSnapshot records the store's own directories (_index excepted, which
// SQLite writes to) so a test can check that a host delete left them alone.
func storeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	for _, d := range []string{"_blobs", "_ca"} {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if e.IsDir() {
				snap[rel] = "dir"
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			snap[rel] = string(raw)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

// Driven through DeleteHostsExact and the stage API, the entry points of the
// flagged flows: no Windows alias of a store directory is staged, committed
// (reaped) or rolled back, so the store's directories stay as they were.
func TestDeleteHostsExactLeavesStoreDirsAloneForWindowsAliases(t *testing.T) {
	withWindowsPathAliases(t, true)
	for name, host := range windowsAliasHosts() {
		for _, finish := range []string{"delete", "rollback", "commit"} {
			t.Run(name+"/"+finish, func(t *testing.T) {
				f := newPathFixture(t)
				if err := os.WriteFile(filepath.Join(f.root, "_ca", "ca.pem"), []byte("ca"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(f.root, "_blobs", "blob"), []byte("blob"), 0o600); err != nil {
					t.Fatal(err)
				}
				// On this OS the alias is a real, separate directory; if the
				// store picked it, the stage would show it moved.
				alias := filepath.Join(f.root, host)
				if err := os.MkdirAll(alias, 0o755); err != nil {
					t.Fatal(err)
				}
				store := storeSnapshot(t, f.root)
				before := f.snapshotOutsideRoot(t)
				switch finish {
				case "delete":
					if _, err := f.tr.DeleteHostsExact([]string{host}); err != nil {
						t.Fatal(err)
					}
				default:
					stage, err := f.tr.StageDeleteHostsExact([]string{host})
					if err != nil {
						t.Fatal(err)
					}
					if len(stage.moves) != 0 {
						t.Fatalf("staged %v for Windows alias %q", stage.moves, host)
					}
					if finish == "commit" {
						err = stage.Commit()
					} else {
						err = stage.Rollback()
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				f.tr.reaping.Wait()
				if _, err := os.Lstat(alias); err != nil {
					t.Fatalf("the alias directory %q was moved: %v", host, err)
				}
				if got := storeSnapshot(t, f.root); !reflect.DeepEqual(got, store) {
					t.Fatalf("store directories changed\nbefore: %v\nafter:  %v", store, got)
				}
				f.assertUntouched(t, before)
			})
		}
	}
}

// Alerts 33-35: restoreTrees runs on the in-memory moves when a stage is rolled
// back. If the source path is replaced by a symlink out of the store between
// staging and rollback, the restore refuses the occupied destination: it does
// not rename over the link and does not write through it.
func TestRollbackRefusesSourceReplacedBySymlink(t *testing.T) {
	f := newPathFixture(t)
	dir := f.mkHostTree(t, "victim.example")
	stage, err := f.tr.StageDeleteHostsExact([]string{"victim.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(stage.moves) != 1 {
		t.Fatalf("moves=%v", stage.moves)
	}
	staged := stage.moves[0].staged
	if err := os.Symlink(f.outside, dir); err != nil {
		t.Fatal(err)
	}
	before := f.snapshotOutsideRoot(t)
	if err := stage.Rollback(); err == nil || !strings.Contains(err.Error(), "restore destination already exists") {
		t.Fatalf("rollback over a planted symlink: err=%v", err)
	}
	f.assertUntouched(t, before)
	if got, err := os.Readlink(dir); err != nil || got != f.outside {
		t.Fatalf("the planted link was replaced: %q err=%v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(staged, "GET", "1-0001", "request.http")); err != nil || string(got) != "original" {
		t.Fatalf("the staged tree was not kept for inspection: %q err=%v", got, err)
	}
}

// Alerts 33-35, the other side: a staged item replaced by a symlink out of the
// store is renamed back as a link, never followed, and its target is untouched.
func TestRollbackMovesSwappedStagedItemBackAsALink(t *testing.T) {
	f := newPathFixture(t)
	dir := f.mkHostTree(t, "victim.example")
	stage, err := f.tr.StageDeleteHostsExact([]string{"victim.example"})
	if err != nil {
		t.Fatal(err)
	}
	staged := stage.moves[0].staged
	if err := os.RemoveAll(staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.outside, staged); err != nil {
		t.Fatal(err)
	}
	before := f.snapshotOutsideRoot(t)
	if err := stage.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.assertUntouched(t, before)
	if got, err := os.Readlink(dir); err != nil || got != f.outside {
		t.Fatalf("the staged link was not moved back as a link: %q err=%v", got, err)
	}
}
