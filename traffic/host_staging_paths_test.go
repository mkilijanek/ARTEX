package traffic

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// These tests pin that deleting hosts (stageTrees / restoreTrees, the journal
// replay in RecoverHostDeleteStages) only ever touches paths inside the traffic
// root, whatever a host is called and whatever a journal on disk says. Every
// test runs in its own temporary directory: <base>/traffic is the store and
// <base>/outside, <base>/sentinel.txt are bystanders that must stay byte-for-byte
// identical, with nothing new created next to the store.

type pathFixture struct {
	base    string
	root    string
	outside string
	tr      *Traffic
}

func newPathFixture(t *testing.T) *pathFixture {
	t.Helper()
	base := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	root := filepath.Join(base, "traffic")
	outside := filepath.Join(base, "outside")
	for dir, files := range map[string]map[string]string{
		outside:                          {"secret.txt": "secret", filepath.Join("victimdir", "inner.txt"): "inner"},
		filepath.Join(base, "decoy-dir"): {"keep.txt": "keep"},
	} {
		for name, content := range files {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(base, "sentinel.txt"), []byte("sentinel"), 0o644); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(root, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return &pathFixture{base: base, root: root, outside: outside, tr: tr}
}

// snapshotOutsideRoot records everything under base except the store itself,
// without following symlinks: type, content of regular files, symlink targets.
func (f *pathFixture) snapshotOutsideRoot(t *testing.T) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(f.base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == f.root {
			return filepath.SkipDir
		}
		rel, _ := filepath.Rel(f.base, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			snap[rel] = "link:" + target
		case d.IsDir():
			snap[rel] = "dir"
		default:
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			snap[rel] = "file:" + string(raw)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func (f *pathFixture) assertUntouched(t *testing.T, before map[string]string) {
	t.Helper()
	if after := f.snapshotOutsideRoot(t); !reflect.DeepEqual(before, after) {
		t.Fatalf("paths outside the traffic root changed\nbefore: %v\nafter:  %v", before, after)
	}
}

func (f *pathFixture) mkHostTree(t *testing.T, host string) string {
	t.Helper()
	dir, ok := f.tr.legacyHostDir(host)
	if !ok {
		t.Fatalf("host %q has no legacy directory", host)
	}
	if err := os.MkdirAll(filepath.Join(dir, "GET", "1-0001"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "GET", "1-0001", "request.http"), []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func hostileHosts(outside string) map[string]string {
	return map[string]string{
		"dot":                ".",
		"dotdot":             "..",
		"empty":              "",
		"traversal":          "../outside",
		"deep traversal":     strings.Repeat("../", 100) + "outside",
		"inner traversal":    "foo/../../outside",
		"traversal victim":   "../decoy-dir",
		"windows traversal":  `..\outside`,
		"absolute outside":   outside,
		"absolute passwd":    "/etc/passwd",
		"absolute root":      "/",
		"separator":          "a/b/c",
		"colon":              "a:b",
		"nul":                "a\x00b",
		"nul only":           "\x00",
		"nul after traverse": "../outside\x00",
		"very long":          strings.Repeat("a", 300),
		"very long traverse": "../" + strings.Repeat("b", 5000),
		"unicode":            "пример.例え.🙂",
		"fullwidth dots":     "．．／outside",
		"rtl override":       "‮evil",
		"newline":            "a\nb",
		"store dir":          "_delete_staging",
		"store dir case":     "_INDEX",
		"store blobs":        "_blobs",
		"tilde":              "~",
		"space":              " ",
	}
}

func TestLegacyHostDirIsAlwaysADirectChildOfTheRoot(t *testing.T) {
	f := newPathFixture(t)
	root := filepath.Clean(f.root)
	for name, host := range hostileHosts(f.outside) {
		t.Run(name, func(t *testing.T) {
			dir, ok := f.tr.legacyHostDir(host)
			if !ok {
				return
			}
			if filepath.Dir(dir) != root {
				t.Fatalf("legacyHostDir(%q)=%q is not a direct child of %q", host, dir, root)
			}
			if b := filepath.Base(dir); b == "." || b == ".." || strings.ContainsAny(b, `/\`) {
				t.Fatalf("legacyHostDir(%q)=%q has an unsafe base name", host, dir)
			}
		})
	}
}

func TestStageDeleteHostsExactHostileHostsStayInsideRoot(t *testing.T) {
	for name, host := range hostileHosts("") {
		for _, finish := range []string{"rollback", "commit"} {
			t.Run(name+"/"+finish, func(t *testing.T) {
				f := newPathFixture(t)
				if name == "absolute outside" {
					host = f.outside
				}
				before := f.snapshotOutsideRoot(t)
				stage, err := f.tr.StageDeleteHostsExact([]string{host})
				if err == nil {
					if finish == "commit" {
						err = stage.Commit()
					} else {
						err = stage.Rollback()
					}
					if err != nil {
						t.Fatalf("%s: %v", finish, err)
					}
				}
				f.tr.reaping.Wait()
				f.assertUntouched(t, before)
			})
		}
	}
}

func TestStageDeleteHostsExactStagesLongAndUnicodeHostsInsideRoot(t *testing.T) {
	for name, host := range map[string]string{
		"very long": strings.Repeat("a", 300),
		"unicode":   "пример.例え.🙂",
	} {
		t.Run(name, func(t *testing.T) {
			f := newPathFixture(t)
			dir := f.mkHostTree(t, host)
			before := f.snapshotOutsideRoot(t)
			stage, err := f.tr.StageDeleteHostsExact([]string{host})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(dir); !os.IsNotExist(err) {
				t.Fatalf("host tree was not staged: %v", err)
			}
			if err := stage.Rollback(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "GET", "1-0001", "request.http")); err != nil || string(got) != "original" {
				t.Fatalf("restored content=%q err=%v", got, err)
			}
			f.assertUntouched(t, before)
		})
	}
}

// A host directory that is a symlink out of the store is moved as a link: the
// rename never follows it, and neither does the background removal.
func TestStageDeleteHostsExactSymlinkedHostDirDoesNotTouchTarget(t *testing.T) {
	for _, target := range []string{"outside", "decoy-dir", ".."} {
		for _, finish := range []string{"rollback", "commit"} {
			t.Run(strings.TrimLeft(target, ".")+"/"+finish, func(t *testing.T) {
				f := newPathFixture(t)
				link := filepath.Join(f.root, "linkhost")
				if err := os.Symlink(filepath.Join(f.base, target), link); err != nil {
					t.Fatal(err)
				}
				before := f.snapshotOutsideRoot(t)
				stage, err := f.tr.StageDeleteHostsExact([]string{"linkhost"})
				if err != nil {
					t.Fatal(err)
				}
				if finish == "commit" {
					err = stage.Commit()
				} else {
					err = stage.Rollback()
				}
				if err != nil {
					t.Fatal(err)
				}
				f.tr.reaping.Wait()
				f.assertUntouched(t, before)
				if finish == "rollback" {
					if got, err := os.Readlink(link); err != nil || got != filepath.Join(f.base, target) {
						t.Fatalf("link not restored as a link: %q err=%v", got, err)
					}
				}
			})
		}
	}
}

func writeTestJournal(t *testing.T, stageDir string, moves ...hostDeleteStageMove) {
	t.Helper()
	raw, err := json.Marshal(hostDeleteStageJournal{Version: 1, Moves: moves})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, hostDeleteStageJournalName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *pathFixture) newStageDir(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(f.root, "_delete_staging", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func rootEntries(t *testing.T, root string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		names = append(names, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	return names
}

// A journal is replayed after a crash and lives on disk, so it is input. Every
// entry that names a path outside the store (lexically or through a symlink)
// must be rejected before anything is renamed.
func TestRecoverHostDeleteStagesTamperedJournalStaysInsideRoot(t *testing.T) {
	type tamper struct {
		name  string
		setup func(t *testing.T, f *pathFixture, stageDir string) hostDeleteStageMove
	}
	payload := func(t *testing.T, stageDir string) string {
		p := filepath.Join(stageDir, "0-payload")
		if err := os.WriteFile(p, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []tamper{
		{"source traverses out", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "..", "outside", "victim"), Staged: payload(t, s)}
		}},
		{"source absolute outside", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.outside, "victim"), Staged: payload(t, s)}
		}},
		{"source is the base", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: f.base, Staged: payload(t, s)}
		}},
		{"source empty", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: "", Staged: payload(t, s)}
		}},
		{"source with NUL", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "a\x00b"), Staged: payload(t, s)}
		}},
		{"source very long", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, strings.Repeat("x", 5000)), Staged: payload(t, s)}
		}},
		{"source through a symlink out of the root", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			if err := os.Symlink(f.outside, filepath.Join(f.root, "escape")); err != nil {
				t.Fatal(err)
			}
			return hostDeleteStageMove{Source: filepath.Join(f.root, "escape", "victim"), Staged: payload(t, s)}
		}},
		{"staged traverses out", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(s, "..", "..", "..", "..", "outside", "secret.txt")}
		}},
		{"staged absolute outside", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(f.outside, "secret.txt")}
		}},
		{"staged inside the root but outside the stage", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(f.root, "_ca")}
		}},
		{"staged through a symlink out of the stage", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			if err := os.Symlink(f.outside, filepath.Join(s, "link")); err != nil {
				t.Fatal(err)
			}
			return hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(s, "link", "secret.txt")}
		}},
		{"staged directory through a symlink out of the stage", func(t *testing.T, f *pathFixture, s string) hostDeleteStageMove {
			if err := os.Symlink(f.outside, filepath.Join(s, "link")); err != nil {
				t.Fatal(err)
			}
			return hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(s, "link", "victimdir")}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newPathFixture(t)
			stageDir := f.newStageDir(t, "hosts-tampered")
			move := c.setup(t, f, stageDir)
			writeTestJournal(t, stageDir, move)
			before := f.snapshotOutsideRoot(t)
			entriesBefore := rootEntries(t, f.root)
			recoverErr := f.tr.RecoverHostDeleteStages(nil)
			f.assertUntouched(t, before)
			if recoverErr == nil {
				t.Fatal("recovery accepted a journal entry that points outside the store")
			}
			if after := rootEntries(t, f.root); !reflect.DeepEqual(entriesBefore, after) {
				t.Fatalf("store layout changed by a rejected journal\nbefore: %v\nafter:  %v", entriesBefore, after)
			}
		})
	}
}

// A staging entry that is itself a symlink is not a stage directory: its
// journal must not be read, let alone replayed.
func TestRecoverHostDeleteStagesIgnoresSymlinkedStageDir(t *testing.T) {
	f := newPathFixture(t)
	writeTestJournal(t, f.outside, hostDeleteStageMove{
		Source: filepath.Join(f.root, "from-outside"),
		Staged: filepath.Join(f.outside, "secret.txt"),
	})
	if err := os.MkdirAll(filepath.Join(f.root, "_delete_staging"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.outside, filepath.Join(f.root, "_delete_staging", "hosts-link")); err != nil {
		t.Fatal(err)
	}
	before := f.snapshotOutsideRoot(t)
	if err := f.tr.RecoverHostDeleteStages(nil); err != nil {
		t.Fatal(err)
	}
	f.assertUntouched(t, before)
	if _, err := os.Lstat(filepath.Join(f.root, "from-outside")); !os.IsNotExist(err) {
		t.Fatalf("a symlinked stage directory was replayed: %v", err)
	}
}

// Finishing a committed stage removes the stage directory; a symlink inside it
// is unlinked, never followed.
func TestRecoverHostDeleteStagesCommittedRemovalDoesNotFollowSymlinks(t *testing.T) {
	f := newPathFixture(t)
	stageDir := f.newStageDir(t, "hosts-committed")
	if err := os.Symlink(f.outside, filepath.Join(stageDir, "link")); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(hostDeleteStageJournal{Version: 1, ArchiveID: 5, TaskID: 6})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, hostDeleteStageJournalName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.snapshotOutsideRoot(t)
	if err := f.tr.RecoverHostDeleteStages(func(a, tk int64) (bool, error) { return a == 5 && tk == 6, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stageDir); !os.IsNotExist(err) {
		t.Fatalf("committed stage directory remains: %v", err)
	}
	f.assertUntouched(t, before)
}

// ".." after a symlink is resolved by the kernel against the link's target, not
// lexically, so a journal path that contains one must be refused outright.
func TestRecoverHostDeleteStagesRefusesDotDotAfterSymlink(t *testing.T) {
	t.Run("source", func(t *testing.T) {
		f := newPathFixture(t)
		stageDir := f.newStageDir(t, "hosts-dotdot")
		if err := os.Symlink(filepath.Join(f.outside, "victimdir"), filepath.Join(f.root, "escape")); err != nil {
			t.Fatal(err)
		}
		staged := filepath.Join(stageDir, "0-payload")
		if err := os.WriteFile(staged, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeTestJournal(t, stageDir, hostDeleteStageMove{Source: f.root + "/escape/../planted", Staged: staged})
		before := f.snapshotOutsideRoot(t)
		if err := f.tr.RecoverHostDeleteStages(nil); err == nil {
			t.Fatal("recovery accepted a source path with .. after a symlink")
		}
		f.assertUntouched(t, before)
	})
	t.Run("staged", func(t *testing.T) {
		f := newPathFixture(t)
		stageDir := f.newStageDir(t, "hosts-dotdot")
		if err := os.Symlink(f.outside, filepath.Join(stageDir, "link")); err != nil {
			t.Fatal(err)
		}
		writeTestJournal(t, stageDir, hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: stageDir + "/link/../sentinel.txt"})
		before := f.snapshotOutsideRoot(t)
		if err := f.tr.RecoverHostDeleteStages(nil); err == nil {
			t.Fatal("recovery accepted a staged path with .. after a symlink")
		}
		f.assertUntouched(t, before)
		if _, err := os.Lstat(filepath.Join(f.root, "stolen")); !os.IsNotExist(err) {
			t.Fatalf("a file outside the store was moved into it: %v", err)
		}
	})
}

// Recovery only accepts the shape stageTreesForArchive writes: a direct child of
// the root and a direct child of the stage directory, both already clean.
func TestRecoverHostDeleteStagesRefusesPathsThatAreNotDirectChildren(t *testing.T) {
	cases := map[string]func(f *pathFixture, s string) hostDeleteStageMove{
		"source nested": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "a", "b"), Staged: filepath.Join(s, "0-payload")}
		},
		"source with dot segment": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: f.root + "/./planted", Staged: filepath.Join(s, "0-payload")}
		},
		"source with trailing slash": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: f.root + "/planted/", Staged: filepath.Join(s, "0-payload")}
		},
		"source is the root": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: f.root, Staged: filepath.Join(s, "0-payload")}
		},
		"staged nested": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "planted"), Staged: filepath.Join(s, "sub", "0-payload")}
		},
		"staged with dot segment": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "planted"), Staged: s + "/./0-payload"}
		},
		"staged is the stage": func(f *pathFixture, s string) hostDeleteStageMove {
			return hostDeleteStageMove{Source: filepath.Join(f.root, "planted"), Staged: s}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPathFixture(t)
			stageDir := f.newStageDir(t, "hosts-shape")
			if err := os.MkdirAll(filepath.Join(stageDir, "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "0-payload"), []byte("payload"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageDir, "sub", "0-payload"), []byte("payload"), 0o644); err != nil {
				t.Fatal(err)
			}
			writeTestJournal(t, stageDir, mk(f, stageDir))
			entriesBefore := rootEntries(t, f.root)
			if err := f.tr.RecoverHostDeleteStages(nil); err == nil {
				t.Fatal("recovery accepted a path that is not a direct child")
			}
			if after := rootEntries(t, f.root); !reflect.DeepEqual(entriesBefore, after) {
				t.Fatalf("store layout changed by a rejected journal\nbefore: %v\nafter:  %v", entriesBefore, after)
			}
		})
	}
}

// _delete_staging is a real directory or nothing: when it is a symlink it is not
// listed, replayed from, deleted through or written into, by recovery or by a
// normal host delete.
func TestStagingParentSymlinkIsNeverFollowed(t *testing.T) {
	linkStaging := func(t *testing.T, f *pathFixture) string {
		ext := filepath.Join(f.base, "decoy-dir")
		if err := os.MkdirAll(filepath.Join(ext, "hosts-x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ext, "hosts-x", "data"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(f.root, "_delete_staging")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ext, filepath.Join(f.root, "_delete_staging")); err != nil {
			t.Fatal(err)
		}
		return ext
	}
	t.Run("recovery", func(t *testing.T) {
		f := newPathFixture(t)
		linkStaging(t, f)
		s := filepath.Join(f.root, "_delete_staging", "hosts-x")
		writeTestJournal(t, s, hostDeleteStageMove{Source: filepath.Join(f.root, "stolen"), Staged: filepath.Join(s, "data")})
		before := f.snapshotOutsideRoot(t)
		if err := f.tr.RecoverHostDeleteStages(nil); err == nil {
			t.Fatal("recovery accepted a symlinked staging directory")
		}
		f.assertUntouched(t, before)
		if _, err := os.Lstat(filepath.Join(f.root, "stolen")); !os.IsNotExist(err) {
			t.Fatalf("a file outside the store was moved into it: %v", err)
		}
	})
	t.Run("recovery of a committed stage", func(t *testing.T) {
		f := newPathFixture(t)
		linkStaging(t, f)
		s := filepath.Join(f.root, "_delete_staging", "hosts-x")
		raw, err := json.Marshal(hostDeleteStageJournal{Version: 1, ArchiveID: 5, TaskID: 6})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s, hostDeleteStageJournalName), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		before := f.snapshotOutsideRoot(t)
		_ = f.tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) { return true, nil })
		f.assertUntouched(t, before)
	})
	t.Run("host delete", func(t *testing.T) {
		f := newPathFixture(t)
		linkStaging(t, f)
		dir := f.mkHostTree(t, "victim.example")
		before := f.snapshotOutsideRoot(t)
		stage, err := f.tr.StageDeleteHostsExact([]string{"victim.example"})
		if err == nil {
			_ = stage.Rollback()
			t.Fatal("a host delete staged into a symlinked staging directory")
		}
		f.tr.reaping.Wait()
		f.assertUntouched(t, before)
		if _, err := os.Lstat(filepath.Join(dir, "GET", "1-0001", "request.http")); err != nil {
			t.Fatalf("the host tree left the store: %v", err)
		}
	})
}

// The store's own directories are never host trees, so a journal entry that
// names one as its source (or as a staged item) is refused whether or not the
// directory exists at the time: restoring into a missing one would plant the
// staged item inside the store's own layout.
func TestRecoverHostDeleteStagesRefusesStoreDirectories(t *testing.T) {
	for _, name := range []string{"_index", "_blobs", "_ca", "_delete_staging", "_INDEX", "_Blobs", "_cA", "_Delete_Staging"} {
		for _, field := range []string{"source", "staged"} {
			t.Run(name+"/"+field, func(t *testing.T) {
				f := newPathFixture(t)
				// _ca and _blobs hold nothing here; removing them makes the
				// "missing store directory" case real for the exact spellings.
				for _, gone := range []string{"_ca", "_blobs"} {
					if err := os.RemoveAll(filepath.Join(f.root, gone)); err != nil {
						t.Fatal(err)
					}
				}
				stageDir := f.newStageDir(t, "hosts-reserved")
				payload := filepath.Join(stageDir, "0-payload")
				if err := os.WriteFile(payload, []byte("payload"), 0o644); err != nil {
					t.Fatal(err)
				}
				move := hostDeleteStageMove{Source: filepath.Join(f.root, name), Staged: payload}
				if field == "staged" {
					move = hostDeleteStageMove{Source: filepath.Join(f.root, "planted"), Staged: filepath.Join(stageDir, name)}
					if err := os.WriteFile(move.Staged, []byte("payload"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				writeTestJournal(t, stageDir, move)
				before := f.snapshotOutsideRoot(t)
				entriesBefore := rootEntries(t, f.root)
				err := f.tr.RecoverHostDeleteStages(nil)
				if err == nil || !strings.Contains(err.Error(), "out-of-bounds") {
					t.Fatalf("recovery did not refuse a store directory name: %v", err)
				}
				f.assertUntouched(t, before)
				if after := rootEntries(t, f.root); !reflect.DeepEqual(entriesBefore, after) {
					t.Fatalf("store layout changed by a rejected journal\nbefore: %v\nafter:  %v", entriesBefore, after)
				}
			})
		}
	}
}
