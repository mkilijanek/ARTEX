package server

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	pgdb "github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// Crash recovery trusts nothing in a journal file. The destructive decisions (which hosts to delete, which
// transcripts to move back) come from the archive package's manifest, and the package is first tied to the database
// row of the archive: managed path, SHA-256, task id and format version (#941, #942).

const (
	mArchive = int64(31)
	mTask    = int64(77)
	mExp     = int64(5)
)

type manifestFixture struct {
	*journalFixture
	archive *pgdb.TaskArchive
}

func newManifestFixture(t *testing.T, hosts ...string) *manifestFixture {
	t.Helper()
	f := &manifestFixture{journalFixture: newJournalFixture(t)}
	payload := t.TempDir()
	if err := os.MkdirAll(filepath.Join(payload, "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	snap := &pgdb.TaskArchiveSnapshot{
		FormatVersion: 2, CreatedAt: time.Now().UTC(), TaskID: mTask, ExplorationID: mExp,
		SourceTaskIDs: []int64{mTask}, Hosts: hosts, ExclusiveHosts: hosts,
		Tables:     map[string]json.RawMessage{"findings": json.RawMessage(`[{"id":1,"note":"task_id"}]`)},
		DataCounts: map[string]int64{}, AggregateStats: map[string]any{},
	}
	path := taskArchivePath(f.data, mArchive, strconv.FormatInt(mTask, 10))
	_, _, sum, err := writeTaskArchivePackage(path, payload, snap)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f.archive = &pgdb.TaskArchive{ID: mArchive, TaskID: mTask, FormatVersion: 2, ArchivePath: path, SHA256: sum, ArchivedAt: &now}
	return f
}

func TestReadVerifiedArchiveManifest(t *testing.T) {
	f := newManifestFixture(t, "a.example", "b.example")
	m, err := readVerifiedArchiveManifest(f.data, f.archive)
	if err != nil {
		t.Fatal(err)
	}
	if m.TaskID != mTask || m.ExplorationID != mExp || m.FormatVersion != 2 || strings.Join(m.ExclusiveHosts, ",") != "a.example,b.example" {
		t.Errorf("manifest = %+v", m)
	}
}

func TestReadVerifiedArchiveManifestRefusesWhatTheRowDoesNotConfirm(t *testing.T) {
	mut := func(f func(a *pgdb.TaskArchive)) func(*manifestFixture) *pgdb.TaskArchive {
		return func(m *manifestFixture) *pgdb.TaskArchive { a := *m.archive; f(&a); return &a }
	}
	cases := map[string]func(*manifestFixture) *pgdb.TaskArchive{
		"nil row":            func(*manifestFixture) *pgdb.TaskArchive { return nil },
		"empty checksum":     mut(func(a *pgdb.TaskArchive) { a.SHA256 = "" }),
		"wrong checksum":     mut(func(a *pgdb.TaskArchive) { a.SHA256 = strings.Repeat("0", 64) }),
		"malformed checksum": mut(func(a *pgdb.TaskArchive) { a.SHA256 = "zz" }),
		"other task":         mut(func(a *pgdb.TaskArchive) { a.TaskID = mTask + 1 }),
		"other format":       mut(func(a *pgdb.TaskArchive) { a.FormatVersion = 3 }),
		"zero format":        mut(func(a *pgdb.TaskArchive) { a.FormatVersion = 0 }),
		"empty path":         mut(func(a *pgdb.TaskArchive) { a.ArchivePath = "" }),
		"foreign path": mut(func(a *pgdb.TaskArchive) {
			a.ArchivePath = filepath.Join(filepath.Dir(a.ArchivePath), "..", "x.tar.zst")
		}),
		"other archive's name": mut(func(a *pgdb.TaskArchive) { a.ID = mArchive + 1 }),
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			if _, err := readVerifiedArchiveManifest(f.data, build(f)); err == nil {
				t.Error("accepted")
			}
		})
	}
	t.Run("package is a link", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		real := f.archive.ArchivePath + ".real"
		if err := os.Rename(f.archive.ArchivePath, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, f.archive.ArchivePath); err != nil {
			t.Fatal(err)
		}
		if _, err := readVerifiedArchiveManifest(f.data, f.archive); err == nil {
			t.Error("a linked package was accepted")
		}
	})
	t.Run("package missing", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		os.Remove(f.archive.ArchivePath)
		if _, err := readVerifiedArchiveManifest(f.data, f.archive); err == nil {
			t.Error("a missing package was accepted")
		}
	})
	t.Run("package replaced by another with a forged manifest", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		forged := newManifestFixture(t, "a.example", "victim.example")
		b, err := os.ReadFile(forged.archive.ArchivePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.archive.ArchivePath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readVerifiedArchiveManifest(f.data, f.archive); err == nil {
			t.Error("a package that does not match the stored checksum was accepted")
		}
	})
}

// rawPackage writes a zstd tar with the given manifest entries and returns a row whose checksum matches it, so only
// the manifest itself can be refused.
func rawPackage(t *testing.T, f *manifestFixture, manifests ...string) *pgdb.TaskArchive {
	t.Helper()
	path := f.archive.ArchivePath
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := zstd.NewWriter(file)
	tw := tar.NewWriter(enc)
	for _, m := range manifests {
		tw.WriteHeader(&tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(m))})
		tw.Write([]byte(m))
	}
	tw.Close()
	enc.Close()
	file.Close()
	a := *f.archive
	a.SHA256 = fileSHA256(t, path)
	return &a
}

func TestReadVerifiedArchiveManifestRefusesMalformedManifests(t *testing.T) {
	good := `{"format_version":2,"task_id":77,"exploration_id":5,"exclusive_hosts":["a.example"],"tables":{"x":[1,{"y":[2]}]}}`
	cases := map[string][]string{
		"no manifest":          {},
		"two manifests":        {good, good},
		"not an object":        {`[1]`},
		"task missing":         {`{"format_version":2,"exploration_id":5,"exclusive_hosts":[]}`},
		"exploration missing":  {`{"format_version":2,"task_id":77,"exclusive_hosts":[]}`},
		"hosts missing":        {`{"format_version":2,"task_id":77,"exploration_id":5}`},
		"repeated key":         {`{"format_version":2,"task_id":77,"task_id":77,"exploration_id":5,"exclusive_hosts":[]}`},
		"negative exploration": {`{"format_version":2,"task_id":77,"exploration_id":-1,"exclusive_hosts":[]}`},
		"truncated":            {good[:len(good)-12]},
	}
	for name, ms := range cases {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			if _, err := readVerifiedArchiveManifest(f.data, rawPackage(t, f, ms...)); err == nil {
				t.Error("accepted")
			}
		})
	}
	f := newManifestFixture(t, "a.example")
	m, err := readVerifiedArchiveManifest(f.data, rawPackage(t, f, good))
	if err != nil || m.ExplorationID != 5 || len(m.ExclusiveHosts) != 1 {
		t.Errorf("a well-formed manifest with nested tables was refused: %+v %v", m, err)
	}
}

func TestTrafficArchiveOutcomeReadsHostsFromTheVerifiedManifest(t *testing.T) {
	f := newManifestFixture(t, "owned.example")
	lookup := fakeArchiveLookup{archive: f.archive}
	got, err := trafficArchiveOutcome(lookup, f.data, mArchive, mTask)
	if err != nil || !got.Committed || len(got.ExclusiveHosts) != 1 || got.ExclusiveHosts[0] != "owned.example" {
		t.Fatalf("outcome = %+v, %v", got, err)
	}
	// The database confirms the archive but the package is gone: unverified, not committed-with-no-hosts.
	os.Remove(f.archive.ArchivePath)
	if _, err := trafficArchiveOutcome(lookup, f.data, mArchive, mTask); !errors.Is(err, traffic.ErrArchiveUnverified) {
		t.Errorf("a missing package gave %v, want ErrArchiveUnverified", err)
	}
	// A delete the database does not confirm is rolled back without reading any package.
	got, err = trafficArchiveOutcome(fakeArchiveLookup{}, f.data, mArchive, mTask)
	if err != nil || got.Committed {
		t.Errorf("unconfirmed archive = %+v, %v", got, err)
	}
}

// fakeRestoreDB answers restore recovery from memory.
type fakeRestoreDB struct {
	archive  *pgdb.TaskArchive
	restored bool
}

func (d fakeRestoreDB) IsTaskArchiveRestored(int64) (bool, error) { return d.restored, nil }
func (d fakeRestoreDB) GetTask(int64) (*pgdb.Task, error)         { return nil, nil }
func (d fakeRestoreDB) GetTaskArchive(int64) (*pgdb.TaskArchive, error) {
	return d.archive, nil
}

// plantRestore installs an interrupted restore of transcripts into the data directory: the files sit at their
// destinations and the journal (and the extracted root) is on disk.
func plantRestore(t *testing.T, f *manifestFixture, transcripts ...string) (root string, dests []string) {
	t.Helper()
	root = filepath.Join(taskArchiveRoot(f.data), ".restore", strconv.FormatInt(mArchive, 10)+"-x")
	if err := os.MkdirAll(filepath.Join(root, "files", "transcripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	var moves []restoredArchivePath
	for _, name := range transcripts {
		dest := filepath.Join(f.data, "transcripts", name)
		if err := os.WriteFile(dest, []byte("installed "+name), 0o644); err != nil {
			t.Fatal(err)
		}
		dests = append(dests, dest)
		moves = append(moves, restoredArchivePath{Source: filepath.Join(root, "files", "transcripts", name), Destination: dest})
	}
	raw, _ := json.Marshal(archiveRestoreJournal{ArchiveID: mArchive, TaskID: mTask, Moves: moves})
	if err := os.WriteFile(filepath.Join(root, "restore-journal.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return root, dests
}

func TestRestoreRecoveryMovesBackOnlyTheArchivesTranscripts(t *testing.T) {
	f := newManifestFixture(t, "a.example")
	root, dests := plantRestore(t, f, "exp5-a.jsonl", "exp5-b.jsonl")
	if err := recoverTaskArchiveRestoreStages(f.data, fakeRestoreDB{archive: f.archive}); err != nil {
		t.Fatalf("a legitimate restore journal was refused: %v", err)
	}
	for _, d := range dests {
		if _, err := os.Lstat(d); !os.IsNotExist(err) {
			t.Errorf("%s was not rolled back: %v", d, err)
		}
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("the recovered restore directory remains: %v", err)
	}
}

// #941: a journal of the right archive and task that also names another exploration's live transcript must not move it.
func TestRestoreRecoveryRefusesAnotherExplorationsTranscript(t *testing.T) {
	f := newManifestFixture(t, "a.example")
	root, dests := plantRestore(t, f, "exp5-a.jsonl", "exp9-live.jsonl")
	err := recoverTaskArchiveRestoreStages(f.data, fakeRestoreDB{archive: f.archive})
	if err == nil {
		t.Fatal("a journal naming another exploration's transcript was accepted")
	}
	for _, d := range dests {
		if b, rerr := os.ReadFile(d); rerr != nil || !strings.HasPrefix(string(b), "installed") {
			t.Errorf("%s was moved: %v", d, rerr)
		}
	}
	if _, serr := os.Stat(filepath.Join(root, "restore-journal.json")); serr != nil {
		t.Errorf("the refused restore directory was not left in place: %v", serr)
	}
}

func TestRestoreRecoveryFailsClosedWhenThePackageCannotBeVerified(t *testing.T) {
	for name, damage := range map[string]func(f *manifestFixture, a *pgdb.TaskArchive){
		"package missing":    func(f *manifestFixture, a *pgdb.TaskArchive) { os.Remove(a.ArchivePath) },
		"checksum differs":   func(f *manifestFixture, a *pgdb.TaskArchive) { a.SHA256 = strings.Repeat("a", 64) },
		"no stored checksum": func(f *manifestFixture, a *pgdb.TaskArchive) { a.SHA256 = "" },
		"wrong package path": func(f *manifestFixture, a *pgdb.TaskArchive) { a.ArchivePath = a.ArchivePath + ".other" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			_, dests := plantRestore(t, f, "exp5-a.jsonl")
			a := *f.archive
			damage(f, &a)
			if err := recoverTaskArchiveRestoreStages(f.data, fakeRestoreDB{archive: &a}); err == nil {
				t.Error("recovery went ahead without a verified package")
			}
			if _, err := os.Stat(dests[0]); err != nil {
				t.Errorf("a file was moved without verification: %v", err)
			}
		})
	}
}

func TestRestoreRecoveryOfACompletedRestoreNeedsNoPackage(t *testing.T) {
	f := newManifestFixture(t, "a.example")
	root, dests := plantRestore(t, f, "exp5-a.jsonl")
	os.Remove(f.archive.ArchivePath)
	if err := recoverTaskArchiveRestoreStages(f.data, fakeRestoreDB{archive: f.archive, restored: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dests[0]); err != nil {
		t.Errorf("installed file of a committed restore was touched: %v", err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("the stale extraction directory remains: %v", err)
	}
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fakeStageDB answers staging recovery from memory.
type fakeStageDB struct {
	archive *pgdb.TaskArchive
	task    *pgdb.Task
}

func (d fakeStageDB) GetTask(int64) (*pgdb.Task, error) { return d.task, nil }
func (d fakeStageDB) GetTaskArchive(int64) (*pgdb.TaskArchive, error) {
	return d.archive, nil
}

// plantStaging plants an interrupted archive job: the journal of archive mArchive, with the transcripts already moved
// into the payload.
func plantStaging(t *testing.T, f *manifestFixture, transcripts ...string) (root string) {
	t.Helper()
	var moves []archiveFileMove
	var payload []string
	for _, n := range transcripts {
		moves = append(moves, archiveFileMove{Source: filepath.Join(f.data, "transcripts", n), Relative: filepath.Join("files", "transcripts", n)})
		payload = append(payload, filepath.Join("files", "transcripts", n))
	}
	return f.plantStage(t, strconv.FormatInt(mArchive, 10), archiveStageJournal{ArchiveID: mArchive, TaskID: strconv.FormatInt(mTask, 10), Moves: moves}, payload...)
}

// #941: staging recovery (no package yet) moves back only the task's own exploration's transcripts.
func TestStagingRecoveryMovesBackOnlyTheTasksExploration(t *testing.T) {
	f := newManifestFixture(t, "a.example")
	f.archive.State = pgdb.ArchiveQueued
	f.archive.ArchivedAt = nil
	db := fakeStageDB{archive: f.archive, task: &pgdb.Task{ID: mTask, ExplorationID: mExp}}

	root := plantStaging(t, f, "exp5-a.jsonl", "exp5-b.jsonl")
	if err := recoverTaskArchiveStages(f.data, db); err != nil {
		t.Fatalf("a legitimate staging journal was refused: %v", err)
	}
	for _, n := range []string{"exp5-a.jsonl", "exp5-b.jsonl"} {
		if b, err := os.ReadFile(filepath.Join(f.data, "transcripts", n)); err != nil || string(b) != "planted" {
			t.Errorf("%s was not moved back: %v", n, err)
		}
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("the recovered staging directory remains: %v", err)
	}
}

func TestStagingRecoveryRefusesAnotherExplorationsTranscript(t *testing.T) {
	f := newManifestFixture(t, "a.example")
	f.archive.State = pgdb.ArchiveQueued
	db := fakeStageDB{archive: f.archive, task: &pgdb.Task{ID: mTask, ExplorationID: mExp}}
	root := plantStaging(t, f, "exp5-a.jsonl", "exp9-live.jsonl")
	if err := recoverTaskArchiveStages(f.data, db); err == nil {
		t.Fatal("a journal naming another exploration's transcript was accepted")
	}
	for _, n := range []string{"exp5-a.jsonl", "exp9-live.jsonl"} {
		if _, err := os.Lstat(filepath.Join(f.data, "transcripts", n)); !os.IsNotExist(err) {
			t.Errorf("%s was moved out of the payload: %v", n, err)
		}
		if _, err := os.Lstat(filepath.Join(root, "payload", "files", "transcripts", n)); err != nil {
			t.Errorf("%s left the stage: %v", n, err)
		}
	}
}

func TestStagingRecoveryFailsClosedWithoutTheTasksExploration(t *testing.T) {
	for name, task := range map[string]*pgdb.Task{"task hidden": nil, "negative id": {ID: mTask, ExplorationID: -1}} {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			f.archive.State = pgdb.ArchiveQueued
			plantStaging(t, f, "exp5-a.jsonl")
			if err := recoverTaskArchiveStages(f.data, fakeStageDB{archive: f.archive, task: task}); err == nil {
				t.Error("recovery went ahead without the task's exploration")
			}
			if _, err := os.Lstat(filepath.Join(f.data, "transcripts", "exp5-a.jsonl")); !os.IsNotExist(err) {
				t.Errorf("a transcript was moved: %v", err)
			}
		})
	}
}

// Review of #1011: a ready row does not prove the package. The staged payload may be the only copy of the files, so
// it is removed only after the committed package verifies.
func TestStagingRecoveryOfAReadyRowKeepsThePayloadUntilThePackageVerifies(t *testing.T) {
	for name, damage := range map[string]func(a *pgdb.TaskArchive){
		"package missing":  func(a *pgdb.TaskArchive) { os.Remove(a.ArchivePath) },
		"checksum differs": func(a *pgdb.TaskArchive) { a.SHA256 = strings.Repeat("b", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			f.archive.State = pgdb.ArchiveReady
			root := plantStaging(t, f, "exp5-a.jsonl")
			damage(f.archive)
			err := recoverTaskArchiveStages(f.data, fakeStageDB{archive: f.archive, task: &pgdb.Task{ID: mTask, ExplorationID: mExp}})
			if err == nil {
				t.Error("an unverified package was accepted as the reason to drop the staged files")
			}
			if _, serr := os.Lstat(filepath.Join(root, "payload", "files", "transcripts", "exp5-a.jsonl")); serr != nil {
				t.Errorf("the staged transcript was destroyed: %v", serr)
			}
		})
	}
	f := newManifestFixture(t, "a.example")
	f.archive.State = pgdb.ArchiveReady
	root := plantStaging(t, f, "exp5-a.jsonl")
	if err := recoverTaskArchiveStages(f.data, fakeStageDB{archive: f.archive, task: nil}); err != nil {
		t.Fatalf("a verified committed package: %v", err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("the stale staging of a verified archive remains: %v", err)
	}
}

// A rolled-back job removes its partial package only if the row names exactly the managed file.
func TestStagingRecoveryRemovesOnlyTheManagedPackage(t *testing.T) {
	db := func(f *manifestFixture) fakeStageDB {
		return fakeStageDB{archive: f.archive, task: &pgdb.Task{ID: mTask, ExplorationID: mExp}}
	}
	t.Run("unrelated path", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		f.archive.State = pgdb.ArchiveQueued
		victim := filepath.Join(f.outside, "victim")
		f.archive.ArchivePath = victim
		plantStaging(t, f, "exp5-a.jsonl")
		_ = recoverTaskArchiveStages(f.data, db(f))
		f.outsideIntact(t)
	})
	t.Run("a link at the managed name", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		f.archive.State = pgdb.ArchiveQueued
		os.Remove(f.archive.ArchivePath)
		victim := filepath.Join(f.outside, "victim")
		if err := os.Symlink(victim, f.archive.ArchivePath); err != nil {
			t.Fatal(err)
		}
		plantStaging(t, f, "exp5-a.jsonl")
		_ = recoverTaskArchiveStages(f.data, db(f))
		f.outsideIntact(t)
	})
	t.Run("the managed file is removed", func(t *testing.T) {
		f := newManifestFixture(t, "a.example")
		f.archive.State = pgdb.ArchiveQueued
		plantStaging(t, f, "exp5-a.jsonl")
		if err := recoverTaskArchiveStages(f.data, db(f)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(f.archive.ArchivePath); !os.IsNotExist(err) {
			t.Errorf("the partial package of the rolled-back job remains: %v", err)
		}
	})
}

func TestReadVerifiedArchiveManifestBoundsWhatItKeeps(t *testing.T) {
	head := `{"format_version":2,"task_id":77,"exploration_id":5,"exclusive_hosts":`
	many := "[" + strings.Repeat(`"h",`, maxManifestHosts) + `"h"]`
	long := `["` + strings.Repeat("a", maxManifestHostLen+1) + `"]`
	cases := map[string]string{
		"data after the object": head + `[]}` + ` {"x":1}`,
		"garbage after":         head + `[]}` + `x`,
		"too many hosts":        head + many + `}`,
		"host too long":         head + long + `}`,
		"hosts not an array":    head + `"a.example"}`,
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			f := newManifestFixture(t, "a.example")
			if _, err := readVerifiedArchiveManifest(f.data, rawPackage(t, f, m)); err == nil {
				t.Error("accepted")
			}
		})
	}
	f := newManifestFixture(t, "a.example")
	if _, err := readVerifiedArchiveManifest(f.data, rawPackage(t, f, head+`["a.example"]}`+"\n")); err != nil {
		t.Errorf("a manifest with a trailing newline was refused: %v", err)
	}
}
