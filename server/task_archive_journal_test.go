package server

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	pgdb "github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// The archive staging and restore journals are files on disk that startup recovery and a retried archive job
// replay as the server (root under tool isolation). Every path in them must be one the server itself would have
// written: the task's own directory and the task's transcripts, inside the payload or the data directory. A journal
// that names anything else is refused before any rename (GHSA-fqvh-fxhq-4wxf).

type journalFixture struct {
	data    string
	outside string
}

func newJournalFixture(t *testing.T) *journalFixture {
	t.Helper()
	base := t.TempDir()
	f := &journalFixture{data: filepath.Join(base, "data"), outside: filepath.Join(base, "outside")}
	for _, d := range []string{f.data, f.outside, filepath.Join(f.data, "tasks"), filepath.Join(f.data, "transcripts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.outside, "victim"), []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *journalFixture) outsideIntact(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.outside, "victim"))
	if err != nil || string(b) != "victim" {
		t.Fatalf("a file outside the data directory was moved or changed: %q %v", b, err)
	}
	ents, _ := os.ReadDir(f.outside)
	if len(ents) != 1 {
		t.Fatalf("the outside directory gained entries: %v", ents)
	}
}

// plantStage writes archives/tasks/.staging/<dir>/journal.json and payload files.
func (f *journalFixture) plantStage(t *testing.T, dir string, journal archiveStageJournal, payload ...string) string {
	t.Helper()
	root := filepath.Join(taskArchiveRoot(f.data), ".staging", dir)
	if err := os.MkdirAll(filepath.Join(root, "payload", "files"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, rel := range payload {
		p := filepath.Join(root, "payload", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("planted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(journal)
	if err := os.WriteFile(filepath.Join(root, "journal.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestArchiveStagingJournalReplayStaysInsideTheDataDirectory: a retried archive job finds a staging journal and
// replays it. Moves whose source is not the task's own directory or transcript are refused, the replay does not
// move anything, and a later rollback cannot write outside either.
func TestArchiveStagingJournalReplayStaysInsideTheDataDirectory(t *testing.T) {
	cases := map[string]func(f *journalFixture) archiveFileMove{
		"source outside, pulls a file in": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.outside, "victim"), Relative: filepath.Join("files", "tasks", "7")}
		},
		"source outside, rollback pushes out": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.outside, "planted"), Relative: filepath.Join("files", "tasks", "7")}
		},
		"source another task": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "tasks", "8"), Relative: filepath.Join("files", "tasks", "8")}
		},
		"source traverses": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "tasks", "7") + "/../../../outside/planted", Relative: filepath.Join("files", "tasks", "7")}
		},
		"relative escapes the payload": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "tasks", "7"), Relative: "../../../../../outside/planted"}
		},
		"relative absolute": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "tasks", "7"), Relative: filepath.Join(f.outside, "planted")}
		},
		"transcript of another exploration": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "transcripts", "exp2-a.jsonl"), Relative: filepath.Join("files", "transcripts", "exp2-a.jsonl")}
		},
		"secrets": func(f *journalFixture) archiveFileMove {
			return archiveFileMove{Source: filepath.Join(f.data, "secrets"), Relative: filepath.Join("files", "tasks", "7")}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newJournalFixture(t)
			for _, d := range []string{filepath.Join(f.data, "tasks", "8"), filepath.Join(f.data, "secrets")} {
				os.MkdirAll(d, 0o700)
			}
			os.WriteFile(filepath.Join(f.data, "transcripts", "exp2-a.jsonl"), []byte("{}"), 0o644)
			move := mk(f)
			f.plantStage(t, "7", archiveStageJournal{ArchiveID: 7, TaskID: "7", Moves: []archiveFileMove{move}}, filepath.Join("files", "tasks", "7", "x"))
			stage, err := stageTaskArchiveFiles(f.data, 7, "7", 1)
			if err == nil {
				_ = stage.rollback() // what the job does when a later step fails
			}
			f.outsideIntact(t)
			for _, p := range []string{filepath.Join(f.data, "tasks", "8"), filepath.Join(f.data, "secrets"), filepath.Join(f.data, "transcripts", "exp2-a.jsonl")} {
				if _, err := os.Lstat(p); err != nil {
					t.Fatalf("%s was moved by the replay: %v", p, err)
				}
			}
			if err == nil {
				t.Fatal("a staging journal with a foreign path was replayed")
			}
		})
	}
}

// TestArchiveStagingJournalForAnotherArchiveIsRefused: the journal must belong to the archive and task the job runs.
func TestArchiveStagingJournalForAnotherArchiveIsRefused(t *testing.T) {
	f := newJournalFixture(t)
	os.MkdirAll(filepath.Join(f.data, "tasks", "9"), 0o700)
	f.plantStage(t, "7", archiveStageJournal{ArchiveID: 7, TaskID: "9", Moves: []archiveFileMove{
		{Source: filepath.Join(f.data, "tasks", "9"), Relative: filepath.Join("files", "tasks", "9")},
	}})
	if _, err := stageTaskArchiveFiles(f.data, 7, "7", 1); err == nil {
		t.Fatal("a journal of another task was replayed")
	}
	if _, err := os.Lstat(filepath.Join(f.data, "tasks", "9")); err != nil {
		t.Fatalf("task 9 was moved: %v", err)
	}
}

// TestArchiveStagingJournalLegitimateReplayStillWorks: a journal the server wrote is replayed and rolled back.
func TestArchiveStagingJournalLegitimateReplayStillWorks(t *testing.T) {
	f := newJournalFixture(t)
	os.MkdirAll(filepath.Join(f.data, "tasks", "7"), 0o755)
	os.WriteFile(filepath.Join(f.data, "tasks", "7", "a.txt"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(f.data, "transcripts", "exp3-x.jsonl"), []byte("{}"), 0o644)
	f.plantStage(t, "7", archiveStageJournal{ArchiveID: 7, TaskID: "7", Moves: []archiveFileMove{
		{Source: filepath.Join(f.data, "tasks", "7"), Relative: filepath.Join("files", "tasks", "7")},
		{Source: filepath.Join(f.data, "transcripts", "exp3-x.jsonl"), Relative: filepath.Join("files", "transcripts", "exp3-x.jsonl")},
	}})
	stage, err := stageTaskArchiveFiles(f.data, 7, "7", 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stage.payload, "files", "tasks", "7", "a.txt")); err != nil {
		t.Fatalf("replay did not stage the task directory: %v", err)
	}
	if err := stage.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(f.data, "tasks", "7", "a.txt"), filepath.Join(f.data, "transcripts", "exp3-x.jsonl")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("rollback did not put %s back: %v", p, err)
		}
	}
}

// TestArchiveStagingRootLinkIsRefused: the staging directory of the archive must be a real directory; a link there
// would redirect the payload.
func TestArchiveStagingRootLinkIsRefused(t *testing.T) {
	f := newJournalFixture(t)
	os.MkdirAll(filepath.Join(f.data, "tasks", "7"), 0o755)
	parent := filepath.Join(taskArchiveRoot(f.data), ".staging")
	os.MkdirAll(parent, 0o700)
	if err := os.Symlink(f.outside, filepath.Join(parent, "7")); err != nil {
		t.Fatal(err)
	}
	if _, err := stageTaskArchiveFiles(f.data, 7, "7", 1); err == nil {
		t.Fatal("staging went through a linked staging directory")
	}
	f.outsideIntact(t)
	if _, err := os.Lstat(filepath.Join(f.data, "tasks", "7")); err != nil {
		t.Fatalf("the task directory left: %v", err)
	}
}

// pgManager opens a Manager with its own data dir, skipping when PostgreSQL is not configured.
func pgManager(t *testing.T, dir, proxy string) *Manager {
	t.Helper()
	m, err := NewManager(dir, proxy, testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return m
}

// TestArchiveStartupRecoveryRefusesForeignJournals: startup recovery rolls back staging and restore journals of
// unfinished archives. A journal whose archive does not exist, or whose paths are not the task's own, is left in
// place and reported; nothing outside the data directory is moved.
func TestArchiveStartupRecoveryRefusesForeignJournals(t *testing.T) {
	f := newJournalFixture(t)
	m := pgManager(t, f.data, "")
	t.Cleanup(func() { m.Close() })
	stage := f.plantStage(t, "424242", archiveStageJournal{ArchiveID: 424242, TaskID: "424242", Moves: []archiveFileMove{
		{Source: filepath.Join(f.outside, "planted"), Relative: filepath.Join("files", "tasks", "424242")},
	}}, filepath.Join("files", "tasks", "424242"))
	err := recoverTaskArchiveStages(f.data, m.pg)
	f.outsideIntact(t)
	if err == nil {
		t.Error("staging recovery accepted a foreign journal")
	}
	if _, statErr := os.Stat(filepath.Join(stage, "payload", "files", "tasks", "424242")); statErr != nil {
		t.Errorf("the refused stage was not left in place: %v", statErr)
	}

	restoreRoot := filepath.Join(taskArchiveRoot(f.data), ".restore", "424243")
	os.MkdirAll(restoreRoot, 0o700)
	raw, _ := json.Marshal(archiveRestoreJournal{ArchiveID: 424243, TaskID: 424243, Moves: []restoredArchivePath{
		{Source: filepath.Join(restoreRoot, "files", "tasks", "424243"), Destination: filepath.Join(f.outside, "victim")},
	}})
	os.WriteFile(filepath.Join(restoreRoot, "restore-journal.json"), raw, 0o600)
	err = recoverTaskArchiveRestoreStages(f.data, m.pg)
	f.outsideIntact(t)
	if err == nil {
		t.Error("restore recovery accepted a foreign journal")
	}

	// In-bounds paths are not enough: a journal of an archive the database does not know must not move a live
	// task directory or another exploration's transcript (rollback would move it into the stage, which is then
	// removed).
	live := []string{filepath.Join(f.data, "transcripts", "exp5-live.jsonl"), filepath.Join(f.data, "tasks", "424245", "a.txt")}
	for _, p := range live {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("live"), 0o644)
	}
	inRoot := filepath.Join(taskArchiveRoot(f.data), ".restore", "424244-x")
	os.MkdirAll(inRoot, 0o700)
	raw, _ = json.Marshal(archiveRestoreJournal{ArchiveID: 424244, TaskID: 424245, Moves: []restoredArchivePath{
		{Source: filepath.Join(inRoot, "files", "transcripts", "exp5-live.jsonl"), Destination: live[0]},
		{Source: filepath.Join(inRoot, "files", "tasks", "424245"), Destination: filepath.Dir(live[1])},
	}})
	os.WriteFile(filepath.Join(inRoot, "restore-journal.json"), raw, 0o600)
	f.plantStage(t, "424246", archiveStageJournal{ArchiveID: 424246, TaskID: "424245", Moves: []archiveFileMove{
		{Source: filepath.Dir(live[1]), Relative: filepath.Join("files", "tasks", "424245")},
	}})
	if err := recoverTaskArchiveRestoreStages(f.data, m.pg); err == nil {
		t.Error("restore recovery rolled back a journal of an unknown archive")
	}
	if err := recoverTaskArchiveStages(f.data, m.pg); err == nil {
		t.Error("staging recovery replayed a journal of an unknown archive")
	}
	for _, p := range live {
		if b, err := os.ReadFile(p); err != nil || string(b) != "live" {
			t.Errorf("%s was moved by recovery of an unknown archive: %v", p, err)
		}
	}
}

// trafficRestart records an exchange for victim.example, plants delete-staging journals and starts the manager again.
func trafficRestart(t *testing.T, journals map[string]string) (string, *Manager, error) {
	t.Helper()
	dir := t.TempDir()
	m := pgManager(t, dir, "127.0.0.1:0")
	if m.traffic == nil {
		m.Close()
		t.Skip("traffic store unavailable")
	}
	if err := m.traffic.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "http://victim.example/x", Status: 200}); err != nil {
		t.Fatal(err)
	}
	m.Close()
	staging := filepath.Join(dir, "traffic", "_delete_staging")
	for name, body := range journals {
		os.MkdirAll(filepath.Join(staging, name), 0o700)
		os.WriteFile(filepath.Join(staging, name, "journal.json"), []byte(body), 0o600)
		os.WriteFile(filepath.Join(staging, name, "0-data"), []byte("kept"), 0o600)
	}
	m2, err := NewManager(dir, "127.0.0.1:0", testDSN())
	if err == nil {
		t.Cleanup(func() { m2.Close() })
	}
	return staging, m2, err
}

// TestTrafficDeleteJournalOfAnUnknownArchiveKeepsTheHosts: a delete-staging journal that names an archive that does
// not exist must not delete the hosts it lists (GHSA-8539-g4w3-pxwv).
func TestTrafficDeleteJournalOfAnUnknownArchiveKeepsTheHosts(t *testing.T) {
	for name, body := range map[string]string{
		"unknown archive and task": `{"version":1,"archive_id":987654321,"task_id":987654321,"hosts":["victim.example"]}`,
		"task id zero":             `{"version":1,"archive_id":987654321,"task_id":0,"hosts":["victim.example"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, m, err := trafficRestart(t, map[string]string{"hosts-forged": body})
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			hosts, err := m.traffic.Hosts()
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hosts {
				if h.Host == "victim.example" {
					return
				}
			}
			t.Fatalf("a forged journal deleted the host's traffic: %v", hosts)
		})
	}
}

// TestTrafficBrokenDeleteJournalDoesNotStopTheServer: a journal that cannot be read is refused and left in place with
// its data, and the server starts.
func TestTrafficBrokenDeleteJournalDoesNotStopTheServer(t *testing.T) {
	staging, _, err := trafficRestart(t, map[string]string{
		"hosts-broken":  `{"version":1,`,
		"hosts-version": `{"version":7}`,
		"hosts-outside": `{"version":1,"moves":[{"source":"/etc/passwd","staged":"/tmp/x"}]}`,
	})
	if err != nil {
		t.Fatalf("a bad traffic journal stopped the server from starting: %v", err)
	}
	for _, name := range []string{"hosts-broken", "hosts-version", "hosts-outside"} {
		if b, err := os.ReadFile(filepath.Join(staging, name, "0-data")); err != nil || string(b) != "kept" {
			t.Fatalf("the data of the refused stage %s was not kept: %q %v", name, b, err)
		}
	}
}

type fakeArchiveLookup struct {
	archive *pgdb.TaskArchive
	task    *pgdb.Task
	err     error
}

func (f fakeArchiveLookup) GetTaskArchive(int64) (*pgdb.TaskArchive, error) { return f.archive, f.err }
func (f fakeArchiveLookup) GetTask(int64) (*pgdb.Task, error)               { return f.task, nil }

// TestTrafficArchiveCommittedNeedsTheDatabaseToConfirm: a traffic delete is completed only for an archive that exists,
// belongs to the task, was compacted, and whose task is hidden; every other answer keeps the traffic.
func TestTrafficArchiveCommittedNeedsTheDatabaseToConfirm(t *testing.T) {
	now := time.Now()
	done := &pgdb.TaskArchive{ID: 5, TaskID: 6, ArchivedAt: &now}
	cases := []struct {
		name          string
		lookup        fakeArchiveLookup
		archive, task int64
		want          bool
		wantErr       bool
	}{
		{"confirmed", fakeArchiveLookup{archive: done}, 5, 6, true, false},
		{"no archive row", fakeArchiveLookup{}, 5, 6, false, false},
		{"archive of another task", fakeArchiveLookup{archive: &pgdb.TaskArchive{ID: 5, TaskID: 7, ArchivedAt: &now}}, 5, 6, false, false},
		{"archive not compacted", fakeArchiveLookup{archive: &pgdb.TaskArchive{ID: 5, TaskID: 6}}, 5, 6, false, false},
		{"task visible (restored)", fakeArchiveLookup{archive: done, task: &pgdb.Task{ID: 6}}, 5, 6, false, false},
		{"task id zero", fakeArchiveLookup{archive: done}, 5, 0, false, false},
		{"archive id zero", fakeArchiveLookup{archive: done}, 0, 6, false, false},
		{"database error", fakeArchiveLookup{err: errors.New("down")}, 5, 6, false, true},
	}
	for _, c := range cases {
		got, err := trafficArchiveCommitted(c.lookup, c.archive, c.task)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: got %v, %v; want %v, error %v", c.name, got, err, c.want, c.wantErr)
		}
	}
}
