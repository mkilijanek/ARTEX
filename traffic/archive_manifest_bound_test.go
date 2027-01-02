package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// A delete-staging journal is a file on disk. Even one that names a real, committed archive of the right task must not
// delete hosts the archive does not own (GHSA-8539-g4w3-pxwv, #942): the hosts to delete come from the archive
// package's verified manifest, reported by the resolver, and only hosts named by both are deleted.

type manifestBoundFixture struct {
	tr       *Traffic
	root     string
	stageDir string
}

// stageTwoHosts records one exchange for each of the hosts, stages a delete of all of them as archive 18 of task 43,
// and simulates the process exit.
func stageHosts(t *testing.T, hosts ...string) *manifestBoundFixture {
	t.Helper()
	root := t.TempDir()
	tr, err := Open(root, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	for i, h := range hosts {
		insertArchiveRecoveryExchange(t, tr, fmt.Sprintf("x%d", i), h)
		dir := filepath.Join(root, sanitize(h))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "request.http"), []byte("request "+h), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := tr.StageDeleteHostsExactForArchive(hosts, 18, 43)
	if err != nil {
		t.Fatal(err)
	}
	dir := stage.stageDir
	simulateTrafficStageProcessExit(t, stage)
	return &manifestBoundFixture{tr: tr, root: root, stageDir: dir}
}

func (f *manifestBoundFixture) exchanges(t *testing.T, host string) int {
	t.Helper()
	var n int
	if err := f.tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func resolves(committed bool, manifestHosts ...string) ArchiveResolver {
	return func(id, task int64) (ArchiveOutcome, error) {
		if id != 18 || task != 43 {
			return ArchiveOutcome{}, fmt.Errorf("unexpected archive %d/%d", id, task)
		}
		return ArchiveOutcome{Committed: committed, ExclusiveHosts: manifestHosts}, nil
	}
}

// addJournalHost rewrites the journal so that it also lists host, as a planted journal would.
func (f *manifestBoundFixture) addJournalHost(t *testing.T, host string) {
	t.Helper()
	p := filepath.Join(f.stageDir, hostDeleteStageJournalName)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var j hostDeleteStageJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	j.Hosts = append(j.Hosts, host)
	raw, _ = json.Marshal(j)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverCommittedStageDeletesOnlyManifestHosts(t *testing.T) {
	f := stageHosts(t, "owned.example")
	insertArchiveRecoveryExchange(t, f.tr, "other", "other-task.example")
	f.addJournalHost(t, "other-task.example") // planted: a live host of another task

	err := f.tr.RecoverHostDeleteStages(resolves(true, "owned.example"))
	if !OnlyRejectedStages(err) {
		t.Fatalf("a journal with a host outside the manifest was not refused: %v", err)
	}
	if n := f.exchanges(t, "other-task.example"); n != 1 {
		t.Errorf("the extra host's traffic was deleted: %d rows", n)
	}
	if n := f.exchanges(t, "owned.example"); n != 1 {
		t.Errorf("nothing may be deleted from a refused journal, owned host has %d rows", n)
	}
	if _, err := os.Stat(filepath.Join(f.stageDir, hostDeleteStageJournalName)); err != nil {
		t.Errorf("the refused stage was not kept: %v", err)
	}
	// Every later start refuses it the same way.
	if err := f.tr.RecoverHostDeleteStages(resolves(true, "owned.example")); !OnlyRejectedStages(err) {
		t.Errorf("the second start did not refuse it again: %v", err)
	}
}

func TestRecoverCommittedStageWithMatchingManifestDeletes(t *testing.T) {
	f := stageHosts(t, "a.example", "b.example")
	bystander := "bystander.example"
	insertArchiveRecoveryExchange(t, f.tr, "by", bystander)
	// The manifest may list more hosts than the journal; case and spacing differences are normalised.
	if err := f.tr.RecoverHostDeleteStages(resolves(true, "A.example ", "b.example", "c.example")); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a.example", "b.example"} {
		if n := f.exchanges(t, h); n != 0 {
			t.Errorf("%s still has %d rows", h, n)
		}
	}
	if n := f.exchanges(t, bystander); n != 1 {
		t.Errorf("a host outside the stage lost its traffic: %d", n)
	}
	if _, err := os.Stat(f.stageDir); !os.IsNotExist(err) {
		t.Errorf("the completed stage remains: %v", err)
	}
}

func TestRecoverCommittedStageWithEmptyManifestHostsDeletesNothing(t *testing.T) {
	f := stageHosts(t, "a.example")
	err := f.tr.RecoverHostDeleteStages(resolves(true))
	if !OnlyRejectedStages(err) {
		t.Fatalf("a journal of hosts against an empty manifest was not refused: %v", err)
	}
	if n := f.exchanges(t, "a.example"); n != 1 {
		t.Errorf("host deleted against an empty manifest: %d", n)
	}
}

func TestRecoverUnverifiedArchiveDeletesNothingAndKeepsTheStage(t *testing.T) {
	f := stageHosts(t, "a.example")
	err := f.tr.RecoverHostDeleteStages(func(int64, int64) (ArchiveOutcome, error) {
		return ArchiveOutcome{}, fmt.Errorf("%w: package missing", ErrArchiveUnverified)
	})
	if !OnlyRejectedStages(err) {
		t.Fatalf("an unverifiable package was not refused as a stage: %v", err)
	}
	if n := f.exchanges(t, "a.example"); n != 1 {
		t.Errorf("host deleted although the package was unverified: %d", n)
	}
	if _, err := os.Stat(filepath.Join(f.stageDir, hostDeleteStageJournalName)); err != nil {
		t.Errorf("the stage was not kept: %v", err)
	}
	// A database failure is not a refusal: it stops the start.
	f2 := stageHosts(t, "b.example")
	err = f2.tr.RecoverHostDeleteStages(func(int64, int64) (ArchiveOutcome, error) { return ArchiveOutcome{}, errors.New("db down") })
	if err == nil || OnlyRejectedStages(err) {
		t.Errorf("a database error must remain a hard error: %v", err)
	}
}

func TestRecoverRolledBackStageNeverNeedsTheManifest(t *testing.T) {
	f := stageHosts(t, "a.example")
	if err := f.tr.RecoverHostDeleteStages(resolves(false)); err != nil {
		t.Fatal(err)
	}
	if n := f.exchanges(t, "a.example"); n != 1 {
		t.Errorf("rollback lost the rows: %d", n)
	}
	if _, err := os.Stat(filepath.Join(f.root, sanitize("a.example"), "request.http")); err != nil {
		t.Errorf("the tree was not put back: %v", err)
	}
}

// Recovery runs under the write lock; a concurrent recorder-side call must not see a half-deleted set.
func TestRecoverCommittedStageUnderConcurrentReaders(t *testing.T) {
	f := stageHosts(t, "a.example")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var n int
			_ = f.tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, "a.example").Scan(&n)
		}()
	}
	if err := f.tr.RecoverHostDeleteStages(resolves(true, "a.example")); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if n := f.exchanges(t, "a.example"); n != 0 {
		t.Errorf("rows remain: %d", n)
	}
}
