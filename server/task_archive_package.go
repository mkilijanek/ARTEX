package server

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	pgdb "github.com/mkilijanek/artex/db"
)

const (
	archiveDirMode  = 0o700
	archiveFileMode = 0o600
)

// Limits of one task archive. Extraction refuses a package beyond them, so packaging enforces the
// same entry and byte limits (an archive that packs but can never be restored loses the task's
// files, which are removed once the archive is committed) and a directory depth limit (the walk
// holds one open directory and one path per level). They are variables so the tests can lower them.
var (
	maxArchiveFiles = 1_000_000
	maxArchiveBytes = int64(1 << 47) // 128 TiB safety ceiling for corrupt headers.
	maxArchiveDepth = 256
)

type archiveFileMove struct {
	Source   string `json:"source"`
	Relative string `json:"relative"`
}

type archiveStageJournal struct {
	ArchiveID int64             `json:"archive_id"`
	TaskID    string            `json:"task_id"`
	Moves     []archiveFileMove `json:"moves"`
}

type archiveRestoreJournal struct {
	ArchiveID int64                 `json:"archive_id"`
	TaskID    int64                 `json:"task_id"`
	Moves     []restoredArchivePath `json:"moves"`
}

type taskArchiveFileStage struct {
	root    string
	payload string
	journal archiveStageJournal
	done    bool
	// explorationID binds the journal's transcripts to the task's exploration when explorationKnown is set (the
	// archive job and, from the task row, startup recovery); only a stage built by hand without it accepts any exp<id>- name.
	explorationID    int64
	explorationKnown bool
}

// stageRecoveryDB is the part of the database that staging recovery reads.
type stageRecoveryDB interface {
	GetTask(id int64) (*pgdb.Task, error)
	GetTaskArchive(id int64) (*pgdb.TaskArchive, error)
}

// restoreRecoveryDB is the part of the database that restore recovery reads.
type restoreRecoveryDB interface {
	IsTaskArchiveRestored(archiveID int64) (bool, error)
	GetTask(id int64) (*pgdb.Task, error)
	GetTaskArchive(id int64) (*pgdb.TaskArchive, error)
}

type restoredArchivePath struct {
	Source      string
	Destination string
}

type taskArchiveRestoreFiles struct {
	extracted string
	moves     []restoredArchivePath
	done      bool
}

func writeArchiveJournal(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func taskArchiveRoot(dataDir string) string {
	return filepath.Join(dataDir, "archives", "tasks")
}

func taskArchivePath(dataDir string, archiveID int64, taskID string) string {
	return filepath.Join(taskArchiveRoot(dataDir), fmt.Sprintf("task-%s-%d.tar.zst", taskID, archiveID))
}

func stageTaskArchiveFiles(dataDir string, archiveID int64, taskID string, explorationID int64) (*taskArchiveFileStage, error) {
	root := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archiveID, 10))
	stage := &taskArchiveFileStage{root: root, payload: filepath.Join(root, "payload"), explorationID: explorationID, explorationKnown: true}
	journalPath := filepath.Join(root, "journal.json")
	if err := archiveRealDirsOrMissing(dataDir, filepath.Join("archives", "tasks", ".staging", strconv.FormatInt(archiveID, 10))); err != nil {
		return nil, err
	}
	if raw, err := os.ReadFile(journalPath); err == nil {
		if err := json.Unmarshal(raw, &stage.journal); err != nil {
			return nil, fmt.Errorf("read task archive staging journal: %w", err)
		}
		// The journal is a file on disk that is replayed as the server: it is refused, and nothing is renamed or
		// rolled back, unless it is the plan this function would have written for this archive.
		if stage.journal.ArchiveID != archiveID || stage.journal.TaskID != taskID {
			return nil, fmt.Errorf("task archive staging journal %s belongs to another archive or task", journalPath)
		}
		if err := stage.checkJournal(); err != nil {
			return nil, err
		}
		// The journal is written before the first rename, so its presence does not mean
		// the payload is complete: a previous round may have failed mid-loop with a
		// rollback that itself errored, which leaves the root in place. Replay the moves
		// rather than packaging a payload that is missing transcripts or workspace files.
		if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
			return nil, err
		}
		if err := stage.applyMoves(); err != nil {
			_ = stage.rollback()
			return nil, err
		}
		return stage, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
		return nil, err
	}
	stage.journal = archiveStageJournal{ArchiveID: archiveID, TaskID: taskID}
	targets := []archiveFileMove{}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, archiveFileMove{Source: taskDir, Relative: filepath.Join("files", "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, archiveFileMove{
			Source: filepath.Join(transcriptDir, name), Relative: filepath.Join("files", "transcripts", name),
		})
	}
	// Persist the complete plan before the first rename. Recovery can therefore
	// roll back any prefix of the moves after an abrupt process termination.
	stage.journal.Moves = targets
	if err := writeArchiveJournal(journalPath, stage.journal); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	if err := stage.applyMoves(); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	return stage, nil
}

// applyMoves performs the renames recorded in the journal. Entries already sitting
// in the payload are skipped, so an interrupted staging round can be resumed in
// place without moving anything twice.
func (s *taskArchiveFileStage) applyMoves() error {
	for _, move := range s.journal.Moves {
		destination := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(destination); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Lstat(move.Source); err != nil {
			if os.IsNotExist(err) {
				// Neither side exists: the path was removed outside the archive flow
				// after the journal was written. Nothing can be staged for it.
				continue
			}
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destination), archiveDirMode); err != nil {
			return err
		}
		if err := os.Rename(move.Source, destination); err != nil {
			return fmt.Errorf("stage task archive path %s: %w", move.Source, err)
		}
	}
	return nil
}

func (s *taskArchiveFileStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	if err := s.checkJournal(); err != nil {
		return err // nothing is moved; the staging directory stays for the operator
	}
	var errs []error
	for i := len(s.journal.Moves) - 1; i >= 0; i-- {
		move := s.journal.Moves[i]
		staged := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(staged); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("archive rollback destination exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.RemoveAll(s.root); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveFileStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.root)
}

func installTaskArchiveFiles(dataDir, extractedDir, taskID string, archiveID int64) (*taskArchiveRestoreFiles, error) {
	stage := &taskArchiveRestoreFiles{extracted: extractedDir}
	numericTaskID, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || numericTaskID <= 0 {
		return nil, fmt.Errorf("invalid restore task id %q", taskID)
	}
	sources := []restoredArchivePath{}
	workspace := filepath.Join(extractedDir, "files", "tasks", taskID)
	if _, err := os.Lstat(workspace); err == nil {
		sources = append(sources, restoredArchivePath{Source: workspace, Destination: filepath.Join(dataDir, "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcripts := filepath.Join(extractedDir, "files", "transcripts")
	entries, err := os.ReadDir(transcripts)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		sources = append(sources, restoredArchivePath{
			Source: filepath.Join(transcripts, entry.Name()), Destination: filepath.Join(dataDir, "transcripts", entry.Name()),
		})
	}
	// Destinations and sources are resolved through a root on the data directory:
	// a link in a destination component that leaves it is refused by the root, and
	// one that stays inside it is refused by the directory check below.
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer dataRoot.Close()
	relatives := make([][2]string, len(sources))
	for i, move := range sources {
		source, err := filepath.Rel(dataDir, move.Source)
		if err != nil || !filepath.IsLocal(source) {
			return nil, fmt.Errorf("restore source is outside the data directory: %s", move.Source)
		}
		destination, err := filepath.Rel(dataDir, move.Destination)
		if err != nil || !filepath.IsLocal(destination) {
			return nil, fmt.Errorf("restore destination is outside the data directory: %s", move.Destination)
		}
		relatives[i] = [2]string{source, destination}
		if _, err := dataRoot.Lstat(destination); err == nil {
			return nil, fmt.Errorf("restore destination already exists: %s", move.Destination)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	stage.moves = sources
	journal := archiveRestoreJournal{ArchiveID: archiveID, TaskID: numericTaskID, Moves: sources}
	if err := writeArchiveJournal(filepath.Join(extractedDir, "restore-journal.json"), journal); err != nil {
		return nil, err
	}
	for i := range sources {
		parent := filepath.Dir(relatives[i][1])
		if err := ensureRealDirectory(dataRoot, parent); err != nil {
			_ = stage.rollback()
			return nil, err
		}
		if err := dataRoot.Rename(relatives[i][0], relatives[i][1]); err != nil {
			_ = stage.rollback()
			return nil, err
		}
	}
	return stage, nil
}

// ensureRealDirectory creates rel (a path relative to root) and requires every
// component to be a real directory, never a link.
func ensureRealDirectory(root *os.Root, rel string) error {
	if rel == "." {
		return nil
	}
	if err := root.MkdirAll(rel, 0o755); err != nil {
		return err
	}
	current := ""
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("restore destination component is not a directory: %s", current)
		}
	}
	return nil
}

func (s *taskArchiveRestoreFiles) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.Destination); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("restore rollback source exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), archiveDirMode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(move.Destination, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveRestoreFiles) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.extracted)
}

// recoverTaskArchiveRestoreStages resolves file installs left by an interrupted
// restore. If PostgreSQL committed, installed files are authoritative and only
// the extraction directory is stale. Otherwise all completed renames are moved
// back so the persistent restore job can retry from a clean destination.
func recoverTaskArchiveRestoreStages(dataDir string, pg restoreRecoveryDB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".restore")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(root, "restore-journal.json"))
		if os.IsNotExist(err) {
			// Extraction was interrupted before any destination rename.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal archiveRestoreJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := checkRestoreJournal(dataDir, root, entry.Name(), journal); err != nil {
			errs = append(errs, err) // nothing is moved; the directory stays for the operator
			continue
		}
		restored, err := pg.IsTaskArchiveRestored(journal.ArchiveID)
		if errors.Is(err, pgdb.ErrTaskArchiveNotFound) && journal.TaskID > 0 {
			task, taskErr := pg.GetTask(journal.TaskID)
			if taskErr != nil {
				errs = append(errs, taskErr)
				continue
			}
			restored = task != nil
			err = nil
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if restored {
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		// Rolling back moves files out of tasks/ and transcripts/ as the server: only for a restore the database
		// knows, of the task the journal names.
		archive, err := pg.GetTaskArchive(journal.ArchiveID)
		if err != nil {
			errs = append(errs, err)
			continue
		} else if archive == nil || archive.TaskID != journal.TaskID {
			errs = append(errs, fmt.Errorf("task archive restore journal %s names archive %d of task %d, which the database does not confirm; left in place", root, journal.ArchiveID, journal.TaskID))
			continue
		}
		// The transcripts are bound to the archive: the package is verified against the row (path, checksum, task,
		// format) and only transcripts of the manifest's exploration are moved. Anything unverifiable leaves the
		// directory in place and moves nothing.
		manifest, err := readVerifiedArchiveManifest(dataDir, archive)
		if err == nil {
			err = bindRestoreJournalToManifest(dataDir, journal, manifest)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("task archive restore journal %s is not confirmed by the archive package; left in place: %w", root, err))
			continue
		}
		stage := &taskArchiveRestoreFiles{extracted: root, moves: journal.Moves}
		if err := stage.rollback(); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(root); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveStages resolves file renames left by an interrupted archive.
// A committed cold task already has a verified package, so stale staging can be
// discarded; otherwise files are moved back before the persistent job retries.
func recoverTaskArchiveStages(dataDir string, pg stageRecoveryDB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(root, "journal.json"))
		if os.IsNotExist(err) {
			// Either staging died between creating the directory tree and writing the
			// journal — no rename had run, so payload holds nothing — or commit/rollback
			// failed part-way through removing the root, in which case payload only holds
			// copies already inside the package. Without a journal there is nothing to
			// roll back, and reporting an error here keeps the archive worker from ever
			// starting, so discard the directory instead.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal archiveStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		if entry.Name() != strconv.FormatInt(journal.ArchiveID, 10) {
			errs = append(errs, fmt.Errorf("task archive staging journal %s names archive %d; left in place", root, journal.ArchiveID))
			continue
		}
		archive, getErr := pg.GetTaskArchive(journal.ArchiveID)
		if getErr != nil {
			errs = append(errs, getErr)
			continue
		}
		if archive == nil {
			// Staging exists only while the archive's own job runs, so its row exists; a journal without one was
			// not written by this server and is not replayed.
			errs = append(errs, fmt.Errorf("task archive staging journal %s names archive %d, which does not exist; left in place", root, journal.ArchiveID))
			continue
		}
		if journal.TaskID != strconv.FormatInt(archive.TaskID, 10) {
			errs = append(errs, fmt.Errorf("task archive staging journal %s names task %q, archive %d is task %d; left in place", root, journal.TaskID, archive.ID, archive.TaskID))
			continue
		}
		if archive != nil && archive.State == pgdb.ArchiveReady {
			// The staged payload may be the only copy of the task's files until the package is known good: it is
			// removed only once the committed package verifies against its row; otherwise it stays and is logged.
			if _, err := readVerifiedArchiveManifest(dataDir, archive); err != nil {
				log.Printf("[task-archive] staging %s kept: the committed package of archive %d is not verified: %v", root, archive.ID, err)
				errs = append(errs, fmt.Errorf("task archive staging %s kept: the package of archive %d is not verified: %w", root, archive.ID, err))
				continue
			}
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		// No package exists yet, so the transcripts are bound to the task's own exploration, read from its row: only
		// exp<that id>-... is moved back. A task the database does not show, or an invalid id, leaves the stage in
		// place with nothing moved (fail closed).
		task, taskErr := pg.GetTask(archive.TaskID)
		if taskErr != nil {
			errs = append(errs, taskErr)
			continue
		}
		if task == nil || task.ExplorationID < 0 {
			errs = append(errs, fmt.Errorf("task archive staging journal %s: task %d has no exploration record to bind its transcripts to; left in place", root, archive.TaskID))
			log.Printf("[task-archive] staging %s left in place: the task's exploration is unknown", root)
			continue
		}
		stage := &taskArchiveFileStage{root: root, payload: filepath.Join(root, "payload"), journal: journal,
			explorationID: task.ExplorationID, explorationKnown: true}
		if err := stage.rollback(); err != nil {
			log.Printf("[task-archive] staging %s left in place: %v", root, err)
			errs = append(errs, err)
			continue
		}
		// A partial package of the rolled-back job is removed only if the row names exactly the archive's managed file.
		if archive.ArchivePath != "" {
			if managedArchivePackage(dataDir, archive) {
				_ = os.Remove(archive.ArchivePath)
			} else {
				log.Printf("[task-archive] archive %d: the row's package path is not the managed file; not removed", archive.ID)
			}
		}
	}
	return errors.Join(errs...)
}

func recoverTaskArchiveDeletePackages(dataDir string, pg *pgdb.DB) error {
	root := taskArchiveRoot(dataDir)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		marker := strings.LastIndex(name, ".deleting-")
		if marker < 0 {
			continue
		}
		archiveID, err := strconv.ParseInt(name[marker+len(".deleting-"):], 10, 64)
		if err != nil || archiveID <= 0 {
			continue
		}
		staged := filepath.Join(root, name)
		original := filepath.Join(root, name[:marker])
		archive, err := pg.GetTaskArchive(archiveID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if archive == nil {
			if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			continue
		}
		if archive.State == pgdb.DeleteQueued || archive.State == pgdb.Deleting || archive.State == pgdb.DeleteFailed {
			// The idempotent delete worker consumes the staged path directly.
			continue
		}
		if _, err := os.Lstat(original); err == nil {
			errs = append(errs, fmt.Errorf("archive delete recovery destination exists: %s", original))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, original); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stageTaskArchivePackageDelete(archivePath string, archiveID int64) (string, bool, error) {
	staged := archivePath + fmt.Sprintf(".deleting-%d", archiveID)
	if _, err := os.Lstat(staged); err == nil {
		if _, originalErr := os.Lstat(archivePath); originalErr == nil {
			return staged, false, errors.New("archive package original and delete-staging files both exist")
		} else if !os.IsNotExist(originalErr) {
			return staged, false, originalErr
		}
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	if err := os.Rename(archivePath, staged); err == nil {
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	return staged, false, nil
}

// errArchiveEntryChanged marks an entry that was not what the directory listing
// and Lstat said it was when it was opened, or that changed while being read.
var errArchiveEntryChanged = errors.New("entry changed during packaging")

// errArchiveLimit: the tree is beyond what a task archive may hold (maxArchiveFiles, maxArchiveBytes,
// maxArchiveDepth); nothing is committed.
var errArchiveLimit = errors.New("task archive limit exceeded")

// archiveBeforeOpenHook is a test seam, called after an entry was checked with Lstat
// and before it is opened. It is nil in production.
var archiveBeforeOpenHook func(dir, name string)

type archiveWalker struct {
	tw           *tar.Writer
	root         string
	originalSize int64
	skipped      int64
	entries      int   // tar entries written so far
	bytes        int64 // file bytes written so far
}

// admit counts one more tar entry of size bytes against the extraction limits; one entry is kept
// for the manifest, which is checked when it is written.
func (w *archiveWalker) admit(display string, size int64) error {
	if w.entries+1 > maxArchiveFiles-1 || size < 0 || w.bytes+size > maxArchiveBytes {
		log.Printf("[task-archive] refused: the tree is beyond the archive limits (%d entries, %d bytes) at %q", maxArchiveFiles, maxArchiveBytes, display[:min(len(display), 256)])
		return fmt.Errorf("%w: more than %d entries or %d bytes", errArchiveLimit, maxArchiveFiles, maxArchiveBytes)
	}
	w.entries++
	w.bytes += size
	return nil
}

func (w *archiveWalker) refuse(rel, cause string) error {
	log.Printf("[task-archive] refused: entry changed during packaging: %q", rel)
	return fmt.Errorf("%w: %s", errArchiveEntryChanged, cause)
}

// walkDir archives the entries of dir in name order. Every directory and file is
// opened relative to its parent through os.Root and compared with the Lstat taken
// before the open, so a swap between the check and the open is detected on the
// descriptor instead of being followed.
func (w *archiveWalker) walkDir(dir *os.Root, rel string) error {
	listing, err := dir.Open(".")
	if err != nil {
		return err
	}
	// Read in batches and stop once the directory alone holds more entries than the archive may,
	// so a directory with millions of names is refused without listing all of them.
	var entries []fs.DirEntry
	var readErr error
	for {
		batch, err := listing.ReadDir(4096)
		entries = append(entries, batch...)
		if len(entries) > maxArchiveFiles-1-w.entries {
			_ = listing.Close()
			log.Printf("[task-archive] refused: a directory holds more entries than the archive limit (%d): %q", maxArchiveFiles, rel[:min(len(rel), 256)])
			return fmt.Errorf("%w: more than %d entries", errArchiveLimit, maxArchiveFiles)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
	}
	if err := errors.Join(readErr, listing.Close()); err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		display := path.Join(rel, name)
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return w.refuse(display, "entry vanished")
		}
		if err != nil {
			return err
		}
		if archiveBeforeOpenHook != nil {
			archiveBeforeOpenHook(filepath.Join(w.root, filepath.FromSlash(rel)), name)
		}
		switch {
		case info.IsDir():
			err = w.archiveDir(dir, name, display, info)
		case info.Mode().IsRegular():
			err = w.archiveFile(dir, name, display, info)
		default:
			// The archive format supports only regular files and directories end to end
			// (the unpacker errors out on other types), so links and special files cannot
			// be restored. Skip rather than fail the whole package; the entry is never
			// opened, and it is counted in the manifest.
			w.skipped++
			log.Printf("[task-archive] skipping unsupported entry (type %s, other files unaffected): %q", info.Mode().Type(), display)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *archiveWalker) archiveDir(parent *os.Root, name, display string, info fs.FileInfo) error {
	// Checked before the directory is opened: the walk holds one open directory per level.
	if depth := strings.Count(display, "/") + 1; depth > maxArchiveDepth {
		log.Printf("[task-archive] refused: directory deeper than %d levels: %q", maxArchiveDepth, display[:min(len(display), 256)])
		return fmt.Errorf("%w: a directory is deeper than %d levels", errArchiveLimit, maxArchiveDepth)
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return w.refuse(display, "directory could not be opened in place: "+err.Error())
	}
	defer child.Close()
	opened, err := child.Stat(".")
	if err != nil {
		return err
	}
	if !opened.IsDir() || !os.SameFile(info, opened) {
		return w.refuse(display, "directory was replaced")
	}
	header, err := tar.FileInfoHeader(opened, "")
	if err != nil {
		return err
	}
	header.Name = display
	if err := w.admit(display, 0); err != nil {
		return err
	}
	if err := w.tw.WriteHeader(header); err != nil {
		return err
	}
	return w.walkDir(child, display)
}

func (w *archiveWalker) archiveFile(dir *os.Root, name, display string, info fs.FileInfo) error {
	input, err := dir.OpenFile(name, os.O_RDONLY|archiveOpenFlags, 0)
	if err != nil {
		return w.refuse(display, "file could not be opened in place: "+err.Error())
	}
	defer input.Close()
	opened, err := input.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		opened.Size() != info.Size() || !opened.ModTime().Equal(info.ModTime()) {
		return w.refuse(display, "file was replaced or modified")
	}
	// A file with more than one hard link may be the same file as one outside the payload; like a
	// symlink it is skipped and counted, never read.
	if links, ok := archiveLinkCount(opened); ok && links > 1 {
		w.skipped++
		log.Printf("[task-archive] skipping unsupported entry (hard-linked file, other files unaffected): %q", display)
		return nil
	}
	header, err := tar.FileInfoHeader(opened, "")
	if err != nil {
		return err
	}
	header.Name = display
	if err := w.admit(display, opened.Size()); err != nil {
		return err
	}
	if err := w.tw.WriteHeader(header); err != nil {
		return err
	}
	copied, err := io.CopyN(w.tw, input, opened.Size())
	if errors.Is(err, io.EOF) {
		return w.refuse(display, fmt.Sprintf("file shrank while reading (%d of %d bytes)", copied, opened.Size()))
	}
	if err != nil {
		return err
	}
	var probe [1]byte
	if n, err := input.Read(probe[:]); n > 0 {
		return w.refuse(display, "file grew while reading")
	} else if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	after, err := input.Stat()
	if err != nil {
		return err
	}
	if after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return w.refuse(display, "file was modified while reading")
	}
	w.originalSize += opened.Size()
	return nil
}

func writeTaskArchivePackage(path, payloadDir string, snapshot *pgdb.TaskArchiveSnapshot) (originalSize, compressedSize int64, checksum string, err error) {
	if snapshot == nil {
		return 0, 0, "", errors.New("nil task archive snapshot")
	}
	if err = os.MkdirAll(filepath.Dir(path), archiveDirMode); err != nil {
		return 0, 0, "", err
	}
	payloadRoot, err := os.OpenRoot(payloadDir)
	if err != nil {
		return 0, 0, "", err
	}
	defer payloadRoot.Close()
	temporary := path + ".partial"
	_ = os.Remove(temporary)
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return 0, 0, "", err
	}
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(temporary)
		}
	}()
	hasher := sha256.New()
	multi := io.MultiWriter(file, hasher)
	encoder, err := zstd.NewWriter(multi,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return 0, 0, "", err
	}
	tarWriter := tar.NewWriter(encoder)
	walker := &archiveWalker{tw: tarWriter, root: payloadDir}
	if walkErr := walker.walkDir(payloadRoot, ""); walkErr != nil {
		_ = tarWriter.Close()
		_ = encoder.Close()
		return 0, 0, "", walkErr
	}
	originalSize = walker.originalSize
	// The manifest is written last so that it can count the entries that were skipped.
	manifestSnapshot := *snapshot
	manifestSnapshot.DataCounts = make(map[string]int64, len(snapshot.DataCounts)+1)
	for key, value := range snapshot.DataCounts {
		manifestSnapshot.DataCounts[key] = value
	}
	if walker.skipped > 0 {
		manifestSnapshot.DataCounts["skipped_entries"] = walker.skipped
	}
	manifest, err := json.Marshal(&manifestSnapshot)
	if err != nil {
		return 0, 0, "", err
	}
	manifest = append(manifest, '\n')
	if walker.bytes+int64(len(manifest)) > maxArchiveBytes {
		return 0, 0, "", fmt.Errorf("%w: more than %d bytes", errArchiveLimit, maxArchiveBytes)
	}
	if err := tarWriter.WriteHeader(&tar.Header{
		Name: "manifest.json", Typeflag: tar.TypeReg, Mode: archiveFileMode, Size: int64(len(manifest)), ModTime: time.Now(),
	}); err != nil {
		return 0, 0, "", err
	}
	if _, err := tarWriter.Write(manifest); err != nil {
		return 0, 0, "", err
	}
	if err := tarWriter.Close(); err != nil {
		_ = encoder.Close()
		return 0, 0, "", err
	}
	if err := encoder.Close(); err != nil {
		return 0, 0, "", err
	}
	if err := file.Sync(); err != nil {
		return 0, 0, "", err
	}
	if err := file.Close(); err != nil {
		return 0, 0, "", err
	}
	stat, err := os.Stat(temporary)
	if err != nil {
		return 0, 0, "", err
	}
	compressedSize = stat.Size()
	checksum = hex.EncodeToString(hasher.Sum(nil))
	if err := os.Rename(temporary, path); err != nil {
		return 0, 0, "", err
	}
	if err := os.Chmod(path, archiveFileMode); err != nil {
		return 0, 0, "", err
	}
	committed = true
	return originalSize, compressedSize, checksum, nil
}

func extractTaskArchivePackage(path, expectedSHA, destination string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if expectedSHA != "" {
		hasher := sha256.New()
		if _, err := io.Copy(hasher, file); err != nil {
			return err
		}
		if hex.EncodeToString(hasher.Sum(nil)) != strings.ToLower(expectedSHA) {
			return errors.New("task archive checksum mismatch")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tarReader := tar.NewReader(decoder)
	if err := os.MkdirAll(destination, archiveDirMode); err != nil {
		return err
	}
	// Everything is written through the root, so no path can resolve outside the
	// destination and a link is never followed or created.
	destRoot, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer destRoot.Close()
	var entries int
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxArchiveFiles || header.Size < 0 || total+header.Size > maxArchiveBytes {
			return errors.New("task archive exceeds extraction safety limits")
		}
		total += header.Size
		clean := filepath.Clean(filepath.FromSlash(header.Name))
		if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe task archive path %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := destRoot.MkdirAll(clean, archiveDirMode); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := destRoot.MkdirAll(filepath.Dir(clean), archiveDirMode); err != nil {
				return err
			}
			output, err := destRoot.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY|archiveOpenFlags, fs.FileMode(header.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(output, tarReader, header.Size)
			closeErr := output.Close()
			if err := errors.Join(copyErr, closeErr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported task archive entry type %d", header.Typeflag)
		}
	}
	return nil
}

// archiveRealDirsOrMissing requires every component of rel below dataDir that exists to be a real directory, never a
// link, so a staging or payload path cannot be redirected out of the archive tree.
func archiveRealDirsOrMissing(dataDir, rel string) error {
	current := dataDir
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("task archive path %s is not a real directory", current)
		}
	}
	return nil
}

// archiveTaskComponent reports whether id can stand as one path component (the task directory's name).
func archiveTaskComponent(id string) bool {
	return id != "" && id != "." && id != ".." && filepath.IsLocal(id) && !strings.ContainsAny(id, `/\`) && filepath.Base(id) == id
}

// archiveTranscriptName reports whether name is a transcript of the exploration (any exploration when exploration
// is negative), as stageTaskArchiveFiles selects them: one component named exp<id>-...
func archiveTranscriptName(name string, exploration int64) bool {
	if !archiveTaskComponent(name) || !strings.HasPrefix(name, "exp") {
		return false
	}
	if exploration >= 0 {
		return strings.HasPrefix(name, fmt.Sprintf("exp%d-", exploration))
	}
	digits, _, ok := strings.Cut(name[len("exp"):], "-")
	if !ok || digits == "" {
		return false
	}
	_, err := strconv.ParseUint(digits, 10, 63)
	return err == nil
}

// checkJournal refuses a staging journal unless every move is one stageTaskArchiveFiles writes: the task's own
// directory or one of its transcripts, each to its exact place under payload/files. Paths are compared as text with
// the ones built here, so "..", absolute and foreign paths never match; the directories on the way must be real.
func (s *taskArchiveFileStage) checkJournal() error {
	// The staging directory is <data>/archives/tasks/.staging/<archive>; the data directory is derived from it, so a
	// stage made anywhere else is refused.
	dataDir := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(s.root))))
	if s.root != filepath.Join(taskArchiveRoot(dataDir), ".staging", filepath.Base(s.root)) || s.payload != filepath.Join(s.root, "payload") {
		return fmt.Errorf("task archive staging %s is not under the data directory's archive staging", s.root)
	}
	exploration := int64(-1)
	if s.explorationKnown {
		exploration = s.explorationID
	}
	taskID := s.journal.TaskID
	if !archiveTaskComponent(taskID) {
		return fmt.Errorf("task archive staging journal has an invalid task id %q", taskID)
	}
	for _, move := range s.journal.Moves {
		ok := false
		switch {
		case move.Source == filepath.Join(dataDir, "tasks", taskID):
			ok = move.Relative == filepath.Join("files", "tasks", taskID)
		case filepath.Dir(move.Source) == filepath.Join(dataDir, "transcripts"):
			name := filepath.Base(move.Source)
			ok = archiveTranscriptName(name, exploration) && move.Relative == filepath.Join("files", "transcripts", name)
		}
		if !ok {
			return fmt.Errorf("task archive staging journal %s has a path outside the task's files; left in place", s.root)
		}
	}
	for _, rel := range []string{filepath.Join("payload", "files", "tasks"), filepath.Join("payload", "files", "transcripts")} {
		if err := archiveRealDirsOrMissing(s.root, rel); err != nil {
			return err
		}
	}
	for _, rel := range []string{"tasks", "transcripts"} {
		if err := archiveRealDirsOrMissing(dataDir, rel); err != nil {
			return err
		}
	}
	return nil
}

// checkRestoreJournal refuses a restore journal unless it belongs to its directory (<archive id>-...) and every move
// is one installTaskArchiveFiles writes: files/tasks/<task> to tasks/<task>, files/transcripts/<name> to
// transcripts/<name>.
func checkRestoreJournal(dataDir, root, dirName string, journal archiveRestoreJournal) error {
	if journal.ArchiveID <= 0 || journal.TaskID <= 0 || !strings.HasPrefix(dirName, fmt.Sprintf("%d-", journal.ArchiveID)) {
		return fmt.Errorf("task archive restore journal %s does not belong to its directory; left in place", root)
	}
	taskID := strconv.FormatInt(journal.TaskID, 10)
	for _, move := range journal.Moves {
		ok := false
		switch {
		case move.Destination == filepath.Join(dataDir, "tasks", taskID):
			ok = move.Source == filepath.Join(root, "files", "tasks", taskID)
		case filepath.Dir(move.Destination) == filepath.Join(dataDir, "transcripts"):
			name := filepath.Base(move.Destination)
			ok = archiveTranscriptName(name, -1) && move.Source == filepath.Join(root, "files", "transcripts", name)
		}
		if !ok {
			return fmt.Errorf("task archive restore journal %s has a path outside the task's files; left in place", root)
		}
	}
	for _, rel := range []string{filepath.Join("files", "tasks"), filepath.Join("files", "transcripts")} {
		if err := archiveRealDirsOrMissing(root, rel); err != nil {
			return err
		}
	}
	for _, rel := range []string{"tasks", "transcripts"} {
		if err := archiveRealDirsOrMissing(dataDir, rel); err != nil {
			return err
		}
	}
	return nil
}
