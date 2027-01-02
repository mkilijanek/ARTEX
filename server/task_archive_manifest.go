package server

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	pgdb "github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// maxArchiveManifestBytes bounds the manifest read back during crash recovery. The manifest is streamed and only
// its identity fields are kept, so this limits the time spent on a corrupt package, not memory.
const maxArchiveManifestBytes = int64(1 << 30)

// verifiedArchiveManifest is the part of a task archive package's manifest that crash recovery trusts, and only after
// the package was tied to its database row.
type verifiedArchiveManifest struct {
	TaskID         int64
	ExplorationID  int64
	FormatVersion  int
	ExclusiveHosts []string
}

// readVerifiedArchiveManifest reads manifest.json from the archive's package and returns it only if the package is the
// one the database row describes. A journal on disk is input; the package is bound to the row in four ways:
//   - its path is exactly the one the archive job builds from the archive id and task id, below the real archive tree;
//   - it is a regular file (not a link) whose SHA-256 equals the checksum stored in the row, hashed on the very
//     handle that is then read, so it cannot be swapped in between;
//   - it holds exactly one manifest.json;
//   - the manifest's task id and format version equal the row's, and its exploration id is valid.
//
// Any failure is an error and the caller refuses the journal (fail closed): nothing is deleted or moved.
func readVerifiedArchiveManifest(dataDir string, archive *pgdb.TaskArchive) (*verifiedArchiveManifest, error) {
	if archive == nil || archive.ID <= 0 || archive.TaskID <= 0 {
		return nil, errors.New("no archive row to verify the package against")
	}
	want := strings.ToLower(strings.TrimSpace(archive.SHA256))
	if raw, err := hex.DecodeString(want); err != nil || len(raw) != sha256.Size {
		return nil, fmt.Errorf("archive %d has no valid package checksum in the database", archive.ID)
	}
	expected := taskArchivePath(dataDir, archive.ID, strconv.FormatInt(archive.TaskID, 10))
	if !sameArchiveFile(archive.ArchivePath, expected) {
		return nil, fmt.Errorf("archive %d package path %q is not the managed path of that archive", archive.ID, archive.ArchivePath)
	}
	if err := archiveRealDirsOrMissing(dataDir, filepath.Join("archives", "tasks")); err != nil {
		return nil, err
	}
	info, err := os.Lstat(expected)
	if err != nil {
		return nil, fmt.Errorf("archive %d package: %w", archive.ID, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("archive %d package is not a regular file", archive.ID)
	}
	file, err := os.Open(expected)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("archive %d package changed while it was opened", archive.ID)
	}
	// One pass: the package is hashed as it is decoded (every byte the decoder reads goes through the tee, and the rest
	// is drained afterwards), so no modification in place can slip between a hash pass and a read pass. The manifest is
	// used only if the whole file hashes to the row's checksum.
	hasher := sha256.New()
	tee := io.TeeReader(file, hasher)
	decoder, err := zstd.NewReader(tee)
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	tr := tar.NewReader(decoder)
	var manifest *verifiedArchiveManifest
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Clean(filepath.FromSlash(header.Name)) != "manifest.json" {
			continue
		}
		if manifest != nil || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA) {
			return nil, fmt.Errorf("archive %d package has more than one or an irregular manifest.json", archive.ID)
		}
		if header.Size < 0 || header.Size > maxArchiveManifestBytes {
			return nil, fmt.Errorf("archive %d manifest is larger than %d bytes", archive.ID, maxArchiveManifestBytes)
		}
		if manifest, err = parseArchiveManifest(io.LimitReader(tr, header.Size)); err != nil {
			return nil, fmt.Errorf("archive %d manifest: %w", archive.ID, err)
		}
	}
	decoder.Close()
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return nil, err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != want {
		return nil, fmt.Errorf("archive %d package checksum does not match the database", archive.ID)
	}
	if manifest == nil {
		return nil, fmt.Errorf("archive %d package has no manifest.json", archive.ID)
	}
	if manifest.TaskID != archive.TaskID {
		return nil, fmt.Errorf("archive %d manifest is of task %d, the database says task %d", archive.ID, manifest.TaskID, archive.TaskID)
	}
	if manifest.FormatVersion != archive.FormatVersion || archive.FormatVersion <= 0 {
		return nil, fmt.Errorf("archive %d manifest format %d differs from the database's %d", archive.ID, manifest.FormatVersion, archive.FormatVersion)
	}
	return manifest, nil
}

// sameArchiveFile compares two paths by their clean absolute form. It resolves no links.
func sameArchiveFile(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.ContainsRune(a, 0) {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

// parseArchiveManifest streams the manifest's top-level object and keeps only the identity fields; the large table
// arrays are skipped token by token, so memory stays bounded. A repeated key is refused.
func parseArchiveManifest(r io.Reader) (*verifiedArchiveManifest, error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var out verifiedArchiveManifest
	out.ExplorationID = -1
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if seen[key] {
			return nil, fmt.Errorf("repeated key %q", key)
		}
		seen[key] = true
		switch key {
		case "task_id":
			err = dec.Decode(&out.TaskID)
		case "exploration_id":
			err = dec.Decode(&out.ExplorationID)
		case "format_version":
			err = dec.Decode(&out.FormatVersion)
		case "exclusive_hosts":
			out.ExclusiveHosts, err = decodeBoundedHosts(dec)
		default:
			err = skipJSONValue(dec)
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the manifest object")
	}
	if !seen["task_id"] || !seen["format_version"] || !seen["exploration_id"] || !seen["exclusive_hosts"] {
		return nil, errors.New("identity fields are missing")
	}
	if out.TaskID <= 0 || out.ExplorationID < 0 {
		return nil, errors.New("identity fields are invalid")
	}
	return &out, nil
}

// Bounds of what recovery keeps from a manifest. The tables are skipped, not kept; only the host list is held.
const (
	maxManifestHosts   = 100_000
	maxManifestHostLen = 1024
)

// decodeBoundedHosts reads the exclusive_hosts array one string at a time, refusing more than maxManifestHosts entries
// or an entry longer than maxManifestHostLen bytes.
func decodeBoundedHosts(dec *json.Decoder) ([]string, error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.New("exclusive_hosts is not an array")
	}
	hosts := []string{}
	for dec.More() {
		var h string
		if err := dec.Decode(&h); err != nil {
			return nil, err
		}
		if len(hosts) >= maxManifestHosts || len(h) > maxManifestHostLen {
			return nil, errors.New("exclusive_hosts is larger than recovery accepts")
		}
		hosts = append(hosts, h)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return hosts, nil
}

// managedArchivePackage reports whether the row's package path is exactly the managed file of the archive and that
// file is a regular file, not a link. Only such a file is ever deleted on the row's word.
func managedArchivePackage(dataDir string, archive *pgdb.TaskArchive) bool {
	if archive == nil || archive.ID <= 0 || archive.TaskID <= 0 {
		return false
	}
	expected := taskArchivePath(dataDir, archive.ID, strconv.FormatInt(archive.TaskID, 10))
	if !sameArchiveFile(archive.ArchivePath, expected) || archiveRealDirsOrMissing(dataDir, filepath.Join("archives", "tasks")) != nil {
		return false
	}
	info, err := os.Lstat(expected)
	return err == nil && info.Mode().IsRegular()
}

// skipJSONValue consumes one value from dec without building it.
func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return nil
	}
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
	}
	return nil
}

// trafficArchiveOutcome is the resolver of the start-up recovery of the traffic delete-staging journals. The database
// decides whether the delete was committed (trafficArchiveCommitted); for a committed one the host list comes from
// the archive package's verified manifest and not from the journal. A package that cannot be verified gives
// traffic.ErrArchiveUnverified: the stage is kept and nothing is deleted.
func trafficArchiveOutcome(pg trafficArchiveLookup, dataDir string, archiveID, taskID int64) (traffic.ArchiveOutcome, error) {
	committed, err := trafficArchiveCommitted(pg, archiveID, taskID)
	if err != nil || !committed {
		return traffic.ArchiveOutcome{}, err
	}
	archive, err := pg.GetTaskArchive(archiveID)
	if err != nil {
		return traffic.ArchiveOutcome{}, err
	}
	manifest, err := readVerifiedArchiveManifest(dataDir, archive)
	if err != nil {
		return traffic.ArchiveOutcome{}, fmt.Errorf("%w: %v", traffic.ErrArchiveUnverified, err)
	}
	return traffic.ArchiveOutcome{Committed: true, ExclusiveHosts: manifest.ExclusiveHosts}, nil
}

// bindRestoreJournalToManifest requires every transcript the restore journal would move back to be one of the
// manifest's exploration (exp<id>-...), so a journal cannot name another exploration's transcripts.
func bindRestoreJournalToManifest(dataDir string, journal archiveRestoreJournal, manifest *verifiedArchiveManifest) error {
	if manifest == nil || manifest.TaskID != journal.TaskID {
		return errors.New("restore journal is not of the verified manifest's task")
	}
	for _, move := range journal.Moves {
		if filepath.Dir(move.Destination) != filepath.Join(dataDir, "transcripts") {
			continue
		}
		if !archiveTranscriptName(filepath.Base(move.Destination), manifest.ExplorationID) {
			return fmt.Errorf("transcript %q is not of exploration %d of the verified manifest", filepath.Base(move.Destination), manifest.ExplorationID)
		}
	}
	return nil
}
