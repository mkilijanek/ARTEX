package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mkilijanek/artex/evidenceid"
)

// The evidence public-ID key (B2, owner decision 2026-12-25 on #670).
//
// Location: <data>/secrets/evidence-id.key. The data directory is the
// persistent volume, so the key survives restarts, container recreation and
// upgrades. secrets/ is root 0700 under tool isolation (sandbox.dataClosedDirs),
// never listed or opened by the file manager for any role
// (wsServerSecretDirs), not part of a task archive (archives copy database rows
// and data/tasks/<id>), not mounted into workers (they get data/tasks/<id>
// only) and read by no agent tool. Without root the tool user shares the
// server's uid, so no file mode separates them and tools can read the key;
// see the docs and #673.
//
// Missing key:
//   - a store with no evidence snapshot: a key is created (atomically,
//     link-if-absent, so a crash or a concurrent start never leaves a partial
//     key);
//   - a key left in the binary directory by an earlier build of #670: moved
//     once, atomically, into secrets/;
//   - evidence exists: nothing is created. No public ID is served, the state is
//     logged and reported (GET /api/evidence/id-key, /api/stats) until an
//     administrator restores the file from backup and reloads it, or rotates.
//
// An empty, short or malformed file is treated as missing, never as valid.

const evidenceKeyAuditSetting = "evidence_id_key_audit"

type evidenceKeyring struct {
	mu          sync.Mutex
	path        string
	legacy      string
	hasEvidence func() bool
	audit       func(event map[string]any)
	state       string
	detail      string
	origin      string // existing, created, migrated, restored, rotated
}

// evidenceKeyTestSeed, when set (tests only), is written as the key of a data
// directory that has none, before the rules below run: the server tests share
// one database, whose evidence would otherwise put every fresh test data
// directory into the missing-key state.
var evidenceKeyTestSeed []byte

func newEvidenceKeyring(dataDir, keyDir string, hasEvidence func() bool) *evidenceKeyring {
	if hasEvidence == nil {
		hasEvidence = func() bool { return false }
	}
	return &evidenceKeyring{
		path:        filepath.Join(dataDir, evidenceid.SecretsDir, evidenceid.KeyFilename),
		legacy:      filepath.Join(keyDir, evidenceid.KeyFilename),
		hasEvidence: hasEvidence,
	}
}

func (k *evidenceKeyring) install(key []byte, origin string) {
	evidenceid.SetKey(key)
	k.state, k.detail, k.origin = evidenceid.StateOK, "", origin
}

func (k *evidenceKeyring) uninstall(state, detail string) {
	evidenceid.SetKey(nil)
	k.state, k.detail, k.origin = state, detail, ""
	log.Printf("[evidence] WARNING: evidence public IDs are not served: %s. Restore %s from backup and reload it (POST /api/evidence/id-key/reload), or rotate (POST /api/evidence/id-key/rotate)", detail, k.path)
}

// init installs the key at start; see the type comment for the rules.
func (k *evidenceKeyring) init() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		k.uninstall(evidenceid.StateMissing, "cannot create the secrets directory: "+err.Error())
		return
	}
	_ = os.Chmod(filepath.Dir(k.path), 0o700)
	if evidenceKeyTestSeed != nil {
		_ = evidenceid.CreateKey(k.path, evidenceKeyTestSeed)
	}
	key, err := evidenceid.ReadKey(k.path)
	if err == nil {
		k.install(key, "existing")
		k.dropLegacy()
		return
	}
	_, statErr := os.Lstat(k.path)
	absent := errors.Is(statErr, fs.ErrNotExist)
	if !errors.Is(err, evidenceid.ErrKeyMissing) {
		k.uninstall(evidenceid.StateInvalid, err.Error())
		return
	}
	if absent {
		if lk, lerr := evidenceid.ReadKey(k.legacy); lerr == nil {
			if cerr := evidenceid.CreateKey(k.path, lk); cerr != nil && !errors.Is(cerr, fs.ErrExist) {
				k.uninstall(evidenceid.StateMissing, "moving the key from the binary directory failed: "+cerr.Error())
				return
			}
			if got, rerr := evidenceid.ReadKey(k.path); rerr == nil {
				k.install(got, "migrated")
				if bytes.Equal(got, lk) {
					k.dropLegacy()
				}
				log.Printf("[evidence] evidence public-ID key moved into %s", k.path)
				return
			}
		}
	}
	if k.hasEvidence() {
		state := evidenceid.StateMissing
		detail := "the key file is missing while evidence snapshots exist"
		if !absent {
			state, detail = evidenceid.StateInvalid, "the key file is empty or malformed while evidence snapshots exist"
		}
		k.uninstall(state, detail)
		return
	}
	nk, err := evidenceid.NewKey()
	if err == nil {
		if absent {
			err = evidenceid.CreateKey(k.path, nk)
		} else {
			err = evidenceid.ReplaceKey(k.path, nk) // an unusable file on a store with no evidence
		}
	}
	if err != nil && !errors.Is(err, fs.ErrExist) {
		k.uninstall(evidenceid.StateMissing, "creating the key failed: "+err.Error())
		return
	}
	got, err := evidenceid.ReadKey(k.path)
	if err != nil {
		k.uninstall(evidenceid.StateInvalid, err.Error())
		return
	}
	k.install(got, "created")
	log.Printf("[evidence] new evidence public-ID key created in %s (no evidence existed yet); back it up with the database", k.path)
}

// dropLegacy removes a pre-migration copy in the binary directory once the
// data-volume key is installed and equal to it.
func (k *evidenceKeyring) dropLegacy() {
	lk, err := evidenceid.ReadKey(k.legacy)
	if err != nil {
		return
	}
	if cur, err := evidenceid.ReadKey(k.path); err == nil && bytes.Equal(cur, lk) {
		_ = os.Remove(k.legacy)
	}
}

// Status is what the status endpoint reports. It never includes key material.
func (k *evidenceKeyring) Status() map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[string]any{"state": k.state, "ids_served": k.state == evidenceid.StateOK,
		"scheme": evidenceid.Scheme, "location": filepath.Join("<data>", evidenceid.SecretsDir, evidenceid.KeyFilename)}
	if k.detail != "" {
		out["detail"] = k.detail
	}
	if k.origin != "" {
		out["origin"] = k.origin
	}
	return out
}

// reload re-reads the key file, after an administrator restored it from backup.
func (k *evidenceKeyring) reload() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, err := evidenceid.ReadKey(k.path)
	if err != nil {
		if k.state != evidenceid.StateOK {
			k.detail = "reload: " + err.Error()
		}
		return err // a working key stays installed
	}
	k.install(key, "restored")
	return nil
}

// rotate replaces the key with a new one. The previous file, if any, is kept
// beside it as evidence-id.key.retired-<unix> (0600) so the rotation can be
// undone by restoring it.
func (k *evidenceKeyring) rotate() (retired string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	nk, err := evidenceid.NewKey()
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(k.path); err == nil {
		retired = fmt.Sprintf("%s.retired-%d", k.path, time.Now().Unix())
		if err := os.Link(k.path, retired); err != nil {
			return "", fmt.Errorf("keep the previous key: %w", err)
		}
	}
	if err := evidenceid.ReplaceKey(k.path, nk); err != nil {
		return "", err
	}
	k.install(nk, "rotated")
	return filepath.Base(retired), nil
}

// ---- admin routes -----------------------------------------------------------------------------------------------

func (s *Server) registerEvidenceKeyRoutes(rt *router) {
	rt.Route("GET /api/evidence/id-key", routeAdmin, s.getEvidenceKey)
	rt.Route("POST /api/evidence/id-key/reload", routeAdmin, s.reloadEvidenceKey)
	rt.Route("POST /api/evidence/id-key/rotate", routeAdmin, s.rotateEvidenceKey)
}

func (s *Server) getEvidenceKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.evKeys.Status())
}

// auditEvidenceKey records an administrator's key action in the server log and
// in a bounded list in the settings table. No key material is recorded.
func (s *Server) auditEvidenceKey(r *http.Request, action string, extra map[string]any) {
	ev := map[string]any{"action": action, "by": operatorSubject(r), "at": time.Now().UTC().Format(time.RFC3339)}
	for k, v := range extra {
		ev[k] = v
	}
	raw, _ := json.Marshal(ev)
	log.Printf("[evidence] [audit] evidence public-ID key %s", raw)
	var list []map[string]any
	if v, ok, err := s.m.pg.GetSetting(evidenceKeyAuditSetting); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &list)
	}
	list = append(list, ev)
	if len(list) > 50 {
		list = list[len(list)-50:]
	}
	if b, err := json.Marshal(list); err == nil {
		_ = s.m.pg.SetSetting(evidenceKeyAuditSetting, string(b))
	}
}

func (s *Server) reloadEvidenceKey(w http.ResponseWriter, r *http.Request) {
	err := s.evKeys.reload()
	s.auditEvidenceKey(r, "reload", map[string]any{"ok": err == nil})
	if err != nil {
		writeErr(w, 409, "the key file is missing or unusable; restore it from backup first, or rotate")
		return
	}
	writeJSON(w, 200, s.evKeys.Status())
}

// rotateEvidenceKey is the explicit rotation. It requires {"confirm":"rotate"},
// because every public ID shown afterwards changes.
func (s *Server) rotateEvidenceKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil || body.Confirm != "rotate" {
		writeErr(w, 400, `rotation changes every public evidence ID; send {"confirm":"rotate"}`)
		return
	}
	retired, err := s.evKeys.rotate()
	s.auditEvidenceKey(r, "rotate", map[string]any{"ok": err == nil, "retired_file": retired})
	if err != nil {
		writeErr(w, 500, "rotation failed: "+err.Error())
		return
	}
	writeJSON(w, 200, s.evKeys.Status())
}
