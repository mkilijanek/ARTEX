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
//   - evidence exists: nothing is created, at this or any later start. No
//     public ID is served, the state is logged and reported (GET
//     /api/evidence/id-key, /api/stats) until an administrator restores the
//     file from backup and reloads it, or creates a key with the rotate route.
//     An installation upgraded from a release without the key (v0.8.9m and
//     older) has no file to restore: its administrator creates the first key
//     with the rotate route, which the audit records as "initialize" (owner
//     decision Q11 on #670).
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
	origin      string // existing, created, migrated, restored, rotated, initialized
}

// evidenceKeyWithEvidence is the detail of a missing key on a store that holds
// evidence. hasEvidence counts finding evidence snapshots and task archives.
const evidenceKeyWithEvidence = "no key file exists while the database holds evidence (finding evidence snapshots or task archives), and a key is never created automatically over existing evidence"

// evidenceKeyRemedy says how an administrator ends a state other than ok. It
// names files and routes only, never key material.
const evidenceKeyRemedy = "If this installation was upgraded from a release without the key (v0.8.9m or older), " +
	`create the first key once: POST /api/evidence/id-key/rotate with {"confirm":"rotate"} (admin; audited as "initialize"). ` +
	"If a key existed before, restore <data>/secrets/evidence-id.key from the backup and POST /api/evidence/id-key/reload " +
	"(or restart); rotating instead changes every public evidence ID"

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
	log.Printf("[evidence] WARNING: evidence public IDs are not served: %s (%s). %s", detail, k.path, evidenceKeyRemedy)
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
		detail := evidenceKeyWithEvidence
		if !absent {
			state, detail = evidenceid.StateInvalid, "the key file is empty or malformed while the database holds evidence (finding evidence snapshots or task archives); it is not replaced automatically"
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
	if k.state != evidenceid.StateOK {
		out["remedy"] = evidenceKeyRemedy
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

// keyChange is what rotate did, for the audit record. It holds no key material.
type keyChange struct {
	retired       string // base name of the kept previous file, "" when there was none
	previousState string // the state before the call: ok, missing or invalid
	initialized   bool   // no key was installed and no key file existed: the first key
}

// rotate replaces the key with a new one. The previous file, if any, is kept
// beside it as evidence-id.key.retired-<unix> (0600) so the rotation can be
// undone by restoring it.
//
// When no key is installed and no key file exists, the call creates the first
// key (initialized, origin "initialized"): on an installation upgraded from a
// release without the key that is the only way a key comes to exist while
// evidence exists. It cannot prove that no key ever existed (a file lost from
// the data volume looks the same); a restore from backup with reload is the
// right action in that case, and the remedy text says so.
func (k *evidenceKeyring) rotate() (keyChange, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ch := keyChange{previousState: k.state}
	nk, err := evidenceid.NewKey()
	if err != nil {
		return ch, err
	}
	_, statErr := os.Lstat(k.path)
	switch {
	case statErr == nil:
		// Two rotations within one second get retired-<unix> and retired-<unix>-1, ...
		base := fmt.Sprintf("%s.retired-%d", k.path, time.Now().Unix())
		retired := base
		for i := 1; ; i++ {
			err := os.Link(k.path, retired)
			if err == nil {
				break
			}
			if !errors.Is(err, fs.ErrExist) || i > 1000 {
				return ch, fmt.Errorf("keep the previous key: %w", err)
			}
			retired = fmt.Sprintf("%s-%d", base, i)
		}
		ch.retired = filepath.Base(retired)
	case errors.Is(statErr, fs.ErrNotExist):
		ch.initialized = k.state != evidenceid.StateOK
	default:
		return ch, statErr
	}
	if err := evidenceid.ReplaceKey(k.path, nk); err != nil {
		return ch, err
	}
	origin := "rotated"
	if ch.initialized {
		origin = "initialized"
	}
	k.install(nk, origin)
	return ch, nil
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

// evidenceKeyAuditMax bounds the audit list in the settings table.
const evidenceKeyAuditMax = 50

// auditEvidenceKey records an administrator's key action in the server log and
// in a bounded list in the settings table. No key material is recorded. The
// append runs under a row lock (db.UpdateSettingLocked), so concurrent key
// actions never overwrite each other's entries. A failed write is logged and
// returned: the caller reports it in the response, so a key change whose audit
// entry is missing is visible.
func (s *Server) auditEvidenceKey(r *http.Request, action string, extra map[string]any) error {
	ev := map[string]any{"action": action, "by": operatorSubject(r), "at": time.Now().UTC().Format(time.RFC3339)}
	for k, v := range extra {
		ev[k] = v
	}
	raw, _ := json.Marshal(ev)
	log.Printf("[evidence] [audit] evidence public-ID key %s", raw)
	err := s.m.pg.UpdateSettingLocked(evidenceKeyAuditSetting, func(old string, ok bool) (string, error) {
		var list []map[string]any
		if ok {
			_ = json.Unmarshal([]byte(old), &list) // an unreadable list starts over; the log keeps every entry
		}
		list = append(list, ev)
		if len(list) > evidenceKeyAuditMax {
			list = list[len(list)-evidenceKeyAuditMax:]
		}
		b, err := json.Marshal(list)
		return string(b), err
	})
	if err != nil {
		log.Printf("[evidence] [audit] ERROR: the audit entry of evidence public-ID key action %q was not stored: %v", action, err)
	}
	return err
}

// withAudit adds the outcome of the audit write to a key action's response.
func withAudit(st map[string]any, err error) map[string]any {
	st["audit_recorded"] = err == nil
	if err != nil {
		st["audit_error"] = "the audit entry was not stored; see the server log"
	}
	return st
}

func (s *Server) reloadEvidenceKey(w http.ResponseWriter, r *http.Request) {
	err := s.evKeys.reload()
	aerr := s.auditEvidenceKey(r, "reload", map[string]any{"ok": err == nil})
	if err != nil {
		writeErr(w, 409, "the key file is missing or unusable; restore it from backup first, or rotate")
		return
	}
	writeJSON(w, 200, withAudit(s.evKeys.Status(), aerr))
}

// rotateEvidenceKey is the explicit rotation. It requires {"confirm":"rotate"},
// because every public ID shown afterwards changes. The same call creates the
// first key of an installation that has none (upgrade from v0.8.9m with
// evidence, owner decision Q11 on #670); the audit records that as action
// "initialize" and every other call as "rotate", decided by the server from the
// state before the call, never from the request.
func (s *Server) rotateEvidenceKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil || body.Confirm != "rotate" {
		writeErr(w, 400, `rotation changes every public evidence ID; send {"confirm":"rotate"}`)
		return
	}
	ch, err := s.evKeys.rotate()
	action := "rotate"
	if ch.initialized {
		action = "initialize"
	}
	aerr := s.auditEvidenceKey(r, action, map[string]any{"ok": err == nil, "retired_file": ch.retired, "previous_state": ch.previousState})
	if err != nil {
		writeErr(w, 500, "rotation failed: "+err.Error())
		return
	}
	writeJSON(w, 200, withAudit(s.evKeys.Status(), aerr))
}
