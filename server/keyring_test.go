package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/evidenceid"
)

// noSeed runs a keyring test without the shared-database test seed.
func noSeed(t *testing.T) {
	t.Helper()
	old := evidenceKeyTestSeed
	evidenceKeyTestSeed = nil
	t.Cleanup(func() { evidenceKeyTestSeed = old; evidenceid.SetKey(old) })
}

const sampleRawID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func keyringAt(data, bin string, evidence bool) *evidenceKeyring {
	k := newEvidenceKeyring(data, bin, func() bool { return evidence })
	k.init()
	return k
}

// TestEvidenceKeySurvivesContainerRecreate: the key lives on the data volume, so a
// new binary directory (a recreated container or an upgraded image) serves the
// same public IDs; with evidence present nothing new is created.
func TestEvidenceKeySurvivesContainerRecreate(t *testing.T) {
	noSeed(t)
	data := t.TempDir()
	k := keyringAt(data, t.TempDir(), false)
	if st := k.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "created" {
		t.Fatalf("first start on an empty store: %v", st)
	}
	first := evidenceid.Public(sampleRawID)
	if first == "" {
		t.Fatal("no public ID after the key was created")
	}
	dir := filepath.Join(data, evidenceid.SecretsDir)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("secrets dir mode: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, evidenceid.KeyFilename)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi, err)
	}
	evidenceid.SetKey(nil)
	k = keyringAt(data, t.TempDir(), true) // recreated container: fresh binary dir, evidence present
	if st := k.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "existing" {
		t.Fatalf("after recreate: %v", st)
	}
	if got := evidenceid.Public(sampleRawID); got != first {
		t.Fatalf("public ID changed across recreate: %q -> %q", first, got)
	}
}

// TestEvidenceKeyMissingWithEvidence: no key is created over existing evidence;
// no IDs are served and the state is reported until an administrator restores
// the file (reload) or rotates.
func TestEvidenceKeyMissingWithEvidence(t *testing.T) {
	noSeed(t)
	data := t.TempDir()
	keyringAt(data, t.TempDir(), false)
	keyPath := filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename)
	backup, _ := os.ReadFile(keyPath)
	want := evidenceid.Public(sampleRawID)
	os.Remove(keyPath)

	k := keyringAt(data, t.TempDir(), true)
	if st := k.Status(); st["state"] != evidenceid.StateMissing || st["ids_served"] != false || st["detail"] == nil {
		t.Fatalf("missing key with evidence: %v", st)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("a key was created over existing evidence")
	}
	if evidenceid.Public(sampleRawID) != "" {
		t.Fatal("public IDs served without the key")
	}
	if err := k.reload(); err == nil {
		t.Fatal("reload without a restored file must fail")
	}
	// Restore from backup, then reload: the same IDs again.
	if err := os.WriteFile(keyPath, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.reload(); err != nil {
		t.Fatal(err)
	}
	if evidenceid.Public(sampleRawID) != want || k.Status()["origin"] != "restored" {
		t.Fatal("restored key does not serve the original IDs")
	}

	// An empty or short file (crash under an older build) is not valid and is not replaced while evidence exists.
	for _, body := range []string{"", "abcd"} {
		os.WriteFile(keyPath, []byte(body), 0o600)
		evidenceid.SetKey(nil)
		k = keyringAt(data, t.TempDir(), true)
		if st := k.Status(); st["state"] != evidenceid.StateInvalid || evidenceid.Public(sampleRawID) != "" {
			t.Fatalf("unusable key %q with evidence: %v", body, st)
		}
		if got, _ := os.ReadFile(keyPath); string(got) != body {
			t.Fatal("an unusable key file was replaced while evidence exists")
		}
	}
	// On a store without evidence an unusable file is replaced by a new key.
	k = keyringAt(data, t.TempDir(), false)
	if st := k.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "created" {
		t.Fatalf("unusable key on an empty store: %v", st)
	}
}

// TestEvidenceKeyMissingOnEmptyStore: first start creates the key; an absent key
// on a store without evidence is simply created.
func TestEvidenceKeyMissingOnEmptyStore(t *testing.T) {
	noSeed(t)
	data := t.TempDir()
	k := keyringAt(data, t.TempDir(), false)
	if k.Status()["state"] != evidenceid.StateOK || evidenceid.Public(sampleRawID) == "" {
		t.Fatal("empty store: key not created")
	}
	if left, _ := filepath.Glob(filepath.Join(data, evidenceid.SecretsDir, ".*tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// TestEvidenceKeyMigratesFromBinaryDir: a key an earlier build of #670 wrote
// beside jwt.key moves once into the data volume and keeps the IDs.
func TestEvidenceKeyMigratesFromBinaryDir(t *testing.T) {
	noSeed(t)
	data, bin := t.TempDir(), t.TempDir()
	old, _ := evidenceid.NewKey()
	if err := evidenceid.CreateKey(filepath.Join(bin, evidenceid.KeyFilename), old); err != nil {
		t.Fatal(err)
	}
	evidenceid.SetKey(old)
	want := evidenceid.Public(sampleRawID)
	evidenceid.SetKey(nil)
	k := keyringAt(data, bin, true) // evidence exists: migration, never a new key
	if st := k.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "migrated" {
		t.Fatalf("migration: %v", st)
	}
	if evidenceid.Public(sampleRawID) != want {
		t.Fatal("migration changed the public IDs")
	}
	if _, err := os.Stat(filepath.Join(bin, evidenceid.KeyFilename)); !os.IsNotExist(err) {
		t.Fatal("the binary-dir copy was not removed after the move")
	}
	got, err := evidenceid.ReadKey(filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename))
	if err != nil || !bytes.Equal(got, old) {
		t.Fatal("the migrated key differs")
	}
}

// TestEvidenceKeyRotationIsExplicitAndAudited: rotation is an admin route that
// needs a confirmation, changes the IDs, keeps the previous key and is logged in
// the audit list.
func TestEvidenceKeyRotationIsExplicitAndAudited(t *testing.T) {
	noSeed(t)
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	// The evidence check works on a migrated database (an error would count as evidence and block the first key).
	if _, err := m.pg.EvidenceSnapshotsExist(); err != nil {
		t.Fatalf("evidence check: %v", err)
	}
	// The shared database keeps the audit list of earlier runs: start from an empty one.
	if err := m.pg.SetSetting(evidenceKeyAuditSetting, "[]"); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	s := &Server{m: m, evKeys: keyringAt(data, t.TempDir(), false)}
	before := evidenceid.Public(sampleRawID)

	w := httptest.NewRecorder()
	s.rotateEvidenceKey(w, adminReq(httptest.NewRequest("POST", "/api/evidence/id-key/rotate", strings.NewReader(`{}`))))
	if w.Code != http.StatusBadRequest || evidenceid.Public(sampleRawID) != before {
		t.Fatalf("rotation without confirmation: %d", w.Code)
	}
	if v, _, _ := m.pg.GetSetting(evidenceKeyAuditSetting); v != "[]" {
		t.Fatalf("a refused rotation was audited as one: %q", v)
	}
	w = httptest.NewRecorder()
	s.rotateEvidenceKey(w, adminReq(httptest.NewRequest("POST", "/api/evidence/id-key/rotate", strings.NewReader(`{"confirm":"rotate"}`))))
	if w.Code != 200 {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	after := evidenceid.Public(sampleRawID)
	if after == "" || after == before {
		t.Fatal("rotation did not change the public IDs")
	}
	if strings.Contains(w.Body.String(), "key\":\"") || bytes.Contains(w.Body.Bytes(), mustRead(t, filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename))) {
		t.Fatal("the response carries key material")
	}
	retired, _ := filepath.Glob(filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename+".retired-*"))
	if len(retired) != 1 {
		t.Fatalf("previous key not kept: %v", retired)
	}
	if v, ok, _ := m.pg.GetSetting(evidenceKeyAuditSetting); !ok || !strings.Contains(v, `"action":"rotate"`) || !strings.Contains(v, `"ok":true`) {
		t.Fatalf("rotation not audited: %q", v)
	}
	// The status route reports no key material either.
	w = httptest.NewRecorder()
	s.getEvidenceKey(w, adminReq(httptest.NewRequest("GET", "/api/evidence/id-key", nil)))
	if bytes.Contains(w.Body.Bytes(), mustRead(t, filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename))) {
		t.Fatal("status carries key material")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(b)
}

// TestEvidenceKeyNotExposed: the file manager neither lists nor opens the
// secrets directory for any role, and the task archive stage never includes it.
func TestEvidenceKeyNotExposed(t *testing.T) {
	noSeed(t)
	f := newWsFixture(t)
	keyringAt(f.ws, t.TempDir(), false)
	key := mustRead(t, filepath.Join(f.ws, evidenceid.SecretsDir, evidenceid.KeyFilename))
	rel := filepath.Join(evidenceid.SecretsDir, evidenceid.KeyFilename)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"list root":    f.get(f.s.wsList, "/api/workspace/list", "."),
		"list secrets": f.get(f.s.wsList, "/api/workspace/list", evidenceid.SecretsDir),
		"read key":     f.get(f.s.wsRead, "/api/workspace/read", rel),
		"download key": f.get(f.s.wsDownload, "/api/workspace/download", rel),
		"read SECRETS": f.get(f.s.wsRead, "/api/workspace/read", strings.ToUpper(evidenceid.SecretsDir)+"/"+evidenceid.KeyFilename),
	} {
		if bytes.Contains(w.Body.Bytes(), key) || strings.Contains(w.Body.String(), `"`+evidenceid.SecretsDir+`"`) {
			t.Errorf("%s exposes the secrets directory: %d %s", name, w.Code, w.Body)
		}
		if name != "list root" && w.Code != http.StatusForbidden {
			t.Errorf("%s: want 403, got %d", name, w.Code)
		}
	}
	w := httptest.NewRecorder()
	f.s.wsDelete(w, adminReq(httptest.NewRequest("DELETE", "/api/workspace/delete?path="+rel, nil)))
	if w.Code != http.StatusForbidden {
		t.Errorf("delete key: want 403, got %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(f.ws, rel)); err != nil {
		t.Fatal("the key was deleted through the file manager")
	}

	// Task archive staging takes data/tasks/<id> and the task's transcripts, nothing else.
	os.MkdirAll(filepath.Join(f.ws, "tasks", "t1"), 0o755)
	os.WriteFile(filepath.Join(f.ws, "tasks", "t1", "a.txt"), []byte("x"), 0o644)
	stage, err := stageTaskArchiveFiles(f.ws, 991, "t1", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, mv := range stage.journal.Moves {
		if strings.Contains(mv.Source, evidenceid.SecretsDir) {
			t.Fatalf("archive stage includes %s", mv.Source)
		}
	}
	_ = stage.rollback()
	if _, err := os.Stat(filepath.Join(f.ws, rel)); err != nil {
		t.Fatal("archive staging moved the key")
	}
}

// TestEvidenceKeyMissingWithEvidenceStaysMissingAcrossStarts (owner decision Q11
// on #670): a missing key over existing evidence is never created, at the first
// or any later start, and the status explains why and what to do, without key
// material. Only the explicit rotate call creates it, as an initialization; a
// later call is a rotation.
func TestEvidenceKeyMissingWithEvidenceStaysMissingAcrossStarts(t *testing.T) {
	noSeed(t)
	data := t.TempDir()
	keyPath := filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename)
	var k *evidenceKeyring
	for start := 1; start <= 3; start++ {
		k = keyringAt(data, t.TempDir(), true)
		st := k.Status()
		if st["state"] != evidenceid.StateMissing || st["ids_served"] != false || evidenceid.Public(sampleRawID) != "" {
			t.Fatalf("start %d: %v", start, st)
		}
		if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
			t.Fatalf("start %d created a key over existing evidence (%v)", start, err)
		}
		d, _ := st["detail"].(string)
		r, _ := st["remedy"].(string)
		if !strings.Contains(d, "task archives") || !strings.Contains(d, "never created automatically") {
			t.Fatalf("start %d: detail does not say why: %q", start, d)
		}
		if !strings.Contains(r, "/api/evidence/id-key/rotate") || !strings.Contains(r, "v0.8.9m") || !strings.Contains(r, "/api/evidence/id-key/reload") {
			t.Fatalf("start %d: remedy does not say what to do: %q", start, r)
		}
	}
	ch, err := k.rotate()
	if err != nil || !ch.initialized || ch.retired != "" || ch.previousState != evidenceid.StateMissing {
		t.Fatalf("first key: %+v %v", ch, err)
	}
	st := k.Status()
	if st["state"] != evidenceid.StateOK || st["origin"] != "initialized" || st["remedy"] != nil || st["detail"] != nil {
		t.Fatalf("after initialization: %v", st)
	}
	want := evidenceid.Public(sampleRawID)
	if want == "" {
		t.Fatal("no public ID after initialization")
	}
	evidenceid.SetKey(nil)
	k = keyringAt(data, t.TempDir(), true)
	if st := k.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "existing" || evidenceid.Public(sampleRawID) != want {
		t.Fatalf("restart after initialization: %v", st)
	}
	ch, err = k.rotate()
	if err != nil || ch.initialized || ch.retired == "" || ch.previousState != evidenceid.StateOK {
		t.Fatalf("second call is a rotation: %+v %v", ch, err)
	}
	if k.Status()["origin"] != "rotated" {
		t.Fatalf("origin after rotation: %v", k.Status())
	}
}

// TestEvidenceKeyRotateClassification: only "no key installed and no file"
// counts as an initialization. A file deleted while a key is installed, or an
// unusable file, is a rotation.
func TestEvidenceKeyRotateClassification(t *testing.T) {
	noSeed(t)
	data := t.TempDir()
	keyPath := filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename)
	k := keyringAt(data, t.TempDir(), false)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if ch, err := k.rotate(); err != nil || ch.initialized || ch.previousState != evidenceid.StateOK {
		t.Fatalf("installed key, file deleted: %+v %v", ch, err)
	}
	if err := os.WriteFile(keyPath, []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	evidenceid.SetKey(nil)
	k = keyringAt(data, t.TempDir(), true)
	if k.Status()["state"] != evidenceid.StateInvalid {
		t.Fatalf("unusable file: %v", k.Status())
	}
	ch, err := k.rotate()
	if err != nil || ch.initialized || ch.retired == "" || ch.previousState != evidenceid.StateInvalid {
		t.Fatalf("unusable file: %+v %v", ch, err)
	}
}
