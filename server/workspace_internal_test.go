package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// The file manager runs as the server (root under tool isolation) on the whole data directory. Server-internal
// state in it (the traffic store's CA key, index, blobs and delete journals; archive packages and their staging
// journals; export staging; hidden server directories) is replayed or trusted by the server itself, so the API
// never serves it, not even to the administrator (GHSA-m4h4-qcv8-x4c8, GHSA-fqvh-fxhq-4wxf, GHSA-8539-g4w3-pxwv).
// Server records that the panel shows elsewhere (traffic host trees, the published CA, evidence, transcripts)
// stay readable but are not changed through the file manager.

const wsInternalCanary = "INTERNAL-CANARY"

// plantInternal writes a canary file at each path (relative to the work dir) and returns the paths.
func plantInternal(t *testing.T, ws string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		p := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(wsInternalCanary), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func canaryIntact(t *testing.T, ws, rel string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(rel)))
	if err != nil || string(b) != wsInternalCanary {
		t.Fatalf("%s changed through the file manager: %q %v", rel, b, err)
	}
}

var wsInternalFiles = []string{
	"traffic/_ca/mitmproxy-ca.pem",
	"traffic/_index/traffic.db",
	"traffic/_blobs/ab/blob",
	"traffic/_delete_staging/hosts-1/journal.json",
	"archives/tasks/.staging/1/journal.json",
	"archives/tasks/task-t1-1.tar.zst",
	"export-staging/x/member.json",
	".isolation/server.lock",
	".delete-staging/t9/file",
	"secrets/evidence-id.key",
}

// TestWorkspaceNeverServesServerInternalState: every operation of the file manager is refused with 403 for an
// internal path, in any letter case, and the planted file is unchanged.
func TestWorkspaceNeverServesServerInternalState(t *testing.T) {
	f := newWsFixture(t)
	plantInternal(t, f.ws, wsInternalFiles...)
	for _, rel := range wsInternalFiles {
		dir := filepath.ToSlash(filepath.Dir(rel))
		variants := []string{rel, strings.ToUpper(rel[:1]) + rel[1:]}
		if strings.HasPrefix(rel, "traffic/_") {
			variants = append(variants, "traffic/"+strings.ToUpper(rel[len("traffic/"):]), "TRAFFIC/"+rel[len("traffic/"):])
		}
		for _, p := range variants {
			pd := filepath.ToSlash(filepath.Dir(p))
			checks := map[string]*httptest.ResponseRecorder{
				"read":     f.get(f.s.wsRead, "/api/workspace/read", p),
				"download": f.get(f.s.wsDownload, "/api/workspace/download", p),
				"list dir": f.get(f.s.wsList, "/api/workspace/list", pd),
				"write":    f.post(f.s.wsWrite, map[string]string{"path": p, "content": "x"}),
				"mkdir":    f.post(f.s.wsMkdir, map[string]string{"path": pd + "/new"}),
				"upload":   f.upload(pd, "u.txt", "x"),
				"delete":   f.del(p),
				"del dir":  f.del(pd),
			}
			for op, w := range checks {
				if w.Code != 403 {
					t.Errorf("%s %s: status %d, want 403 (%s)", op, p, w.Code, strings.TrimSpace(w.Body.String()))
				}
				if strings.Contains(w.Body.String(), wsInternalCanary) {
					t.Errorf("%s %s leaked the file", op, p)
				}
			}
		}
		canaryIntact(t, f.ws, rel)
		if _, err := os.Stat(filepath.Join(f.ws, dir, "new")); err == nil {
			t.Errorf("mkdir created a directory in %s", dir)
		}
		if _, err := os.Stat(filepath.Join(f.ws, dir, "u.txt")); err == nil {
			t.Errorf("upload created a file in %s", dir)
		}
	}
}

// TestWorkspaceListingsHideServerInternalState: the root and traffic listings do not show internal entries.
func TestWorkspaceListingsHideServerInternalState(t *testing.T) {
	f := newWsFixture(t)
	plantInternal(t, f.ws, wsInternalFiles...)
	plantInternal(t, f.ws, "traffic/api.example.com/GET/1/request.http")
	root := decodeNames(t, f.get(f.s.wsList, "/api/workspace/list", ""))
	for _, hidden := range []string{"archives", "export-staging", ".isolation", ".delete-staging", "secrets"} {
		if slices.Contains(root, hidden) {
			t.Errorf("root listing shows %s: %q", hidden, root)
		}
	}
	if !slices.Contains(root, "traffic") || !slices.Contains(root, "real") {
		t.Errorf("root listing lost ordinary entries: %q", root)
	}
	tr := decodeNames(t, f.get(f.s.wsList, "/api/workspace/list", "traffic"))
	if !slices.Equal(tr, []string{"api.example.com"}) {
		t.Errorf("traffic listing = %q, want only the host tree", tr)
	}
}

// TestWorkspaceUploadCannotCreateInternalNames: an upload into the root or into traffic cannot create an internal
// entry by its file name (the target directory itself is allowed).
func TestWorkspaceUploadCannotCreateInternalNames(t *testing.T) {
	f := newWsFixture(t)
	for _, c := range []struct{ dir, name string }{{"", "archives"}, {"", "Export-Staging"}, {"", ".isolation"}, {"", "secrets"}} {
		w := f.upload(c.dir, c.name, "x")
		if w.Code != 403 {
			t.Errorf("upload %q into %q: status %d, want 403", c.name, c.dir, w.Code)
		}
		if _, err := os.Lstat(filepath.Join(f.ws, c.name)); err == nil {
			t.Errorf("upload created %s", c.name)
		}
	}
}

// TestWorkspaceServerRecordsAreReadOnly: traffic host trees, the published CA, evidence and transcripts can be
// listed, read and downloaded, but not written, made, uploaded into or deleted.
func TestWorkspaceServerRecordsAreReadOnly(t *testing.T) {
	f := newWsFixture(t)
	files := []string{
		"traffic/api.example.com/GET/1/request.http",
		"public/traffic-ca-cert.pem",
		"evidence/1/e.bin",
		"transcripts/exp1-a.jsonl",
	}
	plantInternal(t, f.ws, files...)
	for _, rel := range files {
		d := filepath.ToSlash(filepath.Dir(rel))
		top := strings.SplitN(rel, "/", 2)[0]
		wantCode(t, "read "+rel, f.get(f.s.wsRead, "/api/workspace/read", rel), 200)
		wantCode(t, "download "+rel, f.get(f.s.wsDownload, "/api/workspace/download", rel), 200)
		wantCode(t, "list "+d, f.get(f.s.wsList, "/api/workspace/list", d), 200)
		for op, w := range map[string]*httptest.ResponseRecorder{
			"write":      f.post(f.s.wsWrite, map[string]string{"path": rel, "content": "x"}),
			"write new":  f.post(f.s.wsWrite, map[string]string{"path": d + "/new.txt", "content": "x"}),
			"mkdir":      f.post(f.s.wsMkdir, map[string]string{"path": d + "/new"}),
			"upload":     f.upload(d, "u.txt", "x"),
			"delete":     f.del(rel),
			"delete top": f.del(top),
		} {
			if w.Code != 403 {
				t.Errorf("%s in %s: status %d, want 403", op, rel, w.Code)
			}
		}
		canaryIntact(t, f.ws, rel)
	}
}

// TestWorkspaceOrdinaryAdminUseStillWorks: outside the internal and read-only directories the administrator keeps
// the whole file manager, including the analyst directories and root-level files.
func TestWorkspaceOrdinaryAdminUseStillWorks(t *testing.T) {
	f := newWsFixture(t)
	for _, d := range []string{"tasks/t1", "sessions/s1", "notes"} {
		wantCode(t, "mkdir "+d, f.post(f.s.wsMkdir, map[string]string{"path": d}), 200)
		wantCode(t, "write in "+d, f.post(f.s.wsWrite, map[string]string{"path": d + "/a.txt", "content": "hello"}), 200)
		wantCode(t, "read in "+d, f.get(f.s.wsRead, "/api/workspace/read", d+"/a.txt"), 200)
		wantCode(t, "upload in "+d, f.upload(d, "b.txt", "x"), 200)
		wantCode(t, "delete in "+d, f.del(d+"/a.txt"), 200)
	}
	wantCode(t, "root file", f.post(f.s.wsWrite, map[string]string{"path": "readme.txt", "content": "x"}), 200)
	wantCode(t, "upload root", f.upload("", "c.txt", "x"), 200)
	wantCode(t, "delete notes", f.del("notes"), 200)
	// Names that only resemble internal ones are ordinary.
	for _, p := range []string{"archives-old/x.txt", "tasks/t1/traffic/_ca/x.txt", "trafficx/_ca/y.txt", "notes2/.hidden"} {
		wantCode(t, "write "+p, f.post(f.s.wsWrite, map[string]string{"path": p, "content": "x"}), 200)
		wantCode(t, "read "+p, f.get(f.s.wsRead, "/api/workspace/read", p), 200)
	}
}

func decodeNames(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	wantCode(t, "list", w, 200)
	var out struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(out.Entries))
	for i, e := range out.Entries {
		names[i] = e.Name
	}
	return names
}

// TestWorkspaceClassifiesEveryClosedDataDirectory is the drift guard: every top-level directory that the start-up
// permission table closes to tools is a directory of server state, so the file manager must treat it as internal or
// read-only. A closed directory added to sandbox/perms.go without a decision here fails this test.
func TestWorkspaceClassifiesEveryClosedDataDirectory(t *testing.T) {
	for _, d := range sandbox.ClosedDataDirs() {
		if !wsInternal(d) && !wsReadOnly(d) {
			t.Errorf("closed data directory %q is neither internal nor read-only in the file manager", d)
		}
	}
	for _, name := range []string{"_index", "_blobs", "_ca", "_delete_staging"} {
		if !wsInternal("traffic/"+name) || !wsInternal("traffic/"+strings.ToUpper(name)+"/x") {
			t.Errorf("traffic store directory %s is not internal", name)
		}
	}
	for _, rel := range []string{".", "tasks/1", "sessions/s", "real", "traffic", "traffic/api.example.com", "archivesx", "tasks/archives"} {
		if wsInternal(rel) {
			t.Errorf("%q is classified internal", rel)
		}
	}
}
