package server

// Upgrade from v0.8.9m, which had no evidence public-ID key, seen from the server (owner decision Q11 on #670): an
// installation whose database holds evidence (finding evidence snapshots, task archives, or both) comes up with the key
// missing, serves no public evidence IDs and creates no key at its first or any later start. The key comes to exist
// only by the administrator's explicit, audited rotate call, recorded as "initialize". An installation without
// evidence gets its key at the first start. The database side of the same upgrade (a v0.8.9m database and the check
// the server runs on it) is db/evidence_key_upgrade_v089m_test.go.
//
// Each case gets its own database: the shared test database holds other tests' evidence. Every start goes through
// New, so the production wiring of the evidence check runs. A v0.8.9m data directory has no secrets/ and no key; the
// binary directory of every start is a fresh one (a recreated container), with no key either. Synthetic data only.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db/dbtest"
	"github.com/mkilijanek/artex/evidenceid"
)

// upgV089mKeyStart is one start of this binary on the database at dsn and the data directory data.
func upgV089mKeyStart(t *testing.T, dsn, data string) *Server {
	t.Helper()
	m, err := NewManager(data, "", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), data, t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	return s
}

// upgV089mSeedEvidence stores what a v0.8.9m installation leaves behind: a finding evidence snapshot and/or a task
// archive row, written as plain rows (v0.8.9m's schema.sql has both tables).
func upgV089mSeedEvidence(t *testing.T, dsn string, snapshot, archive bool) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if snapshot {
		if _, err := m.pg.Exec(`INSERT INTO traffic_evidence_snapshots(id, source_traffic_id, captured_at, url, method, status, req_head, resp_head, req_hash, resp_hash, req_len, resp_len)
VALUES ($1, '1767225600-1', 1767225600, 'https://www.example.com/', 'GET', 200, 'GET / HTTP/1.1\r\nHost: www.example.com\r\n', 'HTTP/1.1 200 OK\r\n', '', '', 0, 0)`, sampleRawID); err != nil {
			t.Fatal(err)
		}
	}
	if archive {
		var task int64
		if err := m.pg.QueryRow(`WITH e AS (INSERT INTO explorations(description, goal) VALUES ('v0.8.9m archived task', 'synthetic') RETURNING id)
INSERT INTO tasks(description, goal, exploration_id) SELECT 'v0.8.9m archived task', 'synthetic', id FROM e RETURNING id`).Scan(&task); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`INSERT INTO task_archives(task_id, state) VALUES ($1, 'ready')`, task); err != nil {
			t.Fatal(err)
		}
	}
}

func upgV089mKeyAudit(t *testing.T, s *Server) []map[string]any {
	t.Helper()
	v, ok, err := s.m.pg.GetSetting(evidenceKeyAuditSetting)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if ok {
		if err := json.Unmarshal([]byte(v), &list); err != nil {
			t.Fatalf("audit list %q: %v", v, err)
		}
	}
	return list
}

func upgV089mCall(s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.10:4000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestUpgradeV089mEvidenceKey(t *testing.T) {
	srv := dbtest.RequireServer(t)
	for _, tc := range []struct {
		name              string
		snapshot, archive bool
	}{
		{"snapshots", true, false},
		{"archives", false, true},
		{"snapshots_and_archives", true, true},
		{"no_evidence", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			noSeed(t)
			tmp := dbtest.TempDatabase(t, srv, "evkey_"+tc.name)
			upgV089mSeedEvidence(t, tmp.DSN, tc.snapshot, tc.archive)
			data := t.TempDir() // the v0.8.9m data directory: no secrets/, no key
			keyPath := filepath.Join(data, evidenceid.SecretsDir, evidenceid.KeyFilename)
			hasEvidence := tc.snapshot || tc.archive

			s := upgV089mKeyStart(t, tmp.DSN, data)
			if has, err := s.m.pg.EvidenceSnapshotsExist(); err != nil || has != hasEvidence {
				t.Fatalf("evidence check on the upgraded database: %v %v, want %v", has, err, hasEvidence)
			}
			if !hasEvidence {
				if st := s.evKeys.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "created" || evidenceid.Public(sampleRawID) == "" {
					t.Fatalf("no evidence: the first start must create the key: %v", st)
				}
				if _, err := os.Stat(keyPath); err != nil {
					t.Fatal(err)
				}
				if a := upgV089mKeyAudit(t, s); len(a) != 0 {
					t.Fatalf("the automatic creation is not an administrator action: %v", a)
				}
				return
			}

			// First and later starts: missing, no IDs, no file, no audit entry.
			for start := 1; start <= 3; start++ {
				if start > 1 {
					s = upgV089mKeyStart(t, tmp.DSN, data)
				}
				st := s.evKeys.Status()
				if st["state"] != evidenceid.StateMissing || st["ids_served"] != false || evidenceid.Public(sampleRawID) != "" {
					t.Fatalf("start %d: %v", start, st)
				}
				if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
					t.Fatalf("start %d created a key over existing evidence (%v)", start, err)
				}
				if a := upgV089mKeyAudit(t, s); len(a) != 0 {
					t.Fatalf("start %d wrote an audit entry: %v", start, a)
				}
			}
			if err := seedTestAdmin(s.m.pg); err != nil {
				t.Fatal(err)
			}
			restoreTestAdmin(t, s.m.pg)
			admin, err := signJWT(s.jwtKey)
			if err != nil {
				t.Fatal(err)
			}
			_, analyst := makeTestAnalyst(t, s, "evkey-analyst")

			// The administrator diagnostic says why and what to do, and holds no key material.
			w := upgV089mCall(s, "GET", "/api/evidence/id-key", admin, "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), "task archives") || !strings.Contains(w.Body.String(), "/api/evidence/id-key/rotate") {
				t.Fatalf("admin diagnostic: %d %s", w.Code, w.Body)
			}
			w = upgV089mCall(s, "GET", "/api/stats", admin, "")
			var stats struct {
				Key map[string]any `json:"evidence_id_key"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &stats) != nil || stats.Key["state"] != evidenceid.StateMissing || stats.Key["ids_served"] != false {
				t.Fatalf("/api/stats: %d %s", w.Code, w.Body)
			}

			// A non-administrator can neither read the key state nor create, reload or rotate the key.
			for _, c := range [][3]string{{"GET", "/api/evidence/id-key", ""}, {"POST", "/api/evidence/id-key/rotate", `{"confirm":"rotate"}`},
				{"POST", "/api/evidence/id-key/reload", ""}} {
				if w := upgV089mCall(s, c[0], c[1], analyst, c[2]); w.Code != http.StatusForbidden {
					t.Fatalf("analyst %s %s: %d %s", c[0], c[1], w.Code, w.Body)
				}
				if w := upgV089mCall(s, c[0], c[1], "", c[2]); w.Code != http.StatusUnauthorized {
					t.Fatalf("anonymous %s %s: %d", c[0], c[1], w.Code)
				}
			}
			if _, err := os.Lstat(keyPath); !os.IsNotExist(err) || evidenceid.Public(sampleRawID) != "" || len(upgV089mKeyAudit(t, s)) != 0 {
				t.Fatal("a refused call created a key or wrote an audit entry")
			}
			// Without the confirmation nothing happens.
			if w := upgV089mCall(s, "POST", "/api/evidence/id-key/rotate", admin, `{}`); w.Code != http.StatusBadRequest {
				t.Fatalf("rotate without confirmation: %d", w.Code)
			}

			// The administrator's explicit call creates the first key, audited as an initialization.
			w = upgV089mCall(s, "POST", "/api/evidence/id-key/rotate", admin, `{"confirm":"rotate"}`)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"origin":"initialized"`) || !strings.Contains(w.Body.String(), `"state":"ok"`) ||
				!strings.Contains(w.Body.String(), `"audit_recorded":true`) {
				t.Fatalf("initialization: %d %s", w.Code, w.Body)
			}
			key := mustRead(t, keyPath)
			want := evidenceid.Public(sampleRawID)
			if want == "" {
				t.Fatal("no public ID after the initialization")
			}
			a := upgV089mKeyAudit(t, s)
			if len(a) != 1 || a[0]["action"] != "initialize" || a[0]["ok"] != true || a[0]["previous_state"] != evidenceid.StateMissing ||
				a[0]["retired_file"] != "" || a[0]["by"] == "" {
				t.Fatalf("initialization audit: %v", a)
			}
			raw, _, _ := s.m.pg.GetSetting(evidenceKeyAuditSetting)
			if bytes.Contains(w.Body.Bytes(), key) || strings.Contains(raw, string(key)) {
				t.Fatal("the response or the audit carries key material")
			}

			// A restart keeps the key and the IDs.
			s = upgV089mKeyStart(t, tmp.DSN, data)
			if st := s.evKeys.Status(); st["state"] != evidenceid.StateOK || st["origin"] != "existing" || evidenceid.Public(sampleRawID) != want {
				t.Fatalf("restart after the initialization: %v", st)
			}
			// A later call is a genuine rotation. The fresh binary directory of the restart holds a new jwt.key, so
			// the administrator signs in again.
			if admin, err = signJWT(s.jwtKey); err != nil {
				t.Fatal(err)
			}
			w = upgV089mCall(s, "POST", "/api/evidence/id-key/rotate", admin, `{"confirm":"rotate"}`)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"origin":"rotated"`) {
				t.Fatalf("rotation: %d %s", w.Code, w.Body)
			}
			a = upgV089mKeyAudit(t, s)
			if len(a) != 2 || a[1]["action"] != "rotate" || a[1]["previous_state"] != evidenceid.StateOK || a[1]["retired_file"] == "" {
				t.Fatalf("rotation audit: %v", a)
			}
			if got := evidenceid.Public(sampleRawID); got == "" || got == want {
				t.Fatal("the rotation did not change the public IDs")
			}
			// A key file that disappears while the key is installed (IDs were already served under it) is not a first
			// key: the next call is a rotation, never an initialization.
			if err := os.Remove(keyPath); err != nil {
				t.Fatal(err)
			}
			w = upgV089mCall(s, "POST", "/api/evidence/id-key/rotate", admin, `{"confirm":"rotate"}`)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"origin":"rotated"`) {
				t.Fatalf("rotation after the file was lost at runtime: %d %s", w.Code, w.Body)
			}
			a = upgV089mKeyAudit(t, s)
			if len(a) != 3 || a[2]["action"] != "rotate" || a[2]["previous_state"] != evidenceid.StateOK || a[2]["retired_file"] != "" {
				t.Fatalf("a lost key file after the first key was audited as %v", a)
			}
		})
	}
}

// TestEvidenceKeyAuditConcurrent: concurrent administrator key actions (rotate and reload) each leave exactly one audit
// entry, and the list keeps the newest evidenceKeyAuditMax entries.
func TestEvidenceKeyAuditConcurrent(t *testing.T) {
	noSeed(t)
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "evkey_audit")
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, evKeys: keyringAt(t.TempDir(), t.TempDir(), false)}

	run := func(n int) {
		t.Helper()
		var wg sync.WaitGroup
		codes := make(chan string, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				w := httptest.NewRecorder()
				if i%2 == 0 {
					s.rotateEvidenceKey(w, adminReq(httptest.NewRequest("POST", "/api/evidence/id-key/rotate", strings.NewReader(`{"confirm":"rotate"}`))))
				} else {
					s.reloadEvidenceKey(w, adminReq(httptest.NewRequest("POST", "/api/evidence/id-key/reload", nil)))
				}
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"audit_recorded":true`) {
					codes <- w.Body.String()
				}
			}(i)
		}
		wg.Wait()
		close(codes)
		for c := range codes {
			t.Errorf("key action: %s", c)
		}
	}
	const n = 16
	run(n)
	a := upgV089mKeyAudit(t, s)
	if len(a) != n {
		t.Fatalf("%d concurrent key actions left %d audit entries", n, len(a))
	}
	var rotations, reloads int
	for _, e := range a {
		switch e["action"] {
		case "rotate":
			rotations++
		case "reload":
			reloads++
		}
		if e["ok"] != true {
			t.Errorf("entry %v", e)
		}
	}
	if rotations != n/2 || reloads != n/2 {
		t.Fatalf("audit: %d rotations, %d reloads, want %d each", rotations, reloads, n/2)
	}
	// The cap: 16 + 48 actions keep the newest 50.
	run(48)
	if a := upgV089mKeyAudit(t, s); len(a) != evidenceKeyAuditMax {
		t.Fatalf("audit list has %d entries, want the cap %d", len(a), evidenceKeyAuditMax)
	}
}
