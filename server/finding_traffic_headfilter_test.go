package server

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detect"
	"github.com/mkilijanek/artex/evidenceid"
	"github.com/mkilijanek/artex/httphead"
)

// Synthetic sentinels only (#656). The proxy credential is the base64 of a
// made-up "user:pass"; the end-to-end token stands for a legitimate
// Authorization header that must survive.
const (
	snapProxyCred = "c3ludGgtc25hcDpzZWNyZXQ"
	snapE2EToken  = "synthetic-snapshot-e2e-0656"
)

func preFixSnapshotHead() string {
	return "POST /login HTTP/1.1\n" +
		"Authorization: Bearer " + snapE2EToken + "\n" +
		"Connection: X-Hop\n" +
		"Proxy-Authorization: Basic " + snapProxyCred + "\n" +
		"X-Hop: synthetic-hop-0656\n" +
		// A pre-#656 extension header value with a blank line ended the head early.
		"\nproxy-authorization: Basic " + snapProxyCred + "\n"
}

func assertSnapshotHeadClean(t *testing.T, where, text string) {
	t.Helper()
	low := strings.ToLower(text)
	// Labels, not values, so a failure never prints the credential sentinel.
	for label, bad := range map[string]string{"the proxy credential": strings.ToLower(snapProxyCred), "a Proxy-Authorization header": "proxy-authorization", "a Proxy-Authentication-Info header": "proxy-authentication-info"} {
		if strings.Contains(low, bad) {
			t.Errorf("%s discloses %s", where, label)
		}
	}
}

// assertNoRawSnapshotID checks B2: an ordinary interface never shows the
// snapshot's internal content-hash ID, which is an offline oracle on the
// stored head.
func assertNoRawSnapshotID(t *testing.T, where, text, rawID string) {
	t.Helper()
	if rawID == "" || strings.Contains(text, rawID) {
		t.Errorf("%s discloses the internal snapshot ID", where)
	}
}

// assertEvidenceMarked checks B1's marker on a JSON document that serves the
// pre-#656 head, and B2's public ID in place of the internal one. The snapshot
// comes from an exchange recorded before the observed-head cutover, so its
// provenance is forwarded_or_unknown, never observed_request (review R8).
func assertEvidenceMarked(t *testing.T, where, text, rawID string, wantPublicID bool) {
	t.Helper()
	var compact bytes.Buffer
	if json.Compact(&compact, []byte(text)) == nil {
		text = compact.String()
	}
	for _, want := range []string{`"evidence_view":{`, `"sanitized":true`, `"redaction_policy":"` + httphead.EvidencePolicyVersion + `"`, `"head_modified":true`, `"wire_exact":false`, `"req_head_source":"` + httphead.ReqHeadUnknown + `"`} {
		if !strings.Contains(text, want) {
			t.Errorf("%s lacks the evidence marker %s", where, want)
		}
	}
	if pub := evidenceid.Public(rawID); wantPublicID && (pub == "" || !strings.Contains(text, `"snapshot_id":"`+pub+`"`) || !strings.Contains(text, `"snapshot_id_scheme":"`+evidenceid.Scheme+`"`)) {
		t.Errorf("%s does not show the public snapshot ID", where)
	}
}

// seedPreFixSnapshot binds to the finding a snapshot frozen before #656: its
// req_head holds a proxy credential and its ID is the hash of those bytes, as
// evidence.prepare produced it then. prepare now filters heads, so the row is
// written directly. It returns the snapshot and its binding ID.
func seedPreFixSnapshot(t *testing.T, s *Server, findingID int64) (db.TrafficEvidenceSnapshot, int64) {
	t.Helper()
	ctx := context.Background()
	seedServerEvidenceFlow(t, s, "prefix-656", []byte("synthetic-response-0656"))
	list, err := s.evidenceStore().Bind(ctx, findingID, []db.TrafficRef{{TrafficID: "prefix-656", Role: "baseline"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := list.Bindings[len(list.Bindings)-1].Snapshot
	snap.ID, snap.CreatedAt = "", time.Time{}
	snap.SourceTrafficID = "prefix-656-old"
	snap.ReqHead = preFixSnapshotHead()
	// An upstream proxy's Proxy-Authentication-Info in the response head (review R8).
	snap.RespHead = "HTTP 200\nProxy-Authentication-Info: nextnonce=\"" + snapProxyCred + "\"\nContent-Type: text/plain\n"
	snap = snap.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	err = s.m.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, findingID, []db.PreparedTrafficEvidence{{Ref: db.TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof"}, Snapshot: snap}})
	})
	if err != nil {
		t.Fatal(err)
	}
	var bid int64
	if err := s.m.pg.QueryRow(`SELECT id FROM finding_traffic_bindings WHERE finding_id=$1 AND snapshot_id=$2`, findingID, snap.ID).Scan(&bid); err != nil {
		t.Fatal(err)
	}
	return snap, bid
}

// assertStoredSnapshotIntact checks provenance: the stored row still holds the
// original bytes and its ID still verifies, so archive restore can check it.
func assertStoredSnapshotIntact(t *testing.T, s *Server, id string) {
	t.Helper()
	var raw []byte
	if err := s.m.pg.QueryRow(`SELECT to_jsonb(s) FROM traffic_evidence_snapshots s WHERE s.id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored db.TrafficEvidenceSnapshot
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.ReqHead != preFixSnapshotHead() {
		t.Errorf("stored snapshot was rewritten: %q", stored.ReqHead)
	}
	if db.TrafficSnapshotID(stored) != id {
		t.Error("stored snapshot no longer matches its content hash")
	}
}

// assertSnapshotSinksFiltered drives every path that serves a snapshot's
// request head: the evidence detail API, the agent evidence tool, the finding
// zip export (request.http and manifest.json), the detection input and the
// snapshot reader behind the detection agent's tool.
func assertSnapshotSinksFiltered(t *testing.T, s *Server, req func(string, string, string) *httptest.ResponseRecorder, findingID int64, snap db.TrafficEvidenceSnapshot, bid int64) {
	t.Helper()
	ctx := context.Background()
	keep := func(where, text string) {
		t.Helper()
		assertSnapshotHeadClean(t, where, text)
		assertNoRawSnapshotID(t, where, text, snap.ID)
		if !strings.Contains(text, snapE2EToken) {
			t.Errorf("%s lost the end-to-end Authorization header", where)
		}
		// B1: Connection and the header it names are evidence and stay.
		if !strings.Contains(text, "synthetic-hop-0656") || !strings.Contains(text, "Connection: X-Hop") {
			t.Errorf("%s lost the Connection-named end-to-end header", where)
		}
	}

	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/traffic/%d", findingID, bid), "")
	if w.Code != 200 {
		t.Fatalf("evidence detail: %d %s", w.Code, w.Body)
	}
	keep("evidence detail API", w.Body.String())
	assertEvidenceMarked(t, "evidence detail API", w.Body.String(), snap.ID, true)

	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/traffic", findingID), "")
	if w.Code != 200 {
		t.Fatalf("evidence list: %d %s", w.Code, w.Body)
	}
	assertNoRawSnapshotID(t, "evidence list API", w.Body.String(), snap.ID)
	assertEvidenceMarked(t, "evidence list API", w.Body.String(), snap.ID, true)

	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=json&scope=selected&ids=%d", findingID), "")
	if w.Code != 200 {
		t.Fatalf("json export: %d %s", w.Code, w.Body)
	}
	assertNoRawSnapshotID(t, "json export", w.Body.String(), snap.ID)
	assertEvidenceMarked(t, "json export", w.Body.String(), snap.ID, true)

	list, err := s.toolGetFindingTraffic().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":"%d"}`, findingID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoRawSnapshotID(t, "get_finding_traffic list", list.Flatten(), snap.ID)

	result, err := s.toolGetFindingTraffic().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":"%d","binding_id":"%d","side":"request"}`, findingID, bid)), nil)
	if err != nil {
		t.Fatal(err)
	}
	keep("get_finding_traffic tool", result.Flatten())
	assertEvidenceMarked(t, "get_finding_traffic tool", result.Flatten(), snap.ID, false)

	w = req("GET", fmt.Sprintf("/api/exploration/findings/export?format=md-zip&scope=selected&ids=%d", findingID), "")
	if w.Code != 200 {
		t.Fatalf("zip export: %d %s", w.Code, w.Body)
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("evidence/%d/%d/", findingID, bid)
	seen := 0
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		assertSnapshotHeadClean(t, "zip "+entry.Name, string(raw))
		assertNoRawSnapshotID(t, "zip "+entry.Name, string(raw), snap.ID)
		if entry.Name == prefix+"request.http" || entry.Name == prefix+"manifest.json" {
			seen++
			keep("zip "+entry.Name, string(raw))
		}
		if entry.Name == prefix+"manifest.json" {
			assertEvidenceMarked(t, "zip manifest", string(raw), snap.ID, true)
		}
	}
	if seen != 2 {
		t.Fatalf("zip export lacks the pre-#656 binding's request.http/manifest.json (%d found)", seen)
	}

	in, err := serverDetectionLoader{s: s}.Load(ctx, &detect.Snapshot{Finding: &detect.SnapFinding{ID: findingID},
		Traffic: []detect.TrafficRef{{BindingID: bid, SnapshotID: snap.ID, Role: "proof"}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Bindings) != 1 || in.Bindings[0].Gone {
		t.Fatalf("detection input: %+v", in.Bindings)
	}
	keep("detection input", in.Bindings[0].ReqHead)

	// get_detection_traffic reads the snapshot through this call.
	got, view, err := s.m.pg.GetTrafficEvidenceSnapshotView(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	keep("GetTrafficEvidenceSnapshot", got.ReqHead)
	if !view.Sanitized || !view.HeadModified || view.RedactionPolicy != httphead.EvidencePolicyVersion {
		t.Errorf("detection evidence view: %+v", view)
	}
	// The get_detection_traffic answer itself, for both sides.
	for _, side := range []string{"request", "response"} {
		out, err := s.detectionTrafficDetail(ctx, agent.NewDataFrame("detector"), bid, snap.ID, side, 0, 8192)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(out)
		assertSnapshotHeadClean(t, "get_detection_traffic "+side, string(raw))
		assertNoRawSnapshotID(t, "get_detection_traffic "+side, string(raw), snap.ID)
		assertEvidenceMarked(t, "get_detection_traffic "+side, string(raw), snap.ID, false)
	}
}

// TestPreFixSnapshotHeadsServedFiltered covers the historical finding evidence
// of #656: a snapshot frozen with a proxy credential keeps its stored bytes and
// hash, every sink serves its head filtered, and an archive and restore of the
// task still verifies the snapshot and still serves it filtered.
func TestPreFixSnapshotHeadsServedFiltered(t *testing.T) {
	s, f, req := newTrafficEvidenceServer(t, true)
	snap, bid := seedPreFixSnapshot(t, s, f.FindingID)
	assertStoredSnapshotIntact(t, s, snap.ID)
	assertSnapshotSinksFiltered(t, s, req, f.FindingID, snap, bid)

	// Task archive and restore: the archive carries the stored bytes, and the
	// restore re-checks the ID against them.
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	tid := *finding.TaskID
	if err = s.m.SetTaskPaused(strconv.FormatInt(tid, 10), true); err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.QueueTaskArchive(tid)
	if err != nil {
		t.Fatal(err)
	}
	if got := awaitTaskArchiveJob(t, s, job.ID); got == nil || got.State != db.ArchiveReady {
		t.Fatalf("archive job: %+v", got)
	}
	if got, _ := s.m.pg.GetFinding(f.FindingID); got != nil {
		t.Fatal("archive retained hot finding")
	}
	if _, err = s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if got := awaitTaskArchiveJob(t, s, job.ID); got != nil {
		t.Fatalf("restore: %+v", got)
	}
	assertStoredSnapshotIntact(t, s, snap.ID)
	assertSnapshotSinksFiltered(t, s, req, f.FindingID, snap, bid)
}

// TestEvidenceViewLabelsNewExchangesObserved (review R8): server start records
// the observed-head cutover, and a binding whose exchange was recorded after it
// is labelled observed_request, while the pre-#656 one stays
// forwarded_or_unknown.
func TestEvidenceViewLabelsNewExchangesObserved(t *testing.T) {
	// The shared test database may hold the cutover from an earlier run: remove
	// it, so the check below sees what this server start records. (The value is
	// write-once in production; nothing else in the tests depends on its age.)
	if m, err := NewManager(t.TempDir(), "", testDSN()); err == nil {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.EvidenceObservedSinceSetting)
		m.Close()
	}
	s, f, _ := newTrafficEvidenceServer(t, true)
	if v, ok, err := s.m.pg.GetSetting(db.EvidenceObservedSinceSetting); err != nil || !ok || v == "" {
		t.Fatalf("server start did not record the cutover: %q %v %v", v, ok, err)
	}
	ctx := context.Background()
	old, _ := seedPreFixSnapshot(t, s, f.FindingID)
	seedServerEvidenceFlow(t, s, "fresh-656", []byte("synthetic-response-fresh"))
	list, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "fresh-656", Role: "baseline"}})
	if err != nil {
		t.Fatal(err)
	}
	snap := list.Bindings[len(list.Bindings)-1].Snapshot
	snap.ID, snap.CreatedAt = "", time.Time{}
	snap.SourceTrafficID = fmt.Sprintf("%d-0001", time.Now().Unix()+1)
	snap = snap.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	if err := s.m.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, f.FindingID, []db.PreparedTrafficEvidence{{Ref: db.TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof"}, Snapshot: snap}})
	}); err != nil {
		t.Fatal(err)
	}
	var got *db.FindingTraffic
	if err := s.m.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var err error
		got, err = db.FindingTrafficTx(tx, f.FindingID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{}
	for _, b := range got.Bindings {
		labels[b.SnapshotID] = b.EvidenceView.ReqHeadSource
	}
	if labels[snap.ID] != httphead.ReqHeadObserved {
		t.Errorf("an exchange recorded after the cutover: %q", labels[snap.ID])
	}
	if labels[old.ID] != httphead.ReqHeadUnknown {
		t.Errorf("the pre-#656 exchange: %q", labels[old.ID])
	}
	if _, view, err := s.m.pg.GetTrafficEvidenceSnapshotView(ctx, snap.ID); err != nil || view.ReqHeadSource != httphead.ReqHeadObserved {
		t.Errorf("snapshot reader label: %+v %v", view, err)
	}
}
