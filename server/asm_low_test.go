package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/notify"
)

// Tests of the low defects D8, D10, D11 of issue 239.

// ---- D8: the ZIP ---------------------------------------------------------------------------------------------------

func TestASMZipEntryName(t *testing.T) {
	for _, name := range db.ASMArtifactNames {
		if got, ok := asmZipEntryName(name); !ok || got != name {
			t.Errorf("%q: %q %v", name, got, ok)
		}
	}
	for _, bad := range []string{"", "../actions.log", "..", "a/b", "/etc/passwd", `..\evil`, "actions.log/", "baseline.json", "evil.json", "ACTIONS.LOG", "actions.log\x00"} {
		if got, ok := asmZipEntryName(bad); ok {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
}

// A name that is not one of the run's files never becomes an entry, whatever the row says.
func TestWriteASMZipSkipsForeignNames(t *testing.T) {
	arts := map[string]*db.ASMArtifact{
		"../../etc/cron.d/x": {Name: "../../etc/cron.d/x", Content: []byte("pwn")},
		"actions.log":        {Name: "actions.log", Content: []byte("log line\n")},
		"/abs.json":          {Name: "/abs.json", Content: []byte("pwn")},
		"dir/summary.md":     {Name: "dir/summary.md", Content: []byte("pwn")},
		"summary.md":         {Name: "summary.md", Content: []byte("# s\n")},
	}
	order := []string{"../../etc/cron.d/x", "actions.log", "/abs.json", "dir/summary.md", "summary.md"}
	load := func(n string) (*db.ASMArtifact, error) { return arts[n], nil }
	var buf bytes.Buffer
	if err := writeASMZip(&buf, order, load, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"actions.log", "summary.md"}) {
		t.Fatalf("entries: %v", names)
	}
}

func TestASMArtifactsZipAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-zip-%'`) })
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-zip-one"))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	rbase := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10)
	if w = request(http.MethodGet, rbase+"/artifacts.zip", ""); w.Code != 404 {
		t.Errorf("zip of a run without files = %d, want 404", w.Code)
	}
	want := map[string]string{
		"actions.log": "line <script>alert(1)</script>\n", "assets.json": "[]", "findings.json": "[]",
		"changes.json": `{"new_findings":[]}`, "summary.md": "# s\n", "coverage.json": `{"schema":"asm-coverage/1"}`,
	}
	for name, body := range want {
		if _, err := pg.PutASMRunArtifact(ctx, run.ID, name, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	// A row with a foreign name (the table has no constraint on it) must not get into the archive.
	if _, err := pg.Exec(`INSERT INTO asm_run_artifacts (run_id, name, content, sha256, size, truncated) VALUES ($1,'../evil.json','pwn','x',3,false)`, run.ID); err != nil {
		t.Logf("a foreign artifact row cannot be inserted here (%v); the name filter is covered by TestWriteASMZipSkipsForeignNames", err)
	}
	w = request(http.MethodGet, rbase+"/artifacts.zip", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), `attachment; filename="asm-run-`+strconv.FormatInt(run.ID, 10)+`.zip"`) {
		t.Fatalf("zip = %d %v", w.Code, w.Header())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != len(db.ASMArtifactNames) {
		t.Fatalf("%d entries, want the %d run files", len(zr.File), len(db.ASMArtifactNames))
	}
	list, err := pg.ListASMRunArtifacts(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{}
	for _, a := range list {
		stored[a.Name] = a.SHA256
	}
	for _, f := range zr.File {
		body, ok := want[f.Name]
		if !ok {
			t.Errorf("unexpected entry %q", f.Name)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		sum := sha256.Sum256(got)
		if string(got) != body || hex.EncodeToString(sum[:]) != stored[f.Name] || w.Header().Get("X-Artifact-SHA256-"+f.Name) != stored[f.Name] {
			t.Errorf("%s: content %q, sha %x, stored sha %s, header %s", f.Name, got, sum, stored[f.Name], w.Header().Get("X-Artifact-SHA256-"+f.Name))
		}
	}
	if w = request(http.MethodGet, "/api/asm/runs/999999999/artifacts.zip", ""); w.Code != 404 {
		t.Errorf("zip of a missing run = %d", w.Code)
	}
	// No token: refused like the other ASM routes.
	r := httptest.NewRequest(http.MethodGet, rbase+"/artifacts.zip", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Errorf("zip without a token = %d, want 401", rec.Code)
	}
}

// ---- D10: artifacts of a failed or interrupted run -------------------------------------------------------------------

// A run that fails after it recorded something (here: ended as interrupted by a restart-like path with its buffer alive)
// keeps the buffer's inventory and log and gets a summary with the numbers and the stop reason. It stays failed and is
// never a baseline, and no changes.json is invented.
func TestASMFailedRunKeepsItsArtifacts(t *testing.T) {
	f := newRunFixture(t, nil)
	ctx, run := f.run()
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":"RDP exposed","evidence":"3389 open"}`)
	bg := context.Background()
	if ended, err := f.s.m.pg.FailASMRun(bg, run.ID, "interrupted"); err != nil || !ended {
		t.Fatalf("fail: %v %v", ended, err)
	}
	if err := f.s.asmSalvageArtifacts(bg, run.ID); err != nil {
		t.Fatal(err)
	}
	got := f.reload(run)
	if got.Status != db.ASMRunFailed || got.Complete || got.StopReason != "interrupted" {
		t.Fatalf("run: %+v", got)
	}
	// Read the stored files directly: f.artifact flushes the still open buffer and would write them itself.
	art := func(name string) string {
		a, err := f.s.m.pg.GetASMRunArtifact(bg, run.ID, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return string(a.Content)
	}
	summary := art("summary.md")
	for _, want := range []string{"Status: failed (interrupted)", "Assets: 1", "Findings: 1", "Tool calls: 2", "never a baseline"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q:\n%s", want, summary)
		}
	}
	if a := art("assets.json"); !strings.Contains(a, "www.asm-t.example") {
		t.Errorf("assets.json: %s", a)
	}
	if fs := art("findings.json"); !strings.Contains(fs, "RDP exposed") {
		t.Errorf("findings.json: %s", fs)
	}
	if log := art("actions.log"); !strings.Contains(log, "asm_record_asset") {
		t.Errorf("actions.log: %q", log)
	}
	if _, err := f.s.m.pg.GetASMRunArtifact(bg, run.ID, "changes.json"); err == nil {
		t.Error("a failed run got a changes.json")
	}
	// Twice is the same: the summary is not rewritten and nothing else changes.
	if err := f.s.asmSalvageArtifacts(bg, run.ID); err != nil {
		t.Fatal(err)
	}
	if base, err := f.s.m.pg.ASMBaselineOf(bg, &db.ASMRun{ScheduleID: f.sched.ID, ID: run.ID + 1}); err != nil || base != nil {
		t.Errorf("a failed run is the baseline: %+v %v", base, err)
	}
}

// A run found dead after a restart has lost its buffer: it gets a summary from its counters, still failed.
func TestASMInterruptedAfterRestartGetsASummary(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	bg := context.Background()
	stale, err := pg.StartASMRun(bg, db.ASMRunStart{ScheduleID: f.sched.ID, WindowEnd: f.window, Counters: []byte(`{"tool_calls":7,"refusals":2,"assets":3,"findings":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	f.drive(f.finishing())
	if run := f.mustRun(ASMRunRequest{}); run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", run)
	}
	got := f.reload(stale)
	if got.Status != db.ASMRunFailed || got.StopReason != "interrupted" || got.Complete {
		t.Fatalf("stale run: %+v", got)
	}
	a, err := pg.GetASMRunArtifact(bg, stale.ID, "summary.md")
	if err != nil {
		t.Fatalf("no summary.md for the interrupted run: %v", err)
	}
	for _, want := range []string{"failed (interrupted)", "Tool calls: 7, refusals: 2", "Assets: 3 (counted by the run; the list was lost)", "Findings: 1 (counted by the run; the list was lost)"} {
		if !strings.Contains(string(a.Content), want) {
			t.Errorf("summary lacks %q:\n%s", want, a.Content)
		}
	}
	if _, err := pg.GetASMRunArtifact(bg, stale.ID, "assets.json"); err != nil {
		t.Errorf("assets.json: %v", err)
	}
}

// A run that failed with nothing recorded has no artifacts to write.
func TestASMFailedRunWithoutDataHasNoArtifacts(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	bg := context.Background()
	run, err := pg.StartASMRun(bg, db.ASMRunStart{ScheduleID: f.sched.ID, WindowEnd: f.window})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.FailASMRun(bg, run.ID, "start_failed"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.asmSalvageArtifacts(bg, run.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := pg.ListASMRunArtifacts(bg, run.ID); err != nil || len(list) != 0 {
		t.Errorf("artifacts: %v %v", list, err)
	}
}

// ---- D11: the top findings of the notification -----------------------------------------------------------------------

func TestASMTopFindings(t *testing.T) {
	ref := func(id, asset, title string, sev asm.Severity) asm.FindingRef {
		return asm.FindingRef{ID: id, Asset: asset, Title: title, Severity: sev}
	}
	long := strings.Repeat("A", 500)
	got := asmTopFindings([]asm.FindingRef{
		ref("1", "a.example", "low one", asm.SeverityLow),
		ref("2", "b.example", "critical one", asm.SeverityCritical),
		ref("3", "c.example", "high two", asm.SeverityHigh),
		ref("4", "a.example", "high one", asm.SeverityHigh),
		ref("5", "d.example", "info one", asm.SeverityInfo),
		ref("6", "e.example", long, asm.Severity("bogus")),
	})
	if len(got) != 3 || got[0].Title != "critical one" || got[1].Title != "high one" || got[2].Title != "high two" {
		t.Fatalf("top: %+v", got)
	}
	if got := asmTopFindings(nil); len(got) != 0 {
		t.Errorf("no findings: %+v", got)
	}
	// Adversarial text: control characters and a line break are gone, a credential is redacted, the length is cut, an
	// unknown severity is reported as info, and an empty title does not leave a hole.
	got = asmTopFindings([]asm.FindingRef{
		ref("1", "x\u0000.example\r\ninjected", "password=hunter2xyz line1\nline2\x1b[31m "+long, asm.Severity("bogus")),
		ref("2", "y.example", "   ", asm.SeverityLow),
	})
	if len(got) != 2 {
		t.Fatalf("top: %+v", got)
	}
	for _, f := range got {
		if strings.ContainsAny(f.Title+f.Asset, "\n\r\x00\x1b") || len([]rune(f.Title)) > 100 || len([]rune(f.Asset)) > 100 {
			t.Errorf("unclean: %q %q", f.Title, f.Asset)
		}
	}
	if got[0].Severity != "low" || got[0].Title != "(untitled)" || got[1].Severity != "info" || strings.Contains(got[1].Title, "hunter2xyz") {
		t.Errorf("top: %+v", got)
	}
}

func TestASMRunItemListsTheTopFindings(t *testing.T) {
	sum := &notify.ASMRunSummary{RunID: 7, ScheduleName: "Perimeter", Status: "complete", Language: "en", NewFindings: 2, NewBySeverity: map[string]int{"high": 1, "low": 1},
		TopFindings: []notify.ASMTopFinding{{Title: "RDP exposed", Severity: "high", Asset: "www.example"}, {Title: "Old TLS", Severity: "low"}}}
	it := asmRunItem(sum, "high", "")
	if !strings.HasSuffix(it.Summary, "; top new: [high] RDP exposed (www.example), [low] Old TLS") {
		t.Errorf("summary: %s", it.Summary)
	}
	sum.Language = "pl"
	if it = asmRunItem(sum, "high", ""); !strings.Contains(it.Summary, "najważniejsze nowe: [high] RDP exposed") {
		t.Errorf("pl summary: %s", it.Summary)
	}
}

// End to end: a finding whose title is markup from the target reaches the snapshot as plain text and the channel
// escapes it; the model's narrative is not in the message.
func TestASMRunNotificationCarriesTopFindingsAndEscapesThem(t *testing.T) {
	n := newASMNotifyFixture(t, "")
	evil := `<script>alert(1)</script> [pay](http://evil.example/x) <img src=x onerror=1>`
	n.drive(func(ctx context.Context, _ *db.Conversation) error {
		calls := append([][2]string{}, asmHappy[:4]...)
		calls = append(calls, [2]string{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":` + jsonString(evil) + `,"evidence":"3389 open"}`})
		calls = append(calls, [2]string{"asm_finish_run", `{"summary":"NARRATIVE-MUST-NOT-LEAK"}`})
		return n.callAll(ctx, calls...)
	})
	run := n.mustRun(ASMRunRequest{})
	evs := n.events(run)
	if len(evs) != 1 || len(evs[0].ASMRun.TopFindings) != 1 {
		t.Fatalf("events: %+v", evs)
	}
	top := evs[0].ASMRun.TopFindings[0]
	if top.Severity == "" || top.Asset != "www.asm-t.example" || !strings.Contains(top.Title, "alert(1)") {
		t.Errorf("top finding: %+v", top)
	}
	// Not cut by a channel: the whole title is in the summary line, on one line, markup left for the channel to escape.
	it := asmRunItem(evs[0].ASMRun, evs[0].Severity, "")
	if !strings.Contains(it.Summary, "[critical] "+evil+" (www.asm-t.example)") || strings.ContainsAny(it.Summary, "\n\r\x00") {
		t.Errorf("summary line: %q", it.Summary)
	}
	n.deliver()
	if n.in.count() != 1 {
		t.Fatalf("messages: %d", n.in.count())
	}
	text := markdownText(t, n.in.last(t))
	if strings.Contains(text, "<script>") || strings.Contains(text, "<img") || strings.Contains(text, "[pay](http://evil.example/x)") {
		t.Errorf("the title reached the message unescaped:\n%s", text)
	}
	if !strings.Contains(text, `top new: \[critical\]`) || strings.Contains(text, "NARRATIVE-MUST-NOT-LEAK") {
		t.Errorf("message:\n%s", text)
	}
}

// ---- D9: a run in progress shows what it has recorded ---------------------------------------------------------------

func TestASMArtifactsLiveWhileRunning(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-live-%'`) })
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-live-one"))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	rbase := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10) + "/artifacts/"

	// a running row that no runner of this process drives (a dead process's leftover) is not served and gets no buffer
	if w = request(http.MethodGet, rbase+"assets.json", ""); w.Code != 404 {
		t.Fatalf("assets.json of an undriven run = %d, want 404", w.Code)
	}
	rt := s.asmRT()
	rt.mu.Lock()
	_, made := rt.bufs[run.ID]
	rt.mu.Unlock()
	if made {
		t.Fatal("the lookup created a buffer for an undriven run")
	}
	rt.setActive(run.ID, true)
	t.Cleanup(func() { rt.setActive(run.ID, false) })

	// nothing is stored for a running run, yet the recorded state is readable, marked as not final
	b, err := s.asmBuf(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.mutate(func(assets *[]asm.Asset, _ *[]asm.Finding, _ map[string]string) error {
		*assets = append(*assets, asm.Asset{Host: "live.example.com", Ownership: asm.OwnershipUnverified})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.appendLog("one action\n")
	for name, want := range map[string]string{"assets.json": "live.example.com", "findings.json": "[]", "actions.log": "one action"} {
		w = request(http.MethodGet, rbase+name, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s while running = %d %q", name, w.Code, w.Body)
		}
		if w.Header().Get("X-Artifact-Partial") != "in_progress" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", name, w.Header())
		}
	}
	// the files that need the finished run are not faked
	for _, name := range []string{"changes.json", "summary.md"} {
		if w = request(http.MethodGet, rbase+name, ""); w.Code != 404 {
			t.Errorf("%s while running = %d, want 404", name, w.Code)
		}
	}
	// the live view is never stored: nothing in the database, so it can never be read back as a baseline
	if arts, err := pg.ListASMRunArtifacts(ctx, run.ID); err != nil || len(arts) != 0 {
		t.Fatalf("stored artifacts of a running run: %v %v", arts, err)
	}

	// once the run has ended the stored artifact is served, with no partial marker
	if _, err := pg.PutASMRunArtifact(ctx, run.ID, "assets.json", []byte("[]")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE asm_runs SET status=$1 WHERE id=$2`, db.ASMRunComplete, run.ID); err != nil {
		t.Fatal(err)
	}
	w = request(http.MethodGet, rbase+"assets.json", "")
	if w.Code != 200 || w.Body.String() != "[]" || w.Header().Get("X-Artifact-Partial") != "" {
		t.Fatalf("after the run: %d %q %v", w.Code, w.Body, w.Header())
	}
}
