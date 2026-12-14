package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// coverage.json and the summary's coverage section (issue #379, ADR 0022 section 2.1).

type asmCoverageDoc struct {
	Schema            string                      `json:"schema"`
	RunID             int64                       `json:"run_id"`
	CoverageVersion   int                         `json:"coverage_version"`
	Available         bool                        `json:"available"`
	CoverageError     string                      `json:"coverage_error"`
	EntriesTotal      int                         `json:"entries_total"`
	AttemptsRetained  int                         `json:"attempts_retained"`
	AttemptsTruncated int                         `json:"attempts_truncated"`
	Totals            map[asm.CoverageOutcome]int `json:"totals"`
	Checks            []asm.CoverageCheckTotals   `json:"checks"`
	Truncated         bool                        `json:"truncated"`
	EntriesOmitted    int                         `json:"entries_omitted"`
	Entries           []asm.CoverageEntry         `json:"entries"`
}

// storedCoverage reads the stored coverage.json of run (nil when the run has none) and decodes it strictly.
func storedCoverage(t *testing.T, pg *db.DB, runID int64) (*db.ASMArtifact, *asmCoverageDoc) {
	t.Helper()
	a, err := pg.GetASMRunArtifact(context.Background(), runID, "coverage.json")
	if errors.Is(err, db.ErrASMNotFound) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if a.Truncated || !json.Valid(a.Content) {
		t.Fatalf("coverage.json stored cut or invalid: %s", a.Content)
	}
	var d asmCoverageDoc
	dec := json.NewDecoder(bytes.NewReader(a.Content))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		t.Fatalf("coverage.json: %v\n%s", err, a.Content)
	}
	if d.Schema != asm.CoverageArtifactSchema || d.RunID != runID || d.CoverageVersion != asm.DiffCoverageVersion {
		t.Fatalf("coverage.json head: %+v", d)
	}
	return a, &d
}

// A finished run with a coverage version gets coverage.json: the stored manifest with every retained attempt, the same
// bytes the serializer gives for it, exact counts, and the same counts in summary.md. It is served as a run artifact
// (admin only), in the ZIP too.
func TestASMCoverageArtifactFinalize(t *testing.T) {
	f := newASMFixture(t, "")
	var cov asmCovRuns
	cov.install(f)
	asmCovBaseline(f)
	pg, bg := f.s.m.pg, context.Background()

	ctx, run := f.run()
	cov.mark(run)
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	// A failed attempt, then an ok retry with an evidence reference: both are kept (C3).
	f.asmCover(run, asm.CheckDNS, asmCovOld, asm.CoverageFailed, "consecutive_5xx")
	if err := pg.RecordASMCoverage(bg, run.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: asmCovOld, Outcome: asm.CoverageOK, Evidence: "obs-2"}); err != nil {
		t.Fatal(err)
	}
	f.mustOK(ctx, "asm_finish_run", `{"summary":"pass"}`)

	art, doc := storedCoverage(t, pg, run.ID)
	if doc == nil {
		t.Fatal("a run with a coverage version has no coverage.json")
	}
	m, err := pg.ASMRunCoverage(bg, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := asm.MarshalCoverageArtifact(run.ID, asm.DiffCoverageVersion, &m, "", db.ASMJSONArtifactMaxBytes)
	if err != nil || !bytes.Equal(art.Content, want) {
		t.Fatalf("coverage.json is not the serialized manifest (%v):\n%s\n%s", err, art.Content, want)
	}
	if !doc.Available || doc.CoverageError != "" || doc.Truncated || doc.EntriesOmitted != 0 || doc.EntriesTotal != len(m.Entries) || len(doc.Entries) != len(m.Entries) {
		t.Fatalf("coverage.json: %+v", doc)
	}
	var retried *asm.CoverageEntry
	for i, e := range doc.Entries {
		if e.Check == asm.CheckDNS && e.Target == asmCovOld {
			retried = &doc.Entries[i]
		}
	}
	if retried == nil || retried.Outcome != asm.CoverageFailed || !retried.Observed || len(retried.Attempts) != 2 ||
		retried.Attempts[0] != (asm.CoverageAttempt{Seq: 1, Outcome: asm.CoverageFailed, Detail: "consecutive_5xx"}) ||
		retried.Attempts[1] != (asm.CoverageAttempt{Seq: 2, Outcome: asm.CoverageOK, Evidence: "obs-2"}) {
		t.Fatalf("the retried pair: %+v", retried)
	}
	sum := f.artifact(run, "summary.md")
	if !strings.Contains(sum, "## Coverage\n") || !strings.Contains(sum, "- dns_resolve: failed 1") ||
		!strings.Contains(sum, "- Checked pairs (check, target): "+strconv.Itoa(doc.EntriesTotal)+"; attempts retained "+strconv.Itoa(doc.AttemptsRetained)) ||
		strings.Contains(sum, "legacy run") {
		t.Fatalf("summary.md:\n%s", sum)
	}

	// Served as a run artifact: the stored bytes, JSON, attachment, digest; and in the ZIP.
	path := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10)
	w := f.request(http.MethodGet, path+"/artifacts/coverage.json", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Artifact-SHA256") != art.SHA256 ||
		!bytes.Equal(w.Body.Bytes(), art.Content) {
		t.Fatalf("download = %d %v", w.Code, w.Header())
	}
	w = f.request(http.MethodGet, path+"/artifacts.zip", "")
	if w.Code != 200 || w.Header().Get("X-Artifact-SHA256-coverage.json") != art.SHA256 {
		t.Fatalf("zip = %d %v", w.Code, w.Header())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, zf := range zr.File {
		if zf.Name != "coverage.json" {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		found = bytes.Equal(b, art.Content)
	}
	if !found {
		t.Error("the ZIP lacks coverage.json or holds other bytes")
	}

	// Admin only, as every run artifact.
	restoreTestAdmin(t, pg)
	_, tok := makeTestAnalyst(t, f.s, "asm-cov-analyst")
	for _, p := range []string{path + "/artifacts/coverage.json", path + "/artifacts.zip", path + "/artifacts"} {
		for name, auth := range map[string]string{"analyst": "Bearer " + tok, "none": ""} {
			r := httptest.NewRequest(http.MethodGet, p, nil)
			if auth != "" {
				r.Header.Set("Authorization", auth)
			}
			rw := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(rw, r)
			if (name == "analyst" && rw.Code != http.StatusForbidden) || (name == "none" && rw.Code != http.StatusUnauthorized) ||
				strings.Contains(rw.Body.String(), asmCovOld) {
				t.Errorf("%s GET %s = %d %s", name, p, rw.Code, rw.Body)
			}
		}
	}
}

// A historical run (coverage version 0) has no coverage.json, and its summary says coverage was not recorded.
func TestASMCoverageArtifactLegacyRunHasNone(t *testing.T) {
	f := newASMFixture(t, "")
	base, _ := asmCovBaseline(f) // not marked: version 0
	if _, doc := storedCoverage(t, f.s.m.pg, base.ID); doc != nil {
		t.Fatalf("a legacy run got coverage.json: %+v", doc)
	}
	if sum := f.artifact(base, "summary.md"); !strings.Contains(sum, "Coverage not recorded (legacy run)") {
		t.Fatalf("summary.md:\n%s", sum)
	}
	if w := f.request(http.MethodGet, "/api/asm/runs/"+strconv.FormatInt(base.ID, 10)+"/artifacts/coverage.json", ""); w.Code != 404 {
		t.Errorf("download of a legacy run's coverage.json = %d, want 404", w.Code)
	}
}

// A run with a coverage version whose manifest is empty or unreadable still gets coverage.json, stating
// coverage_missing; an unreadable manifest is unavailable, with no counts (never zero).
func TestASMCoverageArtifactCoverageMissing(t *testing.T) {
	for _, name := range []string{"no entries", "invalid stored row"} {
		t.Run(name, func(t *testing.T) {
			f := newASMFixture(t, "")
			var cov asmCovRuns
			cov.install(f)
			asmCovBaseline(f)
			ctx, run := f.run()
			cov.mark(run)
			f.s.asmRT().recordCov = func(context.Context, int64, asm.CoverageEntry) error { return nil }
			f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
			f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
			f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
			if name == "invalid stored row" {
				if _, err := f.s.m.pg.Exec(`INSERT INTO asm_run_coverage (run_id, check_name, target, outcome, attempts) VALUES ($1, 'dns_resolve', $2, 'empty', '[{"seq":1,"outcome":"failed"}]'::jsonb)`, run.ID, asmCovOld); err != nil {
					t.Fatal(err)
				}
			}
			if out := f.mustOK(ctx, "asm_finish_run", `{"summary":"no manifest"}`); out["status"] != "partial" {
				t.Fatalf("finish: %v", out)
			}
			art, doc := storedCoverage(t, f.s.m.pg, run.ID)
			if doc == nil || doc.CoverageError != asm.CoverageMissing || len(doc.Entries) != 0 || doc.EntriesTotal != 0 {
				t.Fatalf("coverage.json: %+v", doc)
			}
			sum := f.artifact(run, "summary.md")
			if !strings.Contains(sum, "## Coverage\n\n- Coverage error: coverage_missing\n") {
				t.Fatalf("summary.md:\n%s", sum)
			}
			if name == "no entries" {
				if !doc.Available || doc.Totals == nil || len(doc.Totals) != 0 || !strings.Contains(sum, "- All checks: none") {
					t.Fatalf("an empty manifest: %+v\n%s", doc, sum)
				}
				return
			}
			if doc.Available || doc.Totals != nil || doc.Checks != nil || !bytes.Contains(art.Content, []byte(`"totals":null`)) ||
				!strings.Contains(sum, "Coverage manifest unavailable") || strings.Contains(sum, "- All checks:") {
				t.Fatalf("an unreadable manifest: %s\n%s", art.Content, sum)
			}
		})
	}
}

// A run that failed (salvaged, #379 with D10) and has a coverage version still gets coverage.json from its durable
// manifest; a failed historical run gets none and says so.
func TestASMCoverageArtifactSalvagedRun(t *testing.T) {
	for _, marked := range []bool{true, false} {
		t.Run(strconv.FormatBool(marked), func(t *testing.T) {
			f := newRunFixture(t, nil)
			var cov asmCovRuns
			cov.install(f)
			ctx, run := f.run()
			if marked {
				cov.mark(run)
			}
			f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
			bg, pg := context.Background(), f.s.m.pg
			if marked {
				f.asmCover(run, asm.CheckPortScan, "www.asm-t.example", asm.CoverageInterrupted, "")
			}
			if ended, err := pg.FailASMRun(bg, run.ID, "interrupted"); err != nil || !ended {
				t.Fatalf("fail: %v %v", ended, err)
			}
			if err := f.s.asmSalvageArtifacts(bg, run.ID); err != nil {
				t.Fatal(err)
			}
			a, err := pg.GetASMRunArtifact(bg, run.ID, "summary.md")
			if err != nil {
				t.Fatal(err)
			}
			sum := string(a.Content)
			_, doc := storedCoverage(t, pg, run.ID)
			if !marked {
				if doc != nil || !strings.Contains(sum, "Coverage not recorded (legacy run)") {
					t.Fatalf("legacy failed run: %+v\n%s", doc, sum)
				}
				return
			}
			if doc == nil || !doc.Available || doc.CoverageError != "" || doc.Totals[asm.CoverageInterrupted] != 1 {
				t.Fatalf("salvaged coverage.json: %+v", doc)
			}
			if !strings.Contains(sum, "- port_scan: interrupted 1") || !strings.Contains(sum, "Status: failed (interrupted)") {
				t.Fatalf("summary.md:\n%s", sum)
			}
		})
	}
}
