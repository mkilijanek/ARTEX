package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #314 A16 (issue 325, gap M3): a run made before the API inventory existed (migration 5012) has its artifacts and no
// asm_api_* row, and no coverage.json (a historical run, see db.ASMArtifactNames). Its run detail, artifacts, findings,
// ZIP and baseline view answer as before; the API inventory routes of its schedule answer empty and valid (coverage
// "unknown", partial), never an error; reading them stores nothing; and API metadata recorded later for the schedule
// leaves every answer about the old run byte-identical. ASM findings are served only as the findings.json artifact (there
// is no findings route), so that artifact, the ZIP and baseline.json are the findings checks. Needs PostgreSQL
// (ARTEX_PG_DSN).

// asmOldRunFiles are the artifacts of a run before coverage.json and the API inventory: one asset, one finding.
func asmOldRunFiles(n int) map[string]string {
	host := "www" + strconv.Itoa(n) + ".asm-oldrun.example"
	return map[string]string{
		"actions.log":   "2026-01-0" + strconv.Itoa(n) + "T02:00:00Z asm_record_asset " + host + "\n",
		"assets.json":   `[{"host":"` + host + `","ips":["203.0.113.` + strconv.Itoa(10+n) + `"],"ports":[443]}]`,
		"findings.json": `[{"asset":"` + host + `","class":"exposed_rdp","port":3389,"title":"RDP exposed ` + strconv.Itoa(n) + `"}]`,
		"changes.json":  `{"new_findings":[{"asset":"` + host + `","class":"exposed_rdp"}]}`,
		"summary.md":    "# Run " + strconv.Itoa(n) + "\n\n1 asset, 1 finding.\n",
	}
}

// asmOldRunAPIRows counts the rows of every asm_api_* table that belong to the schedule.
func asmOldRunAPIRows(t *testing.T, pg *db.DB, sid int64) map[string]int {
	t.Helper()
	rows, err := pg.Query(`SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables t
 ON t.table_schema = c.table_schema AND t.table_name = c.table_name
 WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE' AND c.table_name LIKE 'asm\_api\_%' AND c.column_name = 'schedule_id' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	_ = rows.Close()
	if len(tables) < 5 {
		t.Fatalf("asm_api_* tables with schedule_id: %v", tables)
	}
	out := map[string]int{}
	for _, tb := range tables {
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM `+tb+` WHERE schedule_id = $1`, sid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			out[tb] = n
		}
	}
	return out
}

func TestASMAcceptanceOldRunWithoutAPIMetadataStillServes(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg, ctx := s.m.pg, context.Background()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-oldrun-%'`) })
	_, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-oldrun-%'`)
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-oldrun-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	sid := sched.ID

	// Two complete historical runs with their files, written the way the run stored them before #341.
	var runs []*db.ASMRun
	files := []map[string]string{asmOldRunFiles(1), asmOldRunFiles(2)}
	for _, fs := range files {
		run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: db.ASMRunComplete, Complete: true})
		if err != nil {
			t.Fatal(err)
		}
		for name, body := range fs {
			if _, err := pg.PutASMRunArtifact(ctx, run.ID, name, []byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		runs = append(runs, run)
	}
	if got := asmOldRunAPIRows(t, pg, sid); len(got) != 0 {
		t.Fatalf("the old schedule has API rows before any read: %v", got)
	}

	// answers is every route about the old runs, each checked, and returns status, type and body per path.
	answers := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		get := func(path string) *bytes.Buffer {
			w := request(http.MethodGet, path, "")
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
			}
			out[path] = w.Header().Get("Content-Type") + "\n" + w.Header().Get("X-Baseline-Run") + "\n" + w.Body.String()
			return w.Body
		}
		get("/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/runs")
		for i, run := range runs {
			rb := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10)
			var detail struct {
				Run       db.ASMRun        `json:"run"`
				Artifacts []db.ASMArtifact `json:"artifacts"`
			}
			if err := json.Unmarshal(get(rb).Bytes(), &detail); err != nil || detail.Run.ID != run.ID || detail.Run.Status != db.ASMRunComplete ||
				len(detail.Artifacts) != len(files[i]) {
				t.Fatalf("GET %s: %+v %v", rb, detail, err)
			}
			var list []struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(get(rb+"/artifacts").Bytes(), &list); err != nil {
				t.Fatalf("GET %s/artifacts: %v", rb, err)
			}
			var names []string
			for _, a := range list {
				names = append(names, a.Name)
			}
			slices.Sort(names)
			if want := []string{"actions.log", "assets.json", "changes.json", "findings.json", "summary.md"}; !slices.Equal(names, want) {
				t.Errorf("GET %s/artifacts = %v, want %v", rb, names, want)
			}
			for name, body := range files[i] {
				if got := get(rb + "/artifacts/" + name).String(); got != body {
					t.Errorf("GET %s/artifacts/%s = %q, want the stored %q", rb, name, got, body)
				}
			}
			zb := get(rb + "/artifacts.zip")
			zr, err := zip.NewReader(bytes.NewReader(zb.Bytes()), int64(zb.Len()))
			if err != nil {
				t.Fatalf("GET %s/artifacts.zip: %v", rb, err)
			}
			if len(zr.File) != len(files[i]) {
				t.Errorf("GET %s/artifacts.zip has %d entries, want %d", rb, len(zr.File), len(files[i]))
			}
			for _, zf := range zr.File {
				rc, err := zf.Open()
				if err != nil {
					t.Fatal(err)
				}
				got, _ := io.ReadAll(rc)
				_ = rc.Close()
				if string(got) != files[i][zf.Name] {
					t.Errorf("zip of run %d: %s = %q, want %q", run.ID, zf.Name, got, files[i][zf.Name])
				}
			}
		}
		// The baseline of run 2 is the assets and findings of run 1, as stored.
		bp := "/api/asm/runs/" + strconv.FormatInt(runs[1].ID, 10) + "/artifacts/baseline.json"
		var base struct{ Assets, Findings json.RawMessage }
		if err := json.Unmarshal(get(bp).Bytes(), &base); err != nil || string(base.Assets) != files[0]["assets.json"] ||
			string(base.Findings) != files[0]["findings.json"] || !strings.Contains(out[bp], "\n"+strconv.FormatInt(runs[0].ID, 10)+"\n") {
			t.Errorf("GET %s = %s (%v)", bp, out[bp], err)
		}
		return out
	}
	before := answers()

	// The API inventory of the schedule: every list empty and valid, unknown coverage, partial; every export valid and
	// empty. openapi.json is the documented exception: a selection without any origin has no document (a bare 404).
	b := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	for _, list := range []string{"/origins", "/services", "/operations", "/sources"} {
		w := request(http.MethodGet, b+list, "")
		var p apiInvTestPage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Items == nil || len(p.Items) != 0 ||
			p.Truncated || !p.Partial || p.Coverage.Status != "unknown" || p.Coverage.Operations != 0 {
			t.Errorf("GET %s%s = %d %s", b, list, w.Code, w.Body)
		}
	}
	var g apiGraphExport
	if w := request(http.MethodGet, b+"/graph.json", ""); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &g) != nil ||
		len(g.Graph.Nodes) != 0 || len(g.Graph.Edges) != 0 || !g.Partial || g.Truncated {
		t.Errorf("GET %s/graph.json = %d %s", b, w.Code, w.Body)
	}
	var canon apiCanonTest
	if w := request(http.MethodGet, b+"/api_inventory.json", ""); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &canon) != nil ||
		canon.Operations == nil || len(canon.Operations) != 0 || !canon.Partial {
		t.Errorf("GET %s/api_inventory.json = %d %s", b, w.Code, w.Body)
	}
	if w := request(http.MethodGet, b+"/graph.svg", ""); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "image/svg+xml") ||
		xml.Unmarshal(w.Body.Bytes(), new(struct{})) != nil {
		t.Errorf("GET %s/graph.svg = %d %v %s", b, w.Code, w.Header(), w.Body)
	}
	for _, csv := range []string{"/api_operations.csv", "/api_parameters.csv"} {
		w := request(http.MethodGet, b+csv, "")
		lines := strings.Split(strings.TrimRight(w.Body.String(), "\r\n"), "\n")
		if w.Code != http.StatusOK || len(lines) != 1 || !strings.Contains(lines[0], "operation") {
			t.Errorf("GET %s%s = %d, want the header row alone: %q", b, csv, w.Code, w.Body)
		}
	}
	if w := request(http.MethodGet, b+"/openapi.json", ""); w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
		t.Errorf("GET %s/openapi.json = %d %s, want the documented bare 404", b, w.Code, w.Body)
	}

	// Reading the inventory stored nothing, and the old runs answer as before.
	if got := asmOldRunAPIRows(t, pg, sid); len(got) != 0 {
		t.Fatalf("reading the API inventory stored rows: %v", got)
	}
	asmOldRunSame(t, "after the API reads", before, answers())

	// API metadata recorded later for the schedule (an import, as a newer run would) leaves the old runs untouched.
	in, _ := apiInvRevision(t, sid, "spec-later", "specification", "r1", "complete", "svcL", "q", []int{1}, true)
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	if got := asmOldRunAPIRows(t, pg, sid); len(got) == 0 {
		t.Fatal("the later revision stored no API row")
	}
	asmOldRunSame(t, "after API metadata was recorded", before, answers())
}

func asmOldRunSame(t *testing.T, when string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Errorf("%s: %d answers, want %d", when, len(after), len(before))
	}
	for path, a := range before {
		if after[path] != a {
			t.Errorf("%s: GET %s changed:\nbefore %q\nafter  %q", when, path, a, after[path])
		}
	}
}
