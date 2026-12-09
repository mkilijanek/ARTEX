package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

const asmAPIScope = `{"seed_domains":["asm-api.example"],"owned_cidrs":["203.0.113.0/24"]}`
const asmAPILimits = `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-api.example)"}`

func asmAPICreateBody(name string) string {
	return `{"name":"` + name + `","cron":"0 2 * * 1","timezone":"UTC","window_start":"01:00","window_end":"05:00","scope":` + asmAPIScope + `,"limits":` + asmAPILimits + `}`
}

func TestASMScheduleAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-api-%'`) })

	// Create: disabled, 201, normalised documents.
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-api-one"))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	if sched.Enabled || sched.ID == 0 || sched.RetentionRuns != 10 || sched.ActionsLogRuns != 3 {
		t.Fatalf("created schedule = %+v", sched)
	}
	base := "/api/asm/schedules/" + strconv.FormatInt(sched.ID, 10)

	// Enabling is allowed since phase 6 (the scheduler exists): by update; create always stores a disabled schedule.
	if !asmSchedulerAvailable {
		t.Fatal("the scheduler is part of this build")
	}
	// create with enabled:true is refused with a clear message, not silently stored disabled.
	w = request(http.MethodPost, "/api/asm/schedules", strings.Replace(asmAPICreateBody("asm-api-en"), `{"name"`, `{"enabled":true,"name"`, 1))
	if w.Code != 422 || !strings.Contains(w.Body.String(), "created disabled") {
		t.Errorf("create with enabled:true = %d %s, want 422 with an explanation", w.Code, w.Body)
	}
	// Enabling needs the authorisation record, the same one a start checks: nothing, an expired date, then a valid one.
	for name, tc := range map[string]struct{ body, want string }{
		"no record":      {`{"enabled":true}`, "no RoE id"},
		"no approver":    {`{"enabled":true,"roe_id":"RoE-1","roe_valid_until":"2099-01-01T00:00:00Z"}`, "no approver"},
		"no valid-until": {`{"enabled":true,"roe_id":"RoE-1","roe_approver":"A"}`, "valid-until"},
		"expired":        {`{"enabled":true,"roe_id":"RoE-1","roe_approver":"A","roe_valid_until":"2020-01-01T00:00:00Z"}`, "expired"},
	} {
		w = request(http.MethodPatch, base, tc.body)
		if w.Code != 409 || !strings.Contains(w.Body.String(), tc.want) || !strings.Contains(w.Body.String(), `"authorization"`) {
			t.Errorf("enable (%s) = %d %s, want 409 mentioning %q", name, w.Code, w.Body, tc.want)
		}
		if got, _ := pg.GetASMSchedule(context.Background(), sched.ID); got == nil || got.Enabled || got.RoeID != "" {
			t.Errorf("enable (%s) changed the schedule: %+v", name, got)
		}
	}
	if w = request(http.MethodPatch, base, `{"enabled":true,"roe_id":"RoE-1","roe_approver":"A","roe_valid_until":"2099-01-01T00:00:00Z"}`); w.Code != 200 {
		t.Errorf("enable = %d %s, want 200", w.Code, w.Body)
	}
	if got, _ := pg.GetASMSchedule(context.Background(), sched.ID); got == nil || !got.Enabled {
		t.Errorf("the schedule is not enabled: %+v", got)
	}
	// Disabling is fine.
	if w = request(http.MethodPatch, base, `{"enabled":false,"cron":"15 3 * * *"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"cron":"15 3 * * *"`) {
		t.Errorf("patch = %d %s", w.Code, w.Body)
	}
	// A PATCH keeps what it does not name (scope, limits) and validates the result.
	if w = request(http.MethodPatch, base, `{"cron":"bad"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "cron") {
		t.Errorf("bad cron = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPatch, base, `{"unknown_field":1}`); w.Code != 400 {
		t.Errorf("unknown field = %d", w.Code)
	}
	got, _ := pg.GetASMSchedule(context.Background(), sched.ID)
	if got.Cron != "15 3 * * *" || !strings.Contains(string(got.Scope), "asm-api.example") {
		t.Errorf("after the patches: %+v", got)
	}

	// Validation: scope and limits go through asm.ParseScope / ParseLimits; wordlist and wordlist_max are refused.
	for name, body := range map[string]string{
		"wordlist":      strings.Replace(asmAPICreateBody("asm-api-w"), `"owned_cidrs"`, `"wordlist":["www"],"owned_cidrs"`, 1),
		"wordlist_max":  strings.Replace(asmAPICreateBody("asm-api-w"), `"user_agent"`, `"wordlist_max":5,"user_agent"`, 1),
		"loopback cidr": strings.Replace(asmAPICreateBody("asm-api-w"), `203.0.113.0/24`, `127.0.0.0/8`, 1),
		"no contact ua": strings.Replace(asmAPICreateBody("asm-api-w"), `ASM-agent/1.0 (+mailto:soc@asm-api.example)`, `scanner`, 1),
		"bad window":    strings.Replace(asmAPICreateBody("asm-api-w"), `"window_end":"05:00"`, `"window_end":"01:00"`, 1),
	} {
		if w = request(http.MethodPost, "/api/asm/schedules", body); w.Code != 400 {
			t.Errorf("%s = %d %s, want 400", name, w.Code, w.Body)
		}
	}
	if w = request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-api-one")); w.Code != 409 {
		t.Errorf("duplicate name = %d, want 409", w.Code)
	}
	// Scope as scope.yaml text.
	yaml := strings.Replace(asmAPICreateBody("asm-api-yaml"), asmAPIScope, `"seed_domains:\n  - yaml-api.example\n"`, 1)
	if w = request(http.MethodPost, "/api/asm/schedules", yaml); w.Code != 201 {
		t.Errorf("yaml scope = %d %s", w.Code, w.Body)
	}

	// List and get.
	w = request(http.MethodGet, "/api/asm/schedules", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"asm-api-one"`) {
		t.Errorf("list = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodGet, base, ""); w.Code != 200 || strings.Contains(w.Body.String(), `"inventory":`) {
		t.Errorf("get = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodGet, "/api/asm/schedules/999999999", ""); w.Code != 404 {
		t.Errorf("get missing = %d", w.Code)
	}
	if w = request(http.MethodGet, "/api/asm/schedules/abc", ""); w.Code != 404 {
		t.Errorf("get bad id = %d", w.Code)
	}

	// Inventory upload: needs a host or ip column, capped, cleared by DELETE.
	if w = request(http.MethodPut, base+"/inventory", `{"name":"../x/inv.csv","csv":"name,owner\na,b\n"}`); w.Code != 400 {
		t.Errorf("inventory without host column = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodPut, base+"/inventory", `{"name":"../x/inv.csv","csv":"Host,ip\na.example,1.2.3.4\n"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"inventory_name":"inv.csv"`) {
		t.Errorf("inventory = %d %s", w.Code, w.Body)
	}
	huge := `{"csv":"host\n` + strings.Repeat("a", db.ASMInventoryMaxBytes) + `"}`
	if w = request(http.MethodPut, base+"/inventory", huge); w.Code != 400 {
		t.Errorf("huge inventory = %d", w.Code)
	}
	if w = request(http.MethodDelete, base+"/inventory", ""); w.Code != 204 {
		t.Errorf("inventory delete = %d", w.Code)
	}

	// Runs and artifacts (seeded through the db layer; no route creates a run).
	run, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(context.Background(), run.ID, "summary.md", []byte("# summary <script>alert(1)</script>\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(context.Background(), run.ID, "assets.json", []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	if w = request(http.MethodGet, base+"/runs", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"complete"`) {
		t.Errorf("runs = %d %s", w.Code, w.Body)
	}
	rbase := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10)
	if w = request(http.MethodGet, rbase, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"summary.md"`) {
		t.Errorf("run = %d %s", w.Code, w.Body)
	}
	if w = request(http.MethodGet, rbase+"/artifacts", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"assets.json"`) || strings.Contains(w.Body.String(), "alert(1)") {
		t.Errorf("artifact list = %d %s", w.Code, w.Body)
	}
	w = request(http.MethodGet, rbase+"/artifacts/summary.md", "")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(w.Body.String(), "# summary") {
		t.Errorf("download = %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w = request(http.MethodGet, rbase+"/artifacts/assets.json", ""); w.Code != 200 || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("json download = %d %v", w.Code, w.Header())
	}
	// baseline.json is a generated view (the first run's is empty); the other names are not files of a run.
	if w = request(http.MethodGet, rbase+"/artifacts/baseline.json", ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"assets":[],"findings":[]}` {
		t.Errorf("baseline.json = %d %s", w.Code, w.Body)
	}
	for _, name := range []string{"changes.json", "..%2Fx", "passwd"} {
		if w = request(http.MethodGet, rbase+"/artifacts/"+name, ""); w.Code != 404 {
			t.Errorf("artifact %q = %d, want 404", name, w.Code)
		}
	}
	if w = request(http.MethodGet, "/api/asm/runs/999999999", ""); w.Code != 404 {
		t.Errorf("missing run = %d", w.Code)
	}

	// A queued or running run blocks the delete (409 with its id); the schedule and its runs stay.
	active, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if w = request(http.MethodDelete, base, ""); w.Code != 409 || !strings.Contains(w.Body.String(), `"active_run_id":`+strconv.FormatInt(active.ID, 10)) {
		t.Errorf("delete with an active run = %d %s, want 409 with active_run_id", w.Code, w.Body)
	}
	if w = request(http.MethodGet, rbase, ""); w.Code != 200 {
		t.Errorf("run after the refused delete = %d", w.Code)
	}
	if _, err := pg.Exec(`UPDATE asm_runs SET status='complete' WHERE id=$1`, active.ID); err != nil {
		t.Fatal(err)
	}

	// Delete removes the schedule and its runs.
	if w = request(http.MethodDelete, base, ""); w.Code != 204 {
		t.Errorf("delete = %d", w.Code)
	}
	if w = request(http.MethodGet, rbase, ""); w.Code != 404 {
		t.Errorf("run after the schedule delete = %d", w.Code)
	}
	if w = request(http.MethodDelete, base, ""); w.Code != 404 {
		t.Errorf("second delete = %d", w.Code)
	}
}

// The routes are administrator routes: no token, a token in the query string, and a non-JSON write are refused.
func TestASMRoutesRequireTheBearerHeaderAndJSON(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/asm/schedules"}, {http.MethodPost, "/api/asm/schedules"}, {http.MethodGet, "/api/asm/schedules/1"},
		{http.MethodPatch, "/api/asm/schedules/1"}, {http.MethodDelete, "/api/asm/schedules/1"}, {http.MethodPut, "/api/asm/schedules/1/inventory"},
		{http.MethodGet, "/api/asm/schedules/1/runs"}, {http.MethodGet, "/api/asm/runs/1"}, {http.MethodGet, "/api/asm/runs/1/artifacts"},
		{http.MethodGet, "/api/asm/runs/1/artifacts/summary.md"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(""))
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 401 {
			t.Errorf("%s %s without a token = %d, want 401", tc.method, tc.path, w.Code)
		}
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/asm/schedules?token="+tok, nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Errorf("token in the query = %d, want 401", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/asm/schedules", strings.NewReader(asmAPICreateBody("asm-api-form")))
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 415 {
		t.Errorf("form post = %d, want 415", w.Code)
	}
	// A request with no body needs no Content-Type (run now sends none): it reaches the handler (here 404, no such schedule).
	r = httptest.NewRequest(http.MethodPost, "/api/asm/schedules/999999999/runs", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("bodiless post without a type = %d, want 404", w.Code)
	}
	_ = request
}
