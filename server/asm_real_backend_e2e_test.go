package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Real-backend browser scenario of the ASM change explorer (#513) and the ASM sections and stale labels (#514). It is
// NOT a unit test: it seeds isolated fixtures through the real persistence (the schedule API, db.CreateASMRun,
// asm.Diff + asm.MarshalChanges + db.PutASMRunArtifact, db.PruneASMArtifacts, db.IngestAPIRevision), then serves the
// real server.Server handler under /api/ and a real (non-mock) static export of web/ on one loopback origin, writes a
// manifest for the Playwright spec (web/e2e-real/asm-real-backend.spec.ts) and blocks until stdin closes.
//
// It runs only when ARTEX_E2E_REAL_BACKEND=1, with ARTEX_PG_DSN naming a throwaway database, ARTEX_E2E_STATIC_DIR the
// export and ARTEX_E2E_MANIFEST the manifest path; web/e2e-real/global-setup.ts does all of that. The server is built
// as the other server tests build it (service context cancelled before New): no scheduler, no startup goroutine and
// no tool ever runs, so the enabled schedules cannot fire and nothing reaches a target.

// rbeNow is the browser's fixed clock in the spec: every observation time below is before it.
var rbeNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type rbeSchedule struct {
	Name     string
	Cron     string
	Timezone string
	Seed     string
	Enable   bool
	// Retention is the schedule's stored retention_runs (0: the server's default). The prune below uses the stored
	// value, as the runner does at a run's end (asm_run.go).
	Retention int
}

var rbeSchedules = map[string]rbeSchedule{
	"a": {Name: "rbe-a Warsaw daily", Cron: "15 3 * * *", Timezone: "Europe/Warsaw", Seed: "rbe-a.example", Enable: true, Retention: 6},
	"b": {Name: "rbe-b New York weekdays", Cron: "30 22 * * 1-5", Timezone: "America/New_York", Seed: "rbe-b.example", Enable: true},
	"c": {Name: "rbe-c Tokyo disabled", Cron: "0 6 * * 0", Timezone: "Asia/Tokyo", Seed: "rbe-c.example", Enable: false},
	// d holds the OpenAPI omission fixtures of #512 (asm_real_backend_e2e_512_test.go) and nothing else.
	"d": {Name: "rbe-d OpenAPI omissions", Cron: "0 4 * * *", Timezone: "UTC", Seed: "rbe-d.example", Enable: false},
}

// rbeObservation is one observed API operation of a schedule with its qualifying observation time and the label the
// server's own cron (asm.LatestSlot) says it must get at rbeNow.
type rbeObservation struct {
	Schedule   string    `json:"schedule"`
	Service    string    `json:"service"`
	Origin     string    `json:"origin"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	ObservedAt time.Time `json:"observed_at"`
	// Expect is "fresh", "stale" or "unknown"; Label is the exact text the operation detail must show ("" when fresh).
	Expect string `json:"expect"`
	Label  string `json:"label"`
}

type rbeManifest struct {
	BaseURL      string                    `json:"base_url"`
	AdminToken   string                    `json:"admin_token"`
	AnalystToken string                    `json:"analyst_token"`
	Now          time.Time                 `json:"now"`
	Schedules    map[string]int64          `json:"schedules"`
	Runs         map[string]int64          `json:"runs"` // fixture role -> run id
	RunCounts    map[string]int            `json:"run_counts"`
	Observations []rbeObservation          `json:"observations"`
	Meta         map[string]rbeScheduleOut `json:"meta"`
	Omissions    *rbeOmissionFixture       `json:"omissions"`
	Hostile      *rbeHostileFixture        `json:"hostile"`       // #314 A18/A19 (asm_real_backend_e2e_a18_test.go)
	Responses    *rbeResponseFixture       `json:"responses"`     // #324 declared responses (asm_real_backend_e2e_324_test.go)
	TaskFindings *rbeTaskFindingsFixture   `json:"task_findings"` // #772 ASM task findings (asm_real_backend_e2e_772_test.go)
}

type rbeScheduleOut struct {
	Name     string `json:"name"`
	Cron     string `json:"cron"`
	Timezone string `json:"timezone"`
	Enabled  bool   `json:"enabled"`
}

func TestASMRealBackendBrowserFixture(t *testing.T) {
	if os.Getenv("ARTEX_E2E_REAL_BACKEND") != "1" {
		t.Skip("real-backend browser fixture: set ARTEX_E2E_REAL_BACKEND=1 (web/e2e-real/global-setup.ts does)")
	}
	staticDir, manifestPath := os.Getenv("ARTEX_E2E_STATIC_DIR"), os.Getenv("ARTEX_E2E_MANIFEST")
	if staticDir == "" || manifestPath == "" {
		t.Fatal("ARTEX_E2E_STATIC_DIR and ARTEX_E2E_MANIFEST are required")
	}
	if st, err := os.Stat(filepath.Join(staticDir, "index.html")); err != nil || st.IsDir() {
		t.Fatalf("no static export at %s: run NEXT_EXPORT=1 npm run build:fixture first", staticDir)
	}
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	man := rbeManifest{Now: rbeNow, Schedules: map[string]int64{}, Runs: map[string]int64{}, RunCounts: map[string]int{},
		Meta: map[string]rbeScheduleOut{}}

	// Schedules: created through the API (always disabled), a and b enabled through the API with their authorisation.
	for _, key := range []string{"a", "b", "c", "d"} {
		sc := rbeSchedules[key]
		body := fmt.Sprintf(`{"name":%q,"cron":%q,"timezone":%q,"window_start":"01:00","window_end":"05:00",`+
			`"scope":{"seed_domains":[%q]},"limits":{"user_agent":"ASM-agent/1.0 (+mailto:soc@%s)"},"retention_runs":%d}`,
			sc.Name, sc.Cron, sc.Timezone, sc.Seed, sc.Seed, sc.Retention)
		w := request(http.MethodPost, "/api/asm/schedules", body)
		if w.Code != 201 {
			t.Fatalf("create %s = %d %s", key, w.Code, w.Body)
		}
		var got db.ASMSchedule
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if sc.Enable {
			w = request(http.MethodPatch, "/api/asm/schedules/"+strconv.FormatInt(got.ID, 10),
				`{"enabled":true,"roe_id":"RoE-RBE-`+key+`","roe_approver":"QA","roe_valid_until":"2099-01-01T00:00:00Z"}`)
			if w.Code != 200 {
				t.Fatalf("enable %s = %d %s", key, w.Code, w.Body)
			}
		}
		man.Schedules[key] = got.ID
		man.Meta[key] = rbeScheduleOut{Name: sc.Name, Cron: sc.Cron, Timezone: sc.Timezone, Enabled: sc.Enable}
	}

	rbeSeedScheduleA(t, ctx, pg, man.Schedules["a"], &man)
	rbeSeedScheduleB(t, ctx, pg, man.Schedules["b"], &man)
	man.Observations = rbeSeedObservations(t, ctx, pg, man.Schedules)
	man.Omissions = rbeSeedOmissions(t, ctx, pg, man.Schedules["d"], request)
	man.Hostile = rbeSeedHostile(t, ctx, pg, request, filepath.Dir(manifestPath))
	man.Responses = rbeSeedResponses(t, ctx, s, request)
	man.TaskFindings = rbeSeedTaskFindings(t, ctx, s, request)

	admin, err := pg.AdminUser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if man.AdminToken, err = s.issueToken(admin); err != nil {
		t.Fatal(err)
	}
	_, man.AnalystToken = makeTestAnalyst(t, s, "rbe-analyst")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	man.BaseURL = "http://" + ln.Addr().String()
	api := s.Handler()
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.Handle("/", rbeStatic(staticDir))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tmp := manifestPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, manifestPath); err != nil {
		t.Fatal(err)
	}
	t.Logf("real-backend fixture ready on %s", man.BaseURL)

	// Serve until stdin closes (the Playwright teardown), a signal, or a hard limit, so no server is left behind.
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(done) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(sig)
	limit := 45 * time.Minute
	if v, err := time.ParseDuration(os.Getenv("ARTEX_E2E_MAX_LIFETIME")); err == nil && v > 0 {
		limit = v
	}
	select {
	case <-done:
	case <-sig:
	case <-time.After(limit):
		t.Log("real-backend fixture: lifetime limit reached")
	}
}

// rbeStatic serves the static export the way webuiHandler (webui_embed.go) serves the embedded one: the exact file,
// then <p>/index.html, then <p>.html, then index.html (client-side routing).
func rbeStatic(dir string) http.Handler {
	root := os.DirFS(dir)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if st, err := fs.Stat(root, cand); err == nil && st.Mode().IsRegular() {
				http.ServeFileFS(w, r, root, cand)
				return
			}
		}
		http.ServeFileFS(w, r, root, "index.html")
	})
}

func rbeAsset(host string, at time.Time) asm.Asset {
	return asm.Asset{Host: host, IPs: []string{}, Ports: []asm.Port{}, FirstSeen: at, LastSeen: at}
}

func rbeFinding(id, host string) asm.Finding {
	return asm.Finding{ID: id, Asset: host, Severity: "medium", Title: "rbe finding " + id, CVE: []string{}}
}

// rbeRun stores one finished run: the row, and (unless changes is nil) the files the runner stores at its end.
type rbeRun struct {
	status   string
	complete bool
	stop     string
	started  time.Time
	result   *asm.Result
	changes  []byte // overrides the marshalled changes.json (a malformed file); nil with result nil: none stored
	noChange bool   // store no changes.json even when result is set (the run stopped before its diff)
}

func rbeStore(t *testing.T, ctx context.Context, pg *db.DB, sid int64, r rbeRun) int64 {
	t.Helper()
	fin := r.started.Add(40 * time.Minute)
	run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: r.status, Complete: r.complete, StopReason: r.stop,
		StartedAt: r.started, FinishedAt: &fin})
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) {
		if _, err := pg.PutASMRunArtifact(ctx, run.ID, name, b); err != nil {
			t.Fatalf("put %s of run %d: %v", name, run.ID, err)
		}
	}
	if r.result != nil {
		a, err := asm.MarshalAssets(r.result.Assets)
		if err != nil {
			t.Fatal(err)
		}
		f, err := asm.MarshalFindings(r.result.Findings)
		if err != nil {
			t.Fatal(err)
		}
		put("assets.json", a)
		put("findings.json", f)
		if !r.noChange && r.changes == nil {
			c, err := asm.MarshalChanges(r.result.Changes)
			if err != nil {
				t.Fatal(err)
			}
			put("changes.json", c)
		}
	}
	if r.changes != nil {
		put("changes.json", r.changes)
	}
	put("actions.log", []byte("rbe fixture run\n"))
	return run.ID
}

// rbeSeedScheduleA: 53 runs, so the explorer's 50-run list boundary is reached, and the 10 newest (the first page the
// explorer reads) hold every case:
//
//	latest     partial, diffed with a coverage version and no manifest (coverage_error): 2 added, unverified carry-overs
//	malformed  partial, changes.json cut mid-document (stored through the normal put path)
//	failed     failed before its diff: no changes.json stored
//	baseline   complete, nothing changed (the last complete baseline)
//	legacy     complete, legacy diff (coverage version 0): one asset removed, one finding resolved
//	bulk       complete, 250 new assets (over the 200-row display boundary) and one pending removal
//	4 fillers  complete, their artifacts pruned by the schedule's retention (db.PruneASMArtifacts)
//
// and 43 older fillers (the first is the initial run), beyond the first page and the 50-run list.
func rbeSeedScheduleA(t *testing.T, ctx context.Context, pg *db.DB, sid int64, man *rbeManifest) {
	t.Helper()
	at := time.Date(2026, 9, 1, 1, 30, 0, 0, time.UTC)
	next := func() time.Time { at = at.Add(24 * time.Hour); return at }
	base := asm.Snapshot{}
	cur := asm.Snapshot{
		Assets:   []asm.Asset{rbeAsset("keep1.rbe-a.example", at), rbeAsset("keep2.rbe-a.example", at), rbeAsset("gone1.rbe-a.example", at)},
		Findings: []asm.Finding{rbeFinding("f-keep", "keep1.rbe-a.example"), rbeFinding("f-gone", "gone1.rbe-a.example")},
	}
	complete := func(c asm.Snapshot, opts asm.DiffOptions) *asm.Result {
		opts.Complete, opts.Now = true, at
		r := asm.Diff(base, c, opts)
		base = asm.Snapshot{Assets: r.Assets, Findings: r.Findings}
		return &r
	}
	for i := 0; i < 47; i++ {
		next()
		id := rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: complete(cur, asm.DiffOptions{})})
		man.Runs[fmt.Sprintf("a_filler_%02d", i+1)] = id
	}
	// bulk: 250 new assets; gone1 is missed once (pending removal, default N=2).
	bulk := asm.Snapshot{Findings: cur.Findings}
	bulk.Assets = append(bulk.Assets, cur.Assets[0], cur.Assets[1])
	for i := 1; i <= 250; i++ {
		bulk.Assets = append(bulk.Assets, rbeAsset(fmt.Sprintf("bulk%03d.rbe-a.example", i), at))
	}
	next()
	r := complete(bulk, asm.DiffOptions{})
	if len(r.Changes.NewAssets) != 250 || len(r.Changes.PendingRemoval) != 1 {
		t.Fatalf("bulk run: %d new, %d pending", len(r.Changes.NewAssets), len(r.Changes.PendingRemoval))
	}
	man.Runs["a_bulk"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: r})
	// legacy: gone1 missed a second time (removed) and f-gone gone (resolved, legacy rule).
	legacy := asm.Snapshot{Assets: bulk.Assets, Findings: cur.Findings[:1]}
	next()
	r = complete(legacy, asm.DiffOptions{})
	if len(r.Changes.RemovedAssets) != 1 || len(r.Changes.ResolvedFindings) != 1 || r.Changes.CoverageVersion != 0 {
		t.Fatalf("legacy run: %+v", r.Changes)
	}
	man.Runs["a_legacy"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: r})
	// baseline: the same observations again, nothing changes.
	next()
	r = complete(legacy, asm.DiffOptions{})
	if n := rbeRecordCount(r.Changes); n != 0 {
		t.Fatalf("baseline run recorded %d changes", n)
	}
	man.Runs["a_baseline"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: r})
	// failed: stopped before its diff, so no changes.json.
	next()
	man.Runs["a_failed"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunFailed, stop: "baseline_unreadable", started: at})
	// malformed: a partial run whose changes.json is cut mid-document.
	next()
	man.Runs["a_malformed"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunPartial, stop: "window_closed", started: at,
		changes: []byte(`{"initial":false,"complete":false,"removal_after_runs":2,"new_assets":["cut1.rbe-a.example","cu`)})
	// latest: partial, coverage version without a manifest: fails closed, 2 positive changes, keep2 unverified.
	latest := asm.Snapshot{Findings: legacy.Findings}
	for _, a := range legacy.Assets {
		if a.Host != "keep2.rbe-a.example" {
			latest.Assets = append(latest.Assets, a)
		}
	}
	latest.Assets = append(latest.Assets, rbeAsset("new1.rbe-a.example", at), rbeAsset("new2.rbe-a.example", at))
	next()
	pr := asm.Diff(base, latest, asm.DiffOptions{Complete: false, Now: at, CoverageVersion: asm.DiffCoverageVersion})
	if len(pr.Changes.NewAssets) != 2 || len(pr.Changes.Unverified) == 0 || pr.Changes.CoverageError == "" ||
		len(pr.Changes.RemovedAssets) != 0 {
		t.Fatalf("latest partial run: %+v", pr.Changes)
	}
	man.Runs["a_latest_partial"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunPartial, stop: asm.CoverageMissing, started: at, result: &pr})

	// Retention: the prune the runner makes at a run's end, with the schedule's stored retention (6 runs, and the
	// baseline's files).
	sc, err := pg.GetASMSchedule(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if sc.RetentionRuns != 6 {
		t.Fatalf("schedule a stores retention_runs %d, want 6", sc.RetentionRuns)
	}
	if pr, err := pg.PruneASMArtifacts(ctx, sid, sc.RetentionRuns, sc.ActionsLogRuns); err != nil || pr.Deleted == 0 {
		t.Fatalf("prune = %+v, %v", pr, err)
	}
	for _, k := range []string{"a_filler_47", "a_filler_44"} {
		if _, err := pg.GetASMRunArtifact(ctx, man.Runs[k], "changes.json"); err == nil {
			t.Fatalf("%s kept its changes.json after the prune", k)
		}
	}
	man.RunCounts["a"] = 53
}

// rbeSeedScheduleB: an initial complete run of an empty snapshot (read, no change recorded) and a newer failed run
// with no changes.json (unknown): the explorer must keep "no change" and "unknown" apart.
func rbeSeedScheduleB(t *testing.T, ctx context.Context, pg *db.DB, sid int64, man *rbeManifest) {
	t.Helper()
	at := time.Date(2026, 11, 2, 3, 40, 0, 0, time.UTC)
	r := asm.Diff(asm.Snapshot{}, asm.Snapshot{}, asm.DiffOptions{Complete: true, Now: at})
	if n := rbeRecordCount(r.Changes); n != 0 || !r.Changes.Initial {
		t.Fatalf("b initial run: %+v", r.Changes)
	}
	man.Runs["b_complete_empty"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: &r})
	man.Runs["b_failed"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunFailed, stop: "baseline_unreadable", started: at.Add(24 * time.Hour)})
	man.RunCounts["b"] = 2
}

// rbeRecordCount counts the records the explorer lists (every section but existing_findings).
func rbeRecordCount(c asm.Changes) int {
	return len(c.NewAssets) + len(c.RemovedAssets) + len(c.PendingRemoval) + len(c.OwnershipChanges) + len(c.OpenedPorts) +
		len(c.ClosedPorts) + len(c.VersionChanges) + len(c.CertificateChanges) + len(c.NewFindings) + len(c.ResolvedFindings) +
		len(c.ShadowITCandidates) + len(c.PossiblyDecommissioned) + len(c.Unverified) + len(c.PendingResolution)
}

// rbeSeedObservations ingests observation revisions with fixed qualifying observation times, and computes the label
// each must get at rbeNow from the server's own cron (asm.LatestSlot): the browser is only compared with it.
func rbeSeedObservations(t *testing.T, ctx context.Context, pg *db.DB, ids map[string]int64) []rbeObservation {
	t.Helper()
	obs := []rbeObservation{
		{Schedule: "a", Service: "svc-rbe-a", Method: "GET", Path: "/v1/fresh", ObservedAt: time.Date(2026, 12, 10, 2, 20, 0, 0, time.UTC)},
		{Schedule: "a", Service: "svc-rbe-a", Method: "GET", Path: "/v1/stale", ObservedAt: time.Date(2026, 12, 1, 2, 20, 0, 0, time.UTC)},
		{Schedule: "b", Service: "svc-rbe-b", Method: "GET", Path: "/v2/weekday", ObservedAt: time.Date(2026, 12, 5, 3, 40, 0, 0, time.UTC)},
		{Schedule: "c", Service: "svc-rbe-c", Method: "GET", Path: "/v3/disabled", ObservedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)},
	}
	for i := range obs {
		o := &obs[i]
		sc := rbeSchedules[o.Schedule]
		sid := ids[o.Schedule]
		host := "api." + sc.Seed
		o.Origin = "https://" + host
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: o.Service, Method: o.Method, Kind: asm.APIObservedSafePath, SafePath: o.Path}
		org := &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host}
		in := db.APIRevisionInput{ScheduleID: sid, SourceID: fmt.Sprintf("obs-rbe-%d", i), SourceKind: "observation",
			RevisionID: "r1", ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "complete",
			ObservedAt: o.ObservedAt, Operations: []db.APIIngestOperation{{Identity: ident, Origin: org, EvidenceRef: "ev-rbe"}}}
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatalf("ingest %s %s: %v", o.Schedule, o.Path, err)
		}
		o.Expect, o.Label = rbeStaleness(t, sc, o.ObservedAt)
	}
	want := map[string]string{"/v1/fresh": "fresh", "/v1/stale": "stale", "/v2/weekday": "stale", "/v3/disabled": "unknown"}
	for _, o := range obs {
		if o.Expect != want[o.Path] {
			t.Fatalf("fixture %s is %s at %s, want %s", o.Path, o.Expect, rbeNow, want[o.Path])
		}
	}
	return obs
}

// rbeStaleness is the server-side expectation of the stale label: the period is the gap between the cron slots (in the
// schedule's zone) around the observation; the item is stale when older than that, since observation + period.
func rbeStaleness(t *testing.T, sc rbeSchedule, seen time.Time) (string, string) {
	t.Helper()
	if !sc.Enable {
		return "unknown", "staleness unknown: schedule disabled: no cadence"
	}
	prev, ok, err := asm.LatestSlot(sc.Cron, sc.Timezone, time.Time{}, seen)
	if err != nil || !ok {
		t.Fatalf("latest slot of %s at %s: %v %v", sc.Cron, seen, ok, err)
	}
	var nextSlot time.Time
	for m := seen.Truncate(time.Minute).Add(time.Minute); m.Before(seen.Add(9 * 24 * time.Hour)); m = m.Add(time.Minute) {
		if s, ok, err := asm.LatestSlot(sc.Cron, sc.Timezone, seen, m); err == nil && ok {
			nextSlot = s
			break
		}
	}
	if nextSlot.IsZero() {
		t.Fatalf("no slot of %s after %s", sc.Cron, seen)
	}
	period := nextSlot.Sub(prev)
	if rbeNow.Sub(seen) <= period {
		return "fresh", ""
	}
	loc, err := time.LoadLocation(sc.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	// formatWhen (#531) writes the zone's UTC offset at that instant ("+01:00", "+00:00"), never "Z".
	return "stale", "stale since " + seen.Add(period).In(loc).Format("2006-01-02 15:04:05 -07:00") + " (" + sc.Timezone + ")"
}
