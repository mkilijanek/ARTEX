package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// End-to-end acceptance of the scanner-first API inventory (issue 325) on main code, with no imported specification.
// Each test names the acceptance rows of issue 314 it evidences; rows it does not evidence are listed in the PR.
// The fixture is asm_fixture_test.go.

// asmFXOp is a stored operation with its origin spelled out.
type asmFXOp struct {
	db.APIOperationRow
	Origin string // scheme://host:port
}

// asmFXInventory returns the stored operations of the schedule keyed "scheme://host:port METHOD path".
func asmFXInventory(t *testing.T, x *asmFXFixture) map[string]asmFXOp {
	t.Helper()
	pg := x.s.m.pg
	origins := map[string]string{}
	rows, err := pg.Query(`SELECT origin_id, scheme, host, port FROM asm_api_origins WHERE schedule_id=$1`, x.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, scheme, host string
		var port int
		if err := rows.Scan(&id, &scheme, &host, &port); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		origins[id] = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}
	rows.Close()
	ops, next, err := pg.ListAPIOperations(context.Background(), x.sched.ID, "", 500)
	if err != nil || next != "" {
		t.Fatalf("operations: %v (next %q)", err, next)
	}
	out := map[string]asmFXOp{}
	for _, o := range ops {
		org, ok := origins[o.OriginID]
		if !ok {
			t.Fatalf("operation %s has no stored origin", o.ID)
		}
		out[org+" "+o.Method+" "+o.SafePath] = asmFXOp{APIOperationRow: o, Origin: org}
	}
	return out
}

// asmFXParams returns the parameters of one operation as "selector location name body_path" lines, sorted.
func asmFXParams(t *testing.T, x *asmFXFixture, opID string) []string {
	t.Helper()
	ps, next, err := x.s.m.pg.ListAPIParameters(context.Background(), x.sched.ID, opID, "", 500)
	if err != nil || next != "" {
		t.Fatalf("parameters: %v (next %q)", err, next)
	}
	var out []string
	for _, p := range ps {
		out = append(out, strings.Join([]string{p.Direction, p.ResponseSelector, p.Location, p.Name, p.MediaType, string(p.BodyPath)}, " "))
	}
	slices.Sort(out)
	return out
}

func asmFXKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for key := range m {
		k = append(k, key)
	}
	slices.Sort(k)
	return k
}

// asmFXNoRemoval fails when any revision of any source of the schedule recorded a removal.
func asmFXNoRemoval(t *testing.T, x *asmFXFixture) int {
	t.Helper()
	pg := x.s.m.pg
	rows, err := pg.Query(`SELECT source_id FROM asm_api_sources WHERE schedule_id=$1`, x.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		sources = append(sources, s)
	}
	rows.Close()
	n := 0
	for _, src := range sources {
		revs, _, err := pg.ListAPISourceRevisions(context.Background(), x.sched.ID, src, 0, 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range revs {
			n++
			if r.Coverage != "partial" || r.FactKind != "observed" || r.SourceKind != "observation" || r.RunID == nil {
				t.Errorf("scan revision is not a partial observed revision of a run: %+v", r)
			}
			ch, _, err := pg.ListAPIRevisionChanges(context.Background(), x.sched.ID, src, r.RevisionID, db.APIChangeCursor{}, 500)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range ch {
				if strings.Contains(c.Kind, "remov") {
					t.Errorf("a scan revision recorded a removal: %+v", c)
				}
			}
		}
	}
	return n
}

func asmFXNoRefusal(t *testing.T, res []asmFXResult) {
	t.Helper()
	for _, r := range res {
		if r.Refused {
			t.Errorf("%s %s refused: %s", r.Tool, r.Args, r.Text)
		}
	}
}

// A21 (and the scanner side of A02, A13, A17, A23, A24): a real authorized run against the local synthetic API, with no
// imported specification, stores a durable observed inventory: the origin, method and exact path, the response
// metadata it could observe, the evidence of the run and tool, and explicit partial coverage. Only JSON answers of
// paths the server chose become operations; 404/405, HTML and redirects do not.
func TestASMAcceptanceA21ObservedInventory(t *testing.T) {
	x := newASMFXFixture(t)
	calls := [][2]string{asmFXRecord("api"), asmFXRecord("big"), asmFXRecord("map"), asmFXRecord("hop"),
		asmFXFingerprint("api", "http", 0), asmFXFingerprint("api", "https", 0), asmFXFingerprint("api", "http", 8080)}
	for _, p := range x.scope {
		calls = append(calls, x.pathCheck("api", p))
	}
	calls = append(calls, asmFXFingerprint("big", "http", 0), asmFXFingerprint("map", "http", 0), asmFXFingerprint("hop", "http", 0))
	run, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run %+v", run)
	}

	inv := asmFXInventory(t, x)
	api, apiS, apiP := "http://"+asmFXHost("api")+":80", "https://"+asmFXHost("api")+":443", "http://"+asmFXHost("api")+":8080"
	big, mp := "http://"+asmFXHost("big")+":80", "http://"+asmFXHost("map")+":80"
	want := []string{
		api + " GET /", api + " GET /v1/items", api + " GET /v1/Items", api + " GET /v1/items/", api + " GET /v1/private", api + " GET /v1/admin",
		apiS + " GET /", apiP + " GET /", big + " GET /", mp + " GET /",
	}
	slices.Sort(want)
	if got := asmFXKeys(inv); !slices.Equal(got, want) {
		t.Fatalf("operations\n got %v\nwant %v", got, want)
	}
	// A24 (scanner side): the same path on another scheme or port is another origin, never conflated.
	if inv[api+" GET /"].OriginID == inv[apiS+" GET /"].OriginID || inv[api+" GET /"].OriginID == inv[apiP+" GET /"].OriginID {
		t.Error("distinct scheme/port origins were conflated")
	}
	// A02 (scanner side): case and trailing slash are distinct operations with distinct ids.
	if ids := map[string]bool{inv[api+" GET /v1/items"].ID: true, inv[api+" GET /v1/Items"].ID: true, inv[api+" GET /v1/items/"].ID: true}; len(ids) != 3 {
		t.Error("case or trailing slash variants share an operation id")
	}
	for k, o := range inv {
		if o.Kind != asm.APIObservedSafePath || o.ObservedFirstAt == nil || o.ObservedLastAt == nil || o.DocumentedFirstAt != nil || o.DocumentedLastAt != nil {
			t.Errorf("%s: not a purely observed operation: %+v", k, o.APIOperationRow)
		}
	}

	// Response metadata: status selector, media type, allow-listed header names, value-free JSON field paths.
	root := strings.Join(asmFXParams(t, x, inv[api+" GET /"].ID), "\n")
	for _, w := range []string{"response 200 header content-type", "response 200 header content-length", `"service"`, `"team"`, `"links"`, "application/json"} {
		if !strings.Contains(root, w) {
			t.Errorf("root parameters lack %q:\n%s", w, root)
		}
	}
	for _, bad := range []string{"access_token", "password", "fxsentkey", "x-api-token", "set-cookie", "server "} {
		if strings.Contains(strings.ToLower(root), bad) {
			t.Errorf("root parameters contain %q:\n%s", bad, root)
		}
	}
	for path, sel := range map[string]string{"/v1/private": "401", "/v1/admin": "403", "/v1/items": "200"} {
		ps := asmFXParams(t, x, inv[api+" GET "+path].ID)
		if len(ps) == 0 {
			t.Errorf("%s has no parameters", path)
		}
		for _, p := range ps {
			// asm_path_check reads no body: header names only, under the observed status.
			if !strings.HasPrefix(p, "response "+sel+" header ") {
				t.Errorf("%s parameter %q", path, p)
			}
		}
	}
	if ps := strings.Join(asmFXParams(t, x, inv[api+" GET /v1/private"].ID), "\n"); !strings.Contains(ps, "www-authenticate") {
		t.Errorf("401 parameters lack the challenge header name:\n%s", ps)
	}
	// A17 (scanner side): the body over the read cap keeps the operation and claims no body field.
	for _, p := range asmFXParams(t, x, inv[big+" GET /"].ID) {
		if strings.Contains(p, " body ") {
			t.Errorf("a truncated body produced a field: %s", p)
		}
	}
	// The map keyed by data keeps its parent and none of its keys.
	mps := strings.Join(asmFXParams(t, x, inv[mp+" GET /"].ID), "\n")
	if !strings.Contains(mps, `"tenants"`) || !strings.Contains(mps, `"count"`) || strings.Contains(mps, asmFXMapKeyPfx) || strings.Contains(mps, `"plan"`) {
		t.Errorf("map-keyed object parameters:\n%s", mps)
	}

	// Evidence provenance: every observation names this run and the tool; actions.log carries the same reference and
	// the explicit partial notes.
	var bad int
	// The reference is per observation (#323 S4): the run, the tool and 12 hex of the revision id.
	if err := x.s.m.pg.QueryRow(`SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id=$1 AND evidence_ref !~ $2`,
		x.sched.ID, "^run-"+strconv.FormatInt(run.ID, 10)+"-(asm_http_fingerprint|asm_path_check)-[0-9a-f]{12}$").Scan(&bad); err != nil || bad != 0 {
		t.Errorf("observations without the run/tool evidence: %d %v", bad, err)
	}
	logs := x.artifact(run, "actions.log")
	for _, w := range []string{"evidence=run-" + strconv.FormatInt(run.ID, 10) + "-asm_http_fingerprint", "evidence=run-" + strconv.FormatInt(run.ID, 10) + "-asm_path_check",
		"note=body_truncated", "note=body_redacted", "api_inventory=skipped(status_not_operation)", "api_inventory=skipped(not_json)"} {
		if !strings.Contains(logs, w) {
			t.Errorf("actions.log lacks %q", w)
		}
	}
	// Explicit partial coverage: every revision is partial, observed, and attributed to the run; never a removal.
	if n := asmFXNoRemoval(t, x); n == 0 {
		t.Fatal("no revision was stored")
	}
	var counters map[string]int64
	_ = json.Unmarshal(x.reload(run).Counters, &counters)
	if counters["api_observations"] != int64(len(want)) || counters["api_inventory_failures"] != 0 {
		t.Errorf("counters %s", x.reload(run).Counters)
	}

	// A13 (scanner side): no sentinel (header value, cookie, auth challenge, body value, secret body key, redirect
	// query, large body) and no map key is anywhere in the database or in any artifact.
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel, asmFXMapKeyPfx); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	if dump := strings.ToLower(asmFXTableDump(t, x.asmFixture)); strings.Contains(dump, "access_token") || strings.Contains(dump, "password") {
		t.Fatal("a secret-looking field name reached the inventory")
	}
	// A23 (part): the in-scope redirect was followed and only the approved paths were requested.
	x.assertOnlyInScope(t)
}

// A28 / A09 / A11 (scanner side): a repeat scan keeps stable ids and enriches history; an endpoint that stops answering
// (missing observation), an interrupted run and an out-of-order observation time never remove anything, and last_seen
// never moves backwards.
func TestASMAcceptanceRepeatScanEnrichesAndNeverRemoves(t *testing.T) {
	x := newASMFXFixture(t)
	calls := [][2]string{asmFXRecord("api"), asmFXFingerprint("api", "http", 0),
		x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/Items"), x.pathCheck("api", "/v1/private"), x.pathCheck("api", "/v1/admin")}
	api := "http://" + asmFXHost("api") + ":80"

	run1, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv1 := asmFXInventory(t, x)
	if len(inv1) != 5 || run1.Status != db.ASMRunComplete {
		t.Fatalf("first run %s: %v", run1.Status, asmFXKeys(inv1))
	}
	params1 := map[string][]string{}
	for k, o := range inv1 {
		params1[k] = asmFXParams(t, x, o.ID)
	}
	revs1 := asmFXNoRemoval(t, x)

	// The same scan again: identical ids, first_seen kept, last_seen advanced, more history.
	x.advance(5 * time.Minute)
	_, res = x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv2 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv2), asmFXKeys(inv1)) {
		t.Fatalf("operations changed: %v -> %v", asmFXKeys(inv1), asmFXKeys(inv2))
	}
	for k, o := range inv2 {
		p := inv1[k]
		if o.ID != p.ID || o.OriginID != p.OriginID || !o.ObservedFirstAt.Equal(*p.ObservedFirstAt) || !o.ObservedLastAt.After(*p.ObservedLastAt) {
			t.Errorf("%s: %+v -> %+v", k, p.APIOperationRow, o.APIOperationRow)
		}
		if got := asmFXParams(t, x, o.ID); !slices.Equal(got, params1[k]) {
			t.Errorf("%s parameters changed on an identical scan: %v -> %v", k, params1[k], got)
		}
	}
	revs2 := asmFXNoRemoval(t, x)
	if revs2 <= revs1 {
		t.Fatalf("history did not grow: %d -> %d revisions", revs1, revs2)
	}

	// The application changes: the root gains a field, /v1/items now answers 404. The new field is added; the 404 is a
	// missing observation, so the operation and its parameters stay, and its last_seen does not move.
	x.advance(5 * time.Minute)
	x.app.setV2(true)
	_, res = x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv3 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv3), asmFXKeys(inv1)) {
		t.Fatalf("operations changed: %v -> %v", asmFXKeys(inv1), asmFXKeys(inv3))
	}
	items := api + " GET /v1/items"
	if !inv3[items].ObservedLastAt.Equal(*inv2[items].ObservedLastAt) {
		t.Errorf("a 404 refreshed last_seen of %s: %v -> %v", items, inv2[items].ObservedLastAt, inv3[items].ObservedLastAt)
	}
	if got := asmFXParams(t, x, inv3[items].ID); !slices.Equal(got, params1[items]) {
		t.Errorf("a missing observation changed the parameters of %s: %v -> %v", items, params1[items], got)
	}
	rootV2 := asmFXParams(t, x, inv3[api+" GET /"].ID)
	for _, p := range params1[api+" GET /"] {
		if !slices.Contains(rootV2, p) {
			t.Errorf("an enriched scan dropped the root parameter %q", p)
		}
	}
	if !strings.Contains(strings.Join(rootV2, "\n"), `"region"`) || len(rootV2) <= len(params1[api+" GET /"]) {
		t.Errorf("the new field was not added:\n%s", strings.Join(rootV2, "\n"))
	}
	if !inv3[api+" GET /"].ObservedLastAt.After(*inv2[api+" GET /"].ObservedLastAt) {
		t.Error("the root's last_seen did not advance")
	}
	revs3 := asmFXNoRemoval(t, x)

	// An interrupted run: one probe, then the driver is cancelled before asm_finish_run. What it observed is kept as
	// a partial revision; nothing else changes.
	x.advance(5 * time.Minute)
	run4, res := x.interrupted(asmFXRecord("api"), asmFXFingerprint("api", "http", 0))
	asmFXNoRefusal(t, res)
	if run4.Status == db.ASMRunComplete {
		t.Fatalf("an interrupted run is complete: %+v", run4)
	}
	inv4 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv4), asmFXKeys(inv1)) {
		t.Fatalf("an interrupted run changed the operations: %v", asmFXKeys(inv4))
	}
	for k, o := range inv4 {
		if o.ObservedLastAt.Before(*inv3[k].ObservedLastAt) || !o.ObservedFirstAt.Equal(*inv1[k].ObservedFirstAt) {
			t.Errorf("%s: timestamps moved backwards: %+v", k, o.APIOperationRow)
		}
		if got := asmFXParams(t, x, o.ID); len(got) < len(params1[k]) {
			t.Errorf("%s lost parameters in an interrupted run", k)
		}
	}
	var r4 int
	if err := x.s.m.pg.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id=$1 AND run_id=$2 AND coverage='partial'`, x.sched.ID, run4.ID).Scan(&r4); err != nil || r4 != 1 {
		t.Errorf("interrupted run revisions: %d %v", r4, err)
	}
	if revs4 := asmFXNoRemoval(t, x); revs4 != revs3+1 {
		t.Errorf("revisions %d -> %d, want one more", revs3, revs4)
	}

	// A09 out-of-order time: a later run whose clock is earlier than the last observation (still inside the window)
	// never moves last_seen backwards and removes nothing.
	x.clock.set(inv4[api+" GET /"].ObservedLastAt.Add(-30 * time.Minute))
	_, res = x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv5 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv5), asmFXKeys(inv1)) {
		t.Fatalf("an out-of-order run changed the operations: %v", asmFXKeys(inv5))
	}
	for k, o := range inv5 {
		if o.ObservedLastAt.Before(*inv4[k].ObservedLastAt) {
			t.Errorf("%s: last_seen moved backwards on an out-of-order observation: %v -> %v", k, inv4[k].ObservedLastAt, o.ObservedLastAt)
		}
		if o.ID != inv1[k].ID {
			t.Errorf("%s: id changed", k)
		}
	}
	asmFXNoRemoval(t, x)
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	x.assertOnlyInScope(t)
}

// A09 / A15 (replay and restart part): the same observation twice in one run is one revision; delivering it again after
// the run, through a session rebuilt from the database as a restarted process would, is a replay that writes nothing.
func TestASMAcceptanceReplayAndRestartAreIdempotent(t *testing.T) {
	x := newASMFXFixture(t)
	run, res := x.scan(asmFXRecord("api"), x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/items"), asmFXFingerprint("api", "http", 0))
	asmFXNoRefusal(t, res)
	var revs int
	if err := x.s.m.pg.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id=$1`, x.sched.ID).Scan(&revs); err != nil || revs != 2 {
		t.Fatalf("revisions %d %v, want 2 (items once, root once)", revs, err)
	}
	if !strings.Contains(x.artifact(run, "actions.log"), "api_inventory=replay") {
		t.Error("the duplicate probe is not logged as a replay")
	}
	var counters map[string]int64
	_ = json.Unmarshal(run.Counters, &counters)
	if counters["api_observations"] != 2 {
		t.Errorf("counters %s", run.Counters)
	}

	before := asmFXTableDump(t, x.asmFixture)
	sched, err := x.s.m.pg.GetASMSchedule(context.Background(), x.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	base, limits, err := sched.Parse()
	if err != nil {
		t.Fatal(err)
	}
	ses := &asmSession{run: x.reload(run), sched: sched, base: base, scope: base, limits: limits}
	// The response the fixture gives to the same request, rebuilt without any network.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://"+asmFXHost("api")+"/v1/items", nil)
	x.app.ServeHTTP(rec, req)
	resp := &asmHTTPResp{Status: rec.Code, Header: rec.Result().Header} // asm_path_check reads no body
	u, _ := url.Parse("http://" + asmFXHost("api") + "/v1/items")
	for i := 0; i < 2; i++ {
		x.advance(time.Minute)
		note, delta := x.s.asmRecordAPI(context.Background(), ses, "asm_path_check", asmFXHost("api"), u, resp)
		if !strings.HasPrefix(note, "api_inventory=replay") || len(delta) != 0 {
			t.Fatalf("redelivery %d after restart: %q %v", i, note, delta)
		}
	}
	if after := asmFXTableDump(t, x.asmFixture); after != before {
		t.Fatalf("a replay changed the inventory\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A23 (scope part) / A11 (changed policy): out-of-scope and excluded hosts, redirects to them, and a host whose scope
// was revoked between runs are never contacted; the inventory gets no row for them and keeps what it had.
func TestASMAcceptanceZeroOutOfScopeNetwork(t *testing.T) {
	x := newASMFXFixture(t)
	denied := []string{"out", "excluded", "hidden"}
	calls := [][2]string{asmFXRecord("api"), asmFXRecord("leave"), asmFXRecord("leavex"), asmFXRecord("hop"), asmFXFingerprint("api", "http", 0)}
	for _, h := range denied {
		calls = append(calls, asmFXRecord(h), asmFXFingerprint(h, "http", 0), asmFXFingerprint(h, "https", 0), x.pathCheck(h, "/v1/items"))
	}
	calls = append(calls, [2]string{"asm_http_fingerprint", `{"host":"192.0.2.200","scheme":"http"}`}, [2]string{"asm_http_fingerprint", `{"host":"192.0.2.99","scheme":"http"}`},
		asmFXFingerprint("leave", "http", 0), asmFXFingerprint("leavex", "http", 0), asmFXFingerprint("hop", "http", 0))
	run, res := x.scan(calls...)
	for _, r := range res {
		targetsDenied := strings.Contains(r.Args, "192.0.2.200") || strings.Contains(r.Args, "192.0.2.99")
		for _, h := range denied {
			targetsDenied = targetsDenied || strings.Contains(r.Args, `"`+asmFXHost(h)+`"`)
		}
		probe := r.Tool == "asm_http_fingerprint" || r.Tool == "asm_path_check"
		if probe && targetsDenied && !r.Refused {
			t.Errorf("a probe of a denied host was not refused: %+v", r)
		}
		if probe && !targetsDenied && r.Refused {
			t.Errorf("an in-scope probe was refused: %+v", r)
		}
	}
	byHost := map[string]string{}
	for _, r := range res {
		if r.Tool == "asm_http_fingerprint" {
			byHost[r.Args] = r.Text
		}
	}
	if !strings.Contains(byHost[asmFXFingerprint("leave", "http", 0)[1]], asm.ReasonOutOfScope) ||
		!strings.Contains(byHost[asmFXFingerprint("leavex", "http", 0)[1]], asm.ReasonExcluded) {
		t.Errorf("redirects out of scope were not stopped: %v", byHost)
	}
	x.assertOnlyInScope(t)
	logs := x.artifact(run, "actions.log")
	for _, w := range []string{"refused OUT_OF_SCOPE", "refused EXCLUDED", "left scope OUT_OF_SCOPE", "left scope EXCLUDED"} {
		if !strings.Contains(logs, w) {
			t.Errorf("actions.log lacks %q", w)
		}
	}
	inv := asmFXInventory(t, x)
	want := []string{"http://" + asmFXHost("api") + ":80 GET /"}
	if got := asmFXKeys(inv); !slices.Equal(got, want) {
		t.Fatalf("operations %v, want %v (no row for denied hosts or redirect-only roots)", got, want)
	}

	// Revoke the api host by adding it to the exclusions; the next run never contacts it and removes nothing.
	dials, reqs := x.nf.count(), len(x.app.requests())
	revoked := strings.Replace(string(asmFXTestdata(t, "scope.json")), `"domains": ["excluded.`+asmFXDomain+`"]`,
		`"domains": ["excluded.`+asmFXDomain+`", "`+asmFXHost("api")+`"]`, 1)
	if !strings.Contains(revoked, `"`+asmFXHost("api")+`"`) {
		t.Fatal("the revoked scope was not built")
	}
	if _, err := x.s.m.pg.Exec(`UPDATE asm_schedules SET scope=$1::jsonb WHERE id=$2`, revoked, x.sched.ID); err != nil {
		t.Fatal(err)
	}
	x.advance(5 * time.Minute)
	_, res = x.scan(asmFXRecord("api"), asmFXFingerprint("api", "http", 0), x.pathCheck("api", "/v1/items"))
	for _, r := range res {
		if (r.Tool == "asm_http_fingerprint" || r.Tool == "asm_path_check") && (!r.Refused || !strings.HasPrefix(r.Text, asm.ReasonExcluded)) {
			t.Errorf("a revoked host was probed: %+v", r)
		}
	}
	if x.nf.count() != dials || len(x.app.requests()) != reqs {
		t.Fatalf("a revoked host was contacted: %v", x.nf.addrs()[dials:])
	}
	if got := asmFXKeys(asmFXInventory(t, x)); !slices.Equal(got, want) {
		t.Fatalf("a scope change removed or added operations: %v", got)
	}
	asmFXNoRemoval(t, x)
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	x.assertOnlyInScope(t)
}

// A03 (#314) through asmRecordAPI with PostgreSQL: after a run stored GET /v1/items, the same response recorded for the
// same route with other query values and another query order is a replay of the same revision (the revision id has no
// query in it), the inventory is unchanged, and none of the query names or values is stored anywhere.
func TestASMAcceptanceA03QueryValuesAndOrderShareOperation(t *testing.T) {
	const qv1, qv2 = asmFXSentinel + "-A03-qv1", asmFXSentinel + "-A03-qv2"
	x := newASMFXFixture(t)
	run, res := x.scan(asmFXRecord("api"), x.pathCheck("api", "/v1/items"))
	asmFXNoRefusal(t, res)
	inv := asmFXInventory(t, x)
	key := "http://" + asmFXHost("api") + ":80 GET /v1/items"
	op, ok := inv[key]
	if !ok {
		t.Fatalf("operations %v, want %s", asmFXKeys(inv), key)
	}
	params := asmFXParams(t, x, op.ID)
	before := asmFXTableDump(t, x.asmFixture)

	sched, err := x.s.m.pg.GetASMSchedule(context.Background(), x.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	base, limits, err := sched.Parse()
	if err != nil {
		t.Fatal(err)
	}
	ses := &asmSession{run: x.reload(run), sched: sched, base: base, scope: base, limits: limits}
	rec := httptest.NewRecorder()
	x.app.ServeHTTP(rec, httptest.NewRequest("GET", "http://"+asmFXHost("api")+"/v1/items", nil))
	resp := &asmHTTPResp{Status: rec.Code, Header: rec.Result().Header} // asm_path_check reads no body
	for _, q := range []string{"?zz_name=" + qv1 + "&page=1", "?page=2&zz_name=" + qv2, "?page=2&page=" + qv1 + "&zz_name="} {
		u, err := url.Parse("http://" + asmFXHost("api") + "/v1/items" + q)
		if err != nil {
			t.Fatal(err)
		}
		x.advance(time.Minute)
		note, delta := x.s.asmRecordAPI(context.Background(), ses, "asm_path_check", asmFXHost("api"), u, resp)
		if !strings.HasPrefix(note, "api_inventory=replay") || len(delta) != 0 {
			t.Fatalf("%s: %q %v, want a replay of the stored observation", q, note, delta)
		}
	}
	if after := asmFXTableDump(t, x.asmFixture); after != before {
		t.Fatalf("other query values changed the inventory\nbefore:\n%s\nafter:\n%s", before, after)
	}
	inv2 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv2), asmFXKeys(inv)) || inv2[key].ID != op.ID || !slices.Equal(asmFXParams(t, x, op.ID), params) {
		t.Fatalf("operations %v", asmFXKeys(inv2))
	}
	if hits := asmFXSweep(t, x.asmFixture, qv1, qv2, "zz_name"); len(hits) != 0 {
		t.Fatalf("query names or values were stored:\n%s", strings.Join(hits, "\n"))
	}
}

// A22 (declared-metadata discovery lifecycle, #464, slices #462 and #463 of #322): native runs of the production pipeline
// (no modelOnly override, no LLM) against the synthetic application with declared documents on.
//   - Discovery and attribution: the declared operations of api.*'s /openapi.json are stored on the api origin under a
//     documented-discovered source (disc-<origin>-<path digest>) whose revision names the run.
//   - Coexistence: an offline import (documented-imported) and the scans (observed) on the same origin keep their own
//     sources, revisions and observations; nothing is merged across them.
//   - Field-level changes: a second run with a retyped field records additions-only claim changes against the first
//     revision (a documented source is partial, #314 A11).
//   - Denials: the redirect of /swagger.json out of scope is refused (out_of_scope, nothing dialled); the malformed
//     /v3/api-docs and the oversized big.*/openapi.json are coverage limitations that store nothing; no request ever
//     reaches a declared route (the fixture's request log), and no inert document value is stored.
//
// A21, A23 and A28 are the tests above (TestASMAcceptanceA21ObservedInventory, TestASMAcceptanceZeroOutOfScopeNetwork,
// TestASMAcceptanceRepeatScanEnrichesAndNeverRemoves) and asm_acceptance_lifecycle_test.go; they run unchanged.
func TestASMAcceptanceA22DeclaredMetadataLifecycle(t *testing.T) {
	x := newASMFXFixture(t)
	x.s.asmRT().pipeline = nil // the production pipeline (asm_run.go), not the fixture's modelOnly override
	x.noLLM()
	x.app.docs.Store(1)
	pg, sid, ctx := x.s.m.pg, x.sched.ID, context.Background()
	org := asmLCAPIOrigin(t, sid)
	discSrc := "disc-" + org.ID + "-" + asmAPIDocPathDigest("/openapi.json")
	declKey := "http://" + asmFXHost("api") + ":80 " + asm.APIDeclaredTemplate + " "

	// The imported side, mapped to the same origin before the runs.
	rid, err := x.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmLCImportDoc), asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("api")})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	run1 := x.mustRun(ASMRunRequest{})
	if run1.Status != db.ASMRunComplete && run1.Status != db.ASMRunPartial {
		t.Fatalf("run 1: %+v", run1)
	}
	if c := x.counters(run1); c["api_doc_revisions"] < 1 {
		t.Fatalf("run 1 stored no declared document: %v", c)
	}

	// Discovery and attribution.
	inv := asmLCInventory(t, pg, sid)
	declared := []string{declKey + "GET /v1/declared/{itemId}", declKey + "POST /v1/declared-admin"}
	for _, k := range declared {
		o, ok := inv[k]
		if !ok {
			t.Fatalf("no declared %s; operations %v", k, asmFXKeys(inv))
		}
		if o.OriginID != org.ID || o.DocumentedFirstAt == nil || o.ObservedFirstAt != nil {
			t.Errorf("declared %s: %+v", k, o.APIOperationRow)
		}
		obs, _, err := pg.ListAPIOperationObservations(ctx, sid, o.ID, db.APIObservationCursor{}, db.APIListMax)
		if err != nil || len(obs) != 1 || obs[0].SourceID != discSrc || obs[0].FactKind != "documented" ||
			asm.APISourceProvenance(obs[0].SourceID) != asm.APIProvenanceDocumentedDiscovered {
			t.Errorf("declared %s observations %v %+v", k, err, obs)
		}
	}
	revs := asmLCRevisions(t, pg, sid, discSrc)
	if len(revs) != 1 || revs[0].RunID == nil || *revs[0].RunID != run1.ID || revs[0].FactKind != "documented" || revs[0].SourceKind != "specification" {
		t.Fatalf("discovered revisions %+v", revs)
	}
	rid1 := revs[0].RevisionID

	// Coexistence: three kinds of source on one origin, each operation observed only by its own kind.
	srcs, _, err := pg.ListAPISources(ctx, sid, "", db.APIListMax)
	if err != nil {
		t.Fatal(err)
	}
	prov := map[string]string{}
	for _, s := range srcs {
		prov[s.ID] = asm.APISourceProvenance(s.ID)
	}
	if prov["scan-"+org.ID] != asm.APIProvenanceObserved || prov["import-"+org.ID] != asm.APIProvenanceDocumentedImported || prov[discSrc] != asm.APIProvenanceDocumentedDiscovered {
		t.Fatalf("sources by provenance %v", prov)
	}
	if r := asmLCRevisions(t, pg, sid, "import-"+org.ID); len(r) != 1 || r[0].RevisionID != rid {
		t.Fatalf("the run changed the import's ledger: %+v", r)
	}
	for k, o := range inv {
		obs, _, err := pg.ListAPIOperationObservations(ctx, sid, o.ID, db.APIObservationCursor{}, db.APIListMax)
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[string]bool{}
		for _, ob := range obs {
			kinds[asm.APISourceProvenance(ob.SourceID)] = true
		}
		want := asm.APIProvenanceObserved
		switch {
		case o.Kind == asm.APIDeclaredTemplate && strings.HasPrefix(o.SafePath, "/v1/declared"): // http:80 and https:443 serve it
			want = asm.APIProvenanceDocumentedDiscovered
		case o.Kind == asm.APIDeclaredTemplate:
			want = asm.APIProvenanceDocumentedImported
		}
		if len(kinds) != 1 || !kinds[want] {
			t.Errorf("%s is observed by %v, want only %s", k, kinds, want)
		}
	}

	// Denials and limitations, from the coverage of run 1.
	ep := func(host string, ip string, port int, scheme string) string {
		return asmEndpointTarget(sid, host, netip.MustParseAddr(ip), port, scheme)
	}
	cov := map[string]string{}
	for _, e := range x.coverage(run1.ID).Entries {
		cov[e.Check+" "+e.Target] = string(e.Outcome) + "/" + e.Detail
	}
	apiHTTP := ep(asmFXHost("api"), "192.0.2.10", 80, "http")
	for _, c := range []struct{ path, target, want string }{
		{"/openapi.json", apiHTTP, "ok/" + asmDocIngested},
		{"/swagger.json", apiHTTP, string(asm.CoverageOutOfScope) + "/"},
		{"/v3/api-docs", apiHTTP, "failed/" + asmDocInvalid},
		{"/openapi.json", ep(asmFXHost("big"), "192.0.2.11", 80, "http"), "failed/" + asmDocTooLarge},
	} {
		got, ok := cov[asmAPIDocCheckName(c.path)+" "+c.target]
		if !ok || !strings.HasPrefix(got, c.want) {
			t.Errorf("coverage of %s on %s: %q, want %s", c.path, c.target, got, c.want)
		}
	}
	for _, s := range srcs {
		bigOrg, _ := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("big"), BasePath: "/"})
		if s.ID == "disc-"+org.ID+"-"+asmAPIDocPathDigest("/v3/api-docs") || strings.HasPrefix(s.ID, "disc-"+bigOrg.ID) {
			t.Errorf("a rejected document stored the source %s", s.ID)
		}
	}
	for _, d := range x.nf.addrs() {
		if strings.HasPrefix(d, "192.0.2.200:") {
			t.Errorf("the out-of-scope redirect target was dialled: %s", d)
		}
	}
	if r := x.denied.requests(); len(r) != 0 {
		t.Errorf("the denied listener received %d requests: %+v", len(r), r)
	}

	// Run 2 with the retyped document: one more revision, additions-only claim changes.
	x.advance(5 * time.Minute)
	x.app.docs.Store(2)
	run2 := x.mustRun(ASMRunRequest{})
	if run2.Status != db.ASMRunComplete && run2.Status != db.ASMRunPartial {
		t.Fatalf("run 2: %+v", run2)
	}
	revs = asmLCRevisions(t, pg, sid, discSrc)
	if len(revs) != 2 || revs[1].RevisionID != rid1 || revs[0].RunID == nil || *revs[0].RunID != run2.ID {
		t.Fatalf("discovered revisions after run 2 %+v", revs)
	}
	row, err := pg.GetAPISourceRevision(ctx, sid, discSrc, revs[0].RevisionID)
	if err != nil || row.BaselineID != rid1 {
		t.Fatalf("run 2 revision %+v %v", row, err)
	}
	changes, _, err := pg.ListAPIClaimChanges(ctx, sid, discSrc, revs[0].RevisionID, db.APIClaimChangeCursor{}, db.APIListMax)
	if err != nil || len(changes) == 0 {
		t.Fatalf("claim changes of run 2: %v %+v", err, changes)
	}
	for _, c := range changes {
		if len(c.Added) == 0 || len(c.Removed) != 0 || !slices.Contains(c.Added, "string") {
			t.Errorf("a claim change of a partial source is not additions only: %+v", c)
		}
	}
	for _, k := range declared {
		if _, ok := asmLCInventory(t, pg, sid)[k]; !ok {
			t.Errorf("run 2 removed the declared %s", k)
		}
	}

	// No request reached a declared route (either document's, or the import's template) and nothing wrote.
	for _, r := range x.app.requests() {
		if strings.HasPrefix(r.Path, "/v1/declared") || strings.HasPrefix(r.Path, "/v1/orders/") || (r.Method != "GET" && r.Method != "HEAD") {
			t.Errorf("a request reached a declared route or was not a read: %+v", r)
		}
	}
	if hits := asmFXSweep(t, x.asmFixture, asmFXDocSentinel, asmLCImportSentinel); len(hits) != 0 {
		t.Fatalf("inert document values were stored:\n%s", strings.Join(hits, "\n"))
	}
}
