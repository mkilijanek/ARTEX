package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue 322, acceptance A21/A23/A28 of 314: a real authorized run against local fixtures, no imported specification,
// stores a partial observed API inventory from responses the existing tools already receive.

const (
	asmAPISentinelHeader = "SENTINEL-HDR-VALUE-7731"
	asmAPISentinelValue  = "SENTINEL-BODY-VALUE-4417"
	asmAPISentinelKey    = "SENTINELKEY123456789"
	asmAPIFixtureBody    = `{"service":"orders","items":[{"id":1,"name":"` + asmAPISentinelValue + `"}],` +
		`"api_token":"` + asmAPISentinelValue + `","` + asmAPISentinelKey + `":"` + asmAPISentinelValue + `","meta":{"page":1,"owner@example.com":true}}`
)

func fixtureHeader(ct string) http.Header {
	h := http.Header{}
	if ct != "" {
		h.Set("Content-Type", ct)
	}
	return h
}

func TestASMAPIExtractIsValueFreeAndConservative(t *testing.T) {
	u, _ := url.Parse("http://www.asm-t.example/")
	resp := &asmHTTPResp{Status: 200, Header: fixtureHeader("application/json; charset=utf-8"), Body: []byte(asmAPIFixtureBody)}
	resp.Header.Set("X-Api-Token", asmAPISentinelHeader)
	resp.Header.Set("Set-Cookie", "session="+asmAPISentinelHeader)
	obs, note := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u, resp)
	if obs == nil || note != "body_redacted" {
		t.Fatalf("observation %v note %q", obs, note)
	}
	if obs.op.Method != "GET" || obs.op.SafePath != "/" || obs.op.Kind != asm.APIObservedSafePath || obs.origin.Host != "www.asm-t.example" || obs.origin.Scheme != "http" {
		t.Fatalf("operation %+v origin %+v", obs.op, obs.origin)
	}
	// asmAPIObservation has only unexported fields: json.Marshal gives {} and would check nothing, so every field is
	// dumped with %#v. The dump must hold what the observation is known to carry, or the sweep would be empty again.
	raw := fmt.Sprintf("%#v %#v %#v %#v %q %q", obs.origin, obs.op, obs.params, obs.types, obs.media, obs.note)
	if !strings.Contains(raw, `"service"`) || !strings.Contains(raw, "Content-Type") || !strings.Contains(raw, "www.asm-t.example") {
		t.Fatalf("the observation dump is missing known fields: %s", raw)
	}
	for _, bad := range []string{asmAPISentinelHeader, asmAPISentinelValue, asmAPISentinelKey, "api_token", "owner@example.com", "x-api-token", "set-cookie"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(bad)) {
			t.Fatalf("%q reached the observation: %s", bad, raw)
		}
	}
	var names, body []string
	for _, p := range obs.params {
		if p.ResponseSelector != "200" || p.Direction != "response" {
			t.Fatalf("parameter %+v", p)
		}
		if p.Location == "header" {
			names = append(names, p.Name)
		} else {
			b, _ := json.Marshal(p.BodyPath)
			body = append(body, string(b))
		}
	}
	if strings.Join(names, ",") != "Content-Type" {
		t.Fatalf("header names %v", names)
	}
	if all := strings.Join(body, "|"); len(body) == 0 || !strings.Contains(all, `"service"`) || !strings.Contains(all, `"page"`) {
		t.Fatalf("body fields %v", body)
	}
}

func TestASMAPIExtractRefusesWhatIsNotProvenApi(t *testing.T) {
	u, _ := url.Parse("https://www.asm-t.example:8443/.well-known/x")
	ctx := context.Background()
	cases := map[string]*asmHTTPResp{
		"not_json":    {Status: 200, Header: fixtureHeader("text/html"), Body: []byte(`<html>{"a":1}</html>`)},
		"no_response": nil,
		"bad_status":  {Status: 99, Header: fixtureHeader("application/json")},
	}
	for name, r := range cases {
		if obs, _ := asmAPIExtract(ctx, 7, "www.asm-t.example", u, r); obs != nil {
			t.Errorf("%s produced an observation", name)
		}
	}
	// Truncated, unparsable and not-read bodies keep the operation and the header names but claim no body field.
	for want, r := range map[string]*asmHTTPResp{
		"body_truncated": {Status: 200, Header: fixtureHeader("application/json"), Body: []byte(`{"a":`), BodyCapped: true},
		"body_unparsed":  {Status: 200, Header: fixtureHeader("application/json"), Body: []byte(`{"a":`)},
		"body_not_read":  {Status: 403, Header: fixtureHeader("application/vnd.api+json")},
	} {
		obs, note := asmAPIExtract(ctx, 7, "www.asm-t.example", u, r)
		if obs == nil || note != want {
			t.Fatalf("%s: %v %q", want, obs, note)
		}
		for _, p := range obs.params {
			if p.Location == "body" {
				t.Errorf("%s produced a body field", want)
			}
		}
		if obs.origin.Port != 8443 || obs.op.SafePath != "/.well-known/x" {
			t.Errorf("%s: origin %+v op %+v", want, obs.origin, obs.op)
		}
	}
}

// apiDump reads the whole inventory of the schedule as text, to look for leaked sentinels.
func apiDump(t *testing.T, pg *db.DB, schedule int64) string {
	t.Helper()
	var sb strings.Builder
	for _, table := range []string{"asm_api_origins", "asm_api_operations", "asm_api_parameters", "asm_api_source_revisions",
		"asm_api_operation_observations", "asm_api_parameter_observations"} {
		rows, err := pg.Query(`SELECT row_to_json(t)::text FROM `+table+` t WHERE schedule_id=$1`, schedule)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			sb.WriteString(s + "\n")
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
	}
	return sb.String()
}

func apiCount(t *testing.T, pg *db.DB, table string, schedule int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM `+table+` WHERE schedule_id=$1`, schedule).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestASMAPIScanLifecycleE2E(t *testing.T) {
	const scope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"exclusions":{"domains":["secret.asm-t.example"]},"sensitive_paths":["/.env","/boom","/boom2"]}`
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Scope = json.RawMessage(scope)
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
	})
	f.modelOnly() // the subject is what the model's scripted probes add per run (see newASMFXFixture)
	web := &asmWeb{clock: f.clock, mode: "api"}
	cdn := &asmWeb{clock: f.clock}
	plain, cdnSrv := httptest.NewServer(web), httptest.NewServer(cdn)
	t.Cleanup(func() { plain.Close(); cdnSrv.Close() })
	nf := &asmNetFix{routes: map[string]string{}}
	nf.route("203.0.113.10:80", plain)
	nf.route("198.51.100.7:80", cdnSrv)
	f.s.asmRT().dial = nf.dial
	f.s.asmRT().connectTimeout = time.Second
	pg := f.s.m.pg
	ctx0 := context.Background()

	scan := func(extra ...[2]string) *db.ASMRun {
		f.drive(func(ctx context.Context, _ *db.Conversation) error {
			calls := [][2]string{
				{"asm_ct_lookup", `{"domain":"asm-t.example"}`},
				{"asm_record_asset", `{"host":"www.asm-t.example"}`},
				{"asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`},
				{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":2}`},
				{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":0}`}, // /.env: not JSON, not inventoried
			}
			calls = append(calls, extra...)
			calls = append(calls, [2]string{"asm_finish_run", `{"summary":"done"}`})
			return f.callAll(ctx, calls...)
		})
		return f.mustRun(ASMRunRequest{})
	}

	run1 := scan()
	if run1.Status != db.ASMRunComplete {
		t.Fatalf("run1: %+v", run1)
	}
	ops, _, err := pg.ListAPIOperations(ctx0, f.sched.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]db.APIOperationRow{}
	for _, o := range ops {
		got[o.Method+" "+o.SafePath] = o
	}
	if len(ops) != 2 || got["GET /"].ID == "" || got["GET /boom2"].ID == "" {
		t.Fatalf("operations %+v", ops)
	}
	root := got["GET /"]
	if root.Kind != asm.APIObservedSafePath || root.OriginID == "" || root.ObservedFirstAt == nil || root.DocumentedFirstAt != nil {
		t.Fatalf("root operation %+v", root)
	}
	org, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: f.sched.ID, Scheme: "http", Host: "www.asm-t.example", BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if root.OriginID != org.ID || root.ServiceID != org.ID || got["GET /boom2"].OriginID != org.ID {
		t.Fatalf("origin %s vs %+v", org.ID, root)
	}
	params, _, err := pg.ListAPIParameters(ctx0, f.sched.ID, root.ID, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	var sawBody, sawHeader bool
	for _, p := range params {
		sawBody = sawBody || (p.Location == "body" && p.ResponseSelector == "200" && p.MediaType == "application/json")
		sawHeader = sawHeader || (p.Location == "header" && p.Name == "content-type")
	}
	if !sawBody || !sawHeader {
		t.Fatalf("parameters of the root: %+v", params)
	}
	if p401, _, _ := pg.ListAPIParameters(ctx0, f.sched.ID, got["GET /boom2"].ID, "", 50); len(p401) == 0 || p401[0].ResponseSelector != "401" {
		t.Fatalf("401 parameters: %+v", p401)
	}

	// Revisions: partial observation per origin source, attributed to the run; never complete.
	srcID := "scan-" + org.ID
	revs, _, err := pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 50)
	if err != nil || len(revs) != 2 {
		t.Fatalf("revisions %v %+v", err, revs)
	}
	for _, r := range revs {
		if r.Coverage != "partial" || r.FactKind != "observed" || r.RunID == nil || *r.RunID != run1.ID || r.SourceKind != "observation" {
			t.Fatalf("revision %+v", r)
		}
	}
	// No value of the target is anywhere in the inventory, nor a secret-like name.
	dump := apiDump(t, pg, f.sched.ID)
	for _, bad := range []string{asmAPISentinelHeader, asmAPISentinelValue, asmAPISentinelKey, "api_token", "owner@example.com", "x-api-token", "set-cookie", "secret"} {
		if strings.Contains(strings.ToLower(dump), strings.ToLower(bad)) {
			t.Fatalf("%q is in the inventory:\n%s", bad, dump)
		}
	}
	// The evidence reference names the run and the tool; actions.log carries the same reference.
	ref := "run-" + strconv.FormatInt(run1.ID, 10) + "-asm_http_fingerprint"
	if !strings.Contains(dump, ref) || !strings.Contains(f.artifact(run1, "actions.log"), "evidence="+ref) {
		t.Errorf("evidence attribution missing\n%s", dump)
	}

	// A repeat scan that also names an out-of-scope host: it is never dialled, no row appears for it, and the repeat
	// scan enriches history: same operations, more revisions, nothing removed.
	before := nf.count()
	opsBefore := apiCount(t, pg, "asm_api_operations", f.sched.ID)
	scan([2]string{"asm_record_asset", `{"host":"cdn.asm-t.example"}`}, [2]string{"asm_http_fingerprint", `{"host":"cdn.asm-t.example","scheme":"http"}`})
	for _, d := range nf.addrs()[before:] {
		if !strings.HasPrefix(d, "203.0.113.10:") {
			t.Fatalf("dialled %s", d)
		}
	}
	if cdn.hits.Load() != 0 {
		t.Fatal("the out-of-scope fixture was contacted")
	}
	if n := apiCount(t, pg, "asm_api_operations", f.sched.ID); n != opsBefore {
		t.Fatalf("operations %d -> %d", opsBefore, n)
	}
	if n := apiCount(t, pg, "asm_api_origins", f.sched.ID); n != 1 {
		t.Fatalf("origins: %d", n)
	}
	revs2, _, _ := pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 50)
	if len(revs2) != len(revs) {
		// The same content in another run is another revision id (the id names the run).
		t.Logf("revisions %d -> %d", len(revs), len(revs2))
	}
	if len(revs2) <= len(revs) {
		t.Fatalf("a repeat scan did not add revisions: %d -> %d", len(revs), len(revs2))
	}
	ops2, _, _ := pg.ListAPIOperations(ctx0, f.sched.ID, "", 100)
	for _, o := range ops2 {
		if o.ID == root.ID && o.ObservedLastAt.Before(*root.ObservedLastAt) {
			t.Errorf("last seen moved backwards: %+v", o)
		}
	}
	for _, r := range revs2 {
		ch, _, err := pg.ListAPIRevisionChanges(ctx0, f.sched.ID, srcID, r.RevisionID, db.APIChangeCursor{}, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range ch {
			if strings.Contains(c.Kind, "removed") {
				t.Fatalf("scan produced a removal: %+v", c)
			}
		}
	}

	// Interrupted run: it ends before any probe, and the inventory keeps everything.
	f.drive(func(ctx context.Context, _ *db.Conversation) error { return context.Canceled })
	f.mustRun(ASMRunRequest{})
	if n := apiCount(t, pg, "asm_api_operations", f.sched.ID); n != opsBefore {
		t.Fatalf("an interrupted run changed the operations: %d", n)
	}

	// Replay: the same response twice in one run is one revision and one counted observation.
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [][2]string{
			{"asm_record_asset", `{"host":"www.asm-t.example"}`},
			{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":2}`},
			{"asm_path_check", `{"host":"www.asm-t.example","scheme":"http","index":2}`},
			{"asm_finish_run", `{"summary":"done"}`},
		}...)
	})
	nRev := apiCount(t, pg, "asm_api_source_revisions", f.sched.ID)
	run4 := f.mustRun(ASMRunRequest{})
	if d := apiCount(t, pg, "asm_api_source_revisions", f.sched.ID) - nRev; d != 1 {
		t.Fatalf("two identical probes added %d revisions, want 1", d)
	}
	var counters map[string]int64
	_ = json.Unmarshal(run4.Counters, &counters)
	if counters["api_observations"] != 1 || counters["api_inventory_failures"] != 0 {
		t.Fatalf("counters %s", run4.Counters)
	}
}

func TestASMAPIRevisionIDKeysIdentityOnly(t *testing.T) {
	op := strings.Repeat("a", 64)
	p1, p2 := strings.Repeat("b", 64), strings.Repeat("c", 64)
	a, err := asmAPIRevisionID(7, op, []string{p1, p2}, nil, "ok")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := asmAPIRevisionID(7, op, []string{p1, p2}, nil, "ok"); a != b {
		t.Fatal("same observation of the same run must give the same id (replay no-op)")
	}
	for name, got := range map[string][2]any{
		"other params": {[]string{p1}, "ok"}, "other note": {[]string{p1, p2}, "body_redacted"},
	} {
		id, err := asmAPIRevisionID(7, op, got[0].([]string), nil, got[1].(string))
		if err != nil || id == a {
			t.Errorf("%s: distinct observation must be a new revision (%q, %v)", name, id, err)
		}
	}
	if id, _ := asmAPIRevisionID(8, op, []string{p1, p2}, nil, "ok"); id == a {
		t.Error("another run shares the id")
	}
	// An observation without types keys exactly as before types were carried (issue 323 S4), so a stored revision of an
	// older binary replays as a no-op; observed types are keyed, in any order, and other types are another revision.
	k, err := asm.APIRevisionContentKey("scan", op, "params", p1, p2, "note", "ok")
	if err != nil || a != "r7-"+k[:40] {
		t.Errorf("an observation without types changed its id: %q vs %q (%v)", a, "r7-"+k[:40], err)
	}
	if id, _ := asmAPIRevisionID(7, op, []string{p1, p2}, map[string][]string{}, "ok"); id != a {
		t.Error("an empty type map changed the id")
	}
	t1, _ := asmAPIRevisionID(7, op, []string{p1, p2}, map[string][]string{p1: {"number", "string"}}, "ok")
	t2, _ := asmAPIRevisionID(7, op, []string{p1, p2}, map[string][]string{p1: {"string", "number"}}, "ok")
	t3, _ := asmAPIRevisionID(7, op, []string{p1, p2}, map[string][]string{p1: {"string"}}, "ok")
	t4, _ := asmAPIRevisionID(7, op, []string{p1, p2}, map[string][]string{p2: {"number", "string"}}, "ok")
	if t1 == "" || t1 != t2 || t1 == a || t1 == t3 || t1 == t4 {
		t.Errorf("type keying: %q %q %q %q (untyped %q)", t1, t2, t3, t4, a)
	}
	// A type token that is not a closed JSON type is refused, never keyed.
	for _, v := range []string{"Bearer x", "password", "integer"} {
		if _, err := asmAPIRevisionID(7, op, []string{p1}, map[string][]string{p1: {v}}, "ok"); err == nil {
			t.Errorf("%q reached the revision id as a type", v)
		}
	}
	// An observed value (a header value, a body value, a token) is not an identity key and is refused, never keyed.
	for _, v := range []string{"Bearer eyJhbGciOi.abc", "password=hunter2", "user@example.com"} {
		if _, err := asmAPIRevisionID(7, op, []string{p1}, nil, v); err == nil {
			t.Errorf("observed value %q reached the revision id", v)
		}
		if _, err := asmAPIRevisionID(7, op, []string{v}, nil, "ok"); err == nil {
			t.Errorf("observed value %q reached the revision id as a parameter key", v)
		}
	}
	if len(a) > 128 {
		t.Errorf("id %q", a)
	}
}

// A03 (#314) on the scanner path, without a database: one response of the same route requested with different query
// values and a different query order is one operation with the same parameters. The query is not part of the safe path
// (url.URL.EscapedPath) and the scanner keys no query parameter at all, names included; no value reaches the observation.
func TestASMAPIExtractQueryValuesShareOperation(t *testing.T) {
	const s1, s2 = "SENTQ-VAL-1f2e", "SENTQ-VAL-9a8b"
	var ops []asm.APIOperationIdentity
	var keys [][]string
	for _, raw := range []string{
		"http://www.asm-t.example/v1/items?token=" + s1 + "&b=1",
		"http://www.asm-t.example/v1/items?b=2&token=" + s2,
		"http://www.asm-t.example/v1/items?b=2&token=" + s2 + "#frag-" + s1,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		resp := &asmHTTPResp{Status: 200, Header: fixtureHeader("application/json"), Body: []byte(`{"items":[{"id":1,"name":"x"}],"page":2}`)}
		obs, note := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u, resp)
		if obs == nil || note != "ok" {
			t.Fatalf("%s: %v %q", raw, obs, note)
		}
		// asmAPIObservation has only unexported fields, so its parts are dumped one by one.
		dump := fmt.Sprintf("%#v %#v %#v %#v %q", obs.origin, obs.op, obs.params, obs.types, obs.media)
		for _, bad := range []string{s1, s2, "token", "frag", "?", "b=", "#"} {
			if strings.Contains(dump, bad) {
				t.Fatalf("%q reached the observation of %s: %s", bad, raw, dump)
			}
		}
		var k []string
		for _, p := range obs.params {
			if p.Location == "query" {
				t.Fatalf("a query parameter was keyed: %+v", p)
			}
			id, err := asm.APIParameterKey(p)
			if err != nil {
				t.Fatal(err)
			}
			k = append(k, id)
		}
		slices.Sort(k)
		ops, keys = append(ops, obs.op), append(keys, k)
	}
	for i := 1; i < len(ops); i++ {
		if ops[i] != ops[0] || !slices.Equal(keys[i], keys[0]) {
			t.Fatalf("request %d: operation %+v params %v, want %+v %v", i, ops[i], keys[i], ops[0], keys[0])
		}
	}
	if ops[0].SafePath != "/v1/items" || len(keys[0]) == 0 {
		t.Fatalf("operation %+v params %v", ops[0], keys[0])
	}
}
