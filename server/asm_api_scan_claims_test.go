package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue 323 S4: the scanner feeds the observed JSON types (and the media type) of every body field it keeps as observed
// schema claims, from the response the existing tool already received. Never a value.

func TestASMAPIMediaClaimFollowsTheClaimModel(t *testing.T) {
	for media, want := range map[string]bool{
		"application/json": true, "application/vnd.api+json": true, "application/problem+json": true,
		"application/a~b+json": false, "application/" + strings.Repeat("x", 70) + "+json": false, "": false,
	} {
		if got := asmAPIMediaClaimOK(media); got != want {
			t.Errorf("%q: %v, want %v", media, got, want)
		}
	}
}

func TestASMAPIExtractCarriesObservedTypeUnions(t *testing.T) {
	u, _ := url.Parse("http://www.asm-t.example/")
	body := `{"items":[1,"` + asmAPISentinelValue + `",null,{"k":true}],"count":3,"api_token":"` + asmAPISentinelValue + `"}`
	obs, note := asmAPIExtract(context.Background(), 7, "www.asm-t.example", u,
		&asmHTTPResp{Status: 200, Header: fixtureHeader("application/vnd.api+json"), Body: []byte(body)})
	if obs == nil || note != "body_redacted" || obs.media != "application/vnd.api+json" || len(obs.types) != len(obs.params) {
		t.Fatalf("observation %+v note %q", obs, note)
	}
	got := map[string]string{}
	for i, p := range obs.params {
		if p.Location == "header" {
			if obs.types[i] != nil {
				t.Errorf("header %s carries types %v", p.Name, obs.types[i])
			}
			continue
		}
		b, _ := json.Marshal(p.BodyPath)
		got[string(b)] = strings.Join(obs.types[i], ",")
	}
	want := map[string]string{
		`[]`:                                   "object",
		`[{"Kind":"property","Name":"items"}]`: "array",
		`[{"Kind":"property","Name":"items"},{"Kind":"array_item","Name":""}]`:                                "null,number,object,string",
		`[{"Kind":"property","Name":"items"},{"Kind":"array_item","Name":""},{"Kind":"property","Name":"k"}]`: "boolean",
		`[{"Kind":"property","Name":"count"}]`:                                                                "number",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("observed types\n got %v\nwant %v", got, want)
	}
}

// asmClaimWeb is a JSON fixture whose root body the test changes between scans.
type asmClaimWeb struct {
	mu       sync.Mutex
	body, ct string
}

func (w *asmClaimWeb) set(b string) { w.mu.Lock(); w.body = b; w.mu.Unlock() }

func (w *asmClaimWeb) setCT(ct string) { w.mu.Lock(); w.ct = ct; w.mu.Unlock() }

func (w *asmClaimWeb) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	body, ct := w.body, w.ct
	w.mu.Unlock()
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	rw.Header().Set("X-Api-Token", asmAPISentinelHeader)
	rw.Header().Set("Set-Cookie", "session="+asmAPISentinelHeader)
	rw.Header().Set("Content-Type", ct)
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	_, _ = fmt.Fprint(rw, body)
}

// apiClaimDump reads the schema claims and claim changes of the schedule as text.
func apiClaimDump(t *testing.T, pg *db.DB, schedule int64) string {
	t.Helper()
	var sb strings.Builder
	for _, table := range []string{"asm_api_schema_claims", "asm_api_claim_changes"} {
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

// apiObservedByPath folds the claims of every body parameter of the operation: body path -> "types|media types".
func apiObservedByPath(t *testing.T, pg *db.DB, schedule int64, opID string) (map[string]string, map[string]string) {
	t.Helper()
	ctx := context.Background()
	params, next, err := pg.ListAPIParameters(ctx, schedule, opID, "", db.APIListMax)
	if err != nil || next != "" {
		t.Fatalf("parameters: %v %q", err, next)
	}
	out, ids := map[string]string{}, map[string]string{}
	for _, p := range params {
		claims, _, err := pg.ListAPISchemaClaims(ctx, schedule, p.ID, db.APIClaimCursor{}, db.APIListMax)
		if err != nil {
			t.Fatal(err)
		}
		if p.Location != "body" {
			if len(claims) != 0 {
				t.Errorf("header %s has claims %+v", p.Name, claims)
			}
			continue
		}
		for _, c := range claims {
			if c.Fact != "observed" || c.Confidence != asmAPIClaimConfidence {
				t.Errorf("claim %+v", c)
			}
		}
		agg, err := asm.AggregateAPISchemaClaims(claims)
		if err != nil || len(agg.Fields) != 1 {
			t.Fatalf("aggregate of %s: %+v %v", p.BodyPath, agg, err)
		}
		var path []asm.APIPathSegment
		if err := json.Unmarshal(p.BodyPath, &path); err != nil {
			t.Fatal(err)
		}
		key, _ := json.Marshal(path)
		f := agg.Fields[0]
		out[string(key)] = strings.Join(f.ObservedTypes, ",") + "|" + strings.Join(f.ObservedMediaTypes, ",")
		ids[string(key)] = p.ID
	}
	return out, ids
}

func TestASMAPIScanFeedsObservedSchemaClaims(t *testing.T) {
	const scope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"]}`
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Scope = json.RawMessage(scope)
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
	})
	web := &asmClaimWeb{}
	srv := httptest.NewServer(web)
	t.Cleanup(srv.Close)
	nf := &asmNetFix{routes: map[string]string{}}
	nf.route("203.0.113.10:80", srv)
	f.s.asmRT().dial = nf.dial
	f.s.asmRT().connectTimeout = time.Second
	pg := f.s.m.pg
	ctx0 := context.Background()
	fingerprint := [2]string{"asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`}
	scan := func(probes ...[2]string) *db.ASMRun {
		f.drive(func(ctx context.Context, _ *db.Conversation) error {
			calls := append([][2]string{{"asm_ct_lookup", `{"domain":"asm-t.example"}`}, {"asm_record_asset", `{"host":"www.asm-t.example"}`}}, probes...)
			return f.callAll(ctx, append(calls, [2]string{"asm_finish_run", `{"summary":"done"}`})...)
		})
		run := f.mustRun(ASMRunRequest{})
		if run.Status != db.ASMRunComplete {
			t.Fatalf("run: %+v", run)
		}
		return run
	}
	org, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: f.sched.ID, Scheme: "http", Host: "www.asm-t.example", BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	srcID := "scan-" + org.ID
	const (
		pItems = `[{"Kind":"property","Name":"items"}]`
		pItem  = `[{"Kind":"property","Name":"items"},{"Kind":"array_item","Name":""}]`
		pPage  = `[{"Kind":"property","Name":"meta"},{"Kind":"property","Name":"page"}]`
		media  = "|application/json"
	)

	// Run 1: a heterogeneous array is one union; secret-like names and every value stay out. The same response twice in
	// the run is one revision (replay no-op).
	web.set(`{"service":"orders","items":[1,"` + asmAPISentinelValue + `",null],"api_token":"` + asmAPISentinelValue +
		`","` + asmAPISentinelKey + `":"x","meta":{"page":1}}`)
	run1 := scan(fingerprint, fingerprint)
	ops, _, err := pg.ListAPIOperations(ctx0, f.sched.ID, "", 10)
	if err != nil || len(ops) != 1 {
		t.Fatalf("operations %+v %v", ops, err)
	}
	root := ops[0].ID
	types, ids := apiObservedByPath(t, pg, f.sched.ID, root)
	if types[pItem] != "null,number,string"+media || types[pItems] != "array"+media || types[pPage] != "number"+media {
		t.Fatalf("observed claims after run 1: %v", types)
	}
	revs, _, err := pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 50)
	// A secret-like name was suppressed: the revision is partial for that fixed reason (migration 5016).
	if err != nil || len(revs) != 1 || revs[0].Coverage != "partial" || revs[0].PartialReason != db.APIPartialBodyRedacted {
		t.Fatalf("revisions after run 1 (two identical probes must be one revision): %+v %v", revs, err)
	}
	claimsAfter1 := apiCount(t, pg, "asm_api_schema_claims", f.sched.ID)
	if claimsAfter1 == 0 || apiCount(t, pg, "asm_api_claim_changes", f.sched.ID) != 0 {
		t.Fatalf("claims %d, changes %d after the first revision", claimsAfter1, apiCount(t, pg, "asm_api_claim_changes", f.sched.ID))
	}
	var counters map[string]int64
	_ = json.Unmarshal(run1.Counters, &counters)
	if counters["api_observations"] != 1 || counters["api_inventory_failures"] != 0 {
		t.Fatalf("counters %s", run1.Counters)
	}
	// The evidence reference is per observation, and actions.log carries the same token.
	var evidence string
	if err := pg.QueryRow(`SELECT evidence_ref FROM asm_api_operation_observations WHERE schedule_id=$1`, f.sched.ID).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(evidence, fmt.Sprintf("run-%d-asm_http_fingerprint-", run1.ID)) || !strings.HasSuffix(revs[0].RevisionID, evidence[len(evidence)-asmAPIEvidenceSuffix:]) ||
		!strings.Contains(f.artifact(run1, "actions.log"), "evidence="+evidence) {
		t.Errorf("evidence %q of revision %q", evidence, revs[0].RevisionID)
	}

	// Run 2: page turns into a string and items gains an object: the unions grow and claim changes record it. Nothing is
	// removed, and a type already seen is not a change.
	web.set(`{"service":"orders","items":[{"sku":"` + asmAPISentinelValue + `"},"b"],"meta":{"page":"` + asmAPISentinelValue + `"}}`)
	scan(fingerprint)
	types, _ = apiObservedByPath(t, pg, f.sched.ID, root)
	if types[pItem] != "null,number,object,string"+media || types[pPage] != "number,string"+media {
		t.Fatalf("observed claims after run 2: %v", types)
	}
	revs, _, _ = pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 50)
	if len(revs) != 2 {
		t.Fatalf("revisions after run 2: %+v", revs)
	}
	sort.Slice(revs, func(i, j int) bool { return revs[i].Seq < revs[j].Seq })
	changes, _, err := pg.ListAPIClaimChanges(ctx0, f.sched.ID, srcID, revs[1].RevisionID, db.APIClaimChangeCursor{}, db.APIListMax)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range changes {
		if c.ClaimKind != asm.APISchemaKindType || c.Kind != asm.APISchemaTypeUnionChanged && c.Kind != asm.APISchemaTypeAdded || len(c.Removed) != 0 {
			t.Errorf("change %+v", c)
		}
		got[c.ParameterID] = c.Kind + ":" + strings.Join(c.Added, ",")
	}
	if got[ids[pItem]] != asm.APISchemaTypeUnionChanged+":object" || got[ids[pPage]] != asm.APISchemaTypeUnionChanged+":string" {
		t.Errorf("claim changes of run 2: %v (items %s, page %s)", got, ids[pItem], ids[pPage])
	}
	if len(got) != 3 { // items[], meta.page and the new items[].sku
		t.Errorf("claim changes of run 2: %v", got)
	}

	// Run 3: a body cut by the read cap keeps the operation and the header names, with no body field and no claim.
	nClaims, nRevs := apiCount(t, pg, "asm_api_schema_claims", f.sched.ID), len(revs)
	web.set(`{"pad":"` + strings.Repeat("a", asmBodyForTitle) + `"}`)
	run3 := scan(fingerprint)
	revs, _, _ = pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 50)
	if len(revs) != nRevs+1 {
		t.Fatalf("revisions after the truncated body: %+v", revs)
	}
	sort.Slice(revs, func(i, j int) bool { return revs[i].Seq < revs[j].Seq })
	last := revs[len(revs)-1]
	if last.Coverage != "partial" || last.Parameters == 0 || last.PartialReason != db.APIPartialBodyTruncated {
		t.Errorf("truncated revision %+v", last)
	}
	var bodyParams int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_api_parameter_observations o JOIN asm_api_parameters p USING (schedule_id, parameter_id)
WHERE o.schedule_id=$1 AND o.revision_id=$2 AND p.location='body'`, f.sched.ID, last.RevisionID).Scan(&bodyParams); err != nil {
		t.Fatal(err)
	}
	if bodyParams != 0 || apiCount(t, pg, "asm_api_schema_claims", f.sched.ID) != nClaims {
		t.Errorf("a truncated body made %d body fields and %d claims", bodyParams, apiCount(t, pg, "asm_api_schema_claims", f.sched.ID)-nClaims)
	}
	// The partial reason is stored (above), keyed into the revision id and logged with the same token.
	if !strings.Contains(f.artifact(run3, "actions.log"), "note=body_truncated") {
		t.Error("the partial reason is not in actions.log")
	}

	// Run 4: a JSON media type the parameter key accepts but the claim model does not (a target-chosen token) keeps the
	// observation and its type claims; only the media claim is dropped.
	web.setCT("application/a~b+json")
	web.set(`{"ok":true}`)
	run4 := scan(fingerprint)
	_ = json.Unmarshal(run4.Counters, &counters)
	if counters["api_observations"] != 1 || counters["api_inventory_failures"] != 0 {
		t.Fatalf("counters with an odd media type: %s", run4.Counters)
	}
	var odd []string
	if err := func() error {
		rows, err := pg.Query(`SELECT c.claim_kind || '=' || c.claim_value FROM asm_api_schema_claims c JOIN asm_api_parameters p USING (schedule_id, parameter_id)
WHERE c.schedule_id=$1 AND p.media_type='application/a~b+json' ORDER BY 1`, f.sched.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return err
			}
			odd = append(odd, v)
		}
		return rows.Err()
	}(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(odd, ",") != "type=boolean,type=object" {
		t.Errorf("claims of the odd media type: %v", odd)
	}
	// A body parsed in full with nothing suppressed stores no partial reason (the revision is still partial coverage).
	revs, _, _ = pg.ListAPISourceRevisions(ctx0, f.sched.ID, srcID, 0, 1)
	if len(revs) != 1 || revs[0].Coverage != "partial" || revs[0].PartialReason != "" {
		t.Errorf("revision of a fully parsed body: %+v", revs)
	}

	// No value, secret-like name or header value of the target is in any claim or claim change, nor in the inventory.
	dump := apiClaimDump(t, pg, f.sched.ID) + apiDump(t, pg, f.sched.ID)
	for _, bad := range []string{asmAPISentinelHeader, asmAPISentinelValue, asmAPISentinelKey, "api_token", "x-api-token", "set-cookie", "aaaaaaaa", "orders"} {
		if strings.Contains(strings.ToLower(dump), strings.ToLower(bad)) {
			t.Fatalf("%q is in the inventory:\n%s", bad, dump)
		}
	}
}
