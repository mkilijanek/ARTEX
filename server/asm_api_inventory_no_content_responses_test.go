package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// #324: a response declared without content (a 204, a description-only 404) leaves no stored record: the import keeps a
// response only through its header and body parameters and never reads a description. The per-origin OpenAPI document
// therefore cannot carry it and must not invent it (no status, description, media type or schema is synthesized); it
// lists one explicit export omission instead, entity "responses", the origin's id and reason
// "response_no_content_not_retained", in the document of each origin with a documented operation only. Repeat imports
// are replays and change no byte. Synthetic data only; the DB test needs ARTEX_PG_DSN.

// apiNoContentDoc declares, on one origin: GET with a 200 body, a 204 and a description-only 404 (mixed); DELETE with a
// 204 only; PATCH with a description-only 404 only. The descriptions are sentinels that must never reach the export.
const apiNoContentDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/things":{
 "get":{"responses":{
  "200":{"description":"zq-sentinel-ok","content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"integer"}}}}}},
  "204":{"description":"zq-sentinel-done"},
  "404":{"description":"zq-sentinel-missing"}}},
 "delete":{"responses":{"204":{"description":"zq-sentinel-gone"}}},
 "patch":{"responses":{"404":{"description":"zq-sentinel-nothing"}}}}}}`

// apiNoContentOtherDoc is an unrelated origin's document: content responses only.
const apiNoContentOtherDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/others":{
 "get":{"responses":{"200":{"description":"x","content":{"application/json":{"schema":{"type":"string"}}}}}}}}}`

func TestASMAPIInventoryOpenAPINoContentResponses(t *testing.T) {
	sch := apiOAS31Schema(t)
	f := newAPIInvFixture(t)
	ctx, sid := context.Background(), f.e
	importDoc := func(t *testing.T, doc, host string) (asm.APIOrigin, string) {
		t.Helper()
		mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"}
		rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc), mapping)
		if err != nil {
			t.Fatalf("import %s: %v", host, err)
		}
		org, err := asm.NewAPIOrigin(mapping)
		if err != nil {
			t.Fatal(err)
		}
		return org, rid
	}
	export := func(t *testing.T, query string) []byte {
		t.Helper()
		w := f.get(t, f.base(sid)+"/openapi.json?"+query)
		if w.Code != http.StatusOK {
			t.Fatalf("openapi %s = %d %s", query, w.Code, w.Body)
		}
		if locs, err := apiOAS31Check(t, sch, w.Body.Bytes()); err != nil {
			t.Fatalf("the export is not valid OpenAPI 3.1 (locations %v): %v\n%s", locs, err, w.Body)
		}
		return w.Body.Bytes()
	}
	type doc struct {
		Paths     map[string]map[string]map[string]any `json:"paths"`
		Inventory struct {
			ExportOmissions []apiOpenAPIOmission `json:"export_omissions"`
		} `json:"x-artex-inventory"`
	}
	parse := func(t *testing.T, body []byte) doc {
		t.Helper()
		var d doc
		if err := json.Unmarshal(body, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	notices := func(d doc) []apiOpenAPIOmission {
		var out []apiOpenAPIOmission
		for _, o := range d.Inventory.ExportOmissions {
			if o.Entity == "responses" || o.Reason == apiNoContentResponseReason {
				out = append(out, o)
			}
		}
		return out
	}
	statuses := func(t *testing.T, op map[string]any) []string {
		t.Helper()
		rs, ok := op["responses"].(map[string]any)
		if !ok {
			t.Fatalf("operation without responses: %v", op)
		}
		out := make([]string, 0, len(rs))
		for k := range rs {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	// The unrelated origins first: o2 (imported, content responses only) and o3 (observed operations only, so no
	// documented response could have been dropped). Their documents are read before and after o1's first import.
	o2, _ := importDoc(t, apiNoContentOtherDoc, "two.asm-api.example")
	obs, _ := apiInvRevision(t, sid, "obs324", "observation", "or324", "partial", "svc324", "q", []int{1}, true)
	if _, err := f.s.m.pg.IngestAPIRevision(ctx, obs); err != nil {
		t.Fatal(err)
	}
	o3, err := asm.NewAPIOrigin(*obs.Operations[0].Origin)
	if err != nil {
		t.Fatal(err)
	}
	before2, before3 := export(t, "origin="+o2.ID), export(t, "origin="+o3.ID)
	o1, rid1 := importDoc(t, apiNoContentDoc, "one.asm-api.example")
	want := []apiOpenAPIOmission{{Entity: "responses", ID: o1.ID, Reason: apiNoContentResponseReason}}
	// The view shows an entity or reason only when it is a token of web/src/lib/asm-api-inventory.ts OMISSION_TOKEN_RE.
	for _, tok := range []string{want[0].Entity, want[0].Reason} {
		if !regexp.MustCompile(`^[a-z0-9_]{1,64}$`).MatchString(tok) {
			t.Errorf("%q is not an omission token the view can show", tok)
		}
	}

	body1 := export(t, "origin="+o1.ID)
	d1 := parse(t, body1)
	for _, s := range []string{"zq-sentinel-done", "zq-sentinel-missing", "zq-sentinel-gone", "zq-sentinel-nothing", "zq-sentinel-ok"} {
		if bytes.Contains(body1, []byte(s)) {
			t.Errorf("the declared description %q reached the export", s)
		}
	}
	ops := d1.Paths["/things"]

	t.Run("mixed content and no-content responses", func(t *testing.T) {
		if got := statuses(t, ops["get"]); !reflect.DeepEqual(got, []string{"200"}) {
			t.Errorf("GET responses %v, want [200] (the 204 and 404 are not stored)", got)
		}
		r200 := ops["get"]["responses"].(map[string]any)["200"].(map[string]any)
		if _, ok := r200["content"].(map[string]any)["application/json"]; !ok {
			t.Errorf("GET 200 lost its content: %v", r200)
		}
	})
	t.Run("204 only", func(t *testing.T) {
		// Nothing of the 204 is stored: the operation keeps the projection's existing placeholder, no 204 is invented.
		if got := statuses(t, ops["delete"]); !reflect.DeepEqual(got, []string{"default"}) {
			t.Errorf("DELETE responses %v, want the default placeholder only", got)
		}
		if ops["delete"]["responses"].(map[string]any)["default"].(map[string]any)["x-artex-placeholder"] != true {
			t.Errorf("DELETE default is not the placeholder: %v", ops["delete"]["responses"])
		}
	})
	t.Run("description-only 404", func(t *testing.T) {
		if got := statuses(t, ops["patch"]); !reflect.DeepEqual(got, []string{"default"}) {
			t.Errorf("PATCH responses %v, want the default placeholder only", got)
		}
	})
	t.Run("one explicit omission for the origin", func(t *testing.T) {
		if got := notices(d1); !reflect.DeepEqual(got, want) {
			t.Errorf("no-content notices %+v, want %+v", got, want)
		}
		// A selected operation's document carries it as well.
		getID, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: sid, ServiceID: o1.ID, Method: "GET",
			Kind: asm.APIDeclaredTemplate, SafePath: "/things"})
		if err != nil {
			t.Fatal(err)
		}
		if got := notices(parse(t, export(t, "operation="+getID))); !reflect.DeepEqual(got, want) {
			t.Errorf("selected operation notices %+v, want %+v", got, want)
		}
	})

	body2 := export(t, "origin="+o2.ID)
	body3 := export(t, "origin="+o3.ID)
	t.Run("unrelated origins", func(t *testing.T) {
		if got, w := notices(parse(t, body2)), []apiOpenAPIOmission{{Entity: "responses", ID: o2.ID, Reason: apiNoContentResponseReason}}; !reflect.DeepEqual(got, w) {
			t.Errorf("o2 notices %+v, want only its own %+v", got, w)
		}
		if got := notices(parse(t, body3)); len(got) != 0 {
			t.Errorf("an observed-only origin has notices %+v", got)
		}
		if bytes.Contains(body2, []byte(o1.ID)) || bytes.Contains(body3, []byte(o1.ID)) {
			t.Error("another origin's document names o1")
		}
		// Importing o1 changed nothing of the other origins' documents but the selection-wide coverage counts (the
		// schedule's, by design, not the origin's).
		sansCoverage := func(t *testing.T, body []byte) map[string]any {
			t.Helper()
			var m map[string]any
			if err := json.Unmarshal(body, &m); err != nil {
				t.Fatal(err)
			}
			delete(m["x-artex-inventory"].(map[string]any), "coverage")
			return m
		}
		if !reflect.DeepEqual(sansCoverage(t, body2), sansCoverage(t, before2)) || !reflect.DeepEqual(sansCoverage(t, body3), sansCoverage(t, before3)) {
			t.Errorf("o1's import changed another origin's document\no2 before %s\no2 after  %s\no3 before %s\no3 after  %s",
				before2, body2, before3, body3)
		}
	})

	t.Run("repeat import is idempotent", func(t *testing.T) {
		_, rid := importDoc(t, apiNoContentDoc, "one.asm-api.example")
		if rid != rid1 {
			t.Fatalf("repeat import revision %s, want %s", rid, rid1)
		}
		for _, c := range []struct {
			origin string
			before []byte
		}{{o1.ID, body1}, {o2.ID, body2}, {o3.ID, body3}} {
			if after := export(t, "origin="+c.origin); !bytes.Equal(after, c.before) {
				t.Errorf("origin %s: the export changed after a repeat import\nbefore %s\nafter  %s", c.origin, c.before, after)
			}
		}
		if got := notices(parse(t, export(t, "origin="+o1.ID))); !reflect.DeepEqual(got, want) {
			t.Errorf("notices after a repeat import %+v, want %+v", got, want)
		}
	})
}
