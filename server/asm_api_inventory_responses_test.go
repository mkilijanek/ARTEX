package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Declared responses end to end (#324, option 3): an offline import keeps each declared response's status and a
// bounded, redacted description; the per-origin openapi.json shows a bodyless 204 and a description-only 404 with their
// declared descriptions, never invents content, names every withheld description in its omissions; the canonical export
// carries the declarations, the graph and CSV exports never carry a description; another origin and another schedule
// are unaffected; a repeated import is a replay with byte-identical exports; a description-only change is a new revision.

const respSpecA = `{"openapi":"3.1.0","info":{"title":"a","version":"1"},
"paths":{"/orders/{orderId}":{"parameters":[{"name":"orderId","in":"path","required":true,"schema":{"type":"string"}}],
 "get":{"responses":{
  "200":{"description":"The order.","content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"}}}}}},
  "404":{"description":"No such order."},
  "2XX":{"description":"Any success."},
  "default":{"description":"Unexpected error."},
  "401":{"description":"Unauthorized"},
  "403":{"description":"Invalid API key"},
  "409":{"description":"Token expired"},
  "503":{"description":"Note: retry later"},
  "429":{"description":"Use key sk_live_4f9a8b7c6d5e4f3a2b1c"},
  "418":{"description":"See https://internal.example/teapot"},
  "500":{"description":"<script>alert(1)</script>"}}},
 "delete":{"responses":{"204":{"description":"Deleted."}}},
 "put":{}}}}`

const respSpecB = `{"openapi":"3.1.0","info":{"title":"b","version":"1"},
"paths":{"/b":{"get":{"responses":{"200":{"description":"B is fine.","content":{"application/json":{"schema":{"type":"object"}}}}}}}}}`

func respImport(t *testing.T, pg *db.DB, sid int64, host, spec string, src asmSpecSource) db.APIRevisionInput {
	t.Helper()
	ctx := context.Background()
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(spec), asm.DefaultOfflineOpenAPILimits(), mapping, asmSpecPolicy(src))
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmSpecRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC(), src)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func respOrigin(t *testing.T, sid int64, host string) string {
	t.Helper()
	o, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	return o.ID
}

func TestASMAPIInventoryDeclaredResponsesEndToEnd(t *testing.T) {
	sch := apiOAS31Schema(t)
	f := newAPIInvFixture(t)
	pg, ctx := f.s.m.pg, context.Background()
	sid := apiInvCreateSchedule(t, f, "asm-apiinv-resp")
	hostA, hostB := "a.resp.example", "b.resp.example"

	inA := respImport(t, pg, sid, hostA, respSpecA, asmImportSource)
	if _, err := pg.IngestAPIRevision(ctx, inA); err != nil {
		t.Fatal(err)
	}
	inB := respImport(t, pg, sid, hostB, respSpecB, asmImportSource)
	if _, err := pg.IngestAPIRevision(ctx, inB); err != nil {
		t.Fatal(err)
	}
	// The same spec A in another schedule, with another description: never in this schedule's documents.
	other := apiInvCreateSchedule(t, f, "asm-apiinv-resp-other")
	if _, err := pg.IngestAPIRevision(ctx, respImport(t, pg, other, hostA, strings.Replace(respSpecA, "Deleted.", "Gone elsewhere.", 1), asmImportSource)); err != nil {
		t.Fatal(err)
	}

	base := f.base(sid)
	export := func(t *testing.T, path string) []byte {
		t.Helper()
		w := f.get(t, path)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	orgA, orgB := respOrigin(t, sid, hostA), respOrigin(t, sid, hostB)
	docA := export(t, base+"/openapi.json?origin="+orgA)
	docB := export(t, base+"/openapi.json?origin="+orgB)
	for name, body := range map[string][]byte{"A": docA, "B": docB} {
		if locs, err := apiOAS31Check(t, sch, body); err != nil {
			t.Fatalf("origin %s is not valid OpenAPI 3.1 (locations %v): %v\n%s", name, locs, err, body)
		}
	}

	var a map[string]any
	if err := json.Unmarshal(docA, &a); err != nil {
		t.Fatal(err)
	}
	item := a["paths"].(map[string]any)["/orders/{orderId}"].(map[string]any)
	get, del, put := item["get"].(map[string]any), item["delete"].(map[string]any), item["put"].(map[string]any)
	if get["x-artex-declared-responses"] != "declared" || del["x-artex-declared-responses"] != "declared" || put["x-artex-declared-responses"] != "none" {
		t.Errorf("declared-responses get %v delete %v put %v", get["x-artex-declared-responses"], del["x-artex-declared-responses"], put["x-artex-declared-responses"])
	}
	resp := get["responses"].(map[string]any)
	// Retained, the false positives of the redaction included.
	for sel, text := range map[string]string{"404": "No such order.", "2XX": "Any success.", "default": "Unexpected error.", "401": "Unauthorized",
		"403": "Invalid API key", "409": "Token expired", "503": "Note: retry later"} {
		r, ok := resp[sel].(map[string]any)
		if !ok || r["description"] != text || r["content"] != nil || r["x-artex-description"] != "documented" {
			t.Errorf("GET %s: %v", sel, resp[sel])
		}
	}
	// 200 has stored body records: its declared description replaces the fixed label, its content is the stored one.
	if r := resp["200"].(map[string]any); r["description"] != "The order." || r["content"] == nil || r["x-artex-content"] != nil || r["x-artex-placeholder"] != nil {
		t.Errorf("GET 200: %v", r)
	}
	if r := del["responses"].(map[string]any); len(r) != 1 || r["204"].(map[string]any)["description"] != "Deleted." || r["204"].(map[string]any)["content"] != nil {
		t.Errorf("DELETE responses %v", r)
	}
	// Withheld: left out and named with the operation, the status and the reason.
	getID := ""
	for _, op := range inA.Operations {
		if op.Identity.Method == "GET" {
			getID, _ = asm.APIOperationKey(op.Identity)
		}
	}
	want := map[string]string{"429": "response_description_redacted", "418": "response_description_redacted", "500": "response_description_markup"}
	for _, o := range a["x-artex-inventory"].(map[string]any)["omissions"].([]any) {
		m := o.(map[string]any)
		st, _ := m["status"].(string)
		if st == "" {
			continue
		}
		if m["id"] != getID || want[st] != m["reason"] {
			t.Errorf("unexpected omission %v", m)
		}
		delete(want, st)
	}
	if len(want) != 0 {
		t.Errorf("missing omissions %v", want)
	}
	for sel := range map[string]bool{"429": true, "418": true, "500": true} {
		if _, has := resp[sel]; has {
			t.Errorf("GET %s with a withheld description is emitted", sel)
		}
	}
	for _, s := range []string{"sk_live", "internal.example", "<script", "alert(1)", "Gone elsewhere.", "B is fine."} {
		if bytes.Contains(docA, []byte(s)) {
			t.Errorf("origin A's document carries %q", s)
		}
	}
	// No blanket per-origin notice.
	for _, body := range [][]byte{docA, docB} {
		if bytes.Contains(body, []byte("no_content_not_retained")) {
			t.Error("the blanket notice of #566 is back")
		}
	}
	// Origin B: its own declaration only, no omission of A.
	if !bytes.Contains(docB, []byte(`"B is fine."`)) || bytes.Contains(docB, []byte("No such order.")) || bytes.Contains(docB, []byte("response_description_")) {
		t.Errorf("origin B's document %s", docB)
	}

	// The canonical export carries the declarations with their source; graph and CSV exports never carry a description.
	canon := export(t, base+"/api_inventory.json")
	if !bytes.Contains(canon, []byte(`"declared_responses"`)) || !bytes.Contains(canon, []byte("No such order.")) {
		t.Errorf("api_inventory.json lacks the declarations")
	}
	for _, s := range []string{"sk_live", "internal.example", "<script"} {
		if bytes.Contains(canon, []byte(s)) {
			t.Errorf("api_inventory.json carries %q", s)
		}
	}
	for _, p := range []string{"/graph.json", "/graph.svg", "/api_operations.csv", "/api_parameters.csv"} {
		body := export(t, base+p)
		for _, s := range []string{"No such order.", "Deleted.", "Unauthorized", "sk_live", "internal.example", "<script", "alert(1)"} {
			if bytes.Contains(body, []byte(s)) {
				t.Errorf("%s carries %q", p, s)
			}
		}
	}

	// A repeated import is a replay, and every export is byte-identical.
	again := respImport(t, pg, sid, hostA, respSpecA, asmImportSource)
	if again.RevisionID != inA.RevisionID {
		t.Fatalf("the same document has another revision id")
	}
	if res, err := pg.IngestAPIRevision(ctx, again); err != nil || !res.Replay {
		t.Fatalf("re-import %+v %v", res, err)
	}
	if got := export(t, base+"/openapi.json?origin="+orgA); !bytes.Equal(got, docA) {
		t.Error("the re-import changed origin A's document")
	}
	if got := export(t, base+"/api_inventory.json"); !bytes.Equal(got, canon) {
		t.Error("the re-import changed api_inventory.json")
	}

	// Only a description changes: a new revision id (never a conflict), and its text replaces the old one.
	changed := respImport(t, pg, sid, hostA, strings.Replace(respSpecA, "Deleted.", "Removed for good.", 1), asmImportSource)
	if changed.RevisionID == inA.RevisionID {
		t.Fatal("a description change kept the revision id")
	}
	if _, err := pg.IngestAPIRevision(ctx, changed); err != nil {
		t.Fatal(err)
	}
	docA2 := export(t, base+"/openapi.json?origin="+orgA)
	if !bytes.Contains(docA2, []byte("Removed for good.")) || bytes.Contains(docA2, []byte(`"Deleted."`)) {
		t.Error("the newer revision's description is not the one shown")
	}
	if locs, err := apiOAS31Check(t, sch, docA2); err != nil {
		t.Fatalf("not valid OpenAPI 3.1 (locations %v): %v", locs, err)
	}
	if got := export(t, base+"/openapi.json?origin="+orgB); !bytes.Equal(got, docB) {
		t.Error("a revision of origin A changed origin B's document")
	}
}

// Declared-metadata discovery keeps the statuses but no description (source_policy); a legacy revision without sets
// reads as unknown.
func TestASMAPIInventoryDeclaredResponsesDiscoveryAndLegacy(t *testing.T) {
	sch := apiOAS31Schema(t)
	f := newAPIInvFixture(t)
	pg, ctx := f.s.m.pg, context.Background()
	sid := apiInvCreateSchedule(t, f, "asm-apiinv-resp-disc")
	host := "d.resp.example"
	in := respImport(t, pg, sid, host, respSpecA, asmAPIDocSource("/openapi.json", 0))
	for _, op := range in.Operations {
		if op.Responses == nil {
			t.Fatalf("discovery stored no set for %s", op.Identity.SafePath)
		}
		for _, d := range op.Responses.Declarations {
			if d.Description != "" || (d.DescriptionStatus != asm.OfflineOpenAPIDescriptionSourcePolicy && d.DescriptionStatus != asm.OfflineOpenAPIDescriptionMarkup) {
				t.Errorf("discovery %s %s: %+v", op.Identity.Method, d.Selector, d)
			}
		}
	}
	// A legacy-shaped revision: same document without sets (as stored before 5024).
	for i := range in.Operations {
		in.Operations[i].Responses = nil
	}
	in.RunID = nil // no discovery run in this fixture: the source and its policy are what is under test
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	body := f.get(t, f.base(sid)+"/openapi.json?origin="+respOrigin(t, sid, host)).Body.Bytes()
	if locs, err := apiOAS31Check(t, sch, body); err != nil {
		t.Fatalf("not valid OpenAPI 3.1 (locations %v): %v", locs, err)
	}
	if !bytes.Contains(body, []byte(`"x-artex-declared-responses":"unknown"`)) || bytes.Contains(body, []byte("No such order.")) {
		t.Errorf("legacy document %s", body)
	}
}

// A stored description the export check rejects (a row written outside the import, as the database checks do not know
// the import check) never fails the export or reports it too large: the response is left out and named with the reason
// the shared check gives (markup, redacted, ...), and the text appears in no export.
func TestASMAPIInventoryDeclaredResponsesUnsafeStoredText(t *testing.T) {
	sch := apiOAS31Schema(t)
	f := newAPIInvFixture(t)
	pg, ctx := f.s.m.pg, context.Background()
	sid := apiInvCreateSchedule(t, f, "asm-apiinv-resp-unsafe")
	host := "u.resp.example"
	if _, err := pg.IngestAPIRevision(ctx, respImport(t, pg, sid, host, respSpecA, asmImportSource)); err != nil {
		t.Fatal(err)
	}
	for sel, text := range map[string]string{"404": "[x](javascript&colon;alert(1))", "2XX": "![t](//evil.example/p.png)", "default": "See www.evil.example/login", "401": "Use key sk_live_4f9a8b7c6d5e4f3a2b1c"} {
		res, err := pg.ExecContext(ctx, `UPDATE asm_api_response_declarations SET description = $1 WHERE schedule_id = $2 AND selector = $3 AND description_status = 'retained'`, text, sid, sel)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%s: updated %d rows", sel, n)
		}
	}
	base := f.base(sid)
	w := f.get(t, base+"/openapi.json?origin="+respOrigin(t, sid, host))
	if w.Code != http.StatusOK {
		t.Fatalf("openapi.json = %d %s", w.Code, w.Body)
	}
	doc := w.Body.Bytes()
	if locs, err := apiOAS31Check(t, sch, doc); err != nil {
		t.Fatalf("not valid OpenAPI 3.1 (locations %v): %v", locs, err)
	}
	var a map[string]any
	if err := json.Unmarshal(doc, &a); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range a["x-artex-inventory"].(map[string]any)["omissions"].([]any) {
		m := o.(map[string]any)
		if st, _ := m["status"].(string); st != "" {
			got[st], _ = m["reason"].(string)
		}
	}
	for sel, want := range map[string]string{"404": "markup", "2XX": "markup", "default": "markup", "401": "redacted"} {
		if got[sel] != "response_description_"+want {
			t.Errorf("%s: omission %q, want %s", sel, got[sel], want)
		}
	}
	canon := f.get(t, base+"/api_inventory.json")
	if canon.Code != http.StatusOK {
		t.Fatalf("api_inventory.json = %d %s", canon.Code, canon.Body)
	}
	for name, body := range map[string][]byte{"openapi.json": doc, "api_inventory.json": canon.Body.Bytes()} {
		for _, s := range []string{"javascript", "evil.example", "sk_live"} {
			if bytes.Contains(body, []byte(s)) {
				t.Errorf("%s carries %q", name, s)
			}
		}
	}
}
