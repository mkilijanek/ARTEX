package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The declared responses in the header of the operation schema read (#324 option 3, read by the analyst view of #282): the
// answer holds exactly the entry api_inventory.json holds for the operation (retained text with its status, withheld
// ones by reason without a text, unknown for a revision stored before the declarations, none for an operation that
// declares nothing, no member for an operation no specification documents), it stays inside its schedule and origin,
// carries no withheld text, keeps the admin-only rule of the routes and is refused, never cut, past the page bound.

const respSpecBare = `{"openapi":"3.1.0","info":{"title":"bare","version":"1"},
"paths":{"/ping":{"delete":{"responses":{"204":{"description":"Deleted."}}}}}}`

type apiReadDeclared struct {
	Status    string `json:"status"`
	Responses []struct {
		Status            string `json:"status"`
		DeclaresContent   bool   `json:"declares_content"`
		DescriptionStatus string `json:"description_status"`
		Description       string `json:"description"`
	} `json:"responses"`
	Sources []struct {
		SourceID   string `json:"source_id"`
		RevisionID string `json:"revision_id"`
		Status     string `json:"status"`
	} `json:"sources"`
}

// apiReadHeaderOperation reads the operation of the schema header of one operation: its raw JSON and its declared
// responses (nil when the entry has no such member).
func apiReadHeaderOperation(t *testing.T, f *apiInvFixture, sid int64, op string) (json.RawMessage, *apiReadDeclared, string) {
	t.Helper()
	path := f.base(sid) + "/operations/" + op + "/schema"
	w := f.get(t, path)
	page := apiReadDecode(t, path, w)
	if page.Schema == nil {
		t.Fatalf("GET %s has no schema header: %s", path, w.Body)
	}
	var entry struct {
		Declared *apiReadDeclared `json:"declared_responses"`
	}
	if err := json.Unmarshal(page.Schema.Operation, &entry); err != nil {
		t.Fatal(err)
	}
	return page.Schema.Operation, entry.Declared, w.Body.String()
}

func apiReadOpID(t *testing.T, in db.APIRevisionInput, method string) string {
	t.Helper()
	for _, op := range in.Operations {
		if op.Identity.Method == method {
			id, err := asm.APIOperationKey(op.Identity)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	t.Fatalf("no %s operation", method)
	return ""
}

func TestASMAPIReadSchemaHeaderCarriesDeclaredResponses(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx := f.s.m.pg, context.Background()
	sid := apiInvCreateSchedule(t, f, "asm-apiinv-read-resp")
	hostA, hostB := "a.readresp.example", "b.readresp.example"
	inA := respImport(t, pg, sid, hostA, respSpecA, asmImportSource)
	inB := respImport(t, pg, sid, hostB, respSpecB, asmImportSource)
	// The same document A in another schedule, with other texts: never in this schedule's answers.
	other := apiInvCreateSchedule(t, f, "asm-apiinv-read-resp-other")
	inOther := respImport(t, pg, other, hostA, strings.Replace(respSpecA, "Deleted.", "Gone elsewhere.", 1), asmImportSource)
	// A legacy revision (stored before 5024: no sets) of a third origin, and an operation only observed.
	inLegacy := respImport(t, pg, sid, "legacy.readresp.example", respSpecB, asmImportSource)
	for i := range inLegacy.Operations {
		inLegacy.Operations[i].Responses = nil
	}
	for _, in := range []db.APIRevisionInput{inA, inB, inOther, inLegacy} {
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	obs, obsOps := apiInvRevision(t, sid, "scan-readresp", "observation", "o1", "partial", "svcO", "q", []int{1}, true)
	if _, err := pg.IngestAPIRevision(ctx, obs); err != nil {
		t.Fatal(err)
	}

	get, del, put := apiReadOpID(t, inA, "GET"), apiReadOpID(t, inA, "DELETE"), apiReadOpID(t, inA, "PUT")
	entry, d, body := apiReadHeaderOperation(t, f, sid, get)
	if d == nil || d.Status != "declared" {
		t.Fatalf("GET: %s", entry)
	}
	// Equal to the canonical export of the same operation, which the exports of #324 already test.
	canonOp, _, _ := apiReadCanon(t, f, sid, get)
	if !apiReadSameJSON(t, entry, canonOp) {
		t.Errorf("the header's operation differs from api_inventory.json:\nheader %s\nexport %s", entry, canonOp)
	}
	byStatus := map[string]string{}
	for _, r := range d.Responses {
		byStatus[r.Status] = r.DescriptionStatus + "|" + r.Description
		if r.DescriptionStatus != "retained" && r.Description != "" {
			t.Errorf("response %s withheld (%s) but carries a text", r.Status, r.DescriptionStatus)
		}
	}
	for sel, want := range map[string]string{"404": "retained|No such order.", "2XX": "retained|Any success.", "default": "retained|Unexpected error.",
		"401": "retained|Unauthorized", "200": "retained|The order.", "429": "redacted|", "418": "redacted|", "500": "markup|"} {
		if byStatus[sel] != want {
			t.Errorf("GET %s = %q, want %q", sel, byStatus[sel], want)
		}
	}
	for _, r := range d.Responses {
		if r.Status == "200" && !r.DeclaresContent || r.Status == "404" && r.DeclaresContent {
			t.Errorf("declares_content of %s = %v", r.Status, r.DeclaresContent)
		}
	}
	if len(d.Sources) != 1 || d.Sources[0].Status != "declared" || d.Sources[0].SourceID != asmImportSource.SourceID(respOrigin(t, sid, hostA)) {
		t.Errorf("sources %+v", d.Sources)
	}
	// No withheld text, no secret and no text of another origin or schedule is anywhere in the answer.
	for _, s := range []string{"sk_live", "internal.example", "<script", "alert(1)", "Gone elsewhere.", "B is fine."} {
		if strings.Contains(body, s) {
			t.Errorf("the answer for GET carries %q", s)
		}
	}

	// A bodyless 204.
	_, d, _ = apiReadHeaderOperation(t, f, sid, del)
	if d == nil || d.Status != "declared" || len(d.Responses) != 1 || d.Responses[0].Status != "204" || d.Responses[0].Description != "Deleted." || d.Responses[0].DeclaresContent {
		t.Errorf("DELETE: %+v", d)
	}
	// An operation that declares no responses object: none, which is not unknown.
	if _, d, _ = apiReadHeaderOperation(t, f, sid, put); d == nil || d.Status != "none" || len(d.Responses) != 0 {
		t.Errorf("PUT: %+v", d)
	}
	// Origin B: its own declaration only.
	_, d, body = apiReadHeaderOperation(t, f, sid, apiReadOpID(t, inB, "GET"))
	if d == nil || d.Status != "declared" || len(d.Responses) != 1 || d.Responses[0].Description != "B is fine." || strings.Contains(body, "No such order.") {
		t.Errorf("origin B: %+v %s", d, body)
	}
	// A revision stored before the declarations: unknown, nothing reconstructed.
	_, d, _ = apiReadHeaderOperation(t, f, sid, apiReadOpID(t, inLegacy, "GET"))
	if d == nil || d.Status != "unknown" || len(d.Responses) != 0 || len(d.Sources) != 0 {
		t.Errorf("legacy: %+v", d)
	}
	// An operation only observed has no declared_responses member.
	if entry, d, _ = apiReadHeaderOperation(t, f, sid, obsOps[0]); d != nil || strings.Contains(string(entry), "declared_responses") {
		t.Errorf("observed only: %s", entry)
	}

	// Another schedule's operation is a bare 404 under this schedule, and its text is never answered here.
	otherGet := apiReadOpID(t, inOther, "DELETE")
	w := f.get(t, f.base(sid)+"/operations/"+otherGet+"/schema")
	if w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` || strings.Contains(w.Body.String(), "Gone elsewhere.") {
		t.Errorf("another schedule's operation = %d %s", w.Code, w.Body)
	}
	if _, d, body = apiReadHeaderOperation(t, f, other, otherGet); d == nil || d.Responses[0].Description != "Gone elsewhere." || strings.Contains(body, "Deleted.") {
		t.Errorf("the other schedule's own answer: %+v", d)
	}
}

func TestASMAPIReadSchemaHeaderDeclaredResponsesAuthorizationAndBound(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx := f.s.m.pg, context.Background()
	sid := apiInvCreateSchedule(t, f, "asm-apiinv-read-resp-auth")
	in := respImport(t, pg, sid, "auth.readresp.example", respSpecA, asmImportSource)
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	// An operation without any parameter, so that only its declared responses weigh on the bound.
	bare := respImport(t, pg, sid, "bare.readresp.example", respSpecBare, asmImportSource)
	if _, err := pg.IngestAPIRevision(ctx, bare); err != nil {
		t.Fatal(err)
	}
	get := apiReadOpID(t, in, "GET")
	path := f.base(sid) + "/operations/" + get + "/schema"
	restoreTestAdmin(t, pg)
	_, tok := makeTestAnalyst(t, f.s, "apiread-resp-analyst")
	for name, authz := range map[string]string{"analyst": "Bearer " + tok, "none": ""} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if authz != "" {
			r.Header.Set("Authorization", authz)
		}
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
		if (name == "analyst" && w.Code != http.StatusForbidden) || (name == "none" && w.Code != http.StatusUnauthorized) {
			t.Errorf("%s GET %s = %d, want refusal", name, path, w.Code)
		}
		for _, s := range []string{"No such order.", "declared_responses", get} {
			if strings.Contains(w.Body.String(), s) {
				t.Errorf("%s was answered %q: %s", name, s, w.Body)
			}
		}
	}
	if w := f.get(t, path); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "No such order.") {
		t.Fatalf("admin GET = %d %s", w.Code, w.Body)
	}

	// The declared responses of the header are bounded like a page of items: past apiReadMaxBytes the read is refused
	// (413), never cut, and exactly at it they are answered. The operation has no parameter: no item bound is involved.
	del := apiReadOpID(t, bare, "DELETE")
	delPath := f.base(sid) + "/operations/" + del + "/schema"
	var entry struct {
		Declared json.RawMessage `json:"declared_responses"`
	}
	op, _, _ := apiReadHeaderOperation(t, f, sid, del)
	if err := json.Unmarshal(op, &entry); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := json.Compact(&enc, entry.Declared); err != nil {
		t.Fatal(err)
	}
	saved := apiReadMaxBytes
	t.Cleanup(func() { apiReadMaxBytes = saved })
	apiReadMaxBytes = enc.Len() // the header counts its encoding and a separator: one byte too few
	w := f.get(t, delPath)
	if w.Code != http.StatusRequestEntityTooLarge || strings.Contains(w.Body.String(), "Deleted.") {
		t.Errorf("GET past the bound = %d %s, want 413 with no text", w.Code, w.Body)
	}
	apiReadMaxBytes = enc.Len() + 1
	if w := f.get(t, delPath); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Deleted.") {
		t.Errorf("GET at the bound = %d %s", w.Code, w.Body)
	}
}
