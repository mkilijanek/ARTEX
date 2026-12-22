package asm

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Declared responses (#324, option 3): the offline normalizer keeps each declared response's selector, whether it
// declares content and a bounded, policy-approved description; the projection renders them without inventing anything.

func oaRespPolicy() OfflineOpenAPIPolicy {
	p := oaPolicy()
	p.ApproveDescription = func(s string) string {
		if strings.Contains(strings.ToLower(s), "secret") {
			return OfflineOpenAPIDescriptionRedacted
		}
		return ""
	}
	return p
}

const oaRespSpec = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
"components":{"responses":{"Gone":{"description":"Gone for good.","content":{"application/json":{"schema":{"type":"object"}}}}}},
"paths":{"/orders/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
 "get":{"responses":{
  "200":{"description":"The order.","content":{"application/json":{"schema":{"type":"object"}}}},
  "404":{"description":"No such order."},
  "2XX":{"description":"Any success."},
  "default":{"description":"Unexpected error."},
  "410":{"$ref":"#/components/responses/Gone","description":"Removed by its owner."},
  "429":{"description":"Rate limit: secret quota."},
  "500":{"description":"<b>boom</b>"}}},
 "delete":{"responses":{"204":{"description":"  Deleted.\n  Nothing   returned. "}}},
 "put":{},
 "patch":{"responses":[]}}}}`

func oaRespOp(t *testing.T, res OfflineOpenAPIResult, method string) OfflineOpenAPIOperation {
	t.Helper()
	for _, op := range res.Operations {
		if op.Method == method {
			return op
		}
	}
	t.Fatalf("no %s operation", method)
	return OfflineOpenAPIOperation{}
}

func oaRespBySelector(op OfflineOpenAPIOperation) map[string]OfflineOpenAPIResponse {
	out := map[string]OfflineOpenAPIResponse{}
	for _, r := range op.Responses {
		out[r.Selector] = r
	}
	return out
}

func TestOfflineOpenAPIResponseDeclarationsAreKept(t *testing.T) {
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(oaRespSpec), DefaultOfflineOpenAPILimits(), oaOrigin, oaRespPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if res.ParserVersion != OfflineOpenAPIParserVersion || OfflineOpenAPIParserVersion != "offline-openapi/3" {
		t.Fatalf("parser %q", res.ParserVersion)
	}
	get := oaRespOp(t, res, "GET")
	if get.ResponsesStatus != OfflineOpenAPIResponsesDeclared {
		t.Fatalf("GET responses status %q", get.ResponsesStatus)
	}
	want := map[string]struct {
		content bool
		status  string
		text    string
	}{
		"200":     {true, OfflineOpenAPIDescriptionRetained, "The order."},
		"404":     {false, OfflineOpenAPIDescriptionRetained, "No such order."},
		"2XX":     {false, OfflineOpenAPIDescriptionRetained, "Any success."},
		"default": {false, OfflineOpenAPIDescriptionRetained, "Unexpected error."},
		"410":     {true, OfflineOpenAPIDescriptionRetained, "Removed by its owner."}, // the 3.1 sibling overrides the referenced one
		"429":     {false, OfflineOpenAPIDescriptionRedacted, ""},
		"500":     {false, OfflineOpenAPIDescriptionMarkup, ""},
	}
	got := oaRespBySelector(get)
	if len(got) != len(want) {
		t.Fatalf("GET declares %d responses, want %d: %+v", len(got), len(want), get.Responses)
	}
	for sel, w := range want {
		r := got[sel]
		if r.DeclaresContent != w.content || r.DescriptionStatus != w.status || r.Description != w.text {
			t.Errorf("%s: content=%v status=%q text=%q, want %v %q %q", sel, r.DeclaresContent, r.DescriptionStatus, r.Description, w.content, w.status, w.text)
		}
	}
	del := oaRespBySelector(oaRespOp(t, res, "DELETE"))
	if r := del["204"]; r.DeclaresContent || r.DescriptionStatus != OfflineOpenAPIDescriptionRetained || r.Description != "Deleted. Nothing returned." {
		t.Errorf("204: %+v", r)
	}
	if s := oaRespOp(t, res, "PUT").ResponsesStatus; s != OfflineOpenAPIResponsesNone {
		t.Errorf("PUT without responses: %q", s)
	}
	if s := oaRespOp(t, res, "PATCH").ResponsesStatus; s != OfflineOpenAPIResponsesInvalid {
		t.Errorf("PATCH with a non-object responses: %q", s)
	}
	// A redaction or markup status is counted; the withheld text appears nowhere in the result.
	b, _ := json.Marshal(res)
	for _, s := range []string{"secret quota", "boom", "<b>"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("the result carries withheld text %q", s)
		}
	}
	// Without a description policy every description is withheld as source_policy; statuses and content stay.
	res2, err := NormalizeOfflineOpenAPI(context.Background(), []byte(oaRespSpec), DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range oaRespOp(t, res2, "GET").Responses {
		if r.Description != "" || (r.DescriptionStatus != OfflineOpenAPIDescriptionSourcePolicy && r.DescriptionStatus != OfflineOpenAPIDescriptionMarkup) {
			t.Errorf("without a policy %s: %+v", r.Selector, r)
		}
	}
}

func TestOfflineOpenAPIResponseDescriptionLimits(t *testing.T) {
	spec := func(desc string) string {
		b, _ := json.Marshal(desc)
		return `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"204":{"description":` + string(b) + `}}}}}}`
	}
	norm := func(raw string) OfflineOpenAPIResponse {
		t.Helper()
		res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(raw), DefaultOfflineOpenAPILimits(), oaOrigin, oaRespPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return res.Operations[0].Responses[0]
	}
	at := strings.Repeat("é", 512) // 1024 bytes
	for _, c := range []struct {
		name, raw, status, text string
	}{
		{"1024 bytes", spec(at), OfflineOpenAPIDescriptionRetained, at},
		{"1025 bytes", spec(at + "a"), OfflineOpenAPIDescriptionTooLong, ""},
		{"an empty string", spec("  \n "), OfflineOpenAPIDescriptionAbsent, ""},
		{"a control character", spec("a\x07b"), OfflineOpenAPIDescriptionUnsafe, ""},
		{"a format character", spec("a‮b"), OfflineOpenAPIDescriptionUnsafe, ""},
		{"a script scheme", spec("see JavaScript:alert(1)"), OfflineOpenAPIDescriptionMarkup, ""},
		{"an angle bracket", spec("a > b"), OfflineOpenAPIDescriptionMarkup, ""},
		{"redacted by the policy", spec("the secret"), OfflineOpenAPIDescriptionRedacted, ""},
		// What a CommonMark or HTML viewer would turn into a link, an image or an entity: withheld whole.
		{"an entity in a link destination", spec("[x](javascript&colon;alert(1))"), OfflineOpenAPIDescriptionMarkup, ""},
		{"a protocol-relative image", spec("![t](//evil.example/p.png)"), OfflineOpenAPIDescriptionMarkup, ""},
		{"a protocol-relative link", spec("[docs](//evil.example/x)"), OfflineOpenAPIDescriptionMarkup, ""},
		{"a bare www autolink", spec("See www.evil.example/login"), OfflineOpenAPIDescriptionMarkup, ""},
		{"a code span", spec("use `rm` here"), OfflineOpenAPIDescriptionMarkup, ""},
		{"a numeric character reference", spec("a &#106;avascript b"), OfflineOpenAPIDescriptionMarkup, ""},
		{"plain prose", spec("Not found"), OfflineOpenAPIDescriptionRetained, "Not found"},
		{"prose with a semicolon", spec("Rate limit exceeded; retry later"), OfflineOpenAPIDescriptionRetained, "Rate limit exceeded; retry later"},
		{"a single slash", spec("Returns the order and/or its lines (see 2XX)"), OfflineOpenAPIDescriptionRetained, "Returns the order and/or its lines (see 2XX)"},
		{"not a string", `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"204":{"description":7}}}}}}`, OfflineOpenAPIDescriptionUnsafe, ""},
		{"absent", `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"204":{}}}}}}`, OfflineOpenAPIDescriptionAbsent, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := norm(c.raw)
			if r.Selector != "204" || r.DescriptionStatus != c.status || r.Description != c.text {
				t.Errorf("got %q %q (%d bytes), want %q (%d bytes)", r.Selector, r.DescriptionStatus, len(r.Description), c.status, len(c.text))
			}
		})
	}
}

// The projection of an import with mixed responses: a bodyless 204 and a description-only 404 appear with their
// declared descriptions and no content; a range and default too; a withheld description is an omission naming the
// operation, status and reason; a declared content whose bodies were not stored is never shown as bodyless; the
// document is valid OpenAPI 3.1 and the same input gives the same bytes.
func TestAPIOpenAPI31DeclaredResponses(t *testing.T) {
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(oaRespSpec), DefaultOfflineOpenAPILimits(), oaOrigin, oaRespPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, claims := apiBaseImport(t, res)
	agg, err := AggregateAPISchemaClaims(claims)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]APIDeclaredResponses{}
	for _, op := range res.Operations {
		d := APIDeclaredResponses{Status: op.ResponsesStatus}
		for _, r := range op.Responses {
			d.Responses = append(d.Responses, APIDeclaredResponse{Selector: r.Selector, DeclaresContent: r.DeclaresContent, DescriptionStatus: r.DescriptionStatus, Description: r.Description})
		}
		declared[op.ID] = d
	}
	build := func() APIOpenAPIProjection {
		p, err := BuildAPIOpenAPI31WithResponses(in, res.Origin.ID, agg.Fields, nil, declared)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := build()
	if q := build(); !bytes.Equal(p.Document, q.Document) {
		t.Fatal("the same input gave different documents")
	}
	if err := oas31Validate(t, oas31Schema(t), p.Document); err != nil {
		t.Fatalf("not valid OpenAPI 3.1 (%v): %v\n%s", oas31ErrorLocations(err), err, p.Document)
	}
	var doc map[string]any
	if err := json.Unmarshal(p.Document, &doc); err != nil {
		t.Fatal(err)
	}
	get := oas31At(t, doc, "paths", "/orders/{id}", "get").(map[string]any)
	if get["x-artex-declared-responses"] != "declared" {
		t.Errorf("GET x-artex-declared-responses %v", get["x-artex-declared-responses"])
	}
	resp := get["responses"].(map[string]any)
	for sel, text := range map[string]string{"404": "No such order.", "2XX": "Any success.", "default": "Unexpected error.", "200": "The order.", "410": "Removed by its owner."} {
		r, ok := resp[sel].(map[string]any)
		if !ok {
			t.Errorf("GET %s missing: %v", sel, resp)
			continue
		}
		if r["description"] != text || r["x-artex-description"] != "documented" || r["x-artex-declared"] != true || r["x-artex-placeholder"] != nil {
			t.Errorf("GET %s: %v", sel, r)
		}
	}
	for _, sel := range []string{"404", "2XX", "default"} {
		if _, has := resp[sel].(map[string]any)["content"]; has {
			t.Errorf("GET %s has invented content", sel)
		}
	}
	// 200 and 410 declare content whose bodies were not stored: marked and omitted, never given a media type or schema.
	for _, sel := range []string{"200", "410"} {
		r := resp[sel].(map[string]any)
		if r["x-artex-content"] != "not_retained" || r["content"] != nil {
			t.Errorf("GET %s: %v", sel, r)
		}
	}
	for _, sel := range []string{"429", "500"} {
		if _, has := resp[sel]; has {
			t.Errorf("GET %s with a withheld description is emitted: %v", sel, resp[sel])
		}
	}
	del := oas31At(t, doc, "paths", "/orders/{id}", "delete").(map[string]any)
	if r := del["responses"].(map[string]any); len(r) != 1 || r["204"].(map[string]any)["description"] != "Deleted. Nothing returned." || r["204"].(map[string]any)["content"] != nil {
		t.Errorf("DELETE responses %v", r)
	}
	if v := oas31At(t, doc, "paths", "/orders/{id}", "put", "x-artex-declared-responses"); v != "none" {
		t.Errorf("PUT %v", v)
	}
	if v := oas31At(t, doc, "paths", "/orders/{id}", "patch", "x-artex-declared-responses"); v != "invalid" {
		t.Errorf("PATCH %v", v)
	}
	getID := oaRespOp(t, res, "GET").ID
	wantOmit := map[[2]string]bool{
		{"429", "response_description_redacted"}: true,
		{"500", "response_description_markup"}:   true,
		{"200", "response_content_not_retained"}: true,
		{"410", "response_content_not_retained"}: true,
	}
	for _, o := range p.Omissions {
		if o.Status == "" {
			continue
		}
		if o.ID != getID || !wantOmit[[2]string{o.Status, o.Reason}] {
			t.Errorf("unexpected omission %+v", o)
		}
		delete(wantOmit, [2]string{o.Status, o.Reason})
	}
	if len(wantOmit) != 0 {
		t.Errorf("missing omissions %v", wantOmit)
	}
	for _, o := range p.Omissions {
		if o.Reason == "response/no_content_not_retained" || o.Reason == "response_no_content_not_retained" {
			t.Errorf("the blanket per-origin notice is back: %+v", o)
		}
	}
	for _, s := range []string{"secret quota", "boom"} {
		if bytes.Contains(p.Document, []byte(s)) {
			t.Errorf("the document carries withheld text %q", s)
		}
	}

	// Without declarations (an observed or legacy inventory) nothing changes: no extension, the fixed placeholder.
	plain, err := BuildAPIOpenAPI31WithResponses(in, res.Origin.ID, agg.Fields, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain.Document, []byte(`"x-artex-declared`)) {
		t.Error("a projection without declarations carries a declared extension")
	}
	if old, err := BuildAPIOpenAPI31WithClaims(in, res.Origin.ID, agg.Fields); err != nil || !bytes.Equal(old.Document, plain.Document) {
		t.Errorf("nil declarations differ from the claims projection (%v)", err)
	}

	// A legacy documented operation reads as unknown, with the placeholder response only.
	legacy, err := BuildAPIOpenAPI31WithResponses(in, res.Origin.ID, agg.Fields, nil, map[string]APIDeclaredResponses{getID: {Status: "unknown"}})
	if err != nil {
		t.Fatal(err)
	}
	var ldoc map[string]any
	_ = json.Unmarshal(legacy.Document, &ldoc)
	if v := oas31At(t, ldoc, "paths", "/orders/{id}", "get", "x-artex-declared-responses"); v != "unknown" {
		t.Errorf("legacy %v", v)
	}
	if err := oas31Validate(t, oas31Schema(t), legacy.Document); err != nil {
		t.Errorf("legacy document not valid: %v", err)
	}
}

// Invalid declarations are refused rather than rendered: an empty retained text, text on a withheld status, a duplicate
// selector, a status that is not in the closed set, responses on a set that is not declared, a hidden-set reason that is
// not in the closed set. (A retained text that fails the export-time check is not refused: see the test below.)
func TestAPIOpenAPI31DeclaredResponsesRefuseInvalidInput(t *testing.T) {
	in, _ := apiGraphFixture(t)
	op := in.Operations[0].Identity
	id, err := APIOperationKey(op)
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]APIDeclaredResponses{
		"empty retained":    {Status: "declared", Responses: []APIDeclaredResponse{{Selector: "200", DescriptionStatus: OfflineOpenAPIDescriptionRetained}}},
		"text on withheld":  {Status: "declared", Responses: []APIDeclaredResponse{{Selector: "200", DescriptionStatus: OfflineOpenAPIDescriptionRedacted, Description: "x"}}},
		"duplicate":         {Status: "declared", Responses: []APIDeclaredResponse{{Selector: "200", DescriptionStatus: "absent"}, {Selector: "200", DescriptionStatus: "absent"}}},
		"lower-case range":  {Status: "declared", Responses: []APIDeclaredResponse{{Selector: "2xx", DescriptionStatus: "absent"}}},
		"unknown status":    {Status: "maybe"},
		"responses on none": {Status: "none", Responses: []APIDeclaredResponse{{Selector: "200", DescriptionStatus: "absent"}}},
		"unknown hidden":    {Status: "declared", Hidden: []string{"response_set_other"}},
		"hidden on none":    {Status: "none", Hidden: []string{"response_set_capped"}},
	} {
		if _, err := BuildAPIOpenAPI31WithResponses(in, in.Origins[0].ID, nil, nil, map[string]APIDeclaredResponses{id: d}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Documenting sources that retain different texts for one response: the projection shows neither, names the response
// with reason response_description_conflict, and the document stays valid.
func TestAPIOpenAPI31DeclaredResponseConflictIsOmitted(t *testing.T) {
	in, _ := apiGraphFixture(t)
	id, err := APIOperationKey(in.Operations[0].Identity)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildAPIOpenAPI31WithResponses(in, in.Origins[0].ID, nil, nil, map[string]APIDeclaredResponses{id: {Status: "declared",
		Responses: []APIDeclaredResponse{{Selector: "409", DescriptionStatus: APIDeclaredDescriptionConflict}}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range p.Omissions {
		found = found || (o.ID == id && o.Status == "409" && o.Reason == "response_description_conflict")
	}
	if !found {
		t.Errorf("omissions %+v", p.Omissions)
	}
	var doc map[string]any
	if err := json.Unmarshal(p.Document, &doc); err != nil {
		t.Fatal(err)
	}
	for _, item := range doc["paths"].(map[string]any) {
		for _, op := range item.(map[string]any) {
			if m, ok := op.(map[string]any); ok && m["x-artex-declared-responses"] == "declared" {
				if r, has := m["responses"].(map[string]any)["409"]; has {
					t.Errorf("the conflicting response is emitted: %v", r)
				}
			}
		}
	}
	if err := oas31Validate(t, oas31Schema(t), p.Document); err != nil {
		t.Errorf("not valid: %v", err)
	}
}

// A stored description that fails the export-time check (the rule changed since it was stored, or the row was written
// outside the import) never fails the document: its response is left out and listed with reason
// the reason the shared check (APIDescriptionVerdict) gives at import, and the text appears nowhere.
func TestAPIOpenAPI31DeclaredResponseUnsafeStoredTextIsOmitted(t *testing.T) {
	in, _ := apiGraphFixture(t)
	id, err := APIOperationKey(in.Operations[0].Identity)
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{
		"200": "<i>x</i>",
		"201": "[x](javascript&colon;alert(1))",
		"202": "![t](//evil.example/p.png)",
		"203": strings.Repeat("a", 1025),
		"204": "See www.evil.example/login",
		"205": "a\x07b",
		"404": "Not found",
	}
	wantReason := map[string]string{"200": "markup", "201": "markup", "202": "markup", "203": "too_long", "204": "markup", "205": "unsafe", "404": ""}
	d := APIDeclaredResponses{Status: "declared"}
	for sel, text := range texts {
		d.Responses = append(d.Responses, APIDeclaredResponse{Selector: sel, DescriptionStatus: OfflineOpenAPIDescriptionRetained, Description: text})
	}
	p, err := BuildAPIOpenAPI31WithResponses(in, in.Origins[0].ID, nil, nil, map[string]APIDeclaredResponses{id: d})
	if err != nil {
		t.Fatalf("a stored text that fails the export check failed the whole projection: %v", err)
	}
	got := map[string]string{}
	for _, o := range p.Omissions {
		if o.Status != "" {
			got[o.Status] = o.Reason
		}
	}
	for sel, text := range texts {
		want := ""
		if wantReason[sel] != "" {
			want = "response_description_" + wantReason[sel]
		}
		if got[sel] != want {
			t.Errorf("%s: omission %q, want %q", sel, got[sel], want)
		}
		if want != "" && bytes.Contains(p.Document, []byte(text[:min(len(text), 20)])) {
			t.Errorf("%s: the document carries the withheld text", sel)
		}
	}
	if !bytes.Contains(p.Document, []byte(`"Not found"`)) {
		t.Errorf("the safe description is gone: %s", p.Document)
	}
}

// Responses a co-source's capped or invalid set hides are listed as operation-level omissions (no status).
func TestAPIOpenAPI31DeclaredResponseHiddenSetsAreOmitted(t *testing.T) {
	in, _ := apiGraphFixture(t)
	id, err := APIOperationKey(in.Operations[0].Identity)
	if err != nil {
		t.Fatal(err)
	}
	d := APIDeclaredResponses{Status: "declared", Hidden: []string{"response_set_capped", "response_set_invalid"},
		Responses: []APIDeclaredResponse{{Selector: "404", DescriptionStatus: OfflineOpenAPIDescriptionRetained, Description: "Not found"}}}
	p, err := BuildAPIOpenAPI31WithResponses(in, in.Origins[0].ID, nil, nil, map[string]APIDeclaredResponses{id: d})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, o := range p.Omissions {
		if o.ID == id && o.Status == "" && strings.HasPrefix(o.Reason, "response_set_") {
			got[o.Reason] = true
		}
	}
	if len(got) != 2 || !got["response_set_capped"] || !got["response_set_invalid"] {
		t.Errorf("operation-level omissions %v in %+v", got, p.Omissions)
	}
}

// The check applied when a description is imported and again when one is exported is one function: for every text its
// verdict is the status the normalizer stores, with or without the value filter.
func TestAPIDescriptionVerdictIsTheImportCheck(t *testing.T) {
	approve := oaRespPolicy().ApproveDescription
	for text, want := range map[string]string{
		"Not found": OfflineOpenAPIDescriptionRetained, "": OfflineOpenAPIDescriptionAbsent,
		"<b>x</b>": OfflineOpenAPIDescriptionMarkup, "a\x07b": OfflineOpenAPIDescriptionUnsafe,
		strings.Repeat("a", 1025): OfflineOpenAPIDescriptionTooLong, "the secret": OfflineOpenAPIDescriptionRedacted,
	} {
		if got := APIDescriptionVerdict(text, approve); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
		b, _ := json.Marshal(text)
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"204":{"description":` + string(b) + `}}}}}}`
		res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), DefaultOfflineOpenAPILimits(), oaOrigin, oaRespPolicy())
		if err != nil {
			t.Fatal(err)
		}
		if st := res.Operations[0].Responses[0].DescriptionStatus; st != want {
			t.Errorf("%q: the import stores %q, the check says %q", text, st, want)
		}
	}
}
