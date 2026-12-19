package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Real-backend fixtures of the OpenAPI omission display (#512), on schedule d of TestASMRealBackendBrowserFixture. Every
// record is stored through db.IngestAPIRevision; the one corrupt stored claim is planted with the same INSERT as
// TestASMAPIInventoryExportInvalidClaimNeighbours, because the ingest validates claims and can never store one. Service
// svc-rbe-d has two origins and two specification sources:
//
//	source s1 (two revisions; the export reads only the latest, r2), origin o1:
//	  GET /deep    a response body whose records go one level past the projection's depth bound, with 60 records at
//	               that level: each is cut and listed in x-artex-inventory.omissions (more than the 50 the view shows)
//	  GET /things  query parameters q and ok; r1 documents ok as a string, r2 as an integer. q gets the corrupt claim
//	               after the "before" snapshot, so it is withheld as parameter_schema / schema_claim_invalid
//	source s2 (one revision):
//	  GET /second  on o1, a query parameter with a documented type
//	  GET /plain   on o2: its OpenAPI document lists no projection omission, and of the export omissions only o2's
//	               no-content response notice (#324)
//	  GET /unplaced  with no origin (stored without one, a benign synthetic record): the projection leaves it out as
//	               operation / origin_unknown, and every origin's OpenAPI document of a selection that holds it lists that
//	               export omission with scope "selection" (apiOriginOmissions, #536); an operation selection that does
//	               not hold it lists none
//
// The spec (web/e2e-real/asm-512-omissions.spec.ts) compares the page with the server's own export responses only.

// rbeCorrupt is the stored value of the corrupt claim: it must never reach an export, a page or a log.
const rbeCorrupt = "zzcorrupt512"

// rbeDeepCut is the number of body records cut by the depth bound under GET /deep.
const rbeDeepCut = 60

type rbeOmissionOrigin struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

type rbeOmissionBefore struct {
	// Sibling is the canonical record of the valid sibling parameter ok before the corrupt claim was stored; Coverage and
	// Partial are those of the canonical export, ListCoverage and ListPartial those of the operations list envelope.
	Sibling      json.RawMessage `json:"sibling"`
	SchemaOK     json.RawMessage `json:"schema_ok"`
	Coverage     json.RawMessage `json:"coverage"`
	Partial      bool            `json:"partial"`
	ListCoverage json.RawMessage `json:"list_coverage"`
	ListPartial  bool            `json:"list_partial"`
}

type rbeOmissionFixture struct {
	Schedule  int64                        `json:"schedule"`
	Service   string                       `json:"service"`
	Origins   map[string]rbeOmissionOrigin `json:"origins"`
	Ops       map[string]string            `json:"ops"`
	Params    map[string]string            `json:"params"`
	Revisions map[string][]string          `json:"revisions"` // source -> revision ids, oldest first
	DeepCut   int                          `json:"deep_cut"`
	Corrupt   string                       `json:"corrupt"`
	Before    rbeOmissionBefore            `json:"before"`
}

func rbeSeedOmissions(t *testing.T, ctx context.Context, pg *db.DB, sid int64,
	request func(string, string, string) *httptest.ResponseRecorder) *rbeOmissionFixture {
	t.Helper()
	fx := &rbeOmissionFixture{Schedule: sid, Service: "svc-rbe-d", Origins: map[string]rbeOmissionOrigin{},
		Ops: map[string]string{}, Params: map[string]string{}, Revisions: map[string][]string{}, DeepCut: rbeDeepCut, Corrupt: rbeCorrupt}
	idents := map[string]*asm.APIOriginIdentity{}
	for key, host := range map[string]string{"o1": "api.rbe-d.example", "o2": "api2.rbe-d.example"} {
		ident := &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"}
		org, err := asm.NewAPIOrigin(*ident)
		if err != nil {
			t.Fatal(err)
		}
		idents[key] = ident
		fx.Origins[key] = rbeOmissionOrigin{ID: org.ID, URL: "https://" + host}
	}
	opIdent := func(path string) asm.APIOperationIdentity {
		return asm.APIOperationIdentity{ScheduleID: sid, ServiceID: fx.Service, Method: http.MethodGet, Kind: asm.APIDeclaredTemplate, SafePath: path}
	}
	opKey := func(name string, id asm.APIOperationIdentity) string {
		k, err := asm.APIOperationKey(id)
		if err != nil {
			t.Fatal(err)
		}
		fx.Ops[name] = k
		return k
	}
	paramKey := func(id asm.APIParameterIdentity) string {
		k, err := asm.APIParameterKey(id)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	claim := func(kind, value string) db.APIIngestClaim {
		return db.APIIngestClaim{Kind: kind, Value: value, Confidence: "medium"}
	}
	typed := func(v string) []db.APIIngestClaim { return []db.APIIngestClaim{claim(asm.APISchemaKindType, v)} }
	query := func(op, name string, claims ...db.APIIngestClaim) db.APIIngestParameter {
		id := asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "request", Location: "query", Name: name}
		return db.APIIngestParameter{Identity: id, EvidenceRef: "ev-rbe-d", Claims: claims}
	}
	ingest := func(in db.APIRevisionInput) {
		t.Helper()
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatalf("ingest %s %s: %v", in.SourceID, in.RevisionID, err)
		}
		fx.Revisions[in.SourceID] = append(fx.Revisions[in.SourceID], in.RevisionID)
	}
	revision := func(source, rev string, at time.Time) db.APIRevisionInput {
		return db.APIRevisionInput{ScheduleID: sid, SourceID: source, SourceKind: "specification", RevisionID: rev,
			ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "complete", ObservedAt: at}
	}

	// Source s1: GET /deep and GET /things on o1.
	deepID, thingsID := opIdent("/deep"), opIdent("/things")
	deep, things := opKey("deep", deepID), opKey("things", thingsID)
	bound := (asm.DefaultOfflineOpenAPILimits().JSON.MaxDepth - 9 - 2) / 2 // apiOpenAPIDefaultNestedBounds().depth
	var body []db.APIIngestParameter
	path := []asm.APIPathSegment{}
	for i := 0; i <= bound; i++ { // body paths of length 0..bound: all rendered
		id := asm.APIParameterIdentity{ScheduleID: sid, OperationID: deep, Direction: "response", ResponseSelector: "200",
			Location: "body", MediaType: "application/json", BodyPath: append([]asm.APIPathSegment(nil), path...)}
		body = append(body, db.APIIngestParameter{Identity: id, EvidenceRef: "ev-rbe-d", Claims: typed("object")})
		if i < bound {
			path = append(path, asm.APIPathSegment{Kind: "property", Name: fmt.Sprintf("p%02d", i)})
		}
	}
	for i := 0; i < rbeDeepCut; i++ { // one level past the bound: every one of them is cut
		id := asm.APIParameterIdentity{ScheduleID: sid, OperationID: deep, Direction: "response", ResponseSelector: "200",
			Location: "body", MediaType: "application/json",
			BodyPath: append(append([]asm.APIPathSegment(nil), path...), asm.APIPathSegment{Kind: "property", Name: fmt.Sprintf("c%02d", i)})}
		body = append(body, db.APIIngestParameter{Identity: id, EvidenceRef: "ev-rbe-d", Claims: typed("string")})
	}
	s1 := func(rev string, at time.Time, okType string) db.APIRevisionInput {
		in := revision("spec-rbe-d-1", rev, at)
		in.Operations = []db.APIIngestOperation{{Identity: deepID, Origin: idents["o1"], EvidenceRef: "ev-rbe-d"},
			{Identity: thingsID, Origin: idents["o1"], EvidenceRef: "ev-rbe-d"}}
		in.Parameters = append(append([]db.APIIngestParameter(nil), body...),
			query(things, "q", claim(asm.APISchemaKindType, "string"), claim(asm.APISchemaKindRequiredness, asm.APISchemaRequired)),
			query(things, "ok", claim(asm.APISchemaKindType, okType), claim(asm.APISchemaKindRequiredness, asm.APISchemaOptional)))
		return in
	}
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	ingest(s1("rbe-d-s1-r1", t0, "string"))
	r2 := s1("rbe-d-s1-r2", t0.Add(24*time.Hour), "integer")
	ingest(r2)
	fx.Params["q"] = paramKey(r2.Parameters[len(r2.Parameters)-2].Identity)
	fx.Params["ok"] = paramKey(r2.Parameters[len(r2.Parameters)-1].Identity)

	// Source s2: GET /second on o1, GET /plain on o2 and GET /unplaced with no origin (it is in this revision, not a
	// third source, so the schedule keeps exactly two sources).
	secondID, plainID, unplacedID := opIdent("/second"), opIdent("/plain"), opIdent("/unplaced")
	second, plain := opKey("second", secondID), opKey("plain", plainID)
	opKey("unplaced", unplacedID)
	in := revision("spec-rbe-d-2", "rbe-d-s2-r1", t0.Add(36*time.Hour))
	in.Operations = []db.APIIngestOperation{{Identity: secondID, Origin: idents["o1"], EvidenceRef: "ev-rbe-d"},
		{Identity: plainID, Origin: idents["o2"], EvidenceRef: "ev-rbe-d"},
		{Identity: unplacedID, EvidenceRef: "ev-rbe-d"}}
	in.Parameters = []db.APIIngestParameter{query(second, "page", typed("integer")...), query(plain, "flag", typed("boolean")...)}
	ingest(in)

	// The "before" snapshot of the valid sibling and of coverage, read through the real handler.
	base := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	get := func(p string) []byte {
		t.Helper()
		w := request(http.MethodGet, p, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	var canon struct {
		Partial    bool              `json:"partial"`
		Coverage   json.RawMessage   `json:"coverage"`
		Parameters []json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal(get(base+"/api_inventory.json"), &canon); err != nil {
		t.Fatal(err)
	}
	for _, raw := range canon.Parameters {
		var row struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if row.ID == fx.Params["ok"] {
			fx.Before.Sibling = raw
		}
	}
	if fx.Before.Sibling == nil {
		t.Fatal("the canonical export lacks the sibling parameter")
	}
	fx.Before.Coverage, fx.Before.Partial = canon.Coverage, canon.Partial
	var list struct {
		Partial  bool            `json:"partial"`
		Coverage json.RawMessage `json:"coverage"`
	}
	if err := json.Unmarshal(get(base+"/operations?limit=200"), &list); err != nil {
		t.Fatal(err)
	}
	fx.Before.ListCoverage, fx.Before.ListPartial = list.Coverage, list.Partial
	var schema struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(get(base+"/operations/"+things+"/schema?limit=200"), &schema); err != nil {
		t.Fatal(err)
	}
	for _, raw := range schema.Items {
		var row struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if row.ID == fx.Params["ok"] {
			fx.Before.SchemaOK = raw
		}
	}
	if fx.Before.SchemaOK == nil {
		t.Fatal("the schema route lacks the sibling parameter")
	}

	// The corrupt claim, on the latest revision of s1 (the only one the export reads): a documented type outside the
	// closed set, next to q's valid requiredness claim.
	if _, err := pg.ExecContext(ctx, `INSERT INTO asm_api_schema_claims (schedule_id, source_id, revision_id, parameter_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, 'documented', 'type', $5, 'medium', $6)`,
		sid, r2.SourceID, r2.RevisionID, fx.Params["q"], rbeCorrupt, r2.ObservedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// The fixture holds what the spec relies on, as the server answers it.
	type perOrigin struct {
		Inv struct {
			Omissions []apiOmission        `json:"omissions"`
			Exported  []apiOpenAPIOmission `json:"export_omissions"`
		} `json:"x-artex-inventory"`
	}
	var doc perOrigin
	if err := json.Unmarshal(get(base+"/openapi.json?origin="+fx.Origins["o1"].ID), &doc); err != nil {
		t.Fatal(err)
	}
	cut := 0
	for _, o := range doc.Inv.Omissions {
		if o.Reason == "nested_schema_depth_bound" {
			cut++
		}
	}
	if cut != rbeDeepCut || len(doc.Inv.Omissions) != rbeDeepCut {
		t.Fatalf("o1 omissions: %d cut of %d, want %d", cut, len(doc.Inv.Omissions), rbeDeepCut)
	}
	unplaced := apiOpenAPIOmission{Entity: "operation", ID: fx.Ops["unplaced"], Reason: "origin_unknown", Scope: "selection"}
	q := apiOpenAPIOmission{Entity: "parameter_schema", ID: fx.Params["q"], Reason: "schema_claim_invalid"}
	// Each documented origin also lists its own no-content response notice, last (#324).
	notice := func(o string) apiOpenAPIOmission {
		return apiOpenAPIOmission{Entity: "responses", ID: fx.Origins[o].ID, Reason: apiNoContentResponseReason}
	}
	if want := []apiOpenAPIOmission{unplaced, q, notice("o1")}; !reflect.DeepEqual(doc.Inv.Exported, want) {
		t.Fatalf("o1 export omissions %+v, want %+v", doc.Inv.Exported, want)
	}
	// o2's document lists no projection omission, and of the export omissions only the selection-wide one and its own
	// no-content response notice (#324): q is o1's (#536).
	var o2 perOrigin
	if err := json.Unmarshal(get(base+"/openapi.json?origin="+fx.Origins["o2"].ID), &o2); err != nil {
		t.Fatal(err)
	}
	if o2.Inv.Omissions == nil || len(o2.Inv.Omissions) != 0 || !reflect.DeepEqual(o2.Inv.Exported, []apiOpenAPIOmission{unplaced, notice("o2")}) {
		t.Fatalf("o2 omissions %+v, export omissions %+v", o2.Inv.Omissions, o2.Inv.Exported)
	}
	return fx
}
