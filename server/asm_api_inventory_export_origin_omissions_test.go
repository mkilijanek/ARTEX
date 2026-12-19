package server

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #536: the OpenAPI document of one origin lists the export omissions of that origin only. Two origins of one schedule,
// a withheld schema (a corrupt stored claim) on a parameter under o1 only, and an operation stored without an origin
// whose parameters and one withheld schema cannot be attributed to any origin. o1's document lists its withheld schema,
// o2's does not; the unattributable entries are in both, marked scope "selection"; the canonical api_inventory.json keeps
// the selection's whole list. Synthetic data only; the DB test needs ARTEX_PG_DSN.
func TestASMAPIInventoryOpenAPIOriginOmissions(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	importAt := func(host, path, digest string) (asm.APIOrigin, map[string]string, string, string) {
		t.Helper()
		doc := strings.ReplaceAll(apiInvalidDoc, "/things", path)
		mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"}
		res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(doc), asm.DefaultOfflineOpenAPILimits(), mapping,
			asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
		if err != nil {
			t.Fatal(err)
		}
		in, err := asmImportRevision(res, mapping, strings.Repeat(digest, 64), time.Unix(1700000000, 0).UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
		params := map[string]string{}
		for _, p := range in.Parameters {
			id, err := asm.APIParameterKey(p.Identity)
			if err != nil {
				t.Fatal(err)
			}
			params[p.Identity.Name] = id
		}
		org, err := asm.NewAPIOrigin(mapping)
		if err != nil {
			t.Fatal(err)
		}
		return org, params, in.SourceID, in.RevisionID
	}
	corrupt := func(source, revision, fact, param string) {
		t.Helper()
		if _, err := pg.ExecContext(ctx, `INSERT INTO asm_api_schema_claims (schedule_id, source_id, revision_id, parameter_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, $5, 'type', $6, 'medium', $7)`,
			sid, source, revision, param, fact, apiInvalidValue, time.Unix(1700000001, 0).UTC()); err != nil {
			t.Fatal(err)
		}
	}
	o1, p1, s1, r1 := importAt("one.asm-t.example", "/things", "a")
	o2, p2, _, _ := importAt("two.asm-t.example", "/others", "b")
	if p1["q"] == "" || p2["q"] == "" || o1.ID == o2.ID {
		t.Fatal("fixture parameters or origins missing")
	}
	corrupt(s1, r1, "documented", p1["q"])
	// An operation stored without an origin: it, its three parameters and the withheld schema of its query parameter
	// cannot be attributed to an origin.
	obs, oids := apiInvRevision(t, sid, "obs536", "observation", "or1", "partial", "svc536", "q", []int{1}, false)
	if _, err := pg.IngestAPIRevision(ctx, obs); err != nil {
		t.Fatal(err)
	}
	var noOrigQ string
	var selectionWide []apiOpenAPIOmission
	for _, p := range obs.Parameters {
		id, err := asm.APIParameterKey(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		if p.Identity.Name == "q" {
			noOrigQ = id
		}
		selectionWide = append(selectionWide, apiOpenAPIOmission{Entity: "parameter", ID: id, Reason: "operation_omitted", Scope: "selection"})
	}
	corrupt("obs536", "or1", "observed", noOrigQ)
	selectionWide = append(selectionWide,
		apiOpenAPIOmission{Entity: "operation", ID: oids[0], Reason: "origin_unknown", Scope: "selection"},
		apiOpenAPIOmission{Entity: "parameter_schema", ID: noOrigQ, Reason: "schema_claim_invalid", Scope: "selection"})
	withheld := apiOpenAPIOmission{Entity: "parameter_schema", ID: p1["q"], Reason: "schema_claim_invalid"}

	b := f.base(sid)
	exported := func(origin string) map[apiOpenAPIOmission]int {
		t.Helper()
		w := f.get(t, b+"/openapi.json?origin="+origin)
		if w.Code != http.StatusOK {
			t.Fatalf("openapi %s = %d %s", origin, w.Code, w.Body)
		}
		var doc struct {
			Inventory struct {
				ExportOmissions []apiOpenAPIOmission `json:"export_omissions"`
			} `json:"x-artex-inventory"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		got := map[apiOpenAPIOmission]int{}
		for _, o := range doc.Inventory.ExportOmissions {
			got[o]++
		}
		return got
	}
	want := func(extra ...apiOpenAPIOmission) map[apiOpenAPIOmission]int {
		m := map[apiOpenAPIOmission]int{}
		for _, o := range append(append([]apiOpenAPIOmission{}, selectionWide...), extra...) {
			m[o]++
		}
		return m
	}
	// Each documented origin carries its own no-content response notice (#324), never the other's.
	notice := func(origin string) apiOpenAPIOmission {
		return apiOpenAPIOmission{Entity: "responses", ID: origin, Reason: apiNoContentResponseReason}
	}
	if got := exported(o1.ID); !reflect.DeepEqual(got, want(withheld, notice(o1.ID))) {
		t.Errorf("o1 export omissions %v, want %v", got, want(withheld, notice(o1.ID)))
	}
	if got := exported(o2.ID); !reflect.DeepEqual(got, want(notice(o2.ID))) {
		t.Errorf("o2 export omissions %v, want %v (no entry of o1)", got, want(notice(o2.ID)))
	}

	// The canonical export keeps the selection's whole list, unmarked.
	w := f.get(t, b+"/api_inventory.json")
	if w.Code != http.StatusOK {
		t.Fatalf("api_inventory.json = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `"scope"`) {
		t.Errorf("the canonical export carries a scope marker")
	}
	var canon struct {
		ProjectionOmissions []apiOmission `json:"projection_omissions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &canon); err != nil {
		t.Fatal(err)
	}
	all := map[apiOmission]bool{{Entity: withheld.Entity, ID: withheld.ID, Reason: withheld.Reason}: true}
	for _, o := range selectionWide {
		all[apiOmission{Entity: o.Entity, ID: o.ID, Reason: o.Reason}] = true
	}
	got := map[apiOmission]bool{}
	for _, o := range canon.ProjectionOmissions {
		got[o] = true
	}
	if len(canon.ProjectionOmissions) != len(all) || !reflect.DeepEqual(got, all) {
		t.Errorf("canonical omissions %+v, want %v", canon.ProjectionOmissions, all)
	}
}

// apiOriginOmissions attributes by stored links only: an omitted origin and an operation of an origin left out of the
// projection have no document, so they are selection-wide; another documented origin's entries are left out; x.omitted is
// not changed.
func TestASMAPIInventoryOriginOmissionsAttribution(t *testing.T) {
	x := apiInvSelected{}
	x.input.Origins = []asm.APIOrigin{{ID: "o1"}, {ID: "o2"}}
	x.snap.Operations = append(x.snap.Operations,
		apiTestOpRow("op1", "o1"), apiTestOpRow("op2", "o2"), apiTestOpRow("opBad", "oBad"), apiTestOpRow("opNone", ""))
	x.snap.Parameters = append(x.snap.Parameters,
		apiTestParamRow("p1", "op1"), apiTestParamRow("p2", "op2"), apiTestParamRow("pBad", "opBad"))
	x.omitted = []apiOmission{
		{Entity: "operation", ID: "opBad", Reason: "origin_unavailable"},
		{Entity: "operation", ID: "opNone", Reason: "origin_unknown"},
		{Entity: "operation_auth", ID: "op1", Reason: "auth_claim_invalid"},
		{Entity: "operation_auth", ID: "op2", Reason: "auth_claim_invalid"},
		{Entity: "origin", ID: "oBad", Reason: "identity_mismatch"},
		{Entity: "parameter", ID: "pBad", Reason: "operation_omitted"},
		{Entity: "parameter", ID: "pGone", Reason: "operation_omitted"},
		{Entity: "parameter_schema", ID: "p1", Reason: "schema_claim_invalid"},
		{Entity: "parameter_schema", ID: "p2", Reason: "schema_claim_invalid"},
	}
	before := append([]apiOmission{}, x.omitted...)
	sel := func(e, id, r string) apiOpenAPIOmission {
		return apiOpenAPIOmission{Entity: e, ID: id, Reason: r, Scope: "selection"}
	}
	wide := []apiOpenAPIOmission{sel("operation", "opBad", "origin_unavailable"), sel("operation", "opNone", "origin_unknown")}
	tail := []apiOpenAPIOmission{sel("origin", "oBad", "identity_mismatch"), sel("parameter", "pBad", "operation_omitted"),
		sel("parameter", "pGone", "operation_omitted")}
	for origin, own := range map[string][2]apiOpenAPIOmission{
		"o1": {{Entity: "operation_auth", ID: "op1", Reason: "auth_claim_invalid"}, {Entity: "parameter_schema", ID: "p1", Reason: "schema_claim_invalid"}},
		"o2": {{Entity: "operation_auth", ID: "op2", Reason: "auth_claim_invalid"}, {Entity: "parameter_schema", ID: "p2", Reason: "schema_claim_invalid"}},
	} {
		want := append(append(append(append([]apiOpenAPIOmission{}, wide...), own[0]), tail...), own[1])
		if got := apiOriginOmissions(x, origin); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", origin, got, want)
		}
	}
	if !reflect.DeepEqual(x.omitted, before) {
		t.Errorf("x.omitted changed: %+v", x.omitted)
	}
}

func apiTestOpRow(id, origin string) db.APIProjectionOperationRow {
	return db.APIProjectionOperationRow{APIOperationRow: db.APIOperationRow{ID: id, OriginID: origin}}
}

func apiTestParamRow(id, op string) db.APIProjectionParameterRow {
	return db.APIProjectionParameterRow{APIParameterRow: db.APIParameterRow{ID: id, OperationID: op}}
}
