package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// #512 (#324 A17): a stored schema claim the export cannot interpret. The database admits any lower-case token as a claim
// value, so a corrupt row (here a documented type and format outside the closed sets) can be stored. Every export must
// answer it whole: the parameter's schema is unknown and the canonical and OpenAPI exports list it in their omissions;
// the value never reaches an export, nothing is answered in part and nothing fails with an untyped 500. Synthetic data
// only; the DB test needs ARTEX_PG_DSN.
const apiInvalidDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "paths":{"/things":{"get":{"parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"string"}},
  {"name":"ok","in":"query","schema":{"type":"integer"}}],"responses":{"200":{"description":"ok"}}}}}}`

const apiInvalidValue = "zzcorrupt"

func TestASMAPIInventoryExportsInvalidStoredSchema(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(apiInvalidDoc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	var bad, good string
	for _, p := range in.Parameters {
		id, err := asm.APIParameterKey(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		switch p.Identity.Name {
		case "q":
			bad = id
		case "ok":
			good = id
		}
	}
	if bad == "" || good == "" {
		t.Fatal("fixture parameters missing")
	}
	for _, kind := range []string{"type", "format"} {
		if _, err := pg.ExecContext(ctx, `INSERT INTO asm_api_schema_claims (schedule_id, source_id, revision_id, parameter_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, 'documented', $5, $6, 'medium', $7)`,
			sid, in.SourceID, in.RevisionID, bad, kind, apiInvalidValue, in.ObservedAt); err != nil {
			t.Fatal(err)
		}
	}

	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	b := f.base(sid)
	bodies := map[string]string{}
	for _, p := range []string{b + "/api_inventory.json", b + "/openapi.json?origin=" + org.ID, b + "/graph.json", b + "/graph.svg",
		b + "/api_operations.csv", b + "/api_parameters.csv"} {
		w := f.get(t, p)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), apiInvalidValue) {
			t.Errorf("GET %s holds the corrupt value", p)
		}
		bodies[p[len(b)+1:]] = w.Body.String()
	}
	want := apiOmission{Entity: "parameter_schema", ID: bad, Reason: "schema_claim_invalid"}

	// Canonical: the parameter is exported with an unknown schema (every claim of it withheld) and listed.
	var canon struct {
		Parameters []struct {
			ID     string         `json:"id"`
			Schema apiCanonSchema `json:"schema"`
		} `json:"parameters"`
		ProjectionOmissions []apiOmission `json:"projection_omissions"`
	}
	if err := json.Unmarshal([]byte(bodies["api_inventory.json"]), &canon); err != nil {
		t.Fatal(err)
	}
	if !apiOmissionListed(canon.ProjectionOmissions, want) || apiOmissionListed(canon.ProjectionOmissions, apiOmission{Entity: "parameter_schema", ID: good, Reason: "schema_claim_invalid"}) {
		t.Errorf("canonical omissions %+v", canon.ProjectionOmissions)
	}
	seen := 0
	for _, p := range canon.Parameters {
		switch p.ID {
		case bad:
			seen++
			if p.Schema.Type.Status != "not_exported" || p.Schema.Format.Status != "not_exported" || p.Schema.Requiredness != "not_exported" {
				t.Errorf("the corrupt parameter's schema is not unknown: %+v", p.Schema)
			}
		case good:
			seen++
			if p.Schema.Type.Status != "claimed" {
				t.Errorf("a valid parameter lost its claims: %+v", p.Schema)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("canonical parameters %d", seen)
	}

	// OpenAPI: the parameter is an unknown schema with unknown requiredness, listed in export_omissions.
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []map[string]any `json:"parameters"`
		} `json:"paths"`
		Inventory struct {
			ExportOmissions []apiOmission `json:"export_omissions"`
		} `json:"x-artex-inventory"`
	}
	if err := json.Unmarshal([]byte(bodies["openapi.json?origin="+org.ID]), &doc); err != nil {
		t.Fatal(err)
	}
	if !apiOmissionListed(doc.Inventory.ExportOmissions, want) {
		t.Errorf("OpenAPI export omissions %+v", doc.Inventory.ExportOmissions)
	}
	for _, p := range doc.Paths["/things"]["get"].Parameters {
		s, _ := json.Marshal(p["schema"])
		switch p["name"] {
		case "q":
			if string(s) != "{}" || p["required"] != nil || p["x-artex-requiredness"] != "unknown" {
				t.Errorf("the corrupt parameter is not unknown: %v", p)
			}
		case "ok":
			if string(s) != `{"type":"integer"}` {
				t.Errorf("a valid parameter lost its schema: %v", p)
			}
		}
	}

	// Parameters CSV: the corrupt parameter's row is unknown, the valid one keeps its type. A CSV has no omission
	// manifest; it points to api_inventory.json. graph.json and graph.svg carry no schema claim at all.
	header, rows := apiCSVParse(t, bodies["api_parameters.csv"], apiCSVParameterColumns)
	col := apiCSVIndex(header)
	seen = 0
	for _, r := range rows {
		switch r[col["parameter_id"]] {
		case bad:
			seen++
			if r[col["type_documented"]] != "" || r[col["requiredness"]] != "not_exported" {
				t.Errorf("the corrupt parameter's CSV row is not unknown: %v", r)
			}
		case good:
			seen++
			if r[col["type_documented"]] != "integer" {
				t.Errorf("a valid parameter's CSV row lost its type: %v", r)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("CSV parameters %d", seen)
	}

	// Not an export (#512 follow-up, out of scope here): the operation schema read route still refuses the whole page.
	var op string
	for _, o := range in.Operations {
		if op, err = asm.APIOperationKey(o.Identity); err != nil {
			t.Fatal(err)
		}
	}
	w := f.request(http.MethodGet, b+"/operations/"+op+"/schema", "")
	t.Logf("operation schema read route with a corrupt claim: %d", w.Code)
	if strings.Contains(w.Body.String(), apiInvalidValue) {
		t.Errorf("the read route holds the corrupt value")
	}
}

func apiOmissionListed(list []apiOmission, want apiOmission) bool {
	for _, o := range list {
		if o == want {
			return true
		}
	}
	return false
}
