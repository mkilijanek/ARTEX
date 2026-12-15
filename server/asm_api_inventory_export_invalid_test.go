package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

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

	// The operation schema read route degrades like the export: every item equals its canonical entry (the corrupt
	// parameter's schema unknown), and the page lists the withheld schema with the export's omission.
	var op string
	for _, o := range in.Operations {
		if op, err = asm.APIOperationKey(o.Identity); err != nil {
			t.Fatal(err)
		}
	}
	var rawCanon struct {
		Parameters []json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(bodies["api_inventory.json"]), &rawCanon); err != nil {
		t.Fatal(err)
	}
	canonParams := map[string]json.RawMessage{}
	for _, raw := range rawCanon.Parameters {
		var row struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &row)
		canonParams[row.ID] = raw
	}
	for _, limit := range []string{"1", "200"} {
		path := b + "/operations/" + op + "/schema?limit=" + limit
		items, _ := f.walk(t, path)
		if len(items) != 2 {
			t.Fatalf("GET %s: %d items", path, len(items))
		}
		for _, it := range items {
			var row struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(it, &row)
			if !apiReadSameJSON(t, it, canonParams[row.ID]) {
				t.Errorf("GET %s: parameter %s differs from the export:\n%s\n%s", path, row.ID, it, canonParams[row.ID])
			}
		}
	}
	w := f.get(t, b+"/operations/"+op+"/schema?limit=200")
	var page struct {
		Omissions []apiOmission `json:"omissions"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil {
		t.Fatalf("schema read route = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), apiInvalidValue) || len(page.Omissions) != 1 || page.Omissions[0] != want {
		t.Errorf("schema read route omissions %+v", page.Omissions)
	}

	// A corrupt operation auth claim cannot be stored: the CHECK of asm_api_operation_claims is the closed token set
	// (TestAPIInventoryCorruptOperationAuth covers the read side should one ever be read).
	_, err = pg.ExecContext(ctx, `INSERT INTO asm_api_operation_claims (schedule_id, source_id, revision_id, operation_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, 'documented', 'auth', $5, 'medium', $6)`,
		sid, in.SourceID, in.RevisionID, op, apiInvalidValue, in.ObservedAt)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatalf("an auth claim outside the closed token set: %v, want a CHECK violation (23514)", err)
	}

	// The claim change tables keep their values as JSON arrays the store does not check: a change with a corrupt value,
	// of an operation's auth or of a parameter's schema, is withheld from the claim-change read route and listed; a valid
	// change of the same page stays.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO asm_api_operation_claim_changes (schedule_id, source_id, revision_id, fact_kind, operation_id, claim_kind, kind, added)
  VALUES ($1, $2, $3, 'documented', $4, 'auth', 'documented_changed', $5::jsonb)`, []any{sid, in.SourceID, in.RevisionID, op, `["` + apiInvalidValue + `"]`}},
		{`INSERT INTO asm_api_claim_changes (schedule_id, source_id, revision_id, fact_kind, parameter_id, claim_kind, slot, kind, added, removed)
  VALUES ($1, $2, $3, 'documented', $4, 'type', '', 'documented_changed', $5::jsonb, '[]'::jsonb)`, []any{sid, in.SourceID, in.RevisionID, bad, `["` + apiInvalidValue + `"]`}},
		{`INSERT INTO asm_api_claim_changes (schedule_id, source_id, revision_id, fact_kind, parameter_id, claim_kind, slot, kind, added, removed)
  VALUES ($1, $2, $3, 'documented', $4, 'type', '', 'documented_changed', '["integer"]'::jsonb, '[]'::jsonb)`, []any{sid, in.SourceID, in.RevisionID, good}},
	} {
		if _, err := pg.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	w = f.get(t, b+"/operations/"+op+"/claim-changes")
	var changes struct {
		Items []struct {
			ParameterID string   `json:"parameter_id"`
			Added       []string `json:"added"`
		} `json:"items"`
		Omissions []apiOmission `json:"omissions"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &changes) != nil {
		t.Fatalf("claim-change read route = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), apiInvalidValue) {
		t.Errorf("the claim-change read route holds the corrupt value")
	}
	if len(changes.Items) != 1 || changes.Items[0].ParameterID != good {
		t.Errorf("claim changes %+v", changes.Items)
	}
	wantChanges := []apiOmission{{Entity: "claim_change", ID: bad, Reason: "claim_value_invalid"}, {Entity: "claim_change", ID: op, Reason: "claim_value_invalid"}}
	sort.Slice(wantChanges, func(i, j int) bool { return wantChanges[i].ID < wantChanges[j].ID })
	if !reflect.DeepEqual(changes.Omissions, wantChanges) {
		t.Errorf("claim-change omissions %+v, want %+v", changes.Omissions, wantChanges)
	}
}

// TestAPIInventoryCorruptOperationAuth: an operation claim the model refuses withholds every claim of its operation, in the
// exports and the operation schema read route alike (they share addOperationClaims). Its authentication stays "unknown",
// never "none" or "documented", it gets no OpenAPI security, and it is returned for the omissions; another operation keeps
// its claims.
func TestAPIInventoryCorruptOperationAuth(t *testing.T) {
	opBad, opGood := strings.Repeat("a", 64), strings.Repeat("b", 64)
	at := time.Unix(1700000000, 0).UTC()
	claim := func(op, v, src string) asm.APIOperationClaim {
		return asm.APIOperationClaim{OperationID: op, Kind: asm.APIOperationClaimKindAuth, Value: v, Confidence: "medium",
			SourceID: src, RevisionID: "r1", ObservedAt: at}
	}
	var c apiExportClaims
	invalid := c.addOperationClaims([]asm.APIOperationClaim{
		claim(opBad, asm.APIAuthNone, "spec-a"), claim(opBad, apiInvalidValue, "spec-b"), claim(opGood, asm.APIAuthHTTPBearer, "spec-a"),
	})
	if len(invalid) != 1 || invalid[0] != opBad {
		t.Fatalf("invalid operations %v", invalid)
	}
	if auth, set := c.authentication(opBad); auth != "unknown" || set.Status != "not_exported" || len(set.Claims) != 0 {
		t.Errorf("the corrupt operation's authentication %s %+v", auth, set)
	}
	if auth, _ := c.authentication(opGood); auth != "documented" {
		t.Errorf("a valid operation's authentication %s", auth)
	}
	pa := c.projectionAuth()
	if _, ok := pa[opBad]; ok || len(pa[opGood].Tokens) != 1 {
		t.Errorf("OpenAPI auth %+v", pa)
	}
	list := apiAddOmissions(nil, "operation_auth", "auth_claim_invalid", invalid)
	if len(list) != 1 || list[0] != (apiOmission{Entity: "operation_auth", ID: opBad, Reason: "auth_claim_invalid"}) {
		t.Errorf("omissions %+v", list)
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
