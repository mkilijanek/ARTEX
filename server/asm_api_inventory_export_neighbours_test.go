package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// #512 review: an invalid stored schema claim next to valid data, format by format. The corrupt parameter shares its
// operation with a valid sibling parameter and a documented auth claim; a second operation has its own parameter and auth
// claim. Every export is read before and after the corrupt rows are stored:
//   - canonical JSON and OpenAPI withhold the corrupt parameter's schema (all of its claims, the valid requiredness claim
//     included) and name it in their omission manifest; every other record, the operation's authentication included, is
//     byte-for-byte the same JSON, and coverage and partial do not move (an export omission is not a scan coverage gap);
//   - graph JSON, the SVG and the operations CSV carry no schema claim and no manifest of withheld schemas: their bytes do
//     not change at all, so none of them can assert the invalid claim;
//   - the parameters CSV has no manifest either: the corrupt row reads not_exported with no type, every other row is
//     unchanged.
//
// Neither the bodies nor the server log ever hold the corrupt value. Synthetic data only; the DB test needs ARTEX_PG_DSN.
const apiNeighbourDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "security":[{"be":[]}],
 "components":{"securitySchemes":{"be":{"type":"http","scheme":"bearer"},"ba":{"type":"http","scheme":"basic"}}},
 "paths":{
  "/things":{"get":{"parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"string"}},
    {"name":"ok","in":"query","required":false,"schema":{"type":"integer","format":"int32","minimum":1}}],
    "responses":{"200":{"description":"ok"}}}},
  "/other":{"get":{"security":[{"ba":[]}],"parameters":[{"name":"z","in":"header","schema":{"type":"boolean"}}],
    "responses":{"200":{"description":"ok"}}}}}}`

func TestASMAPIInventoryExportInvalidClaimNeighbours(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-n.example", BasePath: "/"}
	in, _ := asmAuthImport(t, apiNeighbourDoc, sid, mapping)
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
	ops := map[string]string{}
	for _, o := range in.Operations {
		id, err := asm.APIOperationKey(o.Identity)
		if err != nil {
			t.Fatal(err)
		}
		ops[o.Identity.SafePath] = id
	}
	bad, good, other := params["q"], params["ok"], params["z"]
	opThings, opOther := ops["/things"], ops["/other"]
	if bad == "" || good == "" || other == "" || opThings == "" || opOther == "" {
		t.Fatalf("fixture records missing: %v %v", params, ops)
	}
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	b := f.base(sid)
	paths := map[string]string{
		"canonical": b + "/api_inventory.json",
		"openapi":   b + "/openapi.json?origin=" + org.ID,
		"graph":     b + "/graph.json",
		"svg":       b + "/graph.svg",
		"ops_csv":   b + "/api_operations.csv",
		"param_csv": b + "/api_parameters.csv",
	}
	read := func() map[string]string {
		out := map[string]string{}
		for k, p := range paths {
			w := f.get(t, p)
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
			}
			if strings.Contains(w.Body.String(), apiInvalidValue) {
				t.Errorf("GET %s holds the corrupt value", p)
			}
			out[k] = w.Body.String()
		}
		return out
	}
	before := read()

	// The corrupt rows: a documented type and format outside the closed sets, on a parameter that also has a valid
	// documented requiredness claim. Everything the server logs from here on is captured.
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	for _, kind := range []string{"type", "format"} {
		if _, err := pg.ExecContext(ctx, `INSERT INTO asm_api_schema_claims (schedule_id, source_id, revision_id, parameter_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, 'documented', $5, $6, 'medium', $7)`,
			sid, in.SourceID, in.RevisionID, bad, kind, apiInvalidValue, in.ObservedAt.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	after := read()
	// Read the operation schema route too: it shares the claim reader with the exports.
	if w := f.get(t, b+"/operations/"+opThings+"/schema?limit=200"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), apiInvalidValue) {
		t.Errorf("schema read route = %d, or it holds the corrupt value", w.Code)
	}
	if strings.Contains(logs.String(), apiInvalidValue) {
		t.Errorf("the server log holds the corrupt value: %s", logs.String())
	}
	want := apiOmission{Entity: "parameter_schema", ID: bad, Reason: "schema_claim_invalid"}

	// ---- canonical JSON: bounded omission, unknown schema, valid neighbours and coverage unchanged ----
	type canonDoc struct {
		Partial             bool              `json:"partial"`
		Coverage            json.RawMessage   `json:"coverage"`
		Operations          []json.RawMessage `json:"operations"`
		Parameters          []json.RawMessage `json:"parameters"`
		ProjectionOmissions []apiOmission     `json:"projection_omissions"`
		Limitations         []string          `json:"limitations"`
	}
	byID := func(list []json.RawMessage) map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		for _, raw := range list {
			var row struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			m[row.ID] = raw
		}
		return m
	}
	var cb, ca canonDoc
	if err := json.Unmarshal([]byte(before["canonical"]), &cb); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(after["canonical"]), &ca); err != nil {
		t.Fatal(err)
	}
	if cb.Partial != ca.Partial || !apiReadSameJSON(t, cb.Coverage, ca.Coverage) {
		t.Errorf("an export omission moved coverage or partial: %v %s -> %v %s", cb.Partial, cb.Coverage, ca.Partial, ca.Coverage)
	}
	if !reflect.DeepEqual(cb.Limitations, ca.Limitations) {
		t.Errorf("limitations changed")
	}
	if !apiOmissionListed(ca.ProjectionOmissions, want) || apiOmissionListed(cb.ProjectionOmissions, want) ||
		len(ca.ProjectionOmissions) != len(cb.ProjectionOmissions)+1 {
		t.Errorf("canonical omissions are not the earlier list plus the withheld schema: %+v -> %+v", cb.ProjectionOmissions, ca.ProjectionOmissions)
	}
	pb, pa := byID(cb.Parameters), byID(ca.Parameters)
	ob, oa := byID(cb.Operations), byID(ca.Operations)
	if len(pb) != 3 || len(pa) != 3 || len(ob) != 2 || len(oa) != 2 {
		t.Fatalf("canonical records %d/%d parameters, %d/%d operations", len(pb), len(pa), len(ob), len(oa))
	}
	for _, id := range []string{good, other} {
		if !apiReadSameJSON(t, pb[id], pa[id]) {
			t.Errorf("valid parameter %s changed:\n%s\n%s", id, pb[id], pa[id])
		}
	}
	for _, id := range []string{opThings, opOther} {
		if !apiReadSameJSON(t, ob[id], oa[id]) {
			t.Errorf("operation %s changed:\n%s\n%s", id, ob[id], oa[id])
		}
		var op struct {
			Authentication string           `json:"authentication"`
			Claims         apiCanonClaimSet `json:"authentication_claims"`
		}
		if err := json.Unmarshal(oa[id], &op); err != nil {
			t.Fatal(err)
		}
		if op.Authentication != "documented" || op.Claims.Status != "claimed" || len(op.Claims.Claims) == 0 {
			t.Errorf("operation %s lost its documented auth: %s %+v", id, op.Authentication, op.Claims)
		}
	}
	// The corrupt parameter: the same record, its schema unknown kind by kind (the valid requiredness claim withheld too).
	var badBefore, badAfter struct {
		Schema apiCanonSchema `json:"schema"`
	}
	if err := json.Unmarshal(pb[bad], &badBefore); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pa[bad], &badAfter); err != nil {
		t.Fatal(err)
	}
	if badBefore.Schema.Requiredness != "required" || badBefore.Schema.Type.Status != "claimed" {
		t.Fatalf("fixture: the parameter had no valid claims before: %+v", badBefore.Schema)
	}
	if badAfter.Schema.Requiredness != "not_exported" {
		t.Errorf("the corrupt parameter's requiredness %q", badAfter.Schema.Requiredness)
	}
	sets := []apiCanonClaimSet{badAfter.Schema.Type, badAfter.Schema.RequirednessClaim, badAfter.Schema.MediaType, badAfter.Schema.Nullable,
		badAfter.Schema.Format, badAfter.Schema.Deprecated, badAfter.Schema.ReadOnly, badAfter.Schema.WriteOnly, badAfter.Schema.UniqueItems,
		badAfter.Schema.HasPattern, badAfter.Schema.HasEnum, badAfter.Schema.HasDefault}
	for _, s := range badAfter.Schema.Bounds {
		sets = append(sets, s)
	}
	for _, s := range sets {
		if s.Status != "not_exported" || s.Conflict || len(s.Claims) != 0 {
			t.Errorf("the corrupt parameter keeps a claim: %+v", s)
		}
	}
	strip := func(raw json.RawMessage) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "schema")
		return m
	}
	if !reflect.DeepEqual(strip(pb[bad]), strip(pa[bad])) {
		t.Errorf("the corrupt parameter's record changed beyond its schema")
	}

	// ---- OpenAPI: unknown schema, export_omissions, valid neighbours, security and coverage unchanged ----
	type oaDoc struct {
		Paths     map[string]map[string]map[string]json.RawMessage `json:"paths"`
		Inventory map[string]json.RawMessage                       `json:"x-artex-inventory"`
	}
	var db0, da oaDoc
	if err := json.Unmarshal([]byte(before["openapi"]), &db0); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(after["openapi"]), &da); err != nil {
		t.Fatal(err)
	}
	// The document echoes the exact scope it answers (the view shows a manifest only under that scope).
	for _, d := range []oaDoc{db0, da} {
		if string(d.Inventory["schedule_id"]) != fmt.Sprint(sid) || string(d.Inventory["selection"]) != "{}" ||
			string(d.Inventory["origin_id"]) != `"`+org.ID+`"` {
			t.Errorf("OpenAPI scope echo %s %s %s", d.Inventory["schedule_id"], d.Inventory["selection"], d.Inventory["origin_id"])
		}
	}
	for _, sel := range []struct{ query, want string }{
		{"service=" + in.Operations[0].Identity.ServiceID, `{"service":"` + in.Operations[0].Identity.ServiceID + `"}`},
		{"operation=" + opThings, `{"operation":"` + opThings + `"}`},
	} {
		w := f.get(t, b+"/openapi.json?"+sel.query+"&origin="+org.ID)
		var d oaDoc
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatalf("GET openapi.json?%s = %d %s", sel.query, w.Code, w.Body)
		}
		if string(d.Inventory["selection"]) != sel.want || string(d.Inventory["origin_id"]) != `"`+org.ID+`"` ||
			string(d.Inventory["schedule_id"]) != fmt.Sprint(sid) || strings.Contains(w.Body.String(), apiInvalidValue) {
			t.Errorf("OpenAPI ?%s scope echo %s %s %s", sel.query, d.Inventory["schedule_id"], d.Inventory["selection"], d.Inventory["origin_id"])
		}
		var exp []apiOmission
		_ = json.Unmarshal(d.Inventory["export_omissions"], &exp)
		if !apiOmissionListed(exp, want) {
			t.Errorf("OpenAPI ?%s export_omissions %+v", sel.query, exp)
		}
	}
	for _, k := range []string{"coverage", "partial", "omissions", "schedule_id", "selection", "origin_id"} {
		if !apiReadSameJSON(t, db0.Inventory[k], da.Inventory[k]) {
			t.Errorf("OpenAPI x-artex-inventory.%s changed: %s -> %s", k, db0.Inventory[k], da.Inventory[k])
		}
	}
	var expB, expA []apiOmission
	_ = json.Unmarshal(db0.Inventory["export_omissions"], &expB)
	_ = json.Unmarshal(da.Inventory["export_omissions"], &expA)
	if apiOmissionListed(expB, want) || !apiOmissionListed(expA, want) || len(expA) != len(expB)+1 {
		t.Errorf("OpenAPI export_omissions %+v -> %+v", expB, expA)
	}
	if !apiReadSameJSON(t, db0.Paths["/other"]["get"]["parameters"], da.Paths["/other"]["get"]["parameters"]) {
		t.Errorf("the other operation's parameters changed")
	}
	for _, op := range []string{"/things", "/other"} {
		sb, sa := db0.Paths[op]["get"]["security"], da.Paths[op]["get"]["security"]
		if len(sa) == 0 || string(sa) == "[]" || !apiReadSameJSON(t, sb, sa) {
			t.Errorf("OpenAPI security of %s: %s -> %s", op, sb, sa)
		}
	}
	paramsOf := func(raw json.RawMessage) map[string]json.RawMessage {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		m := map[string]json.RawMessage{}
		for _, p := range list {
			var n struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(p, &n)
			m[n.Name] = p
		}
		return m
	}
	tb, ta := paramsOf(db0.Paths["/things"]["get"]["parameters"]), paramsOf(da.Paths["/things"]["get"]["parameters"])
	if !apiReadSameJSON(t, tb["ok"], ta["ok"]) {
		t.Errorf("the valid sibling's OpenAPI parameter changed:\n%s\n%s", tb["ok"], ta["ok"])
	}
	var q map[string]any
	if err := json.Unmarshal(ta["q"], &q); err != nil {
		t.Fatal(err)
	}
	if s, _ := json.Marshal(q["schema"]); string(s) != "{}" || q["required"] != nil || q["x-artex-requiredness"] != "unknown" {
		t.Errorf("the corrupt OpenAPI parameter is not unknown: %v", q)
	}

	// ---- graph JSON, SVG, operations CSV: no schema, no manifest of withheld schemas, so no byte changes ----
	for _, k := range []string{"graph", "svg", "ops_csv"} {
		if before[k] != after[k] {
			t.Errorf("%s changed with a stored schema claim it does not carry", k)
		}
	}
	var g apiGraphExport
	if err := json.Unmarshal([]byte(after["graph"]), &g); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range g.Graph.Nodes {
		found = found || n.ID == bad
	}
	if !found {
		t.Errorf("graph.json lost the corrupt parameter's node")
	}
	for _, o := range g.Omitted {
		if o.Entity == "parameter_schema" || o.Entity == "operation_auth" {
			t.Errorf("graph.json lists a claim omission it has no claims for: %+v", o)
		}
	}
	if !strings.Contains(after["svg"], fmt.Sprintf("%d records omitted from the graph", len(g.Omitted))) {
		t.Errorf("the SVG omission count is not the graph projection's (%d)", len(g.Omitted))
	}

	// ---- parameters CSV: the corrupt row is unknown, every other row and cell is unchanged ----
	header, rowsB := apiCSVParse(t, before["param_csv"], apiCSVParameterColumns)
	_, rowsA := apiCSVParse(t, after["param_csv"], apiCSVParameterColumns)
	col := apiCSVIndex(header)
	if len(rowsA) != len(rowsB) || len(rowsA) != 3 {
		t.Fatalf("CSV rows %d -> %d", len(rowsB), len(rowsA))
	}
	claimCols := map[int]bool{col["requiredness"]: true, col["type_documented"]: true, col["type_observed"]: true, col["type_conflict"]: true}
	for i := range rowsA {
		rb, ra := rowsB[i], rowsA[i]
		if ra[col["parameter_id"]] != bad {
			if !reflect.DeepEqual(rb, ra) {
				t.Errorf("a valid CSV row changed: %v -> %v", rb, ra)
			}
			continue
		}
		if ra[col["requiredness"]] != "not_exported" || ra[col["type_documented"]] != "" || ra[col["type_observed"]] != "" || ra[col["type_conflict"]] != "false" {
			t.Errorf("the corrupt CSV row is not unknown: %v", ra)
		}
		for c := range ra {
			if !claimCols[c] && ra[c] != rb[c] {
				t.Errorf("the corrupt CSV row changed column %s: %q -> %q", header[c], rb[c], ra[c])
			}
		}
	}
}
