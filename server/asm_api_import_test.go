package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue 394 (parent 321/314): an offline OpenAPI import is stored as one documented revision in one transaction, and a
// rejected or failed import leaves no row. Synthetic data only. The DB tests need ARTEX_PG_DSN.

const asmImportSentinel = "SENTINEL-IMPORT-VALUE-9931"

// asmImportDoc is a valid OpenAPI 3.1 document that carries the sentinel in every inert place (example, examples,
// default, enum, description, servers, externalDocs, vendor extension, security scheme, callback, webhook), a
// secret-like property and header name, and a path whose literal segment looks like a value.
const asmImportDoc = `{"openapi":"3.1.0",
 "info":{"title":"t","version":"1","description":"` + asmImportSentinel + `"},
 "servers":[{"url":"https://` + asmImportSentinel + `.example.test/"}],
 "externalDocs":{"url":"https://` + asmImportSentinel + `.example.test/docs"},
 "x-note":"` + asmImportSentinel + `",
 "components":{
  "securitySchemes":{"k":{"type":"apiKey","name":"X-` + asmImportSentinel + `","in":"header"}},
  "schemas":{"Order":{"type":"object","required":["id"],"properties":{
   "id":{"type":"integer","example":"` + asmImportSentinel + `","default":"` + asmImportSentinel + `"},
   "status":{"type":"string","enum":["` + asmImportSentinel + `"]},
   "api_token":{"type":"string","example":"` + asmImportSentinel + `"}}}}},
 "paths":{
  "/orders/{orderId}":{
   "parameters":[{"name":"orderId","in":"path","required":true,"schema":{"type":"string","example":"` + asmImportSentinel + `"}}],
   "get":{"description":"` + asmImportSentinel + `",
    "parameters":[{"name":"expand","in":"query","schema":{"type":"string","default":"` + asmImportSentinel + `"},"examples":{"a":{"value":"` + asmImportSentinel + `"}}},
     {"name":"X-Auth-Token","in":"header","schema":{"type":"string"},"example":"` + asmImportSentinel + `"}],
    "responses":{"200":{"description":"` + asmImportSentinel + `",
     "headers":{"X-Rate-Limit":{"schema":{"type":"integer","example":"` + asmImportSentinel + `"}}},
     "content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"},"example":{"id":"` + asmImportSentinel + `"}}}}}},
   "post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"},"examples":{"x":{"value":"` + asmImportSentinel + `"}}}}},
    "responses":{"201":{"description":"ok"}},"security":[{"k":[]}],"callbacks":{"cb":{"` + asmImportSentinel + `":{}}}}},
  "/admin/12345678abcdef0123456789":{"get":{"responses":{"200":{"description":"x"}}}}},
 "webhooks":{"` + asmImportSentinel + `":{}}}`

// asmImportTables are all tables of the API inventory (migrations 5012, 5013 and 5019); every one has a schedule_id column.
var asmImportTables = []string{"asm_api_sources", "asm_api_source_revisions", "asm_api_origins", "asm_api_operations", "asm_api_parameters",
	"asm_api_operation_observations", "asm_api_parameter_observations", "asm_api_revision_changes", "asm_api_schema_claims", "asm_api_claim_changes",
	"asm_api_operation_claims", "asm_api_operation_claim_changes"}

func asmImportCounts(t *testing.T, pg *db.DB, schedule int64) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tbl := range asmImportTables {
		out[tbl] = apiCount(t, pg, tbl, schedule)
	}
	return out
}

func asmImportAssertEmpty(t *testing.T, pg *db.DB, schedule int64, what string) {
	t.Helper()
	for tbl, n := range asmImportCounts(t, pg, schedule) {
		if n != 0 {
			t.Errorf("%s: %d rows in %s, want 0", what, n, tbl)
		}
	}
}

// asmImportSweep returns every inventory row of the schedule as text, all twelve tables.
func asmImportSweep(t *testing.T, pg *db.DB, schedule int64) string {
	t.Helper()
	var sb strings.Builder
	for _, tbl := range asmImportTables {
		rows, err := pg.Query(`SELECT row_to_json(t)::text FROM `+tbl+` t WHERE schedule_id=$1`, schedule)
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

func asmImportMapping(schedule int64) asm.APIOriginIdentity {
	return asm.APIOriginIdentity{ScheduleID: schedule, Scheme: "https", Host: "www.asm-t.example", BasePath: "/api"}
}

// asmImportLetters spells i with letters only, so generated paths never look like values to the path policy.
func asmImportLetters(i int) string {
	s := ""
	for {
		s = string(rune('a'+i%26)) + s
		i /= 26
		if i == 0 {
			return s
		}
		i--
	}
}

func TestOfflineImportStoresDocumentedRevisionAndReplays(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.sched.ID
	mapping := asmImportMapping(sid)
	rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmImportDoc), mapping)
	if err != nil {
		t.Fatal(err)
	}
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	ops, _, err := pg.ListAPIOperations(ctx, sid, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]db.APIOperationRow{}
	for _, o := range ops {
		got[o.Method+" "+o.SafePath] = o
	}
	if len(ops) != 2 || got["GET /orders/{orderId}"].ID == "" || got["POST /orders/{orderId}"].ID == "" {
		t.Fatalf("operations %+v", ops)
	}
	nparams := 0
	for _, o := range ops {
		// Documented facts only: the observed side is never written by an import.
		if o.Kind != asm.APIDeclaredTemplate || o.OriginID != org.ID || o.ServiceID != org.ID || o.DocumentedFirstAt == nil || o.DocumentedLastAt == nil ||
			o.ObservedFirstAt != nil || o.ObservedLastAt != nil {
			t.Fatalf("operation %+v", o)
		}
		ps, _, err := pg.ListAPIParameters(ctx, sid, o.ID, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p.DocumentedFirstAt == nil || p.ObservedFirstAt != nil {
				t.Fatalf("parameter %+v", p)
			}
		}
		nparams += len(ps)
	}
	get, _, _ := pg.ListAPIParameters(ctx, sid, got["GET /orders/{orderId}"].ID, "", 200)
	have := map[string]bool{}
	for _, p := range get {
		b, _ := json.Marshal(p.BodyPath)
		have[p.Direction+"|"+p.ResponseSelector+"|"+p.Location+"|"+p.Name+"|"+p.MediaType+"|"+string(b)] = true
	}
	for _, want := range []string{"request||path|orderId||[]", "request||query|expand||[]", "response|200|header|x-rate-limit||[]",
		`response|200|body||application/json|[]`, `response|200|body||application/json|[{"Kind":"property","Name":"id"}]`} {
		if !have[want] {
			t.Errorf("GET parameter %s missing in %v", want, have)
		}
	}
	// GET: path, query, response header and three response body nodes; POST: path and three request body nodes.
	if nparams != 10 {
		t.Errorf("%d parameters, want 10", nparams)
	}

	// Provenance: one documented, partial revision of the origin's import source, named by the returned id.
	src := "import-" + org.ID
	revs, _, err := pg.ListAPISourceRevisions(ctx, sid, src, 0, 10)
	if err != nil || len(revs) != 1 {
		t.Fatalf("revisions %v %+v", err, revs)
	}
	r := revs[0]
	if r.RevisionID != rid || r.SourceKind != "specification" || r.FactKind != "documented" || r.Coverage != "partial" ||
		r.ParserRevision != "offline-openapi-2" || r.PolicyRevision != asmImportPolicyRevision || r.RunID != nil ||
		r.Operations != 2 || r.Parameters != 10 || r.ScopeRevision == "" {
		t.Fatalf("revision %+v (id %s)", r, rid)
	}

	// Replay: the same document is the same revision and changes nothing, even with other whitespace.
	before := asmImportCounts(t, pg, sid)
	before["dump"] = len(asmImportSweep(t, pg, sid))
	for _, doc := range []string{asmImportDoc, " \n" + asmImportDoc + "\n"} {
		again, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc), mapping)
		if err != nil || again != rid {
			t.Fatalf("replay: %q %v, want %q", again, err, rid)
		}
		after := asmImportCounts(t, pg, sid)
		after["dump"] = len(asmImportSweep(t, pg, sid))
		for k, n := range before {
			if after[k] != n {
				t.Errorf("replay changed %s: %d -> %d", k, n, after[k])
			}
		}
	}
	if revs, _, _ := pg.ListAPISourceRevisions(ctx, sid, src, 0, 10); len(revs) != 1 || revs[0].Seq != 1 {
		t.Errorf("ledger after the replay: %+v", revs)
	}
}

func TestOfflineImportSecretSentinelNeverStored(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	pg, sid := f.s.m.pg, f.sched.ID
	if _, err := f.s.asmImportOfflineOpenAPI(context.Background(), sid, []byte(asmImportDoc), asmImportMapping(sid)); err != nil {
		t.Fatal(err)
	}
	dump := strings.ToLower(asmImportSweep(t, pg, sid))
	if !strings.Contains(dump, "orderid") {
		t.Fatalf("the sweep saw no import:\n%s", dump)
	}
	for _, bad := range []string{asmImportSentinel, "api_token", "x-auth-token", "/admin/", "12345678abcdef", "example.test", "callbacks", "webhooks"} {
		if strings.Contains(dump, strings.ToLower(bad)) {
			t.Fatalf("%q is in the inventory:\n%s", bad, dump)
		}
	}
}

func TestOfflineImportRejectedPersistsNothing(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	other := newASMFixtureWith(t, "", nil)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.sched.ID

	var many strings.Builder
	many.WriteString(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{`)
	for i := 0; i < 2001; i++ { // one operation over the 2,000 ceiling
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `"/%s":{"get":{}}`, asmImportLetters(i))
	}
	many.WriteString(`}}`)
	huge := `{"openapi":"3.1.0","info":{"title":"t","version":"1","description":"` + asmImportSentinel + strings.Repeat("a", 2<<20) + `"},"paths":{}}`
	deep := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"content":{"application/json":{"schema":` +
		strings.Repeat(`{"type":"object","properties":{"a":`, 70) + `{}` + strings.Repeat(`}}`, 70) + `}}}}}}}}`
	docs := map[string]string{
		"oversized":      huge,
		"operations":     many.String(),
		"nesting":        deep,
		"duplicate_key":  `{"openapi":"3.1.0","openapi":"3.0.0","info":{"title":"` + asmImportSentinel + `","version":"1"},"paths":{}}`,
		"trailing_data":  asmImportDoc + `{"x":"` + asmImportSentinel + `"}`,
		"invalid_json":   `{"openapi":"3.1.0","paths":{"/a":` + asmImportSentinel,
		"swagger_2":      `{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{}}`,
		"invalid_utf8":   "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"\xff\xfe\",\"version\":\"1\"},\"paths\":{}}",
		"empty_document": ``,
	}
	for name, doc := range docs {
		rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc), asmImportMapping(sid))
		if err == nil || rid != "" {
			t.Errorf("%s: accepted (%q)", name, rid)
			continue
		}
		if strings.Contains(err.Error(), asmImportSentinel) {
			t.Errorf("%s: the error echoes the document: %v", name, err)
		}
		asmImportAssertEmpty(t, pg, sid, name)
	}

	// Mappings: another schedule's origin, an excluded or foreign host, an excluded or not owned address.
	mappings := map[string]asm.APIOriginIdentity{
		"cross_schedule": asmImportMapping(other.sched.ID),
		"excluded_name":  {ScheduleID: sid, Scheme: "https", Host: "secret.asm-t.example"},
		"foreign_name":   {ScheduleID: sid, Scheme: "https", Host: "other.example"},
		"excluded_ip":    {ScheduleID: sid, Scheme: "https", Host: "203.0.113.99"},
		"foreign_ip":     {ScheduleID: sid, Scheme: "https", Host: "198.51.100.7"},
		"excluded_vhost": {ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", VHost: "secret.asm-t.example"},
		"no_schedule":    {ScheduleID: 0, Scheme: "https", Host: "www.asm-t.example"},
	}
	for name, m := range mappings {
		if _, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmImportDoc), m); err == nil {
			t.Errorf("%s: accepted", name)
		}
		asmImportAssertEmpty(t, pg, sid, name)
		asmImportAssertEmpty(t, pg, other.sched.ID, name)
	}
	if _, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmImportDoc), asmImportMapping(other.sched.ID)); !errors.Is(err, errASMImportMapping) {
		t.Errorf("cross-schedule mapping: %v, want %v", err, errASMImportMapping)
	}
	// The same mapping in the schedule's own call is accepted: the refusals above are not a broken fixture.
	if _, err := f.s.asmImportOfflineOpenAPI(ctx, other.sched.ID, []byte(asmImportDoc), asmImportMapping(other.sched.ID)); err != nil {
		t.Fatalf("own mapping: %v", err)
	}
	asmImportAssertEmpty(t, pg, sid, "after the other schedule's import")
	// A schedule that does not exist.
	if _, err := f.s.asmImportOfflineOpenAPI(ctx, 1<<40, []byte(asmImportDoc), asmImportMapping(1<<40)); !errors.Is(err, errASMImportSchedule) {
		t.Errorf("missing schedule: %v", err)
	}
}

// A failure inside the ingest transaction, after the source row, the origin, the operations and the parameters were
// written, rolls everything back. The fault is a trigger on the ledger insert, limited to this schedule, so it hits the
// real import path in the middle of its transaction.
func TestOfflineImportFaultMidIngestRollsBack(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.sched.ID
	fn := fmt.Sprintf("asm_import_fault_%d", sid)
	if _, err := pg.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.schedule_id = ` + fmt.Sprint(sid) + ` THEN RAISE EXCEPTION 'injected import fault'; END IF;
  RETURN NEW;
END $$`); err != nil {
		t.Fatal(err)
	}
	drop := func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON asm_api_source_revisions`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	}
	t.Cleanup(drop)
	if _, err := pg.Exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON asm_api_source_revisions FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}
	rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmImportDoc), asmImportMapping(sid))
	if err == nil || rid != "" || !errors.Is(err, errASMImportStore) {
		t.Fatalf("import with the fault: %q %v", rid, err)
	}
	if strings.Contains(err.Error(), "injected") {
		t.Errorf("a driver message reached the caller: %v", err)
	}
	asmImportAssertEmpty(t, pg, sid, "after the fault")
	drop()
	// The next, healthy import is the first revision: the failure consumed no sequence number.
	rid, err = f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmImportDoc), asmImportMapping(sid))
	if err != nil {
		t.Fatal(err)
	}
	org, _ := asm.NewAPIOrigin(asmImportMapping(sid))
	revs, _, err := pg.ListAPISourceRevisions(ctx, sid, "import-"+org.ID, 0, 10)
	if err != nil || len(revs) != 1 || revs[0].Seq != 1 || revs[0].RevisionID != rid {
		t.Fatalf("ledger after the fault: %v %+v", err, revs)
	}
}

func TestOfflineImportPathPolicyAndRevisionID(t *testing.T) {
	for p, want := range map[string]bool{
		"/orders/{orderId}": true, "/v1/users": true, "/a/{id}/b": true, "/items/{1234567890}": true,
		"/reset/12345": false, "/admin/deadbeefdeadbeefdeadbeef": false, "/u/123e4567-e89b-12d3-a456-426614174000": false,
	} {
		if got := asmImportPathPolicy(p); got != want {
			t.Errorf("path %q: %v, want %v", p, got, want)
		}
	}
	org, err := asm.NewAPIOrigin(asmImportMapping(7))
	if err != nil {
		t.Fatal(err)
	}
	scope, op, p1, p2 := strings.Repeat("d", 64), strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	a, err := asmImportRevisionID(org.ID, scope, asm.OfflineOpenAPIParserVersion, []string{op}, []string{p1, p2}, nil)
	if err != nil || len(a) > 128 {
		t.Fatalf("%q %v", a, err)
	}
	// A result without claims keys exactly as before claims were carried (golden id of the pre-claims function, under the
	// parser revision it ran with), so an import stored by an older binary of the same parser replays as a no-op. The
	// parser revision is keyed: offline-openapi/2 gives every document one new id once.
	if old, err := asmImportRevisionID(org.ID, scope, "offline-openapi/1", []string{op}, []string{p1, p2}, nil); err != nil ||
		old != "imp-387117e38525dc621bae6d0f040547a542bf284e" {
		t.Errorf("claim-less revision id %q %v, want the pre-claims id", old, err)
	}
	if b, _ := asmImportRevisionID(org.ID, scope, asm.OfflineOpenAPIParserVersion, []string{op}, []string{p2, p1}, map[string][]db.APIIngestClaim{}); a != b {
		t.Error("an empty claim map changed the id")
	}
	if b, _ := asmImportRevisionID(org.ID, scope, asm.OfflineOpenAPIParserVersion, []string{op}, []string{p2, p1}, nil); a != b {
		t.Error("member order changed the id")
	}
	for name, args := range map[string][3]string{
		"other scope": {strings.Repeat("e", 64), asm.OfflineOpenAPIParserVersion, p2}, "other parser": {scope, "offline-openapi/1", p2},
		"other params": {scope, asm.OfflineOpenAPIParserVersion, strings.Repeat("f", 64)},
	} {
		if id, err := asmImportRevisionID(org.ID, args[0], args[1], []string{op}, []string{p1, args[2]}, nil); err != nil || id == a {
			t.Errorf("%s: %q %v", name, id, err)
		}
	}
	// A document value is not an identity key and is refused, never keyed.
	if _, err := asmImportRevisionID(org.ID, scope, asm.OfflineOpenAPIParserVersion, []string{op}, []string{asmImportSentinel}, nil); err == nil {
		t.Error("a document value reached the revision id")
	}
}
