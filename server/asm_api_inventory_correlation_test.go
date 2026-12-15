package server

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Tests of the derived observed/declared correlation (#431 requirement 2). They use the fixture of the API inventory
// tests and need PostgreSQL (ARTEX_PG_DSN).

// apiCorrScan ingests scan-shaped observed operations (root origin's service, absolute path) of one schedule.
func apiCorrScan(t *testing.T, pg *db.DB, sid int64, host string, revision string, ops ...[2]string) []string {
	t.Helper()
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"}
	root, err := asm.NewAPIOrigin(origin)
	if err != nil {
		t.Fatal(err)
	}
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "scan-" + root.ID, SourceKind: "observation", RevisionID: revision,
		ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "partial", ObservedAt: time.Unix(1700000100, 0).UTC()}
	var ids []string
	for _, op := range ops {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: root.ID, Method: op[0], Kind: asm.APIObservedSafePath, SafePath: op[1]}
		id, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: &origin, EvidenceRef: "ev-scan"})
	}
	if _, err := pg.IngestAPIRevision(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	return ids
}

func apiCorrJSON(t *testing.T, f *apiInvFixture, path string) map[string]any {
	t.Helper()
	w := f.get(t, path)
	if w.Code != 200 {
		t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
	}
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func apiCorrEdges(list []any) [][3]string {
	var out [][3]string
	for _, e := range list {
		m := e.(map[string]any)
		if m["kind"] == "observed_as" {
			out = append(out, [3]string{m["from"].(string), m["to"].(string), "observed_as"})
		}
	}
	return out
}

func TestASMAPIInventoryCorrelation(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	const host = "www.asm-t.example"
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/api/v2"}
	policy := asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(asmClaimsDoc), asm.DefaultOfflineOpenAPILimits(), mapping, policy)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, imp); err != nil {
		t.Fatal(err)
	}
	getDecl, postDecl := res.Operations[0].ID, res.Operations[1].ID
	if res.Operations[0].Method != "GET" || res.Operations[1].Method != "POST" || res.Operations[0].Path != "/items/{itemId}" {
		t.Fatalf("import fixture changed: %+v", res.Operations)
	}
	// A scan of the same operation, a different method on the same path and a path outside every template.
	scans := apiCorrScan(t, pg, sid, host, strings.Repeat("e", 64), [2]string{"GET", "/api/v2/items/42"}, [2]string{"PUT", "/api/v2/items/42"},
		[2]string{"GET", "/api/v2/other"})
	scan, put, other := scans[0], scans[1], scans[2]
	// Another schedule has only the scan: a correlation never crosses schedules.
	bScan := apiCorrScan(t, pg, f.b, host, strings.Repeat("f", 64), [2]string{"GET", "/api/v2/items/42"})[0]
	base := f.base(sid)

	// Read API operation detail.
	corrOf := func(schedule int64, op string) map[string]any {
		t.Helper()
		v := apiCorrJSON(t, f, f.base(schedule)+"/operations/"+op)
		c, _ := v["correlation"].(map[string]any)
		return c
	}
	if c := corrOf(sid, scan); c["declared_by"] != getDecl || c["basis"] != asm.APICorrelationTemplate || c["reason"] != nil {
		t.Fatalf("scan correlation %v", c)
	}
	if c := corrOf(sid, getDecl); !reflect.DeepEqual(c["observed_as"], []any{scan}) || c["declared_by"] != nil {
		t.Fatalf("declared correlation %v", c)
	}
	for _, op := range []string{postDecl, put, other} {
		if c := corrOf(sid, op); c != nil {
			t.Errorf("operation %s has correlation %v", op[:8], c)
		}
	}
	if c := corrOf(f.b, bScan); c != nil {
		t.Errorf("other schedule's scan has correlation %v", c)
	}

	// graph.json: the identities stay separate (five operation nodes) and are linked by exactly one edge.
	g := apiCorrJSON(t, f, base+"/graph.json")
	graph := g["graph"].(map[string]any)
	nodes := 0
	for _, n := range graph["nodes"].([]any) {
		if n.(map[string]any)["kind"] == "operation" {
			nodes++
		}
	}
	if edges := apiCorrEdges(graph["edges"].([]any)); nodes != 5 || !reflect.DeepEqual(edges, [][3]string{{getDecl, scan, "observed_as"}}) {
		t.Fatalf("graph: %d operations, observed_as %v", nodes, edges)
	}
	if _, ok := g["correlation_omissions"]; ok {
		t.Errorf("graph has correlation_omissions: %v", g["correlation_omissions"])
	}

	// Canonical export: five operations, the edge once, the correlation on both operations.
	canon := apiCorrJSON(t, f, base+"/api_inventory.json")
	byID := map[string]map[string]any{}
	for _, o := range canon["operations"].([]any) {
		m := o.(map[string]any)
		byID[m["id"].(string)] = m
	}
	if len(byID) != 5 || !reflect.DeepEqual(apiCorrEdges(canon["relationships"].([]any)), [][3]string{{getDecl, scan, "observed_as"}}) {
		t.Fatalf("canonical: %d operations, relationships %v", len(byID), canon["relationships"])
	}
	if c := byID[scan]["correlation"].(map[string]any); c["declared_by"] != getDecl {
		t.Errorf("canonical scan correlation %v", c)
	}
	if _, ok := byID[postDecl]["correlation"]; ok {
		t.Errorf("canonical POST has a correlation")
	}
	// A selection of the root service names the counterpart but carries no edge to a record outside the export.
	root, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	sel := apiCorrJSON(t, f, base+"/api_inventory.json?service="+root.ID)
	if edges := apiCorrEdges(sel["relationships"].([]any)); len(edges) != 0 {
		t.Errorf("selection has edges %v", edges)
	}
	for _, o := range sel["operations"].([]any) {
		m := o.(map[string]any)
		if m["id"] == scan && m["correlation"].(map[string]any)["declared_by"] != getDecl {
			t.Errorf("selected scan correlation %v", m["correlation"])
		}
	}

	// CSV: the counterpart column.
	h, rows := apiCSVParse(t, f.get(t, base+"/api_operations.csv").Body.String(), apiCSVOperationColumns)
	ix := apiCSVIndex(h)
	cells := map[string]string{}
	for _, r := range rows {
		cells[r[ix["operation_id"]]] = r[ix["correlated_operation_ids"]]
	}
	if want := map[string]string{scan: getDecl, getDecl: scan, postDecl: "", put: "", other: ""}; !reflect.DeepEqual(cells, want) {
		t.Fatalf("csv correlated_operation_ids %v, want %v", cells, want)
	}

	// OpenAPI: each origin's document is unchanged, and no operation is in both.
	paths := func(origin string) []string {
		t.Helper()
		doc := apiCorrJSON(t, f, base+"/openapi.json?origin="+origin)
		var out []string
		for p, item := range doc["paths"].(map[string]any) {
			for m, op := range item.(map[string]any) {
				out = append(out, m+" "+p+" "+op.(map[string]any)["x-artex-id"].(string))
			}
		}
		sort.Strings(out)
		return out
	}
	if got, want := paths(res.Origin.ID), []string{"get /items/{itemId} " + getDecl, "post /items/{itemId} " + postDecl}; !reflect.DeepEqual(got, want) {
		t.Errorf("base-path document %v, want %v", got, want)
	}
	if got, want := paths(root.ID), []string{"get /api/v2/items/42 " + scan, "get /api/v2/other " + other, "put /api/v2/items/42 " + put}; !reflect.DeepEqual(got, want) {
		t.Errorf("root document %v, want %v", got, want)
	}

	// Schedule a has no base-path import keyed by its origin: no correlation anywhere in its exports.
	for _, p := range []string{"/graph.json", "/api_inventory.json", "/operations/" + f.aOps[0]} {
		if body := f.get(t, f.base(f.a)+p).Body.String(); strings.Contains(body, "correlation") || strings.Contains(body, "observed_as") {
			t.Errorf("%s of a root schedule mentions a correlation", p)
		}
	}

	// A group over the correlation bound is not correlated in part: its operations say why, no edge.
	old := apiCorrelationMaxOperations
	apiCorrelationMaxOperations = 2
	t.Cleanup(func() { apiCorrelationMaxOperations = old })
	if c := corrOf(sid, scan); c["reason"] != apiCorrelationTruncated || c["declared_by"] != nil {
		t.Errorf("truncated correlation %v", c)
	}
	g = apiCorrJSON(t, f, base+"/graph.json")
	om, _ := g["correlation_omissions"].([]any)
	if edges := apiCorrEdges(g["graph"].(map[string]any)["edges"].([]any)); len(edges) != 0 || len(om) != 5 {
		t.Errorf("truncated graph edges %v, omissions %v", edges, om)
	}
}

// Two declared templates that both match the scanned path: no link, the reason and candidates are listed.
func TestASMAPIInventoryCorrelationAmbiguous(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	const host = "amb.asm-t.example"
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/api/v2"}
	org, err := asm.NewAPIOrigin(origin)
	if err != nil {
		t.Fatal(err)
	}
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "spec-amb", SourceKind: "specification", RevisionID: strings.Repeat("a", 64),
		ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "complete", ObservedAt: time.Unix(1700000000, 0).UTC()}
	var decl []string
	for _, p := range []string{"/orders/{id}", "/orders/latest"} {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: org.ID, Method: http.MethodGet, Kind: asm.APIDeclaredTemplate, SafePath: p}
		id, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		decl = append(decl, id)
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: &origin, EvidenceRef: "ev-spec"})
	}
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	sort.Strings(decl)
	scan := apiCorrScan(t, pg, sid, host, strings.Repeat("b", 64), [2]string{"GET", "/api/v2/orders/latest"})[0]
	base := f.base(sid)
	v := apiCorrJSON(t, f, base+"/operations/"+scan)
	c, _ := v["correlation"].(map[string]any)
	if c["reason"] != asm.APICorrelationAmbiguousTemplate || c["declared_by"] != nil || !reflect.DeepEqual(c["candidates"], []any{decl[0], decl[1]}) {
		t.Fatalf("ambiguous correlation %v", c)
	}
	for _, d := range decl {
		if v := apiCorrJSON(t, f, base+"/operations/"+d); v["correlation"] != nil {
			t.Errorf("declared %s has correlation %v", d[:8], v["correlation"])
		}
	}
	g := apiCorrJSON(t, f, base+"/graph.json")
	om, _ := g["correlation_omissions"].([]any)
	if edges := apiCorrEdges(g["graph"].(map[string]any)["edges"].([]any)); len(edges) != 0 || len(om) != 1 ||
		om[0].(map[string]any)["id"] != scan || om[0].(map[string]any)["reason"] != asm.APICorrelationAmbiguousTemplate {
		t.Fatalf("ambiguous graph edges %v omissions %v", edges, om)
	}
	h, rows := apiCSVParse(t, f.get(t, base+"/api_operations.csv").Body.String(), apiCSVOperationColumns)
	col := apiCSVIndex(h)["correlated_operation_ids"]
	for _, r := range rows {
		if r[col] != "" {
			t.Errorf("ambiguous csv row %v", r)
		}
	}
}

// apiCorrImport imports the claims document under the /api/v2 base path of host, then scans GET /api/v2/items/<n> on
// the root origin of host. It returns the declared GET and the scanned operation.
func apiCorrImport(t *testing.T, pg *db.DB, sid int64, host, revision, scanRevision string, n int) (string, string) {
	t.Helper()
	ctx := context.Background()
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/api/v2"}
	policy := asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(asmClaimsDoc), asm.DefaultOfflineOpenAPILimits(), mapping, policy)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := asmImportRevision(res, mapping, revision, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, imp); err != nil {
		t.Fatal(err)
	}
	scan := apiCorrScan(t, pg, sid, host, scanRevision, [2]string{"GET", "/api/v2/items/" + strconv.Itoa(n)})[0]
	return res.Operations[0].ID, scan
}

// An authority group over the bound truncates only its own operations; another host's group still links.
func TestASMAPIInventoryCorrelationGroupBound(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, sid := f.s.m.pg, f.e
	bigDecl, bigScan := apiCorrImport(t, pg, sid, "big.asm-t.example", strings.Repeat("1", 64), strings.Repeat("2", 64), 1)
	extra := apiCorrScan(t, pg, sid, "big.asm-t.example", strings.Repeat("3", 64), [2]string{"GET", "/x1"}, [2]string{"GET", "/x2"})
	smallDecl, smallScan := apiCorrImport(t, pg, sid, "small.asm-t.example", strings.Repeat("4", 64), strings.Repeat("5", 64), 2)
	// big: 2 declared + 3 observed = 5 > 3; small: 2 declared + 1 observed = 3.
	old := apiCorrelationMaxOperations
	apiCorrelationMaxOperations = 3
	t.Cleanup(func() { apiCorrelationMaxOperations = old })
	base := f.base(sid)
	for _, op := range append([]string{bigDecl, bigScan}, extra...) {
		v := apiCorrJSON(t, f, base+"/operations/"+op)
		if c, _ := v["correlation"].(map[string]any); c["reason"] != apiCorrelationTruncated || c["declared_by"] != nil || c["observed_as"] != nil {
			t.Errorf("big group operation %s correlation %v", op[:8], c)
		}
	}
	if c, _ := apiCorrJSON(t, f, base+"/operations/"+smallScan)["correlation"].(map[string]any); c["declared_by"] != smallDecl || c["reason"] != nil {
		t.Errorf("small scan correlation %v", c)
	}
	canon := apiCorrJSON(t, f, base+"/api_inventory.json")
	if edges := apiCorrEdges(canon["relationships"].([]any)); !reflect.DeepEqual(edges, [][3]string{{smallDecl, smallScan, "observed_as"}}) {
		t.Errorf("canonical edges %v", edges)
	}
	truncated := 0
	for _, o := range canon["operations"].([]any) {
		m := o.(map[string]any)
		if c, ok := m["correlation"].(map[string]any); ok && c["reason"] == apiCorrelationTruncated {
			truncated++
		}
	}
	if truncated != 5 {
		t.Errorf("%d truncated operations, want the 5 of the big group", truncated)
	}
}

// A large root-only schedule (over every bound) carries no correlation field and no truncation reason anywhere.
func TestASMAPIInventoryCorrelationLargeRootOnly(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, sid := f.s.m.pg, f.e
	n := apiCorrelationMaxOperations + 100
	first := apiCorrBulkRoot(t, pg, sid, "root.asm-t.example", n)
	base := f.base(sid)
	for _, p := range []string{"/graph.json", "/operations/" + first, "/api_inventory.json?operation=" + first, "/api_operations.csv?operation=" + first} {
		w := f.get(t, base+p)
		if w.Code != 200 {
			t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
		}
		if body := w.Body.String(); strings.Contains(body, `"correlation`) || strings.Contains(body, "observed_as") || strings.Contains(body, apiCorrelationTruncated) {
			t.Errorf("%s of a root-only schedule mentions a correlation", p)
		}
	}
}

// apiCorrBulkRoot stores n observed GET operations on the root origin of host straight in the tables (the projection
// verifies keys, so they are real keys) and returns the first operation id.
func apiCorrBulkRoot(t *testing.T, pg *db.DB, sid int64, host string, n int) string {
	t.Helper()
	root, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO asm_api_origins (schedule_id, origin_id, scheme, host, port, base_path, vhost, first_seen_at, last_seen_at)
VALUES ($1, $2, 'https', $3, 443, '/', '', now(), now())`, sid, root.ID, root.Host); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, n)
	paths := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: root.ID, Method: "GET", Kind: asm.APIObservedSafePath, SafePath: "/api/v2/items/" + strconv.Itoa(i)}
		id, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		ids, paths = append(ids, id), append(paths, ident.SafePath)
	}
	if _, err := pg.Exec(`INSERT INTO asm_api_operations (schedule_id, operation_id, service_id, origin_id, method, kind, safe_path, observed_first_at, observed_last_at)
SELECT $1, i.id, $2, $2, 'GET', 'observed_safe_path', i.path, now(), now() FROM unnest($3::text[], $4::text[]) AS i(id, path)`,
		sid, root.ID, apiCorrTextArray(ids), apiCorrTextArray(paths)); err != nil {
		t.Fatal(err)
	}
	return ids[0]
}

// apiCorrTextArray is a text[] literal of values without quotes, commas or braces.
func apiCorrTextArray(v []string) string { return "{" + strings.Join(v, ",") + "}" }
