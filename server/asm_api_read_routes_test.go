package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Tests of the per-operation read routes of #486 (asm_api_read_routes.go). They use the fixture of slice 1 (two schedules
// with data, one empty, the sentinel stored where a leak would come from) plus a schedule with claims, auth claims, claim
// changes and several sources of one operation. They need PostgreSQL (ARTEX_PG_DSN).

type apiReadData struct {
	sid      int64
	op1, op2 string // op1 has claims from two specifications and an observation; op2 none
	empty    string // an operation without parameters
	q1, root string // the query parameter and the response body root of op1
	q2       string // the query parameter of op2
	t1, t2   time.Time
}

func apiReadSetup(t *testing.T, f *apiInvFixture) apiReadData {
	t.Helper()
	pg, ctx := f.s.m.pg, context.Background()
	d := apiReadData{sid: apiInvCreateSchedule(t, f, "asm-apiinv-read")}
	claim := func(kind, value, conf string) db.APIIngestClaim {
		return db.APIIngestClaim{Kind: kind, Value: value, Confidence: conf}
	}
	auth := func(tok string) db.APIIngestClaim { return claim(asm.APIOperationClaimKindAuth, tok, "high") }
	// r1 then r2 of one imported specification: r2 retypes the query parameter and adds an auth alternative.
	r1, ops := apiInvRevision(t, d.sid, "import-o1", "specification", "r1", "complete", "svcR", "q", []int{1, 2}, true)
	d.op1, d.op2 = ops[0], ops[1]
	r1.Operations[0].Claims = []db.APIIngestClaim{auth("http-bearer")}
	r1.Parameters[0].Claims = []db.APIIngestClaim{claim("type", "string", "medium"), claim("constraint", "max_length=77", "medium")}
	r1.Parameters[1].Claims = []db.APIIngestClaim{claim("type", "object", "medium")}
	d.t1 = r1.ObservedAt
	if _, err := pg.IngestAPIRevision(ctx, r1); err != nil {
		t.Fatal(err)
	}
	r2, _ := apiInvRevision(t, d.sid, "import-o1", "specification", "r2", "complete", "svcR", "q", []int{1, 2}, true)
	r2.ObservedAt = r1.ObservedAt.Add(time.Hour)
	d.t2 = r2.ObservedAt
	r2.Operations[0].Claims = []db.APIIngestClaim{auth("http-bearer"), auth("apiKey-header")}
	r2.Parameters[0].Claims = []db.APIIngestClaim{claim("type", "integer", "medium"), claim("constraint", "max_length=77", "medium")}
	r2.Parameters[1].Claims = []db.APIIngestClaim{claim("type", "object", "medium")}
	if _, err := pg.IngestAPIRevision(ctx, r2); err != nil {
		t.Fatal(err)
	}
	// A second specification that types the query parameter otherwise: a documented conflict.
	z1, _ := apiInvRevision(t, d.sid, "import-o2", "specification", "z1", "partial", "svcR", "q", []int{1}, true)
	z1.ObservedAt = r1.ObservedAt.Add(2 * time.Hour)
	z1.Parameters[0].Claims = []db.APIIngestClaim{claim("type", "boolean", "low")}
	if _, err := pg.IngestAPIRevision(ctx, z1); err != nil {
		t.Fatal(err)
	}
	// An observation of the same operation: an observed claim, kept apart from the documented ones.
	s1, _ := apiInvRevision(t, d.sid, "scan-o1", "specification", "s1", "partial", "svcR", "q", []int{1}, true)
	s1.SourceKind = "observation"
	s1.ObservedAt = r1.ObservedAt.Add(3 * time.Hour)
	s1.Parameters[0].Claims = []db.APIIngestClaim{claim("type", "boolean", "low")}
	if _, err := pg.IngestAPIRevision(ctx, s1); err != nil {
		t.Fatal(err)
	}
	// An operation without parameters.
	e1, eops := apiInvRevision(t, d.sid, "import-o3", "specification", "e1", "partial", "svcE", "q", []int{5}, true)
	e1.Parameters = nil
	if _, err := pg.IngestAPIRevision(ctx, e1); err != nil {
		t.Fatal(err)
	}
	d.empty = eops[0]
	var err error
	if d.q1, err = asm.APIParameterKey(r1.Parameters[0].Identity); err != nil {
		t.Fatal(err)
	}
	if d.root, err = asm.APIParameterKey(r1.Parameters[1].Identity); err != nil {
		t.Fatal(err)
	}
	if d.q2, err = asm.APIParameterKey(r1.Parameters[3].Identity); err != nil {
		t.Fatal(err)
	}
	return d
}

// apiReadPage is the envelope of the #486 routes as the tests read it.
type apiReadPage struct {
	Items       []json.RawMessage `json:"items"`
	Limit       int               `json:"limit"`
	NextCursor  string            `json:"next_cursor"`
	Truncated   bool              `json:"truncated"`
	TruncatedBy string            `json:"truncated_by"`
	MaxBytes    int               `json:"max_bytes"`
	Schema      *struct {
		Schema          string                 `json:"schema"`
		Operation       json.RawMessage        `json:"operation"`
		Groups          []db.APISchemaGroupRow `json:"groups"`
		GroupsTruncated bool                   `json:"groups_truncated"`
	} `json:"schema"`
	Selection          map[string]string        `json:"selection"`
	Revision           *db.APISourceRevisionRow `json:"revision"`
	Parameter          *db.APIParameterRow      `json:"parameter"`
	Operation          *db.APIOperationRow      `json:"operation"`
	ClaimChangesStatus string                   `json:"claim_changes_status"`
	Relationships      []asm.APIGraphEdge       `json:"relationships"`
}

func apiReadDecode(t *testing.T, path string, w *httptest.ResponseRecorder) apiReadPage {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
	}
	var p apiReadPage
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Items == nil || p.Truncated != (p.NextCursor != "") || p.Truncated != (p.TruncatedBy != "") {
		t.Fatalf("GET %s: inconsistent page %s", path, w.Body)
	}
	return p
}

// walk reads every page of path (which carries its own query, if any) and returns the items and the pages.
func (f *apiInvFixture) walk(t *testing.T, path string) ([]json.RawMessage, []apiReadPage) {
	t.Helper()
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	var items []json.RawMessage
	var pages []apiReadPage
	cursor := ""
	for i := 0; i < 100; i++ {
		p := path
		if cursor != "" {
			p += sep + "cursor=" + cursor
		}
		page := apiReadDecode(t, p, f.get(t, p))
		items = append(items, page.Items...)
		pages = append(pages, page)
		if page.NextCursor == "" {
			return items, pages
		}
		cursor = page.NextCursor
	}
	t.Fatalf("GET %s did not end", path)
	return nil, nil
}

func (d apiReadData) paths(f *apiInvFixture) []string {
	b := f.base(d.sid)
	return []string{b + "/operations/" + d.op1 + "/schema", b + "/operations/" + d.op1 + "/claim-changes",
		b + "/operations/" + d.op1 + "/claim-changes?source=import-o1&revision=r2&from=r1",
		b + "/operations/" + d.op1 + "/parameters/" + d.q1 + "/evidence", b + "/sources/import-o1/revisions/r2/claim-changes",
		b + "/sources/import-o1/revisions/r2/claim-changes?from=r1"}
}

func TestASMAPIReadRoutesAuthorizationAndScoping(t *testing.T) {
	f := newAPIInvFixture(t)
	d := apiReadSetup(t, f)
	restoreTestAdmin(t, f.s.m.pg)
	_, tok := makeTestAnalyst(t, f.s, "apiread-analyst")
	for _, path := range d.paths(f) {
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
			if body := w.Body.String(); strings.Contains(body, d.op1) || strings.Contains(body, "import-o1") || strings.Contains(body, "api.asm-api.example") {
				t.Errorf("%s GET %s answered data: %s", name, path, body)
			}
		}
		if w := f.get(t, path); w.Code != 200 {
			t.Errorf("admin GET %s = %d %s", path, w.Code, w.Body)
		}
	}

	bParam, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: f.b, OperationID: f.bOp, Direction: "request", Location: "query", Name: apiInvSentinel})
	if err != nil {
		t.Fatal(err)
	}
	a, b, rd := f.base(f.a), f.base(f.b), f.base(d.sid)
	for _, path := range []string{
		a + "/operations/" + f.bOp + "/schema",
		a + "/operations/" + f.bOp + "/claim-changes",
		a + "/operations/" + f.bOp + "/parameters/" + bParam + "/evidence",
		a + "/operations/" + f.aOps[0] + "/parameters/" + bParam + "/evidence",
		b + "/operations/" + d.op1 + "/schema",
		b + "/operations/" + d.op1 + "/parameters/" + d.q1 + "/evidence",
		rd + "/operations/" + d.op1 + "/parameters/" + d.q2 + "/evidence", // a parameter of another operation
		rd + "/operations/" + d.op1 + "/parameters/" + strings.Repeat("a", 64) + "/evidence",
		rd + "/operations/" + d.op1 + "/parameters/not-a-digest/evidence",
		rd + "/operations/" + strings.Repeat("b", 64) + "/schema",
		rd + "/operations/" + strings.Repeat("b", 64) + "/claim-changes",
		rd + "/operations/not-a-digest/schema",
		a + "/sources/import-o1/revisions/r2/claim-changes",
		b + "/sources/import-o1/revisions/r2/claim-changes",
		a + "/operations/" + f.aOps[0] + "/claim-changes?source=import-o1&revision=r2",
		rd + "/operations/" + d.op1 + "/claim-changes?source=specB&revision=rb",
		rd + "/sources/import-o1/revisions/r2/claim-changes?from=rb",
		rd + "/sources/import-o1/revisions/r9/claim-changes",
		"/api/asm/schedules/999999999/api-inventory/operations/" + d.op1 + "/schema",
	} {
		w := f.get(t, path)
		if w.Code != 404 || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
			t.Errorf("GET %s = %d %s, want a bare 404", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{
		rd + "/operations/" + d.op1 + "/claim-changes?source=import-o1",
		rd + "/operations/" + d.op1 + "/claim-changes?revision=r2",
		rd + "/operations/" + d.op1 + "/claim-changes?from=r1",
		rd + "/sources/import-o1/revisions/r1/claim-changes?from=r2",
		rd + "/sources/import-o1/revisions/r2/claim-changes?from=r2",
		rd + "/operations/" + d.op1 + "/schema?limit=x",
	} {
		if w := f.get(t, path); w.Code != 400 {
			t.Errorf("GET %s = %d %s, want 400", path, w.Code, w.Body)
		}
	}
	// No answer of one schedule holds another's rows: the walk of every route of the claims schedule, and of the slice 1
	// schedule, never names the other schedules' operations, sources or services.
	for _, path := range append(d.paths(f), a+"/operations/"+f.aOps[0]+"/schema", a+"/operations/"+f.aOps[0]+"/claim-changes") {
		items, _ := f.walk(t, path)
		for _, it := range items {
			for _, other := range []string{f.bOp, "specB", "svcB"} {
				if strings.Contains(string(it), other) {
					t.Errorf("GET %s shows the other schedule (%s): %s", path, other, it)
				}
			}
		}
	}
}

// apiReadCanon decodes a canonical export of one operation into raw entries by id.
func apiReadCanon(t *testing.T, f *apiInvFixture, sid int64, op string) (json.RawMessage, map[string]json.RawMessage, []asm.APIGraphEdge) {
	t.Helper()
	w := f.get(t, f.base(sid)+"/api_inventory.json?operation="+op)
	if w.Code != 200 {
		t.Fatalf("export = %d %s", w.Code, w.Body)
	}
	var doc struct {
		Operations    []json.RawMessage  `json:"operations"`
		Parameters    []json.RawMessage  `json:"parameters"`
		Relationships []asm.APIGraphEdge `json:"relationships"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Operations) != 1 {
		t.Fatalf("export: %v %s", err, w.Body)
	}
	params := map[string]json.RawMessage{}
	for _, p := range doc.Parameters {
		var row struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(p, &row)
		params[row.ID] = p
	}
	var contains []asm.APIGraphEdge
	for _, e := range doc.Relationships {
		if e.Kind == "contains" {
			contains = append(contains, e)
		}
	}
	return doc.Operations[0], params, contains
}

func apiReadSameJSON(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

func TestASMAPIReadSchemaMatchesCanonicalExport(t *testing.T) {
	f := newAPIInvFixture(t)
	d := apiReadSetup(t, f)
	type target struct {
		sid int64
		op  string
	}
	targets := []target{{d.sid, d.op1}, {d.sid, d.op2}, {d.sid, d.empty}, {f.a, f.aOps[0]}, {f.a, f.noOrig}}
	for _, tg := range targets {
		canonOp, canonParams, canonContains := apiReadCanon(t, f, tg.sid, tg.op)
		for _, limit := range []string{"1", "2", "200"} {
			path := f.base(tg.sid) + "/operations/" + tg.op + "/schema?limit=" + limit
			items, pages := f.walk(t, path)
			if len(items) != len(canonParams) {
				t.Fatalf("GET %s: %d parameters, the export has %d", path, len(items), len(canonParams))
			}
			// The nesting: the contains edges of all pages are the export's, whatever the page size.
			var edges []asm.APIGraphEdge
			for _, p := range pages {
				edges = append(edges, p.Relationships...)
			}
			sort.Slice(edges, func(i, j int) bool { return edges[i].From+edges[i].To < edges[j].From+edges[j].To })
			want := append([]asm.APIGraphEdge(nil), canonContains...)
			sort.Slice(want, func(i, j int) bool { return want[i].From+want[i].To < want[j].From+want[j].To })
			if len(edges) != len(want) || (len(want) > 0 && !reflect.DeepEqual(edges, want)) {
				t.Fatalf("GET %s: nesting %+v, the export has %+v", path, edges, want)
			}
			for _, p := range pages {
				if p.Schema == nil || p.Schema.Schema != apiOperationSchemaName || !apiReadSameJSON(t, p.Schema.Operation, canonOp) {
					t.Fatalf("GET %s: the operation header differs from the export:\n%s\n%s", path, p.Schema.Operation, canonOp)
				}
			}
			seen := map[string]bool{}
			var prev [5]string
			for i, it := range items {
				var row db.APIParameterRow
				_ = json.Unmarshal(it, &row)
				want, ok := canonParams[row.ID]
				if !ok || seen[row.ID] || !apiReadSameJSON(t, it, want) {
					t.Fatalf("GET %s: parameter %s differs from the export:\n%s\n%s", path, row.ID, it, want)
				}
				seen[row.ID] = true
				// Schema order: direction, status, media type, location, id.
				key := [5]string{row.Direction, row.ResponseSelector, row.MediaType, row.Location, row.ID}
				if i > 0 && strings.Join(key[:], "\x00") <= strings.Join(prev[:], "\x00") {
					t.Fatalf("GET %s: not in schema order at %d", path, i)
				}
				prev = key
			}
		}
	}

	if _, _, contains := apiReadCanon(t, f, d.sid, d.op1); len(contains) != 1 || contains[0].From != d.root {
		t.Fatalf("op1 nesting = %+v", contains)
	}
	// The groups of op1: one request group, one response group of status 200.
	p := apiReadDecode(t, "schema", f.get(t, f.base(d.sid)+"/operations/"+d.op1+"/schema"))
	want := []db.APISchemaGroupRow{{Direction: "request", Location: "query", Parameters: 1},
		{Direction: "response", Status: "200", MediaType: "application/json", Location: "body", Parameters: 2}}
	if !reflect.DeepEqual(p.Schema.Groups, want) || p.Schema.GroupsTruncated {
		t.Fatalf("groups = %+v", p.Schema.Groups)
	}
	// Documented and observed claims stay apart, the documented conflict is shown, and a kind no source states is
	// not_exported (never guessed).
	var q apiCanonParameter
	if err := json.Unmarshal(p.Items[0], &q); err != nil || q.ID != d.q1 {
		t.Fatalf("first item = %s", p.Items[0])
	}
	var got []string
	for _, c := range q.Schema.Type.Claims {
		got = append(got, c.Provenance+":"+c.ProvenanceKind+":"+c.SourceID+":"+c.Value)
	}
	if !q.Schema.Type.Conflict || strings.Join(got, ",") != "documented:documented-imported:import-o1:integer,documented:documented-imported:import-o2:boolean,observed:observed:scan-o1:boolean" {
		t.Fatalf("type claims = %+v", q.Schema.Type)
	}
	if q.Schema.Format.Status != "not_exported" || len(q.Schema.Format.Claims) != 0 || q.Schema.Bounds["max_length"].Status != "claimed" {
		t.Fatalf("schema = %+v", q.Schema)
	}
	var op apiCanonOperation
	if err := json.Unmarshal(p.Schema.Operation, &op); err != nil || op.Authentication != "documented" || len(op.AuthenticationClaims.Claims) != 2 {
		t.Fatalf("operation = %s", p.Schema.Operation)
	}

	// An operation without parameters: an empty page, no groups. An operation of another schedule: 404 (above).
	e := apiReadDecode(t, "empty", f.get(t, f.base(d.sid)+"/operations/"+d.empty+"/schema"))
	if len(e.Items) != 0 || e.Truncated || e.Schema == nil || len(e.Schema.Groups) != 0 {
		t.Fatalf("empty operation = %+v", e)
	}
}

func TestASMAPIReadPaginationAndTruncation(t *testing.T) {
	f := newAPIInvFixture(t)
	d := apiReadSetup(t, f)
	schema := f.base(d.sid) + "/operations/" + d.op1 + "/schema"
	// Exactly the page size: no cursor. One less: a cursor, ended by the limit.
	if p := apiReadDecode(t, schema, f.get(t, schema+"?limit=3")); len(p.Items) != 3 || p.Truncated {
		t.Fatalf("limit=3: %+v", p)
	}
	p := apiReadDecode(t, schema, f.get(t, schema+"?limit=2"))
	if len(p.Items) != 2 || !p.Truncated || p.TruncatedBy != "limit" || p.MaxBytes != apiReadMaxBytes {
		t.Fatalf("limit=2: %+v", p)
	}
	last := apiReadDecode(t, schema, f.get(t, schema+"?limit=2&cursor="+p.NextCursor))
	if len(last.Items) != 1 || last.Truncated {
		t.Fatalf("second page: %+v", last)
	}
	// Cursors bound to another operation or naming no parameter of this one are refused.
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	sid := strconv.FormatInt(d.sid, 10)
	for name, path := range map[string]string{
		"other operation": f.base(d.sid) + "/operations/" + d.op2 + "/schema?cursor=" + p.NextCursor,
		"no parameter":    schema + "?cursor=" + enc("v1\x1fschema\x1f"+sid+"\x1f"+d.op1+"\x1f"+d.q2),
		"not a digest":    schema + "?cursor=" + enc("v1\x1fschema\x1f"+sid+"\x1f"+d.op1+"\x1fx"),
		"other route":     f.base(d.sid) + "/operations/" + d.op1 + "/claim-changes?cursor=" + p.NextCursor,
		"bad change":      f.base(d.sid) + "/operations/" + d.op1 + "/claim-changes?cursor=" + enc("v1\x1fclaim-changes\x1f"+sid+"\x1f"+d.op1+"\x1e\x1e0\x1e0\x1fimport-o1\x1e0\x1eparameter\x1e"+d.q1+"\x1etype\x1e\x1edocumented_changed"),
		"bad evidence":    f.base(d.sid) + "/operations/" + d.op1 + "/parameters/" + d.q1 + "/evidence?cursor=" + enc("v1\x1fparameter-evidence\x1f"+sid+"\x1f"+d.op1+"\x1e"+d.q1+"\x1fnoseparator"),
	} {
		if w := f.get(t, path); w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid cursor"}` {
			t.Errorf("%s = %d %s", name, w.Code, w.Body)
		}
	}

	// Claim changes: page by page equals the whole list; the recorded changes of r2 are the retype and the new auth
	// alternative.
	changes := f.base(d.sid) + "/operations/" + d.op1 + "/claim-changes"
	all, _ := f.walk(t, changes+"?limit=200")
	one, onePages := f.walk(t, changes+"?limit=1")
	if len(all) < 2 || !reflect.DeepEqual(all, one) || onePages[0].TruncatedBy != "limit" || onePages[0].ClaimChangesStatus != "recorded" {
		t.Fatalf("claim changes: %d vs %d", len(all), len(one))
	}
	var entries []string
	for _, it := range all {
		var e db.APIClaimChangeEntry
		_ = json.Unmarshal(it, &e)
		if e.OperationID != d.op1 || e.ProvenanceKind != asm.APISourceProvenance(e.SourceID) {
			t.Errorf("entry %s", it)
		}
		entries = append(entries, e.SourceID+"/"+e.RevisionID+":"+e.Entity+":"+e.ClaimKind+":"+e.Kind+":+"+strings.Join(e.Added, "|")+":-"+strings.Join(e.Removed, "|"))
	}
	joined := strings.Join(entries, ",")
	for _, want := range []string{"import-o1/r2:operation:auth:documented_changed:+apiKey-header:-", "import-o1/r2:parameter:type:documented_changed:+integer:-string"} {
		if !strings.Contains(joined, want) {
			t.Errorf("claim changes %s lack %s", joined, want)
		}
	}
	// The revision routes: r2 alone, the pair r1 -> r2, and the operation route restricted to r2 agree.
	rev, _ := f.walk(t, f.base(d.sid)+"/sources/import-o1/revisions/r2/claim-changes?limit=1")
	pair, pairPages := f.walk(t, f.base(d.sid)+"/sources/import-o1/revisions/r2/claim-changes?from=r1")
	opRev, _ := f.walk(t, changes+"?source=import-o1&revision=r2")
	if len(rev) < 2 || !reflect.DeepEqual(rev, pair) || len(opRev) != 2 || pairPages[0].Selection["from"] != "r1" || pairPages[0].Revision.RevisionID != "r2" {
		t.Fatalf("revision claim changes: %d %d %d", len(rev), len(pair), len(opRev))
	}

	// Evidence: page by page equals the whole list, with the provenance of every observation.
	ev := f.base(d.sid) + "/operations/" + d.op1 + "/parameters/" + d.q1 + "/evidence"
	evAll, evPages := f.walk(t, ev)
	evOne, _ := f.walk(t, ev+"?limit=1")
	if len(evAll) != 4 || !reflect.DeepEqual(evAll, evOne) || evPages[0].Parameter == nil || evPages[0].Parameter.ID != d.q1 {
		t.Fatalf("evidence = %d %d", len(evAll), len(evOne))
	}
	var rows []string
	for _, it := range evAll {
		var e db.APIParameterEvidenceRow
		_ = json.Unmarshal(it, &e)
		rows = append(rows, e.SourceID+"/"+e.RevisionID+":"+e.ProvenanceKind+":"+e.FactKind+":"+e.EvidenceRef)
		if e.SourceID == "import-o1" && (!e.SourceFirstSeenAt.Equal(d.t1) || !e.SourceLastSeenAt.Equal(d.t2)) {
			t.Errorf("first/last seen of import-o1 = %v %v", e.SourceFirstSeenAt, e.SourceLastSeenAt)
		}
		if e.RunID != nil {
			t.Errorf("an import names a run: %s", it)
		}
	}
	if got := strings.Join(rows, ","); got != "import-o1/r1:documented-imported:documented:ev-q,import-o1/r2:documented-imported:documented:ev-q,"+
		"import-o2/z1:documented-imported:documented:ev-q,scan-o1/s1:observed:observed:ev-q" {
		t.Fatalf("evidence = %s", got)
	}

	// The byte bound: a page holds what fits and says so; walking still returns everything; a record over it is 413.
	full, fullPages := f.walk(t, schema)
	// The declared_responses entry of the schema header counts against the bound of every page.
	var head struct {
		Declared *apiCanonDeclaredResponses `json:"declared_responses"`
	}
	if err := json.Unmarshal(fullPages[0].Schema.Operation, &head); err != nil || head.Declared == nil {
		t.Fatalf("the schema header has no declared_responses (%v): %s", err, fullPages[0].Schema.Operation)
	}
	reserved := apiReadHeaderBytes(head.Declared)
	biggest := 0
	for _, it := range full {
		biggest = max(biggest, reserved+len(it)+1)
	}
	saved := apiReadMaxBytes
	t.Cleanup(func() { apiReadMaxBytes = saved })
	apiReadMaxBytes = biggest
	cut, cutPages := f.walk(t, schema)
	if !reflect.DeepEqual(cut, full) || cutPages[0].TruncatedBy != "max_bytes" || cutPages[0].MaxBytes != biggest {
		t.Fatalf("byte-bounded walk: %d items, first page %+v", len(cut), cutPages[0])
	}
	for _, path := range []string{changes, ev} {
		items, _ := f.walk(t, path)
		bound := 0
		for _, it := range items {
			bound = max(bound, len(it)+1)
		}
		apiReadMaxBytes = bound
		bounded, pages := f.walk(t, path)
		if !reflect.DeepEqual(bounded, items) || pages[0].TruncatedBy != "max_bytes" {
			t.Errorf("byte-bounded %s: %d of %d items, first page %+v", path, len(bounded), len(items), pages[0])
		}
		apiReadMaxBytes = biggest
	}
	apiReadMaxBytes = 10
	for _, path := range []string{schema, changes, ev} {
		if w := f.get(t, path); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("GET %s with a 10-byte bound = %d %s", path, w.Code, w.Body)
		}
	}
	apiReadMaxBytes = saved

	// The claim bound: the page is shortened until its claims fit and says so; a single parameter over it is 413.
	ctx := context.Background()
	count := func(ids ...string) int {
		rows, _, err := f.s.m.pg.LoadAPIExportClaims(ctx, d.sid, ids, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	qc, rc := count(d.q1), count(d.root)
	if qc < rc || rc == 0 {
		t.Fatalf("claims: query %d, root %d", qc, rc)
	}
	savedClaims := apiReadMaxClaims
	t.Cleanup(func() { apiReadMaxClaims = savedClaims })
	apiReadMaxClaims = qc
	bounded, pages := f.walk(t, schema)
	if !reflect.DeepEqual(bounded, full) || len(pages[0].Items) != 1 || pages[0].TruncatedBy != "max_claims" {
		t.Fatalf("claim-bounded walk: %d items, first page %+v", len(bounded), pages[0])
	}
	apiReadMaxClaims = qc - 1
	if w := f.get(t, schema); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a parameter over the claim bound = %d %s", w.Code, w.Body)
	}
	apiReadMaxClaims = savedClaims

	// Retention: once r1 lost its details, the operation's claim changes say the history is incomplete.
	if _, err := f.s.m.pg.PruneAPISourceRevisions(ctx, d.sid, "import-o1", 1); err != nil {
		t.Fatal(err)
	}
	if p := apiReadDecode(t, changes, f.get(t, changes)); p.ClaimChangesStatus != "details_pruned" {
		t.Fatalf("after pruning: %+v", p)
	}
	if p := apiReadDecode(t, changes, f.get(t, f.base(d.sid)+"/sources/import-o1/revisions/r2/claim-changes")); p.ClaimChangesStatus != "recorded" {
		t.Fatalf("r2 after pruning r1: %+v", p)
	}
}

// apiReadSchemaCorrelation reads the canonical operation of the schema route header of op and checks it equals the
// canonical export's entry of the same operation; it returns the header's correlation (nil when absent).
func apiReadSchemaCorrelation(t *testing.T, f *apiInvFixture, sid int64, op string) map[string]any {
	t.Helper()
	canonOp, _, _ := apiReadCanon(t, f, sid, op)
	p := apiReadDecode(t, "schema", f.get(t, f.base(sid)+"/operations/"+op+"/schema"))
	if p.Schema == nil || !apiReadSameJSON(t, p.Schema.Operation, canonOp) {
		t.Fatalf("schema header of %s differs from the export:\n%s\n%s", op[:8], p.Schema.Operation, canonOp)
	}
	var v map[string]any
	if err := json.Unmarshal(p.Schema.Operation, &v); err != nil {
		t.Fatal(err)
	}
	c, _ := v["correlation"].(map[string]any)
	if _, has := v["correlation"]; has && c == nil {
		t.Fatalf("schema header of %s: correlation %v", op[:8], v["correlation"])
	}
	return c
}

// The schema route's canonical operation carries the correlation of #431 exactly as the export does: a linked pair.
func TestASMAPIReadSchemaCorrelationLinked(t *testing.T) {
	f := newAPIInvFixture(t)
	decl, scan := apiCorrImport(t, f.s.m.pg, f.e, "read.asm-t.example", strings.Repeat("d", 64), strings.Repeat("e", 64), 42)
	if c := apiReadSchemaCorrelation(t, f, f.e, scan); c["declared_by"] != decl || c["basis"] != asm.APICorrelationTemplate {
		t.Fatalf("scan correlation %v", c)
	}
	if c := apiReadSchemaCorrelation(t, f, f.e, decl); !reflect.DeepEqual(c["observed_as"], []any{scan}) {
		t.Fatalf("declared correlation %v", c)
	}
	// A root-only schedule: no field, as in the export.
	if c := apiReadSchemaCorrelation(t, f, f.a, f.aOps[0]); c != nil {
		t.Fatalf("root-only correlation %v", c)
	}
}

// An ambiguous scan: reason and candidates, the same in the schema header and the export; the candidates carry none.
func TestASMAPIReadSchemaCorrelationAmbiguous(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	const host = "read-amb.asm-t.example"
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: host, BasePath: "/api/v2"}
	org, err := asm.NewAPIOrigin(origin)
	if err != nil {
		t.Fatal(err)
	}
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "spec-read-amb", SourceKind: "specification", RevisionID: strings.Repeat("a", 64),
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
	c := apiReadSchemaCorrelation(t, f, sid, scan)
	if c["reason"] != asm.APICorrelationAmbiguousTemplate || c["declared_by"] != nil || !reflect.DeepEqual(c["candidates"], []any{decl[0], decl[1]}) {
		t.Fatalf("ambiguous correlation %v", c)
	}
	for _, d := range decl {
		if c := apiReadSchemaCorrelation(t, f, sid, d); c != nil {
			t.Errorf("declared %s has correlation %v", d[:8], c)
		}
	}
}

// The declared_responses entry of the schema header counts against the byte bound of the page: items are fitted into
// what the header leaves. At the largest entry the answer can hold (every selector with a 1024-byte description) the
// header alone stays under the production bound, so it never makes a page unanswerable by itself.
func TestAPIReadFitCountsTheHeader(t *testing.T) {
	items := []string{strings.Repeat("a", 98), strings.Repeat("b", 98), strings.Repeat("c", 98)} // 100 bytes each, 101 with the separator
	saved := apiReadMaxBytes
	t.Cleanup(func() { apiReadMaxBytes = saved })
	apiReadMaxBytes = 350
	if n, err := apiReadFitAfter(0, items); err != nil || n != 3 {
		t.Fatalf("no header: %d %v", n, err)
	}
	if n, err := apiReadFitAfter(100, items); err != nil || n != 2 {
		t.Fatalf("a 100-byte header: %d %v", n, err)
	}
	if _, err := apiReadFitAfter(300, items); !errors.Is(err, errAPIReadTooLarge) {
		t.Fatalf("a header that leaves no room for one item: %v", err)
	}
	apiReadMaxBytes = saved

	d := apiCanonDeclaredResponses{Status: "declared", Responses: []apiCanonDeclaredResponse{}, Sources: []apiCanonResponseSource{}}
	add := func(sel string) {
		d.Responses = append(d.Responses, apiCanonDeclaredResponse{Status: sel, DeclaresContent: true, DescriptionStatus: "retained", Description: strings.Repeat("é", 512)})
	}
	for c := 100; c <= 599; c++ {
		add(strconv.Itoa(c))
	}
	for _, s := range []string{"1XX", "2XX", "3XX", "4XX", "5XX", "default"} {
		add(s)
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) >= apiReadMaxBytes {
		t.Errorf("the largest declared_responses entry is %d bytes, not under the %d-byte page bound", len(b), apiReadMaxBytes)
	}
	if got := apiReadHeaderBytes(&d); got != len(b)+1 {
		t.Errorf("apiReadHeaderBytes = %d, want %d", got, len(b)+1)
	}
}
