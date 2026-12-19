package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue 323 / gap G2 of #325 and #328: an offline OpenAPI import stores the documented schema claims of every complete
// node. Synthetic data only. The DB tests need ARTEX_PG_DSN.

// asmClaimsDoc carries the sentinel in every value place (example, default, enum, pattern, an unsupported type name, a
// malformed required list) next to typed, required, nullable, composed and nested nodes.
const asmClaimsDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1","description":"` + asmImportSentinel + `"},
 "components":{"schemas":{"Item":{"type":"object","required":["id"],"properties":{
  "id":{"type":"integer","example":"` + asmImportSentinel + `","default":"` + asmImportSentinel + `","enum":["` + asmImportSentinel + `"]},
  "note":{"type":["string","null"],"pattern":"` + asmImportSentinel + `","maxLength":77,"example":4499},
  "bad":{"type":"` + asmImportSentinel + `"},
  "mix":{"oneOf":[{"type":"string"},{"type":"integer"}]},
  "tags":{"type":"array","items":{"type":"string","default":"` + asmImportSentinel + `"}},
  "loose":{"type":"object","required":"` + asmImportSentinel + `","properties":{"inner":{"type":"string"}}}}}}},
 "paths":{"/items/{itemId}":{
  "parameters":[{"name":"itemId","in":"path","required":true,"schema":{"type":"string","example":"` + asmImportSentinel + `"}}],
  "get":{"parameters":[{"name":"limit","in":"query","schema":{"type":"integer","default":"` + asmImportSentinel + `"}},
    {"name":"cursor","in":"query","content":{"application/json":{"schema":{"type":"string"}}}}],
   "responses":{"200":{"description":"ok","headers":{"X-Rate-Limit":{"required":true,"schema":{"type":"integer"}}},
    "content":{"application/json":{"schema":{"$ref":"#/components/schemas/Item"}}}}}},
  "post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Item"}}}},
   "responses":{"201":{"description":"ok"}}}}}}`

// asmClaimsDocRetyped differs from asmClaimsDoc only in the declared type of the property "id".
var asmClaimsDocRetyped = strings.Replace(asmClaimsDoc, `"id":{"type":"integer"`, `"id":{"type":"string"`, 1)

// asmClaimsParamKey names a parameter by its identity: direction|selector|location|name|media|path.
func asmClaimsParamKey(p asm.APIParameterIdentity) string {
	var segs []string
	for _, s := range p.BodyPath {
		if s.Kind == "property" {
			segs = append(segs, s.Name)
		} else {
			segs = append(segs, "[]")
		}
	}
	return p.Direction + "|" + p.ResponseSelector + "|" + p.Location + "|" + p.Name + "|" + p.MediaType + "|" + strings.Join(segs, ".")
}

// asmClaimsSet spells claims as sorted "kind=value" strings (the confidence is checked separately).
func asmClaimsSet(cs []db.APIIngestClaim) string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Kind+"="+c.Value)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func asmClaimsImportInput(t *testing.T, doc string, sid int64) db.APIRevisionInput {
	t.Helper()
	mapping := asmImportMapping(sid)
	res, err := asm.NormalizeOfflineOpenAPI(context.Background(), []byte(doc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asmImportPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return in
}

const asmClaimsJSON = "application/json"

// asmClaimsWant are the documented claims of asmClaimsDoc by parameter. A parameter not listed has none. Since
// offline-openapi/2 a declared default, enum or pattern is claimed as its presence flag only (never its value), and the
// integer bound maxLength 77 is claimed as max_length=77; the numeric example 4499 never is.
var asmClaimsWant = map[string]string{
	"request||path|itemId||":                               "requiredness=required,type=string",
	"request||query|limit||":                               "constraint=has_default,type=integer",
	"response|200|header|x-rate-limit||":                   "requiredness=required,type=integer",
	"response|200|body||" + asmClaimsJSON + "|":            "media_type=application/json,type=object",
	"response|200|body||" + asmClaimsJSON + "|id":          "constraint=has_default,constraint=has_enum,media_type=application/json,requiredness=required,type=integer",
	"response|200|body||" + asmClaimsJSON + "|note":        "constraint=has_pattern,constraint=max_length=77,constraint=nullable,media_type=application/json,requiredness=optional,type=string",
	"response|200|body||" + asmClaimsJSON + "|tags":        "media_type=application/json,requiredness=optional,type=array",
	"response|200|body||" + asmClaimsJSON + "|tags.[]":     "constraint=has_default,media_type=application/json,type=string",
	"response|200|body||" + asmClaimsJSON + "|loose.inner": "media_type=application/json,type=string",
	"request||body||" + asmClaimsJSON + "|":                "media_type=application/json,requiredness=required,type=object",
	"request||body||" + asmClaimsJSON + "|id":              "constraint=has_default,constraint=has_enum,media_type=application/json,requiredness=required,type=integer",
	"request||body||" + asmClaimsJSON + "|note":            "constraint=has_pattern,constraint=max_length=77,constraint=nullable,media_type=application/json,requiredness=optional,type=string",
	"request||body||" + asmClaimsJSON + "|tags":            "media_type=application/json,requiredness=optional,type=array",
	"request||body||" + asmClaimsJSON + "|tags.[]":         "constraint=has_default,media_type=application/json,type=string",
	"request||body||" + asmClaimsJSON + "|loose.inner":     "media_type=application/json,type=string",
}

// The mapping: complete nodes carry their declared facts; unknown and partial nodes (an unsupported type, a composition,
// a malformed required list, a parameter declared through content) carry none; a property under a partial parent has
// no requiredness; no value of the document reaches a claim.
func TestOfflineImportClaimsMapping(t *testing.T) {
	in := asmClaimsImportInput(t, asmClaimsDoc, 7)
	got := map[string]string{}
	seen := map[string]bool{}
	for _, p := range in.Parameters {
		k := asmClaimsParamKey(p.Identity)
		seen[k] = true
		for _, c := range p.Claims {
			if c.Confidence != asmImportClaimConfidence {
				t.Errorf("%s: confidence %q", k, c.Confidence)
			}
			v := strings.ToLower(c.Kind + "=" + c.Value)
			if strings.Contains(v, strings.ToLower(asmImportSentinel)) || strings.Contains(v, "4499") {
				t.Errorf("%s: a document value reached a claim: %s", k, v)
			}
		}
		if len(p.Claims) > 0 {
			got[k] = asmClaimsSet(p.Claims)
		}
	}
	for k, want := range asmClaimsWant {
		if got[k] != want {
			t.Errorf("%s: claims %q, want %q", k, got[k], want)
		}
	}
	for k, v := range got {
		if _, ok := asmClaimsWant[k]; !ok {
			t.Errorf("%s: unexpected claims %q", k, v)
		}
	}
	// The nodes without claims are still inventoried: no claim is not no parameter.
	for _, k := range []string{"response|200|body||" + asmClaimsJSON + "|bad", "response|200|body||" + asmClaimsJSON + "|mix",
		"response|200|body||" + asmClaimsJSON + "|loose", "request||query|cursor||"} {
		if !seen[k] {
			t.Errorf("%s: not inventoried (have %v)", k, seen)
		}
	}

	// Determinism: the same document is the same revision id; a changed declared type is another revision id.
	if again := asmClaimsImportInput(t, " "+asmClaimsDoc+"\n", 7); again.RevisionID != in.RevisionID {
		t.Errorf("same document, other id: %s %s", again.RevisionID, in.RevisionID)
	}
	retyped := asmClaimsImportInput(t, asmClaimsDocRetyped, 7)
	if retyped.RevisionID == in.RevisionID {
		t.Fatal("a changed declared type kept the revision id (the digest would conflict)")
	}

	// The field-level diff of the two import revisions records the documented type change (the repository anchors an
	// import's claim diff on its previous revision, #323 G2; TestOfflineImportRecordsClaimChanges covers the stored rows).
	snap := func(in db.APIRevisionInput) asm.APISchemaSnapshot {
		rev := asm.APIRevision{ScheduleID: in.ScheduleID, SourceID: in.SourceID, SourceKind: in.SourceKind, RevisionID: in.RevisionID,
			ScopeRevision: in.ScopeRevision, ParserRevision: in.ParserRevision, PolicyRevision: in.PolicyRevision, Coverage: in.Coverage}
		var claims []asm.APISchemaClaim
		for _, o := range in.Operations {
			id, err := asm.APIOperationKey(o.Identity)
			if err != nil {
				t.Fatal(err)
			}
			rev.Operations = append(rev.Operations, id)
		}
		for _, p := range in.Parameters {
			id, err := asm.APIParameterKey(p.Identity)
			if err != nil {
				t.Fatal(err)
			}
			rev.Parameters = append(rev.Parameters, asm.APIRevisionParameter{ID: id, OperationID: p.Identity.OperationID})
			for _, c := range p.Claims {
				claims = append(claims, asm.APISchemaClaim{ParameterID: id, Fact: asm.APISchemaFactDocumented, Kind: c.Kind, Value: c.Value,
					Confidence: c.Confidence, SourceID: in.SourceID, RevisionID: in.RevisionID, ObservedAt: in.ObservedAt})
			}
		}
		return asm.APISchemaSnapshot{Revision: rev, Claims: claims}
	}
	before := snap(in)
	diff, err := asm.DiffAPISchema(&before, snap(retyped))
	if err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, c := range diff.Changes {
		changes = append(changes, fmt.Sprintf("%s/%s/%v/%v", c.Kind, c.ClaimKind, c.Added, c.Removed))
	}
	// Two body parameters named "id" (request and response) change; a partial source never reports a removal.
	if diff.Comparison != "compared" || len(changes) != 2 || changes[0] != "documented_changed/type/[string]/[]" || changes[1] != changes[0] {
		t.Errorf("claim diff %s %v", diff.Comparison, changes)
	}
}

// A result with more claims than one revision may hold is imported without claims (and keyed as such), never with a
// truncated claim set; at the limit the claims are kept.
func TestOfflineImportClaimsCap(t *testing.T) {
	mapping := asmImportMapping(7)
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	build := func(n int) asm.OfflineOpenAPIResult {
		ident := asm.APIOperationIdentity{ScheduleID: 7, ServiceID: org.ID, Method: "GET", Kind: asm.APIDeclaredTemplate, SafePath: "/a"}
		opID, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		op := asm.OfflineOpenAPIOperation{ID: opID, Method: "GET", Path: "/a"}
		for i := 0; i < n; i++ {
			name := asmImportLetters(i)
			id, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: 7, OperationID: opID, Direction: "request", Location: "query", Name: name})
			if err != nil {
				t.Fatal(err)
			}
			// Three claims each: type, nullable, requiredness.
			op.Parameters = append(op.Parameters, asm.OfflineOpenAPIParameter{ID: id, Location: "query", Name: name, Required: true,
				Schema: asm.OfflineOpenAPISchemaNode{ID: id, Types: []string{"string"}, Nullable: true, Status: asm.OfflineOpenAPIComplete}})
		}
		return asm.OfflineOpenAPIResult{ParserVersion: asm.OfflineOpenAPIParserVersion, Origin: org, Operations: []asm.OfflineOpenAPIOperation{op}}
	}
	scope := strings.Repeat("d", 64)
	count := func(in db.APIRevisionInput) int {
		n := 0
		for _, p := range in.Parameters {
			n += len(p.Claims)
		}
		return n
	}
	at, err := asmImportRevision(build(asmImportMaxClaims/3), mapping, scope, time.Unix(1, 0).UTC())
	if err != nil || count(at) != asmImportMaxClaims/3*3 {
		t.Fatalf("at the limit: %v %d claims", err, count(at))
	}
	over, err := asmImportRevision(build(asmImportMaxClaims/3+1), mapping, scope, time.Unix(1, 0).UTC())
	if err != nil || count(over) != 0 {
		t.Fatalf("over the limit: %v %d claims", err, count(over))
	}
	var opIDs, paramIDs []string
	for _, o := range over.Operations {
		id, _ := asm.APIOperationKey(o.Identity)
		opIDs = append(opIDs, id)
	}
	for _, p := range over.Parameters {
		id, _ := asm.APIParameterKey(p.Identity)
		paramIDs = append(paramIDs, id)
	}
	if want, _ := asmSpecRevisionIDWithResponses(asmImportSource, org.ID, scope, over.ParserRevision, opIDs, paramIDs, nil, nil, asmTestResponses(over.Operations)); over.RevisionID != want {
		t.Errorf("over the limit: id %s, want the claim-less id %s", over.RevisionID, want)
	}
}

type asmClaimRow struct{ param, fact, kind, value, confidence string }

func asmClaimsRows(t *testing.T, pg *db.DB, sid int64, revision string) []asmClaimRow {
	t.Helper()
	rows, err := pg.Query(`SELECT parameter_id, fact_kind, claim_kind, claim_value, confidence FROM asm_api_schema_claims
WHERE schedule_id = $1 AND revision_id = $2 ORDER BY parameter_id, claim_kind, claim_value`, sid, revision)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []asmClaimRow
	for rows.Next() {
		var r asmClaimRow
		if err := rows.Scan(&r.param, &r.fact, &r.kind, &r.value, &r.confidence); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// asmClaimsByKey folds stored claim rows into the asmClaimsWant form, through the parameter identities of the revision input.
func asmClaimsByKey(t *testing.T, in db.APIRevisionInput, rows []asmClaimRow) map[string]string {
	t.Helper()
	names := map[string]string{}
	for _, p := range in.Parameters {
		id, err := asm.APIParameterKey(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		names[id] = asmClaimsParamKey(p.Identity)
	}
	by := map[string][]db.APIIngestClaim{}
	for _, r := range rows {
		if r.fact != asm.APISchemaFactDocumented || r.confidence != asmImportClaimConfidence {
			t.Errorf("claim row %+v: want a documented claim with confidence %s", r, asmImportClaimConfidence)
		}
		if _, ok := names[r.param]; !ok {
			t.Fatalf("claim row %+v names no parameter of the import", r)
		}
		by[r.param] = append(by[r.param], db.APIIngestClaim{Kind: r.kind, Value: r.value})
	}
	// The key omits the operation: a path-level parameter of two operations must carry the same claims in both.
	out := map[string]string{}
	for id, cs := range by {
		k, set := names[id], asmClaimsSet(cs)
		if prev, dup := out[k]; dup && prev != set {
			t.Errorf("%s: claims %q and %q in two operations", k, prev, set)
		}
		out[k] = set
	}
	return out
}

// An import stores the documented claims in the import transaction; the sentinel never reaches a claim row; the same
// document replays as a no-op; a changed declared type is a new revision with the new claims, never a conflict.
func TestOfflineImportStoresDocumentedClaims(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.sched.ID
	mapping := asmImportMapping(sid)
	rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDoc), mapping)
	if err != nil {
		t.Fatal(err)
	}
	in := asmClaimsImportInput(t, asmClaimsDoc, sid) // the parameter identities (the scope revision differs)
	got := asmClaimsByKey(t, in, asmClaimsRows(t, pg, sid, rid))
	if len(got) != len(asmClaimsWant) {
		t.Errorf("%d parameters with claims, want %d: %v", len(got), len(asmClaimsWant), got)
	}
	for k, want := range asmClaimsWant {
		if got[k] != want {
			t.Errorf("stored %s: %q, want %q", k, got[k], want)
		}
	}
	dump := strings.ToLower(asmImportSweep(t, pg, sid))
	if !strings.Contains(dump, `"claim_kind":"requiredness"`) {
		t.Fatalf("the sweep saw no claim row:\n%s", dump)
	}
	// Since offline-openapi/2 the presence flags has_pattern, has_enum and has_default are claimed (never their values) and
	// the declared bound maxLength 77 is claimed as max_length=77; a value in an example (4499) is never stored.
	if strings.Contains(dump, strings.ToLower(asmImportSentinel)) || strings.Contains(dump, "=4499") || strings.Contains(dump, ":4499") {
		t.Fatalf("a document value or an unclaimed constraint is in the inventory:\n%s", dump)
	}
	if !strings.Contains(dump, `"claim_value":"has_pattern"`) || !strings.Contains(dump, `"claim_value":"has_enum"`) ||
		!strings.Contains(dump, `"claim_value":"max_length=77"`) {
		t.Fatalf("the presence flags were not stored:\n%s", dump)
	}

	// Replay: no row changes.
	before := asmImportCounts(t, pg, sid)
	before["dump"] = len(asmImportSweep(t, pg, sid))
	again, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDoc), mapping)
	if err != nil || again != rid {
		t.Fatalf("replay: %q %v", again, err)
	}
	after := asmImportCounts(t, pg, sid)
	after["dump"] = len(asmImportSweep(t, pg, sid))
	for k, n := range before {
		if after[k] != n {
			t.Errorf("replay changed %s: %d -> %d", k, n, after[k])
		}
	}

	// A changed declared type: a second revision of the same source with the new type.
	rid2, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDocRetyped), mapping)
	if err != nil || rid2 == rid {
		t.Fatalf("retyped import: %q %v", rid2, err)
	}
	in2 := asmClaimsImportInput(t, asmClaimsDocRetyped, sid)
	got2 := asmClaimsByKey(t, in2, asmClaimsRows(t, pg, sid, rid2))
	for _, k := range []string{"response|200|body||" + asmClaimsJSON + "|id", "request||body||" + asmClaimsJSON + "|id"} {
		if want := "constraint=has_default,constraint=has_enum,media_type=application/json,requiredness=required,type=string"; got2[k] != want {
			t.Errorf("retyped %s: %q, want %q", k, got2[k], want)
		}
	}
	if old := asmClaimsByKey(t, in, asmClaimsRows(t, pg, sid, rid)); old["request||body||"+asmClaimsJSON+"|id"] != asmClaimsWant["request||body||"+asmClaimsJSON+"|id"] {
		t.Errorf("the first revision's claims changed: %v", old)
	}
	revs, _, err := pg.ListAPISourceRevisions(ctx, sid, in.SourceID, 0, 10)
	if err != nil || len(revs) != 2 || revs[0].RevisionID != rid2 || revs[0].Seq != 2 {
		t.Fatalf("ledger: %v %+v", err, revs)
	}
}

// An import revision stored before claims were carried (no claims, the pre-claims revision id) stays valid: a document
// without claimable facts replays it as a no-op; a typed document is a new revision with its claims (never a conflict),
// which itself then replays as a no-op.
func TestOfflineImportPreClaimsRevisionReplays(t *testing.T) {
	ctx := context.Background()
	// storePreClaims writes the revision an older binary stored for doc: the same membership, no claims, the id without
	// claim members, the scope revision of the schedule.
	storePreClaims := func(f *asmFixture, doc string) string {
		t.Helper()
		pg, sid := f.s.m.pg, f.sched.ID
		sched, err := pg.GetASMSchedule(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		base, _, err := sched.Parse()
		if err != nil {
			t.Fatal(err)
		}
		in := asmClaimsImportInput(t, doc, sid)
		if in.ScopeRevision, err = asm.APIScopeRevision(base); err != nil {
			t.Fatal(err)
		}
		var opIDs, paramIDs []string
		for _, o := range in.Operations {
			id, _ := asm.APIOperationKey(o.Identity)
			opIDs = append(opIDs, id)
		}
		for i := range in.Parameters {
			id, _ := asm.APIParameterKey(in.Parameters[i].Identity)
			paramIDs = append(paramIDs, id)
			in.Parameters[i].Claims = nil
		}
		// The response sets (#324) are kept: only the claims are what the older binary did not store.
		if in.RevisionID, err = asmSpecRevisionIDWithResponses(asmImportSource, strings.TrimPrefix(in.SourceID, "import-"), in.ScopeRevision, in.ParserRevision,
			opIDs, paramIDs, nil, nil, asmTestResponses(in.Operations)); err != nil {
			t.Fatal(err)
		}
		for i := range in.Operations {
			in.Operations[i].EvidenceRef = in.RevisionID
		}
		for i := range in.Parameters {
			in.Parameters[i].EvidenceRef = in.RevisionID
		}
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
		return in.RevisionID
	}
	assertNoop := func(f *asmFixture, doc, want string) {
		t.Helper()
		pg, sid := f.s.m.pg, f.sched.ID
		before := asmImportCounts(t, pg, sid)
		got, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc), asmImportMapping(sid))
		if err != nil || got != want {
			t.Fatalf("import: %q %v, want the replay of %q", got, err, want)
		}
		for k, n := range asmImportCounts(t, pg, sid) {
			if before[k] != n {
				t.Errorf("the replay changed %s: %d -> %d", k, before[k], n)
			}
		}
	}

	// A document whose nodes are all unknown yields no claims, so it keys as before and replays the stored revision.
	untyped := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query"}],
 "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"oneOf":[{"type":"string"}]}}}}}}}}}`
	f := newASMFixtureWith(t, "", nil)
	assertNoop(f, untyped, storePreClaims(f, untyped))

	// A typed document stored by the older binary: the import is a second revision with the claims, then a no-op.
	g := newASMFixtureWith(t, "", nil)
	pg, sid := g.s.m.pg, g.sched.ID
	old := storePreClaims(g, asmClaimsDoc)
	if n := apiCount(t, pg, "asm_api_schema_claims", sid); n != 0 {
		t.Fatalf("the pre-claims revision has %d claims", n)
	}
	rid, err := g.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDoc), asmImportMapping(sid))
	if err != nil || rid == old {
		t.Fatalf("typed document after a pre-claims revision: %q %v (old %q)", rid, err, old)
	}
	org, _ := asm.NewAPIOrigin(asmImportMapping(sid))
	revs, _, err := pg.ListAPISourceRevisions(ctx, sid, "import-"+org.ID, 0, 10)
	if err != nil || len(revs) != 2 || revs[0].RevisionID != rid || revs[0].Seq != 2 || revs[1].RevisionID != old {
		t.Fatalf("ledger: %v %+v", err, revs)
	}
	if len(asmClaimsRows(t, pg, sid, rid)) == 0 {
		t.Fatal("the new revision stored no claims")
	}
	// The pre-claims revision says nothing about claims: nothing is recorded as changed against it.
	if n := apiCount(t, pg, "asm_api_claim_changes", sid); n != 0 {
		t.Fatalf("%d claim changes against a revision without claims", n)
	}
	assertNoop(g, asmClaimsDoc, rid)
}

// #323 G2 through the import path: the first import of a source records no claim change (no_baseline); a second import
// that retypes a declared field records documented_changed rows against the first import (added only: an import is
// partial, #314 A11); its replay changes nothing.
func TestOfflineImportRecordsClaimChanges(t *testing.T) {
	f := newASMFixtureWith(t, "", nil)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.sched.ID
	mapping := asmImportMapping(sid)
	rid, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDoc), mapping)
	if err != nil {
		t.Fatal(err)
	}
	org, _ := asm.NewAPIOrigin(mapping)
	src := "import-" + org.ID
	row, err := pg.GetAPISourceRevision(ctx, sid, src, rid)
	if err != nil || row.ChangesStatus() != "no_baseline" || apiCount(t, pg, "asm_api_claim_changes", sid) != 0 {
		t.Fatalf("first import: %+v %v, %d claim changes", row, err, apiCount(t, pg, "asm_api_claim_changes", sid))
	}
	rid2, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDocRetyped), mapping)
	if err != nil || rid2 == rid {
		t.Fatalf("retyped import: %q %v", rid2, err)
	}
	if row, err = pg.GetAPISourceRevision(ctx, sid, src, rid2); err != nil || row.ChangesStatus() != "incomparable" || row.BaselineID != rid {
		t.Fatalf("second import ledger: %+v %v", row, err)
	}
	changes, next, err := pg.ListAPIClaimChanges(ctx, sid, src, rid2, db.APIClaimChangeCursor{}, db.APIListMax)
	if err != nil || next != nil {
		t.Fatal(err)
	}
	in := asmClaimsImportInput(t, asmClaimsDocRetyped, sid)
	names := map[string]string{}
	for _, p := range in.Parameters {
		id, _ := asm.APIParameterKey(p.Identity)
		names[id] = asmClaimsParamKey(p.Identity)
	}
	var got []string
	for _, c := range changes {
		got = append(got, fmt.Sprintf("%s %s %s %v %v", names[c.ParameterID], c.Kind, c.ClaimKind, c.Added, c.Removed))
	}
	sort.Strings(got)
	want := []string{
		"request||body||" + asmClaimsJSON + "|id documented_changed type [string] []",
		"response|200|body||" + asmClaimsJSON + "|id documented_changed type [string] []",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("claim changes:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	before := asmImportCounts(t, pg, sid)
	if again, err := f.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmClaimsDocRetyped), mapping); err != nil || again != rid2 {
		t.Fatalf("replay: %q %v", again, err)
	}
	for k, n := range asmImportCounts(t, pg, sid) {
		if before[k] != n {
			t.Errorf("the replay changed %s: %d -> %d", k, before[k], n)
		}
	}
}
