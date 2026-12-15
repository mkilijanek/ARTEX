package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Tests of the schema claims of the API inventory (migration 5013, issue #323). The database tests need PostgreSQL
// (ARTEX_PG_DSN) and use one temporary database per test; a missing server skips them, and a skip is not a pass.

// apiGoldenSchedule, apiGoldenDigestInput and apiGoldenDigest were computed by the code of origin/main 33ef5d03 (before
// migration 5013) for apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2): the input by
// prepareAPIRevision and the digest by IngestAPIRevision (sha256 in PostgreSQL), read back from asm_api_source_revisions.
// A revision without claims must keep both, byte for byte (D1 of #323), or every stored revision would turn into a
// conflict on replay.
const (
	apiGoldenSchedule    = 4242
	apiGoldenDigestInput = `["api-revision/v2","specification","scope1","parser1","policy1","complete",` +
		`[["1077f90968259014e2340c67a3fb74671f7fa87af0b393f020ab8961995d2f87","24be1e0aa126b5fbaf349f6f97e4db4e6c91b6a7ad92a5c727d71c1ec3789029"],` +
		`["b59afe0b61da429f43ce58936a7515cd7e7b0756cc3d699b7802198bcb9ed957","24be1e0aa126b5fbaf349f6f97e4db4e6c91b6a7ad92a5c727d71c1ec3789029"]],` +
		`[["60dba915be4dc8ba7cc2c87425750a4d0675f900848aa5b338540cdafc6dc411","1077f90968259014e2340c67a3fb74671f7fa87af0b393f020ab8961995d2f87"],` +
		`["959ba0045469840ef14ecc62c5d93834784828214cf5ec87ce0dffc80e1cbcd7","b59afe0b61da429f43ce58936a7515cd7e7b0756cc3d699b7802198bcb9ed957"]]]`
	apiGoldenDigest = "744f189048b00105708426e6d6585884942409cbf145bcab666cfe893cc139a4"
)

type apiQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// requireAPIGoldenDigest checks the stored digest of the golden revision.
func requireAPIGoldenDigest(t *testing.T, q apiQuerier) {
	t.Helper()
	var digest string
	if err := q.QueryRow(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = 'spec' AND revision_id = 'r1'`, apiGoldenSchedule).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if digest != apiGoldenDigest {
		t.Errorf("stored digest %s, want the digest of the release before 5013 %s", digest, apiGoldenDigest)
	}
}

// apiClaimRevision is apiTestRevision with the same claims on every parameter.
func apiClaimRevision(sid int64, source, revision, coverage, kind string, n int, claims ...APIIngestClaim) APIRevisionInput {
	in := apiTestRevision(sid, source, revision, coverage, kind, n)
	for i := range in.Parameters {
		in.Parameters[i].Claims = append([]APIIngestClaim{}, claims...)
	}
	return in
}

// apiParamIDs returns the parameter ids of a revision in input order.
func apiParamIDs(t *testing.T, in APIRevisionInput) []string {
	t.Helper()
	out := make([]string, len(in.Parameters))
	for i, q := range in.Parameters {
		id, err := asm.APIParameterKey(q.Identity)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id
	}
	return out
}

func apiClaimTotals(t *testing.T, d *DB, sid int64) map[string]int {
	t.Helper()
	out := apiTotals(t, d, sid)
	for _, tbl := range schemaClaimsTables {
		out[tbl] = apiCount(t, d, tbl, sid)
	}
	return out
}

func apiAllClaims(t *testing.T, d *DB, sid int64, param string) []asm.APISchemaClaim {
	t.Helper()
	rows, next, err := d.ListAPISchemaClaims(context.Background(), sid, param, APIClaimCursor{}, APIListMax)
	if err != nil || next != nil {
		t.Fatalf("list claims: %v (next %v)", err, next)
	}
	return rows
}

func apiAllClaimChanges(t *testing.T, d *DB, sid int64, source, rev string) []asm.APISchemaClaimChange {
	t.Helper()
	rows, next, err := d.ListAPIClaimChanges(context.Background(), sid, source, rev, APIClaimChangeCursor{}, APIListMax)
	if err != nil || next != nil {
		t.Fatalf("list claim changes: %v (next %v)", err, next)
	}
	return rows
}

// D1: a revision without claims has exactly the digest input of the release before 5013 (no database needed), and one
// with claims is versioned and differs.
func TestAPISchemaDigestWithoutClaimsIsUnchanged(t *testing.T) {
	p, err := prepareAPIRevision(apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(p.digestInput); got != apiGoldenDigestInput {
		t.Fatalf("the digest input of a revision without claims changed:\n got %s\nwant %s", got, apiGoldenDigestInput)
	}
	// An empty claim list is the same as none.
	in := apiClaimRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2)
	if p2, err := prepareAPIRevision(in); err != nil || string(p2.digestInput) != apiGoldenDigestInput {
		t.Errorf("an empty claim list changed the digest input (%v)", err)
	}
	withClaims, err := prepareAPIRevision(apiClaimRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2,
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(withClaims.digestInput); !strings.HasPrefix(got, `["api-revision/v3",`) || !strings.Contains(got, `"type","string","high"`) {
		t.Errorf("the digest input of a revision with claims is not versioned: %s", got)
	}
	// Order and duplicates of the claims do not change the identity; a confidence does.
	a := apiClaimRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2,
		APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "low"}, APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	b := apiClaimRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2,
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}, APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "low"},
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	pa, errA := prepareAPIRevision(a)
	pb, errB := prepareAPIRevision(b)
	if errA != nil || errB != nil || string(pa.digestInput) != string(pb.digestInput) {
		t.Errorf("shuffled or duplicated claims changed the digest input (%v, %v)", errA, errB)
	}
	b.Parameters[0].Claims[0].Confidence = "medium"
	b.Parameters[0].Claims[2].Confidence = "medium"
	if pc, err := prepareAPIRevision(b); err != nil || string(pc.digestInput) == string(pa.digestInput) {
		t.Errorf("another confidence kept the digest input (%v)", err)
	}
}

// D1 in the database: the stored digest of a revision without claims is the golden one.
func TestAPISchemaStoredDigestWithoutClaimsIsUnchanged(t *testing.T) {
	d := apiTestDB(t, "apiclaimgolden")
	if _, err := d.Exec(`INSERT INTO asm_schedules(id, name, cron, window_start, window_end, scope, limits) VALUES ($1, 'g', '0 3 * * *', '01:00', '05:00', '{}', '{}')`, apiGoldenSchedule); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(context.Background(), apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2)); err != nil {
		t.Fatal(err)
	}
	requireAPIGoldenDigest(t, d)
}

func TestAPISchemaClaimsReplayIsNoOpAndOtherClaimsConflict(t *testing.T) {
	d := apiTestDB(t, "apiclaimreplay")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "replay")
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}
	uuid := APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "medium"}
	in := apiClaimRevision(sid, "spec", "r1", "complete", "specification", 3, str, uuid)
	res, err := d.IngestAPIRevision(ctx, in)
	if err != nil || res.Replay || res.SchemaDiff.Comparison != "initial" {
		t.Fatalf("first ingest: %+v, %v", res, err)
	}
	totals := apiClaimTotals(t, d, sid)
	if totals["asm_api_schema_claims"] != 6 {
		t.Fatalf("stored %d claims, want 6", totals["asm_api_schema_claims"])
	}
	// The same claims in another order, with a duplicate: an exact replay that writes nothing.
	again := apiClaimRevision(sid, "spec", "r1", "complete", "specification", 3, uuid, str, uuid)
	again.ObservedAt = apiT0.Add(time.Hour) // delivery metadata, not content
	if res, err := d.IngestAPIRevision(ctx, again); err != nil || !res.Replay || res.Seq != 1 || res.SchemaDiff.Comparison != "replay" {
		t.Fatalf("replay: %+v, %v", res, err)
	}
	apiSameTotals(t, "after the replay", totals, apiClaimTotals(t, d, sid))

	for name, other := range map[string]APIRevisionInput{
		"another value":      apiClaimRevision(sid, "spec", "r1", "complete", "specification", 3, str, APIIngestClaim{Kind: "format", Value: "email", Confidence: "medium"}),
		"another confidence": apiClaimRevision(sid, "spec", "r1", "complete", "specification", 3, str, APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "low"}),
		"one claim fewer":    apiClaimRevision(sid, "spec", "r1", "complete", "specification", 3, str),
		"no claims":          apiTestRevision(sid, "spec", "r1", "complete", "specification", 3),
	} {
		if _, err := d.IngestAPIRevision(ctx, other); !errors.Is(err, ErrAPIRevisionConflict) {
			t.Errorf("the same revision id with %s: %v, want ErrAPIRevisionConflict", name, err)
		}
	}
	// A revision stored without claims conflicts when it is delivered again with claims.
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec2", "r1", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "spec2", "r1", "complete", "specification", 1, str)); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("claims added to a stored revision: %v, want ErrAPIRevisionConflict", err)
	}
	totals = apiClaimTotals(t, d, sid)
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec2", "r1", "complete", "specification", 1)); err != nil {
		t.Errorf("replay of the revision without claims: %v", err)
	}
	apiSameTotals(t, "after the conflicts", totals, apiClaimTotals(t, d, sid))
}

func TestAPISchemaClaimsRejectInvalidInput(t *testing.T) {
	d := apiTestDB(t, "apiclaiminvalid")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "inva"), apiTestSchedule(t, d, "invb")
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}
	otherSchedule := apiParamIDs(t, apiTestRevision(b, "spec", "r1", "complete", "specification", 1))[0]
	cases := map[string]APIRevisionInput{
		"a ref to a parameter that is not in the revision": apiClaimRevision(a, "spec", "r1", "complete", "specification", 1,
			APIIngestClaim{Kind: "ref", Value: strings.Repeat("a", 64), Confidence: "high"}),
		"a ref to a parameter of another schedule": apiClaimRevision(a, "spec", "r1", "complete", "specification", 1,
			APIIngestClaim{Kind: "ref", Value: otherSchedule, Confidence: "high"}),
		"an observed format":        apiClaimRevision(a, "scan", "o1", "complete", "observation", 1, APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "low"}),
		"an observed requiredness":  apiClaimRevision(a, "scan", "o1", "complete", "observation", 1, APIIngestClaim{Kind: "requiredness", Value: "required", Confidence: "low"}),
		"a sample value":            apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, APIIngestClaim{Kind: "type", Value: "Bearer abc", Confidence: "high"}),
		"a secret-like token":       apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, APIIngestClaim{Kind: "constraint", Value: "max_length=sk_live_1", Confidence: "high"}),
		"an unknown kind":           apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, APIIngestClaim{Kind: "example", Value: "x", Confidence: "high"}),
		"an unknown confidence":     apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, APIIngestClaim{Kind: "type", Value: "string", Confidence: "sure"}),
		"one claim, two confidence": apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, str, APIIngestClaim{Kind: "type", Value: "string", Confidence: "low"}),
	}
	// A parameter whose identity names another schedule (and so its claims) is refused as before.
	cross := apiClaimRevision(a, "spec", "r1", "complete", "specification", 1, str)
	cross.Parameters[0].Identity.ScheduleID = b
	cases["a parameter of another schedule"] = cross
	for name, in := range cases {
		if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIRevisionInvalid) {
			t.Errorf("%s: %v, want ErrAPIRevisionInvalid", name, err)
		}
	}
	// The number of claims of a revision is bounded.
	big := apiTestRevision(a, "spec", "r1", "complete", "specification", 1)
	for i := 0; i <= apiMaxClaimsPerRevision; i++ {
		big.Parameters[0].Claims = append(big.Parameters[0].Claims, APIIngestClaim{Kind: "constraint", Value: fmt.Sprintf("max_length=%d", i), Confidence: "high"})
	}
	if _, err := d.IngestAPIRevision(ctx, big); !errors.Is(err, ErrAPIRevisionInvalid) {
		t.Errorf("%d claims: %v, want ErrAPIRevisionInvalid", apiMaxClaimsPerRevision+1, err)
	}
	for _, tbl := range append(append([]string{}, schemaClaimsTables...), apiInventoryTables...) {
		if n := apiCount(t, d, tbl, a); n != 0 {
			t.Errorf("%s has %d rows after refused ingests", tbl, n)
		}
	}
	// A ref to another parameter of the same revision is accepted.
	ok := apiTestRevision(a, "spec", "r1", "complete", "specification", 2)
	ids := apiParamIDs(t, ok)
	ok.Parameters[0].Claims = []APIIngestClaim{{Kind: "ref", Value: ids[1], Confidence: "high"}, {Kind: "ref", Value: ids[0], Confidence: "high"}}
	if _, err := d.IngestAPIRevision(ctx, ok); err != nil {
		t.Fatalf("a ref inside the revision (and a self-ref, a cycle as an edge): %v", err)
	}
	if got := apiAllClaims(t, d, a, ids[0]); len(got) != 2 || got[0].Kind != "ref" {
		t.Errorf("stored refs: %+v", got)
	}
}

func TestAPISchemaClaimsRollBackOnInjectedFault(t *testing.T) {
	d := apiTestDB(t, "apiclaimfault")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "fault")
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "low"}
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "scan", "o1", "complete", "observation", 2, str)); err != nil {
		t.Fatal(err)
	}
	totals := apiClaimTotals(t, d, sid)
	// The second revision would write claims and a claim change (number added to the union).
	next := apiClaimRevision(sid, "scan", "o2", "complete", "observation", 2, str, APIIngestClaim{Kind: "type", Value: "number", Confidence: "low"})
	injected := errors.New("injected")
	for _, stage := range []string{"after_inventory", "after_claims", "before_commit"} {
		_, err := d.ingestAPIRevision(ctx, next, apiIngestOptions{fault: func(s string) error {
			if s == stage {
				return injected
			}
			return nil
		}})
		if !errors.Is(err, injected) {
			t.Fatalf("fault at %s: %v", stage, err)
		}
		apiSameTotals(t, "after the fault at "+stage, totals, apiClaimTotals(t, d, sid))
	}
	res, err := d.IngestAPIRevision(ctx, next)
	if err != nil || res.Seq != 2 {
		t.Fatalf("the ingest after the faults: %+v, %v", res, err)
	}
	if n := apiCount(t, d, "asm_api_claim_changes", sid); n != 2 {
		t.Errorf("%d claim changes after the ingest, want 2 (number added to the union of each parameter)", n)
	}
}

func TestAPISchemaClaimChangesAndKeysetRead(t *testing.T) {
	d := apiTestDB(t, "apiclaimdiff")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "diffa"), apiTestSchedule(t, d, "diffb")
	in := apiClaimRevision(a, "spec", "r1", "complete", "specification", 3,
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}, APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "high"},
		APIIngestClaim{Kind: "constraint", Value: "max_length=36", Confidence: "high"})
	ids := apiParamIDs(t, in)
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	// r2 changes the format and the bound of the first parameter only.
	r2 := apiClaimRevision(a, "spec", "r2", "complete", "specification", 3,
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}, APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "high"},
		APIIngestClaim{Kind: "constraint", Value: "max_length=36", Confidence: "high"})
	r2.Parameters[0].Claims = []APIIngestClaim{{Kind: "type", Value: "string", Confidence: "high"}, {Kind: "format", Value: "email", Confidence: "high"},
		{Kind: "constraint", Value: "max_length=254", Confidence: "high"}}
	res, err := d.IngestAPIRevision(ctx, r2)
	if err != nil || res.SchemaDiff.Comparison != "compared" || !res.SchemaDiff.NegativeAllowed || len(res.SchemaDiff.Changes) != 2 {
		t.Fatalf("r2: %+v, %v", res.SchemaDiff, err)
	}
	changes := apiAllClaimChanges(t, d, a, "spec", "r2")
	want := []asm.APISchemaClaimChange{
		{Kind: asm.APISchemaDocumentedChanged, ParameterID: ids[0], ClaimKind: "constraint", Slot: "max_length", Added: []string{"max_length=254"}, Removed: []string{"max_length=36"}},
		{Kind: asm.APISchemaDocumentedChanged, ParameterID: ids[0], ClaimKind: "format", Added: []string{"email"}, Removed: []string{"uuid"}},
	}
	if fmt.Sprint(changes) != fmt.Sprint(want) || fmt.Sprint(changes) != fmt.Sprint(res.SchemaDiff.Changes) {
		t.Errorf("stored changes %+v\nwant %+v\nresult %+v", changes, want, res.SchemaDiff.Changes)
	}
	// An observation adds types to a union; absence in a later sample removes nothing.
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "low"}
	num := APIIngestClaim{Kind: "type", Value: "number", Confidence: "low"}
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(a, "scan", "o1", "complete", "observation", 1, str)); err != nil {
		t.Fatal(err)
	}
	if res, err := d.IngestAPIRevision(ctx, apiClaimRevision(a, "scan", "o2", "complete", "observation", 1, num)); err != nil ||
		len(res.SchemaDiff.Changes) != 1 || res.SchemaDiff.Changes[0].Kind != asm.APISchemaTypeUnionChanged || fmt.Sprint(res.SchemaDiff.Changes[0].Added) != "[number]" {
		t.Fatalf("o2: %+v, %v", res.SchemaDiff, err)
	}
	if res, err := d.IngestAPIRevision(ctx, apiClaimRevision(a, "scan", "o3", "complete", "observation", 1, str)); err != nil || len(res.SchemaDiff.Changes) != 0 {
		t.Fatalf("o3 (a type seen before): %+v, %v", res.SchemaDiff, err)
	}

	// Keyset pages of one parameter: r1 and r2 of the specification; nothing of schedule B.
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(b, "spec", "r1", "complete", "specification", 1, APIIngestClaim{Kind: "type", Value: "object", Confidence: "high"})); err != nil {
		t.Fatal(err)
	}
	var all []asm.APISchemaClaim
	after := APIClaimCursor{}
	for pages := 0; ; pages++ {
		rows, next, err := d.ListAPISchemaClaims(ctx, a, ids[0], after, 2)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, rows...)
		if next == nil {
			break
		}
		if pages > 10 {
			t.Fatal("the keyset does not end")
		}
		after = *next
	}
	if len(all) != 6 {
		t.Fatalf("listed %d claims, want 6: %+v", len(all), all)
	}
	for i, c := range all {
		if c.ParameterID != ids[0] || (i > 0 && !(all[i-1].SourceID+all[i-1].RevisionID+all[i-1].Kind+all[i-1].Value < c.SourceID+c.RevisionID+c.Kind+c.Value)) {
			t.Errorf("claim %d out of order or of another parameter: %+v", i, c)
		}
	}
	// The specification speaks through its latest revision only.
	if agg, err := asm.AggregateAPISchemaClaims(all); err != nil || len(agg.Fields) != 1 || len(agg.Fields[0].Documented) != 3 || agg.Fields[0].Documented[1].Sources[0].RevisionID != "r2" {
		t.Errorf("aggregate of the listed specification claims: %+v, %v", agg, err)
	}
	scanID := apiParamIDs(t, apiTestRevision(a, "scan", "o1", "complete", "observation", 1))[0]
	if agg, err := asm.AggregateAPISchemaClaims(apiAllClaims(t, d, a, scanID)); err != nil || len(agg.Fields) != 1 || fmt.Sprint(agg.Fields[0].ObservedTypes) != "[number string]" || agg.Fields[0].ObservedRevisions != 3 {
		t.Errorf("aggregate of the listed observed claims: %+v, %v", agg, err)
	}
	if rows, _, err := d.ListAPISchemaClaims(ctx, b, ids[0], APIClaimCursor{}, 0); err != nil || len(rows) != 0 {
		t.Errorf("schedule B lists %d claims of a parameter of A (%v)", len(rows), err)
	}
	for name, bad := range map[string]APIClaimCursor{
		"a source id with a quote": {SourceID: "x'", RevisionID: "r1", Kind: "type", Value: "string"},
		"an unknown kind":          {SourceID: "spec", RevisionID: "r1", Kind: "example", Value: "string"},
		"a value with a space":     {SourceID: "spec", RevisionID: "r1", Kind: "type", Value: "a b"},
	} {
		if _, _, err := d.ListAPISchemaClaims(ctx, a, ids[0], bad, 10); !errors.Is(err, ErrAPICursor) {
			t.Errorf("cursor with %s: %v, want ErrAPICursor", name, err)
		}
	}
	if _, _, err := d.ListAPISchemaClaims(ctx, a, "nothex", APIClaimCursor{}, 10); !errors.Is(err, ErrAPICursor) {
		t.Errorf("a malformed parameter id: %v, want ErrAPICursor", err)
	}
	if _, _, err := d.ListAPIClaimChanges(ctx, a, "spec", "r2", APIClaimChangeCursor{ParameterID: ids[0], ClaimKind: "format", Kind: "nope"}, 10); !errors.Is(err, ErrAPICursor) {
		t.Errorf("a malformed change cursor: %v, want ErrAPICursor", err)
	}
	first, next, err := d.ListAPIClaimChanges(ctx, a, "spec", "r2", APIClaimChangeCursor{}, 1)
	if err != nil || len(first) != 1 || next == nil {
		t.Fatalf("first page of changes: %+v, %v, %v", first, next, err)
	}
	second, next, err := d.ListAPIClaimChanges(ctx, a, "spec", "r2", *next, 1)
	if err != nil || len(second) != 1 || next != nil || second[0].ClaimKind != "format" {
		t.Errorf("second page of changes: %+v, %v, %v", second, next, err)
	}
	if apiPageLimit(0) != APIListDefault || apiPageLimit(10000) != APIListMax {
		t.Errorf("page limits %d and %d, want %d and %d", apiPageLimit(0), apiPageLimit(10000), APIListDefault, APIListMax)
	}
}

// Retention removes the claims and claim changes of a pruned revision with its other details; the ledger row stays, and
// a replay of the pruned revision (with its claims) is still a no-op.
func TestAPISchemaClaimsRetentionPrunesClaimsAndKeepsTheLedger(t *testing.T) {
	d := apiTestDB(t, "apiclaimretain")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "retain")
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "low"}
	num := APIIngestClaim{Kind: "type", Value: "number", Confidence: "low"}
	boo := APIIngestClaim{Kind: "type", Value: "boolean", Confidence: "low"}
	o1 := apiClaimRevision(sid, "scan", "o1", "complete", "observation", 2, str)
	o2 := apiClaimRevision(sid, "scan", "o2", "complete", "observation", 2, num)
	for _, in := range []APIRevisionInput{o1, o2} {
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	revClaims := func(rev string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM asm_api_schema_claims WHERE schedule_id = $1 AND revision_id = $2`, sid, rev).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	revChanges := func(rev string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM asm_api_claim_changes WHERE schedule_id = $1 AND revision_id = $2`, sid, rev).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if revClaims("o1") != 2 || revClaims("o2") != 2 || revChanges("o2") != 2 {
		t.Fatalf("before the retention: %d, %d claims and %d changes", revClaims("o1"), revClaims("o2"), revChanges("o2"))
	}
	o3 := apiClaimRevision(sid, "scan", "o3", "complete", "observation", 2, boo)
	o3.Retain = 1
	if _, err := d.IngestAPIRevision(ctx, o3); err != nil {
		t.Fatal(err)
	}
	if revClaims("o1") != 0 || revClaims("o2") != 0 || revChanges("o2") != 0 {
		t.Errorf("after the retention: o1 %d, o2 %d claims and o2 %d changes, want none", revClaims("o1"), revClaims("o2"), revChanges("o2"))
	}
	if revClaims("o3") != 2 || revChanges("o3") != 2 {
		t.Errorf("the kept revision o3 has %d claims and %d changes, want 2 and 2", revClaims("o3"), revChanges("o3"))
	}
	if rows, _, err := d.ListAPISourceRevisions(ctx, sid, "scan", 0, 10); err != nil || len(rows) != 3 || !rows[1].DetailsPruned || !rows[2].DetailsPruned || rows[0].DetailsPruned {
		t.Fatalf("ledger after the retention: %+v, %v", rows, err)
	}
	totals := apiClaimTotals(t, d, sid)
	if res, err := d.IngestAPIRevision(ctx, o1); err != nil || !res.Replay || !res.DetailsPruned {
		t.Errorf("replay of the pruned revision with its claims: %+v, %v", res, err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "scan", "o1", "complete", "observation", 2, num)); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("the pruned revision with other claims: %v, want ErrAPIRevisionConflict", err)
	}
	apiSameTotals(t, "after the replays", totals, apiClaimTotals(t, d, sid))
}

// An observation delivered late (an earlier observed_at after a later one) keeps the last seen of the parameter at the
// latest time; each claim keeps the time of its own revision, and the aggregate spans both.
func TestAPISchemaClaimsOutOfOrderObservedAtKeepsLastSeenMonotonic(t *testing.T) {
	d := apiTestDB(t, "apiclaimorder")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "order")
	late := apiClaimRevision(sid, "scan", "o1", "complete", "observation", 1, APIIngestClaim{Kind: "type", Value: "string", Confidence: "low"})
	late.ObservedAt = apiT0.Add(2 * time.Hour)
	early := apiClaimRevision(sid, "scan", "o2", "complete", "observation", 1, APIIngestClaim{Kind: "type", Value: "number", Confidence: "low"})
	early.ObservedAt = apiT0
	for _, in := range []APIRevisionInput{late, early} {
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	id := apiParamIDs(t, late)[0]
	var first, last time.Time
	if err := d.QueryRow(`SELECT observed_first_at, observed_last_at FROM asm_api_parameters WHERE schedule_id = $1 AND parameter_id = $2`, sid, id).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(apiT0) || !last.Equal(apiT0.Add(2*time.Hour)) {
		t.Errorf("parameter first/last seen %v / %v, want %v / %v", first, last, apiT0, apiT0.Add(2*time.Hour))
	}
	claims := apiAllClaims(t, d, sid, id)
	if len(claims) != 2 || !claims[0].ObservedAt.Equal(late.ObservedAt) || !claims[1].ObservedAt.Equal(early.ObservedAt) {
		t.Fatalf("claims: %+v", claims)
	}
	agg, err := asm.AggregateAPISchemaClaims(claims)
	if err != nil || len(agg.Fields) != 1 {
		t.Fatalf("aggregate: %+v, %v", agg, err)
	}
	f := agg.Fields[0]
	if !f.FirstObservedAt.Equal(apiT0) || !f.LastObservedAt.Equal(apiT0.Add(2*time.Hour)) || fmt.Sprint(f.ObservedTypes) != "[number string]" || f.Requiredness != asm.APISchemaRequirednessNone {
		t.Errorf("aggregate field: %+v", f)
	}
}

// A10/A11: a partial specification after a complete one reports additions only (no removal), and a failed one is
// incomparable and records no claim change.
func TestAPISchemaClaimsPartialOrFailedSpecificationNeverRemoves(t *testing.T) {
	d := apiTestDB(t, "apiclaimpartial")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partial")
	uuid := APIIngestClaim{Kind: "format", Value: "uuid", Confidence: "high"}
	email := APIIngestClaim{Kind: "format", Value: "email", Confidence: "high"}
	if _, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "spec", "r1", "complete", "specification", 1, uuid)); err != nil {
		t.Fatal(err)
	}
	res, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "spec", "r2", "partial", "specification", 1, email))
	if err != nil || res.SchemaDiff.Comparison != "compared" || res.SchemaDiff.NegativeAllowed {
		t.Fatalf("partial r2: %+v, %v", res.SchemaDiff, err)
	}
	changes := apiAllClaimChanges(t, d, sid, "spec", "r2")
	if len(changes) != 1 || changes[0].Kind != asm.APISchemaDocumentedChanged || fmt.Sprint(changes[0].Added) != "[email]" || len(changes[0].Removed) != 0 {
		t.Errorf("partial r2 changes: %+v, want email added and nothing removed", changes)
	}
	res, err = d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec", "r3", "failed", "specification", 0))
	if err != nil || res.SchemaDiff.Comparison != "incomparable" || len(res.SchemaDiff.Changes) != 0 {
		t.Fatalf("failed r3: %+v, %v", res.SchemaDiff, err)
	}
	if n := len(apiAllClaimChanges(t, d, sid, "spec", "r3")); n != 0 {
		t.Errorf("failed r3 recorded %d claim changes, want none", n)
	}
}

// A scan source is partial only (it never declares complete coverage), so it has no complete baseline. Its observed type
// unions still grow revision by revision: the field-level diff and the membership diff (#422) of an observation are
// anchored on the newest earlier kept revision of the source, and record additions only (absence is never removal).
func TestAPISchemaPartialObservationSourceRecordsTypeGrowth(t *testing.T) {
	d := apiTestDB(t, "apiclaimpartialobs")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialobs")
	str := APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}
	num := APIIngestClaim{Kind: "type", Value: "number", Confidence: "high"}
	res, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "scan", "o1", "partial", "observation", 1, str))
	if err != nil || res.SchemaDiff.Comparison != "initial" || len(res.SchemaDiff.Changes) != 0 {
		t.Fatalf("o1: %+v, %v", res.SchemaDiff, err)
	}
	res, err = d.IngestAPIRevision(ctx, apiClaimRevision(sid, "scan", "o2", "partial", "observation", 1, num))
	if err != nil || res.Diff.Comparison != "compared" || res.Diff.BaselineID != "o1" || len(res.Diff.Changes) != 0 ||
		res.SchemaDiff.Comparison != "compared" || res.SchemaDiff.BaselineID != "o1" ||
		len(res.SchemaDiff.Changes) != 1 || res.SchemaDiff.Changes[0].Kind != asm.APISchemaTypeUnionChanged || fmt.Sprint(res.SchemaDiff.Changes[0].Added) != "[number]" {
		t.Fatalf("o2: membership %+v, schema %+v, %v", res.Diff, res.SchemaDiff, err)
	}
	if stored := apiAllClaimChanges(t, d, sid, "scan", "o2"); fmt.Sprint(stored) != fmt.Sprint(res.SchemaDiff.Changes) {
		t.Errorf("stored changes %+v, result %+v", stored, res.SchemaDiff.Changes)
	}
	// A type seen in any kept earlier revision is not a change; absence in a later sample removes nothing.
	for _, rev := range []APIRevisionInput{
		apiClaimRevision(sid, "scan", "o3", "partial", "observation", 1, str),
		apiClaimRevision(sid, "scan", "o4", "partial", "observation", 1),
	} {
		if res, err := d.IngestAPIRevision(ctx, rev); err != nil || len(res.SchemaDiff.Changes) != 0 {
			t.Fatalf("%s: %+v, %v", rev.RevisionID, res.SchemaDiff, err)
		}
	}
	// The membership is the same in every revision, so no membership change was recorded against the partial anchor.
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_revision_changes WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d membership changes recorded for an unchanged membership (%v)", n, err)
	}
	// A partial specification without a complete revision (#323 G2) compares its documented claims with its previous
	// revision: the restated type is recorded as added only (a partial source never states a removal, #314 A11). Its
	// membership stays incomparable against that partial baseline. See TestAPISchemaPartialSpecificationClaimChanges.
	spec := apiClaimRevision(sid, "spec", "s1", "partial", "specification", 1, str)
	if res, err := d.IngestAPIRevision(ctx, spec); err != nil || res.SchemaDiff.Comparison != "initial" {
		t.Fatalf("s1: %+v, %v", res.SchemaDiff, err)
	}
	if res, err := d.IngestAPIRevision(ctx, apiClaimRevision(sid, "spec", "s2", "partial", "specification", 1, num)); err != nil ||
		res.Diff.Comparison != "incomparable" || res.Diff.BaselineID != "s1" || res.SchemaDiff.Comparison != "compared" ||
		len(res.SchemaDiff.Changes) != 1 || fmt.Sprint(res.SchemaDiff.Changes[0].Added, res.SchemaDiff.Changes[0].Removed) != "[number] []" {
		t.Fatalf("s2: %+v %+v, %v", res.Diff, res.SchemaDiff, err)
	}
}

// #323 G2: the documented claim changes of a specification that has no complete revision (an offline import). The first
// revision has no baseline; a second one records, against its previous revision, the values it states that the previous
// one did not (added only: an import is partial, and a partial source never states a removal, #314 A11, so neither a
// replaced value nor a slot or parameter no longer stated is removed); a replay is a no-op; a revision without claims is
// never compared (in either direction); observation sources are unchanged (the tests of #422).
func TestAPISchemaPartialSpecificationClaimChanges(t *testing.T) {
	d := apiTestDB(t, "apiclaimpartialspec")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialspec")
	claim := func(kind, value string) APIIngestClaim {
		return APIIngestClaim{Kind: kind, Value: value, Confidence: "high"}
	}
	ingest := func(in APIRevisionInput) APIIngestResult {
		t.Helper()
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	status := func(rev string) string {
		t.Helper()
		row, err := d.GetAPISourceRevision(ctx, sid, "imp", rev)
		if err != nil {
			t.Fatal(err)
		}
		return row.ChangesStatus() + "/" + row.BaselineID
	}
	// r1: two parameters, p0 integer required nullable, p1 string.
	r1 := apiClaimRevision(sid, "imp", "r1", "partial", "specification", 2)
	ids := apiParamIDs(t, r1)
	r1.Parameters[0].Claims = []APIIngestClaim{claim("type", "integer"), claim("requiredness", "required"), claim("constraint", "nullable")}
	r1.Parameters[1].Claims = []APIIngestClaim{claim("type", "string")}
	if res := ingest(r1); res.SchemaDiff.Comparison != "initial" || len(res.SchemaDiff.Changes) != 0 || status("r1") != "no_baseline/" {
		t.Fatalf("r1: %+v %s", res.SchemaDiff, status("r1"))
	}
	if n := apiCount(t, d, "asm_api_claim_changes", sid); n != 0 {
		t.Fatalf("the first import recorded %d claim changes", n)
	}
	// r2: p0 retyped and optional, its nullable flag and p1's type no longer stated (p1's node unreadable): additions only.
	r2 := apiClaimRevision(sid, "imp", "r2", "partial", "specification", 2)
	r2.Parameters[0].Claims = []APIIngestClaim{claim("type", "string"), claim("requiredness", "optional")}
	res := ingest(r2)
	want := fmt.Sprint([]asm.APISchemaClaimChange{
		{Kind: asm.APISchemaDocumentedChanged, ParameterID: ids[0], ClaimKind: "requiredness", Added: []string{"optional"}},
		{Kind: asm.APISchemaDocumentedChanged, ParameterID: ids[0], ClaimKind: "type", Added: []string{"string"}},
	})
	if res.SchemaDiff.Comparison != "compared" || res.SchemaDiff.BaselineID != "r1" || fmt.Sprint(res.SchemaDiff.Changes) != want {
		t.Fatalf("r2: %+v\nwant %s", res.SchemaDiff, want)
	}
	if got := fmt.Sprint(apiAllClaimChanges(t, d, sid, "imp", "r2")); got != want {
		t.Errorf("stored r2 changes %s, want %s", got, want)
	}
	if res.Diff.Comparison != "incomparable" || len(res.Diff.Changes) != 0 || status("r2") != "incomparable/r1" {
		t.Errorf("r2 membership %+v, status %s", res.Diff, status("r2"))
	}
	// Replay of r2: a no-op.
	before := apiClaimTotals(t, d, sid)
	if res := ingest(r2); !res.Replay || len(res.SchemaDiff.Changes) != 0 {
		t.Fatalf("replay: %+v", res)
	}
	if after := apiClaimTotals(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("replay changed rows: %v -> %v", before, after)
	}
	// r3 without any claim (over the claim limit, or an older binary): not compared. r4 with claims after it: not
	// compared either (its previous revision says nothing about claims), so nothing is invented as added.
	ingest(apiClaimRevision(sid, "imp", "r3", "partial", "specification", 2))
	r4 := apiClaimRevision(sid, "imp", "r4", "partial", "specification", 2)
	r4.Parameters[0].Claims = []APIIngestClaim{claim("type", "boolean")}
	if res := ingest(r4); res.SchemaDiff.Comparison != "initial" || len(res.SchemaDiff.Changes) != 0 || status("r4") != "incomparable/r3" {
		t.Fatalf("r4 after a claim-less revision: %+v %s", res.SchemaDiff, status("r4"))
	}
	if n := apiCount(t, d, "asm_api_claim_changes", sid); n != 2 {
		t.Errorf("%d claim change rows, want the 2 of r2", n)
	}
	// A parameter the document no longer lists removes nothing either.
	r5 := apiClaimRevision(sid, "imp", "r5", "partial", "specification", 1)
	r5.Parameters[0].Claims = []APIIngestClaim{claim("type", "boolean")}
	if res := ingest(r5); res.SchemaDiff.Comparison != "compared" || len(res.SchemaDiff.Changes) != 0 {
		t.Fatalf("r5 without p1: %+v", res.SchemaDiff)
	}
}
