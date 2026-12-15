package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Tests of the documented operation claims (migration 5019, issue #442). They need PostgreSQL (ARTEX_PG_DSN) and use one
// temporary database per test; a missing server skips them, and a skip is not a pass.

// apiOpClaimRevision is a specification revision of n operations (apiTestRevision) whose operation i carries one auth
// claim per token of tokens(i), and whose parameters carry the given schema claims.
func apiOpClaimRevision(sid int64, source, revision, coverage string, n int, tokens func(i int) []string, claims ...APIIngestClaim) APIRevisionInput {
	in := apiClaimRevision(sid, source, revision, coverage, "specification", n, claims...)
	for i := range in.Operations {
		for _, tok := range tokens(i) {
			in.Operations[i].Claims = append(in.Operations[i].Claims, APIIngestClaim{Kind: asm.APIOperationClaimKindAuth, Value: tok, Confidence: "high"})
		}
	}
	return in
}

// apiOpIDs returns the operation ids of a revision in input order.
func apiOpIDs(t *testing.T, in APIRevisionInput) []string {
	t.Helper()
	out := make([]string, len(in.Operations))
	for i, o := range in.Operations {
		id, err := asm.APIOperationKey(o.Identity)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = id
	}
	return out
}

func apiStoredOpClaims(t *testing.T, d *DB, sid int64, source, revision string) []string {
	t.Helper()
	rows, err := d.Query(`SELECT operation_id, claim_kind, claim_value, confidence FROM asm_api_operation_claims
WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3 ORDER BY operation_id, claim_value`, sid, source, revision)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var op, kind, value, conf string
		if err := rows.Scan(&op, &kind, &value, &conf); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %s %s", op[:8], kind, value, conf))
	}
	return out
}

func TestAPIOperationClaimsIngestDigestAndReplay(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiopclaims").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "opclaims")
	tokens := func(i int) []string {
		if i == 0 {
			return []string{asm.APIAuthHTTPBearer, asm.APIAuthNone, asm.APIAuthHTTPBearer} // the duplicate collapses
		}
		return []string{asm.APIAuthAPIKeyHeader}
	}
	in := apiOpClaimRevision(sid, "spec", "r1", "partial", 2, tokens)
	res, err := d.IngestAPIRevision(ctx, in)
	if err != nil || res.Replay || len(res.OperationClaimChanges) != 0 {
		t.Fatalf("first ingest: %+v, %v", res, err)
	}
	ops := apiOpIDs(t, in)
	got := apiStoredOpClaims(t, d, sid, "spec", "r1")
	want := []string{ops[0][:8] + " auth http-bearer high", ops[0][:8] + " auth none high", ops[1][:8] + " auth apiKey-header high"}
	if strings.Join(got, ",") != strings.Join(sortedCopy(want), ",") {
		t.Fatalf("stored %v, want %v", got, sortedCopy(want))
	}
	// The digest is v4 with the operation claims; an exact replay changes nothing.
	p, err := prepareAPIRevision(in)
	if err != nil || !strings.HasPrefix(string(p.digestInput), `["api-revision/v4",`) || !strings.Contains(string(p.digestInput), `"apiKey-header"`) {
		t.Fatalf("digest input %s (%v)", p.digestInput, err)
	}
	if res, err := d.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Fatalf("replay: %+v, %v", res, err)
	}
	// The same revision id with other operation claims, or none, is a conflict, never a silent change.
	other := apiOpClaimRevision(sid, "spec", "r1", "partial", 2, func(int) []string { return []string{asm.APIAuthOAuth2} })
	if _, err := d.IngestAPIRevision(ctx, other); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("other operation claims under the same id: %v, want a conflict", err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec", "r1", "partial", "specification", 2)); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("no operation claims under the same id: %v, want a conflict", err)
	}
	if n := len(apiStoredOpClaims(t, d, sid, "spec", "r1")); n != 3 {
		t.Errorf("%d claims after the refused ingests, want 3", n)
	}
}

// A revision without operation claims keeps its v2 (and v3) digest byte for byte, so revisions stored before 5019 replay.
func TestAPIOperationClaimsDigestUnchangedWithout(t *testing.T) {
	p, err := prepareAPIRevision(apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2))
	if err != nil || string(p.digestInput) != apiGoldenDigestInput {
		t.Fatalf("v2 digest input changed: %s (%v)", p.digestInput, err)
	}
	p, err = prepareAPIRevision(apiClaimRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2, APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"}))
	if err != nil || !strings.HasPrefix(string(p.digestInput), `["api-revision/v3",`) {
		t.Fatalf("v3 digest input %s (%v)", p.digestInput, err)
	}
}

func TestAPIOperationClaimsRefused(t *testing.T) {
	sid := int64(1)
	for name, in := range map[string]APIRevisionInput{
		"an observation": func() APIRevisionInput {
			in := apiTestRevision(sid, "scan", "o1", "partial", "observation", 1)
			in.Operations[0].Claims = []APIIngestClaim{{Kind: "auth", Value: asm.APIAuthNone, Confidence: "low"}}
			return in
		}(),
		"a parameter auth spelling": apiOpClaimRevision(sid, "s", "r", "partial", 1, func(int) []string { return []string{"http_bearer"} }),
		"a scheme name":             apiOpClaimRevision(sid, "s", "r", "partial", 1, func(int) []string { return []string{"SENTINEL-s3cr3t"} }),
		"a combined value":          apiOpClaimRevision(sid, "s", "r", "partial", 1, func(int) []string { return []string{"http-basic+apiKey-query"} }),
		"another kind": func() APIRevisionInput {
			in := apiTestRevision(sid, "s", "r", "partial", "specification", 1)
			in.Operations[0].Claims = []APIIngestClaim{{Kind: "type", Value: asm.APIAuthNone, Confidence: "high"}}
			return in
		}(),
		"two confidences": func() APIRevisionInput {
			in := apiTestRevision(sid, "s", "r", "partial", "specification", 1)
			in.Operations[0].Claims = []APIIngestClaim{{Kind: "auth", Value: asm.APIAuthNone, Confidence: "high"}, {Kind: "auth", Value: asm.APIAuthNone, Confidence: "low"}}
			return in
		}(),
	} {
		if _, err := prepareAPIRevision(in); !errors.Is(err, ErrAPIRevisionInvalid) {
			t.Errorf("%s: %v, want ErrAPIRevisionInvalid", name, err)
		}
	}
}

// Changes: against the previous revision of the source when both carry operation claims, additions only (#314 A11);
// none against a revision without any; the retention prunes claims and changes with the details.
func TestAPIOperationClaimsChangesAndRetention(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiopclaimchg").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "opchg")
	plain := apiTestRevision(sid, "spec", "r0", "partial", "specification", 2)
	if _, err := d.IngestAPIRevision(ctx, plain); err != nil {
		t.Fatal(err)
	}
	r1 := apiOpClaimRevision(sid, "spec", "r1", "partial", 2, func(i int) []string {
		return [][]string{{asm.APIAuthHTTPBasic}, {asm.APIAuthNone}}[i]
	})
	res, err := d.IngestAPIRevision(ctx, r1)
	if err != nil || len(res.OperationClaimChanges) != 0 {
		t.Fatalf("against a baseline without operation claims: %+v, %v; want no change", res.OperationClaimChanges, err)
	}
	r2 := apiOpClaimRevision(sid, "spec", "r2", "partial", 2, func(i int) []string {
		return [][]string{{asm.APIAuthHTTPBasic, asm.APIAuthOAuth2}, {asm.APIAuthHTTPBearer}}[i]
	})
	res, err = d.IngestAPIRevision(ctx, r2)
	ops := apiOpIDs(t, r2)
	want := fmt.Sprintf("[{documented_changed %s auth [oauth2]} {documented_changed %s auth [http-bearer]}]", ops[0], ops[1])
	if ops[1] < ops[0] {
		want = fmt.Sprintf("[{documented_changed %s auth [http-bearer]} {documented_changed %s auth [oauth2]}]", ops[1], ops[0])
	}
	if err != nil || fmt.Sprint(res.OperationClaimChanges) != want {
		t.Fatalf("changes %v (%v), want %s", res.OperationClaimChanges, err, want)
	}
	var stored []string
	rows, err := d.Query(`SELECT operation_id, added::text FROM asm_api_operation_claim_changes WHERE schedule_id = $1 AND revision_id = 'r2' ORDER BY operation_id`, sid)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var op, added string
		if err := rows.Scan(&op, &added); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, added)
	}
	rows.Close()
	if len(stored) != 2 || strings.Contains(strings.Join(stored, ""), "none") {
		t.Errorf("stored changes %v: the replaced none must not appear as a removal or anywhere", stored)
	}
	// The retention removes the claims and changes of pruned revisions; the ledger rows stay and replay.
	if n, err := d.PruneAPISourceRevisions(ctx, sid, "spec", 1); err != nil || n != 2 {
		t.Fatalf("prune: %d, %v", n, err)
	}
	for _, rev := range []string{"r1"} {
		if got := apiStoredOpClaims(t, d, sid, "spec", rev); len(got) != 0 {
			t.Errorf("claims of pruned %s: %v", rev, got)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operation_claim_changes WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d changes after pruning r0 and r1 (%v), want the 2 of r2", n, err)
	}
	if res, err := d.IngestAPIRevision(ctx, r1); err != nil || !res.Replay || !res.DetailsPruned {
		t.Errorf("replay of a pruned revision: %+v, %v", res, err)
	}
	if got := apiStoredOpClaims(t, d, sid, "spec", "r2"); len(got) != 3 {
		t.Errorf("claims of the kept revision: %v", got)
	}
}

// The export read: the latest revision of every specification source only, scoped to the schedule.
func TestAPIOperationClaimsExportReadsLatestRevision(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiopclaimexp").DSN)
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "expa"), apiTestSchedule(t, d, "expb")
	old := apiOpClaimRevision(a, "spec", "r1", "partial", 2, func(int) []string { return []string{asm.APIAuthHTTPBasic} })
	latest := apiOpClaimRevision(a, "spec", "r2", "partial", 2, func(i int) []string {
		if i == 0 {
			return []string{asm.APIAuthMutualTLS}
		}
		return nil // the latest document states no security for this operation
	})
	second := apiOpClaimRevision(a, "spec2", "s1", "partial", 1, func(int) []string { return []string{asm.APIAuthNone} })
	otherSchedule := apiOpClaimRevision(b, "spec", "r1", "partial", 2, func(int) []string { return []string{asm.APIAuthOAuth2} })
	for _, in := range []APIRevisionInput{old, latest, second, otherSchedule} {
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	ops := apiOpIDs(t, latest)
	rows, truncated, err := d.LoadAPIExportOperationClaims(ctx, a, ops, 100)
	if err != nil || truncated {
		t.Fatal(err, truncated)
	}
	var got []string
	for _, r := range rows {
		got = append(got, fmt.Sprintf("%s %s %s %s", r.OperationID[:8], r.SourceID, r.RevisionID, r.Value))
	}
	want := sortedCopy([]string{ops[0][:8] + " spec r2 mutualTLS", ops[0][:8] + " spec2 s1 none"})
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("export claims %v, want %v", got, want)
	}
	if _, truncated, err := d.LoadAPIExportOperationClaims(ctx, a, ops, 1); err != nil || !truncated {
		t.Errorf("over the bound: truncated %v, %v", truncated, err)
	}
	if _, _, err := d.LoadAPIExportOperationClaims(ctx, a, []string{"not-a-digest"}, 10); !errors.Is(err, ErrAPICursor) {
		t.Errorf("a malformed id: %v", err)
	}
	if rows, _, err := d.LoadAPIExportOperationClaims(ctx, b, ops, 100); err != nil || len(rows) != 0 {
		t.Errorf("schedule B sees %d claims of A's operation ids (%v)", len(rows), err)
	}
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
