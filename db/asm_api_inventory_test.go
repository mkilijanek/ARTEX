package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Tests of the API inventory storage (migration 5012, issue #320). They need PostgreSQL (ARTEX_PG_DSN) and use one
// temporary database per test; a missing server skips them, and a skip is not a pass.

var apiT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func apiTestDB(t *testing.T, label string) *DB {
	t.Helper()
	return startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), label).DSN)
}

func apiTestSchedule(t *testing.T, d *DB, name string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ($1, '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// apiTestRevisionOps builds a revision whose operations are /v1/o<i> for every i in idx, each with one query parameter.
// A failed or not_tested revision has no members, as the contract of #319 requires.
func apiTestRevisionOps(sid int64, source, revision, coverage, kind string, idx []int) APIRevisionInput {
	in := APIRevisionInput{ScheduleID: sid, SourceID: source, SourceKind: kind, RevisionID: revision, ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: coverage, ObservedAt: apiT0}
	opKind := asm.APIDeclaredTemplate
	if kind == "observation" {
		opKind = asm.APIObservedSafePath
	}
	if coverage == "failed" || coverage == "not_tested" {
		return in
	}
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.example.test", BasePath: "/"}
	for _, i := range idx {
		id := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "svc1", Method: "GET", Kind: opKind, SafePath: fmt.Sprintf("/v1/o%d", i)}
		key, err := asm.APIOperationKey(id)
		if err != nil {
			panic(err)
		}
		in.Operations = append(in.Operations, APIIngestOperation{Identity: id, Origin: &origin, EvidenceRef: fmt.Sprintf("ev-%d", i)})
		in.Parameters = append(in.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request", Location: "query", Name: "q"}})
	}
	return in
}

func apiTestRevision(sid int64, source, revision, coverage, kind string, n int) APIRevisionInput {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i + 1
	}
	return apiTestRevisionOps(sid, source, revision, coverage, kind, idx)
}

func apiCount(t *testing.T, d *DB, table string, sid int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM `+table+` WHERE schedule_id = $1`, sid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func apiTotals(t *testing.T, d *DB, sid int64) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, tbl := range apiInventoryTables {
		out[tbl] = apiCount(t, d, tbl, sid)
	}
	return out
}

func apiAllOps(t *testing.T, d *DB, sid int64) []APIOperationRow {
	t.Helper()
	rows, _, err := d.ListAPIOperations(context.Background(), sid, "", APIListMax)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestAPIInventoryIngestAndScopedKeysetRead(t *testing.T) {
	d := apiTestDB(t, "apiinvread")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "reada"), apiTestSchedule(t, d, "readb")
	res, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "spec", "r1", "complete", "specification", 5))
	if err != nil || res.Replay || res.Seq != 1 || res.Diff.Comparison != "initial" {
		t.Fatalf("first ingest: %+v, %v", res, err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(b, "spec", "r1", "complete", "specification", 2)); err != nil {
		t.Fatal(err)
	}

	var seen []string
	after := ""
	for pages := 0; ; pages++ {
		rows, next, err := d.ListAPIOperations(ctx, a, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			seen = append(seen, r.ID)
			if r.DocumentedFirstAt == nil || r.ObservedFirstAt != nil || r.OriginID == "" || r.Method != "GET" {
				t.Errorf("operation %s: documented %v observed %v origin %q", r.ID, r.DocumentedFirstAt, r.ObservedFirstAt, r.OriginID)
			}
		}
		if next == "" {
			break
		}
		after = next
		if pages > 5 {
			t.Fatal("the keyset walk does not end")
		}
	}
	if len(seen) != 5 || !sort.StringsAreSorted(seen) {
		t.Fatalf("keyset walk of schedule A returned %d ids (sorted %v), want 5 in order", len(seen), sort.StringsAreSorted(seen))
	}
	for _, id := range seen {
		// Schedule B cannot read A's operation by its id: it has no row, and A's parameters are not visible under B.
		rows, _, err := d.ListAPIParameters(ctx, b, id, "", 10)
		if err != nil || len(rows) != 0 {
			t.Fatalf("schedule B reads %d parameters of an operation of A (%v)", len(rows), err)
		}
	}
	params, next, err := d.ListAPIParameters(ctx, a, seen[0], "", 10)
	if err != nil || len(params) != 1 || next != "" || params[0].Name != "q" || params[0].Location != "query" || string(params[0].BodyPath) != "[]" {
		t.Fatalf("parameters of the first operation: %+v next %q (%v)", params, next, err)
	}
	revs, _, err := d.ListAPISourceRevisions(ctx, a, "spec", 0, 10)
	if err != nil || len(revs) != 1 || revs[0].Operations != 5 || revs[0].Parameters != 5 || revs[0].FactKind != "documented" || revs[0].Coverage != "complete" {
		t.Fatalf("revision ledger: %+v (%v)", revs, err)
	}
	if other, _, err := d.ListAPISourceRevisions(ctx, b+1000, "spec", 0, 10); err != nil || len(other) != 0 {
		t.Errorf("a schedule that does not exist lists %d revisions (%v)", len(other), err)
	}
	if _, _, err := d.ListAPIOperations(ctx, a, "not-a-cursor", 10); !errors.Is(err, ErrAPICursor) {
		t.Errorf("a malformed cursor: %v, want ErrAPICursor", err)
	}
	if rows, _, err := d.ListAPIOperations(ctx, a, "", 100000); err != nil || len(rows) != 5 {
		t.Errorf("an oversized limit: %d rows (%v)", len(rows), err)
	}
}

func TestAPIInventoryExactReplayIsNoOpAndConflictIsRejected(t *testing.T) {
	d := apiTestDB(t, "apiinvreplay")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "replay")
	in := apiTestRevision(sid, "spec", "r1", "complete", "specification", 3)
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	before, opsBefore := apiTotals(t, d, sid), apiAllOps(t, d, sid)

	later := in
	later.ObservedAt = apiT0.Add(48 * time.Hour) // a replay delivered later changes nothing
	res, err := d.IngestAPIRevision(ctx, later)
	if err != nil || !res.Replay || res.Seq != 1 {
		t.Fatalf("replay: %+v, %v", res, err)
	}
	if got := apiTotals(t, d, sid); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Errorf("a replay changed the rows: %v -> %v", before, got)
	}
	if got := apiAllOps(t, d, sid); fmt.Sprint(got) != fmt.Sprint(opsBefore) {
		t.Errorf("a replay moved first/last seen")
	}
	var last int64
	if err := d.QueryRow(`SELECT last_seq FROM asm_api_sources WHERE schedule_id = $1 AND source_id = 'spec'`, sid).Scan(&last); err != nil || last != 1 {
		t.Errorf("last_seq after a replay = %d (%v), want 1", last, err)
	}

	// The same revision id with other membership, coverage or source kind is a conflict and writes nothing.
	for name, bad := range map[string]APIRevisionInput{
		"other members":     apiTestRevision(sid, "spec", "r1", "complete", "specification", 2),
		"other coverage":    apiTestRevision(sid, "spec", "r1", "partial", "specification", 3),
		"other source kind": apiTestRevision(sid, "spec", "r1", "complete", "observation", 3),
	} {
		if _, err := d.IngestAPIRevision(ctx, bad); !errors.Is(err, ErrAPIRevisionConflict) {
			t.Errorf("%s: %v, want ErrAPIRevisionConflict", name, err)
		}
	}
	other := in
	other.ScopeRevision = "scope2"
	if _, err := d.IngestAPIRevision(ctx, other); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("other scope revision: %v, want ErrAPIRevisionConflict", err)
	}
	if got := apiTotals(t, d, sid); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Errorf("a rejected revision changed the rows: %v -> %v", before, got)
	}
}

func TestAPIInventoryRejectsInvalidInput(t *testing.T) {
	d := apiTestDB(t, "apiinvinvalid")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "invalid")
	other := apiTestSchedule(t, d, "invalid2")
	good := func() APIRevisionInput { return apiTestRevision(sid, "spec", "r1", "complete", "specification", 2) }
	cases := map[string]func(*APIRevisionInput){
		"a schedule that is zero":              func(in *APIRevisionInput) { in.ScheduleID = 0 },
		"an identity of another schedule":      func(in *APIRevisionInput) { in.Operations[0].Identity.ScheduleID = other },
		"a parameter of another schedule":      func(in *APIRevisionInput) { in.Parameters[0].Identity.ScheduleID = other },
		"an origin of another schedule":        func(in *APIRevisionInput) { in.Operations[0].Origin.ScheduleID = other },
		"a URL as evidence reference":          func(in *APIRevisionInput) { in.Operations[0].EvidenceRef = "https://x.test/?token=abc" },
		"an unknown coverage":                  func(in *APIRevisionInput) { in.Coverage = "mostly" },
		"a failed revision that has members":   func(in *APIRevisionInput) { in.Coverage = "failed" },
		"a parameter of an unknown operation":  func(in *APIRevisionInput) { in.Parameters[0].Identity.OperationID = strings.Repeat("0", 64) },
		"a duplicate operation":                func(in *APIRevisionInput) { in.Operations[1] = in.Operations[0] },
		"a query in a path":                    func(in *APIRevisionInput) { in.Operations[0].Identity.SafePath = "/v1/x?token=abc" },
		"an unresolved identity kind":          func(in *APIRevisionInput) { in.Operations[0].Identity.Kind = "raw" },
		"a zero observation time":              func(in *APIRevisionInput) { in.ObservedAt = time.Time{} },
		"a negative retention":                 func(in *APIRevisionInput) { in.Retain = -1 },
		"a revision id with a slash":           func(in *APIRevisionInput) { in.RevisionID = "a/b" },
		"too many operations":                  func(in *APIRevisionInput) { in.Operations = make([]APIIngestOperation, apiMaxOperationsPerRevision+1) },
		"an unknown source kind":               func(in *APIRevisionInput) { in.SourceKind = "magic" },
		"an unsafe scope revision":             func(in *APIRevisionInput) { in.ScopeRevision = "a b" },
		"a run of a schedule that has no such": func(in *APIRevisionInput) { n := int64(987654); in.RunID = &n },
	}
	for name, mutate := range cases {
		in := good()
		mutate(&in)
		if _, err := d.IngestAPIRevision(ctx, in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for tbl, n := range apiTotals(t, d, sid) {
		if n != 0 {
			t.Errorf("rejected input left %d rows in %s", n, tbl)
		}
	}
	// A run of another schedule is not provenance either.
	runOther, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: other, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	in := good()
	in.RunID = &runOther.ID
	if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIScheduleNotFound) {
		t.Errorf("a run of another schedule: %v, want ErrAPIScheduleNotFound", err)
	}
	// A schedule that does not exist.
	ghost := apiTestRevision(sid+5000, "spec", "r1", "complete", "specification", 1)
	if _, err := d.IngestAPIRevision(ctx, ghost); !errors.Is(err, ErrAPIScheduleNotFound) {
		t.Errorf("an unknown schedule: %v, want ErrAPIScheduleNotFound", err)
	}
	if n := apiCount(t, d, "asm_api_sources", sid+5000); n != 0 {
		t.Errorf("an unknown schedule left %d sources", n)
	}
}

func TestAPIInventoryConcurrentRevisionsAreSerialized(t *testing.T) {
	d := apiTestDB(t, "apiinvconc")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "conc")

	// The same revision delivered by many workers at once: one writes, the others are replays.
	same := apiTestRevision(sid, "spec", "r1", "complete", "specification", 4)
	const workers = 8
	results := make([]APIIngestResult, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = d.IngestAPIRevision(ctx, same)
		}(i)
	}
	wg.Wait()
	writers := 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if !results[i].Replay {
			writers++
		}
		if results[i].Seq != 1 {
			t.Errorf("worker %d saw seq %d, want 1", i, results[i].Seq)
		}
	}
	if writers != 1 {
		t.Errorf("%d workers wrote the revision, want exactly 1", writers)
	}
	if n := apiCount(t, d, "asm_api_source_revisions", sid); n != 1 {
		t.Errorf("%d revision rows, want 1", n)
	}

	// Different revisions of one source at once: sequence numbers are gapless and unique.
	const revisions = 10
	errs = make([]error, revisions)
	seqs := make([]int64, revisions)
	for i := 0; i < revisions; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			in := apiTestRevision(sid, "scan", fmt.Sprintf("s%d", i), "partial", "observation", 1+i%3)
			in.ObservedAt = apiT0.Add(time.Duration(i) * time.Minute)
			res, err := d.IngestAPIRevision(ctx, in)
			errs[i], seqs[i] = err, res.Seq
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("revision %d: %v", i, err)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i, s := range seqs {
		if s != int64(i+1) {
			t.Fatalf("sequences %v are not 1..%d", seqs, revisions)
		}
	}

	// Two different contents under one revision id at once: exactly one wins, the other is a conflict.
	errs = make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec2", "r1", "complete", "specification", 1+i))
		}(i)
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrAPIRevisionConflict):
			conflict++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Errorf("conflicting revisions: %d accepted, %d conflicts, want 1 and 1", ok, conflict)
	}
	var m int
	if err := d.QueryRow(`SELECT operation_count FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = 'spec2'`, sid).Scan(&m); err != nil {
		t.Fatal(err)
	}
	if n := apiCount(t, d, "asm_api_operation_observations", sid); n < m {
		t.Errorf("the winner has %d observations for %d operations", n, m)
	}
	var obs int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1 AND source_id = 'spec2'`, sid).Scan(&obs); err != nil || obs != m {
		t.Errorf("spec2 has %d observations for a revision of %d operations (%v)", obs, m, err)
	}
}

func TestAPIInventoryFirstAndLastSeenAreMonotonic(t *testing.T) {
	d := apiTestDB(t, "apiinvseen")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "seen")
	put := func(rev string, at time.Time, kind string) {
		t.Helper()
		in := apiTestRevision(sid, "src-"+kind, rev, "partial", kind, 1)
		in.ObservedAt = at
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	// A scan delivered out of order: T+2h, T+4h, then T (older) and T+1h.
	put("s1", apiT0.Add(2*time.Hour), "observation")
	put("s2", apiT0.Add(4*time.Hour), "observation")
	put("s3", apiT0, "observation")
	put("s4", apiT0.Add(time.Hour), "observation")
	op := apiAllOps(t, d, sid)
	// observation and specification operations have different kinds and so different ids; look at the observed one.
	if len(op) != 1 || op[0].ObservedFirstAt == nil || !op[0].ObservedFirstAt.Equal(apiT0) || !op[0].ObservedLastAt.Equal(apiT0.Add(4*time.Hour)) {
		t.Fatalf("observed window = %+v, want [T, T+4h]", op)
	}
	if op[0].DocumentedFirstAt != nil || op[0].DocumentedLastAt != nil {
		t.Errorf("a scan wrote documented facts: %+v", op[0])
	}
	// The same applies to origins.
	var first, last time.Time
	if err := d.QueryRow(`SELECT first_seen_at, last_seen_at FROM asm_api_origins WHERE schedule_id = $1`, sid).Scan(&first, &last); err != nil || !first.Equal(apiT0) || !last.Equal(apiT0.Add(4*time.Hour)) {
		t.Errorf("origin window = %v..%v (%v)", first, last, err)
	}
	// A specification revision of the same path is a separate documented fact on a separate identity (declared template).
	put("d1", apiT0.Add(time.Hour), "specification")
	var documented int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1 AND documented_first_at IS NOT NULL AND observed_first_at IS NULL`, sid).Scan(&documented); err != nil || documented != 1 {
		t.Errorf("documented-only operations = %d (%v), want 1", documented, err)
	}
}

func TestAPIInventoryAbsenceNeverRemoves(t *testing.T) {
	d := apiTestDB(t, "apiinvabsence")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "absence")
	ingest := func(in APIRevisionInput) APIIngestResult {
		t.Helper()
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// A complete specification lists o1..o3; a later scan finds only o1; the specification then loses o3.
	ingest(apiTestRevision(sid, "spec", "r1", "complete", "specification", 3))
	ingest(apiTestRevision(sid, "scan", "s1", "complete", "observation", 3))
	baseline := apiAllOps(t, d, sid)
	if len(baseline) != 6 {
		t.Fatalf("%d operations, want 6 (3 declared, 3 observed)", len(baseline))
	}

	// A complete scan that finds less never removes or changes anything: absence is not removal.
	res := ingest(apiTestRevisionOps(sid, "scan", "s2", "complete", "observation", []int{1}))
	if res.Diff.NegativeAllowed || len(res.Diff.Changes) != 0 {
		t.Errorf("a complete scan with fewer operations: %+v, want no negative claim", res.Diff)
	}
	// A partial specification, a failed import and a not_tested revision never claim removal either.
	res = ingest(apiTestRevisionOps(sid, "spec", "r2", "partial", "specification", []int{1}))
	if res.Diff.NegativeAllowed || len(res.Diff.Changes) != 0 {
		t.Errorf("a partial specification: %+v, want no negative claim", res.Diff)
	}
	for i, cov := range []string{"failed", "not_tested"} {
		res = ingest(apiTestRevision(sid, "spec", fmt.Sprintf("r3%d", i), cov, "specification", 0))
		if len(res.Diff.Changes) != 0 {
			t.Errorf("%s revision recorded changes: %+v", cov, res.Diff)
		}
	}
	if got := apiAllOps(t, d, sid); fmt.Sprint(got) != fmt.Sprint(baseline) {
		t.Errorf("operations changed without a complete comparable specification:\n%v\n%v", baseline, got)
	}

	// A complete specification that drops o3 records a documented_removed event, and still keeps the operation row.
	res = ingest(apiTestRevisionOps(sid, "spec", "r4", "complete", "specification", []int{1, 2}))
	if res.Diff.Comparison != "compared" || !res.Diff.NegativeAllowed {
		t.Fatalf("complete spec vs complete spec: %+v", res.Diff)
	}
	removed := map[string]int{}
	for _, c := range res.Diff.Changes {
		removed[c.Kind+"/"+c.Entity]++
	}
	if removed["documented_removed/operation"] != 1 || removed["documented_removed/parameter"] != 1 || len(res.Diff.Changes) != 2 {
		t.Errorf("changes = %v, want one removed operation and one removed parameter", res.Diff.Changes)
	}
	if res.Diff.BaselineID != "r1" {
		t.Errorf("the baseline is %q, want r1 (the latest complete revision, not the partial r2)", res.Diff.BaselineID)
	}
	if got := apiAllOps(t, d, sid); fmt.Sprint(got) != fmt.Sprint(baseline) {
		t.Errorf("a documented removal changed the operation rows:\n%v\n%v", baseline, got)
	}
	// The events are durable and readable by keyset.
	changes, next, err := d.ListAPIRevisionChanges(ctx, sid, "spec", "r4", APIChangeCursor{}, 1)
	if err != nil || len(changes) != 1 || next == nil {
		t.Fatalf("first page of changes: %+v next %v (%v)", changes, next, err)
	}
	rest, next2, err := d.ListAPIRevisionChanges(ctx, sid, "spec", "r4", *next, 10)
	if err != nil || len(rest) != 1 || next2 != nil {
		t.Fatalf("second page of changes: %+v next %v (%v)", rest, next2, err)
	}
	// A scan that adds an operation records it as added to that source only.
	res = ingest(apiTestRevisionOps(sid, "scan", "s3", "complete", "observation", []int{1, 9}))
	if res.Diff.NegativeAllowed || len(res.Diff.Changes) != 2 || res.Diff.Changes[0].Kind != "added_to_source" {
		t.Errorf("scan with a new operation: %+v", res.Diff)
	}
}

func TestAPIInventoryPartialCoverageIsRecordedAndKeepsTheBaseline(t *testing.T) {
	d := apiTestDB(t, "apiinvpartial")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partial")
	for _, in := range []APIRevisionInput{
		apiTestRevision(sid, "spec", "r1", "complete", "specification", 2),
		apiTestRevision(sid, "spec", "r2", "partial", "specification", 1),
		apiTestRevision(sid, "spec", "r3", "failed", "specification", 0),
		apiTestRevision(sid, "spec", "r4", "not_tested", "specification", 0),
	} {
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	revs, _, err := d.ListAPISourceRevisions(ctx, sid, "spec", 0, 10)
	if err != nil || len(revs) != 4 {
		t.Fatalf("ledger: %d rows (%v)", len(revs), err)
	}
	want := []string{"not_tested", "failed", "partial", "complete"} // newest first
	for i, v := range revs {
		if v.Coverage != want[i] || v.Seq != int64(4-i) {
			t.Errorf("row %d: %s seq %d, want %s seq %d", i, v.Coverage, v.Seq, want[i], 4-i)
		}
	}
	if revs[3].Comparison != "initial" || revs[2].Comparison != "compared" || revs[2].BaselineID != "r1" || revs[1].Comparison != "incomparable" || revs[0].Comparison != "incomparable" {
		t.Errorf("comparisons: %+v", revs)
	}
	// Both operations survived the partial, failed and untested revisions.
	if n := len(apiAllOps(t, d, sid)); n != 2 {
		t.Errorf("%d operations after partial coverage, want 2", n)
	}
	// Keyset over the ledger.
	page, next, err := d.ListAPISourceRevisions(ctx, sid, "spec", 0, 3)
	if err != nil || len(page) != 3 || next != 2 {
		t.Fatalf("first ledger page: %d rows next %d (%v)", len(page), next, err)
	}
	page, next, err = d.ListAPISourceRevisions(ctx, sid, "spec", next, 3)
	if err != nil || len(page) != 1 || next != 0 || page[0].RevisionID != "r1" {
		t.Fatalf("second ledger page: %+v next %d (%v)", page, next, err)
	}
}

func TestAPIInventoryFailedIngestLeavesNothing(t *testing.T) {
	d := apiTestDB(t, "apiinvrollback")
	sid := apiTestSchedule(t, d, "rollback")
	in := apiTestRevision(sid, "spec", "r1", "complete", "specification", 3)

	// A failure in the middle of the transaction (after the inventory and the revision are written).
	for _, stage := range []string{"after_inventory", "before_commit"} {
		opt := apiIngestOptions{fault: func(s string) error {
			if s == stage {
				return errors.New("injected failure")
			}
			return nil
		}}
		_, err := d.ingestAPIRevision(context.Background(), in, opt)
		if err == nil || !strings.Contains(err.Error(), "injected") {
			t.Fatalf("%s: %v, want the injected failure", stage, err)
		}
		for tbl, n := range apiTotals(t, d, sid) {
			if n != 0 {
				t.Errorf("%s: %d rows left in %s after the failure", stage, n, tbl)
			}
		}
	}

	// A canceled context: no partial visible projection, no false complete revision.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.IngestAPIRevision(ctx, in); err == nil {
		t.Error("an ingest with a canceled context succeeded")
	}
	// A deadline that expires during the work.
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel2()
	time.Sleep(time.Millisecond)
	if _, err := d.IngestAPIRevision(ctx2, in); err == nil {
		t.Error("an ingest with an expired deadline succeeded")
	}
	for tbl, n := range apiTotals(t, d, sid) {
		if n != 0 {
			t.Errorf("%d rows left in %s after a canceled ingest", n, tbl)
		}
	}
	// The next, healthy delivery is the first revision: the failures consumed no sequence number.
	res, err := d.IngestAPIRevision(context.Background(), in)
	if err != nil || res.Replay || res.Seq != 1 {
		t.Fatalf("ingest after the failures: %+v, %v", res, err)
	}
}

func TestAPIInventoryOperationKeepsItsOrigin(t *testing.T) {
	d := apiTestDB(t, "apiinvorigin")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "origin")
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "scan", "s1", "partial", "observation", 2)); err != nil {
		t.Fatal(err)
	}
	moved := apiTestRevision(sid, "scan", "s2", "partial", "observation", 2)
	for i := range moved.Operations {
		moved.Operations[i].Origin = &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "other.example.test", BasePath: "/"}
	}
	before := apiTotals(t, d, sid)
	if _, err := d.IngestAPIRevision(ctx, moved); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Fatalf("an operation under another origin: %v, want ErrAPIRevisionConflict", err)
	}
	if got := apiTotals(t, d, sid); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Errorf("the conflict changed the rows: %v -> %v", before, got)
	}
	// An operation without an origin is accepted and keeps the origin it has.
	bare := apiTestRevision(sid, "scan", "s3", "partial", "observation", 2)
	for i := range bare.Operations {
		bare.Operations[i].Origin = nil
	}
	if _, err := d.IngestAPIRevision(ctx, bare); err != nil {
		t.Fatal(err)
	}
	for _, o := range apiAllOps(t, d, sid) {
		if o.OriginID == "" {
			t.Errorf("operation %s lost its origin", o.ID)
		}
	}
}

func TestAPIInventoryRetentionPrunesDetailsAndKeepsTheLedger(t *testing.T) {
	d := apiTestDB(t, "apiinvretain")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "retain")
	ingest := func(rev, cov string, n int) {
		t.Helper()
		in := apiTestRevision(sid, "spec", rev, cov, "specification", n)
		in.Retain = 2
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	ingest("r1", "complete", 3)
	for i := 2; i <= 6; i++ {
		ingest(fmt.Sprintf("r%d", i), "partial", 1)
	}
	// The ledger keeps every revision; only the details of the old ones are gone.
	revs, _, err := d.ListAPISourceRevisions(ctx, sid, "spec", 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	var ids, pruned []string
	for _, v := range revs {
		ids = append(ids, v.RevisionID)
		if v.DetailsPruned {
			pruned = append(pruned, v.RevisionID)
		}
	}
	if fmt.Sprint(ids) != "[r6 r5 r4 r3 r2 r1]" {
		t.Fatalf("ledger %v, want every revision [r6 r5 r4 r3 r2 r1]", ids)
	}
	if fmt.Sprint(pruned) != "[r4 r3 r2]" {
		t.Fatalf("details pruned for %v, want [r4 r3 r2] (r6 and r5 are the newest two, r1 is the latest complete)", pruned)
	}
	for _, r := range []string{"r2", "r3", "r4"} {
		var obs, chg int
		if err := d.QueryRow(`SELECT (SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1 AND revision_id = $2),
(SELECT count(*) FROM asm_api_parameter_observations WHERE schedule_id = $1 AND revision_id = $2),
(SELECT count(*) FROM asm_api_revision_changes WHERE schedule_id = $1 AND revision_id = $2)`, sid, r).Scan(&obs, new(int), &chg); err != nil || obs != 0 || chg != 0 {
			t.Errorf("%s: %d observations and %d changes remain after the pruning (%v)", r, obs, chg, err)
		}
	}
	for _, r := range []string{"r1", "r5", "r6"} {
		if n := apiRevisionObservations(t, d, sid, r); n == 0 {
			t.Errorf("%s lost its observations", r)
		}
	}
	if n := len(apiAllOps(t, d, sid)); n != 3 {
		t.Errorf("%d operations after the retention, want 3", n)
	}
	// The explicit prune prunes details only, refuses zero, and is idempotent.
	n, err := d.PruneAPISourceRevisions(ctx, sid, "spec", 1)
	if err != nil || n != 1 {
		t.Errorf("prune to 1 pruned %d (%v), want 1 (r5)", n, err)
	}
	if n, err := d.PruneAPISourceRevisions(ctx, sid, "spec", 1); err != nil || n != 0 {
		t.Errorf("a second prune pruned %d (%v), want 0", n, err)
	}
	if _, err := d.PruneAPISourceRevisions(ctx, sid, "spec", 0); err == nil {
		t.Error("a retention of zero revisions was accepted")
	}
	revs, _, _ = d.ListAPISourceRevisions(ctx, sid, "spec", 0, 20)
	if len(revs) != 6 || revs[0].DetailsPruned || !revs[1].DetailsPruned || revs[5].DetailsPruned {
		t.Errorf("after the explicit prune: %+v", revs)
	}
	if got := apiLastSeq(t, d, sid, "spec"); got != 6 {
		t.Errorf("last_seq %d, want 6", got)
	}
}

func apiRevisionObservations(t *testing.T, d *DB, sid int64, rev string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1 AND revision_id = $2`, sid, rev).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func apiLastSeq(t *testing.T, d *DB, sid int64, source string) int64 {
	t.Helper()
	var n int64
	if err := d.QueryRow(`SELECT last_seq FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2`, sid, source).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAPIInventoryDeletingARunKeepsTheRevisionWithoutProvenance(t *testing.T) {
	d := apiTestDB(t, "apiinvrundel")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "rundel")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	in := apiTestRevision(sid, "scan", "s1", "partial", "observation", 2)
	in.RunID = &run.ID
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	revs, _, _ := d.ListAPISourceRevisions(ctx, sid, "scan", 0, 5)
	if len(revs) != 1 || revs[0].RunID == nil || *revs[0].RunID != run.ID {
		t.Fatalf("run provenance: %+v", revs)
	}
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id = $1`, run.ID); err != nil {
		t.Fatal(err)
	}
	revs, _, _ = d.ListAPISourceRevisions(ctx, sid, "scan", 0, 5)
	if len(revs) != 1 || revs[0].RunID != nil || revs[0].Operations != 2 {
		t.Errorf("after the run was deleted: %+v, want the revision with no run", revs)
	}
	// Deleting the schedule removes the whole inventory.
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	for tbl, n := range apiTotals(t, d, sid) {
		if n != 0 {
			t.Errorf("%s keeps %d rows of a deleted schedule", tbl, n)
		}
	}
}

func TestAPIInventoryStoresNoRawValues(t *testing.T) {
	d := apiTestDB(t, "apiinvsecret")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "secret")
	const sentinel = "SENTINEL-4f9c1e"
	in := apiTestRevision(sid, "scan", "s1", "partial", "observation", 1)
	in.Operations[0].EvidenceRef = "evidence-17"
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	// A path that carries a query, a value in the evidence reference or in an identifier is refused before the database.
	for name, mutate := range map[string]func(*APIRevisionInput){
		"a query value in the path":     func(in *APIRevisionInput) { in.Operations[0].Identity.SafePath = "/v1/o1?token=" + sentinel },
		"a value in the evidence ref":   func(in *APIRevisionInput) { in.Operations[0].EvidenceRef = "token=" + sentinel },
		"a value in the source id":      func(in *APIRevisionInput) { in.SourceID = "a b " + sentinel },
		"a value in the parameter name": func(in *APIRevisionInput) { in.Parameters[0].Identity.Name = "q\n" + sentinel },
	} {
		bad := apiTestRevision(sid, "scan", "s9", "partial", "observation", 1)
		mutate(&bad)
		if _, err := d.IngestAPIRevision(ctx, bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// No table holds the sentinel, in any column.
	for _, tbl := range apiInventoryTables {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM `+tbl+` t WHERE t::text LIKE '%' || $1 || '%'`, sentinel).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s holds the sentinel (%d, %v)", tbl, n, err)
		}
	}
}
