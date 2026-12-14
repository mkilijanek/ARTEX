package db

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Positive API inventory changes of partial observation sources (#422, ADR 0021 2.3, ADR 0022 C1/C2).

func apiTestOpKey(t *testing.T, sid int64, kind string, i int) string {
	t.Helper()
	opKind := asm.APIDeclaredTemplate
	if kind == "observation" {
		opKind = asm.APIObservedSafePath
	}
	key, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "svc1", Method: "GET", Kind: opKind, SafePath: fmt.Sprintf("/v1/o%d", i)})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func apiTestParamKey(t *testing.T, sid int64, op, name string) string {
	t.Helper()
	key, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "request", Location: "query", Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func apiSortedChanges(c []asm.APIRevisionChange) string {
	c = append([]asm.APIRevisionChange{}, c...)
	sort.Slice(c, func(i, j int) bool { return c[i].Kind+c[i].Entity+c[i].ID < c[j].Kind+c[j].Entity+c[j].ID })
	b, _ := json.Marshal(c)
	return string(b)
}

func apiStoredChanges(t *testing.T, d *DB, sid int64, source, rev string) []asm.APIRevisionChange {
	t.Helper()
	rows, _, err := d.ListAPIRevisionChanges(context.Background(), sid, source, rev, APIChangeCursor{}, APIListMax)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func apiChangesStatus(t *testing.T, d *DB, sid int64, source, rev string) (*APISourceRevisionRow, string) {
	t.Helper()
	row, err := d.GetAPISourceRevision(context.Background(), sid, source, rev)
	if err != nil {
		t.Fatal(err)
	}
	return row, row.ChangesStatus()
}

// Run 2 of a scan adds an endpoint and a field and misses an endpoint: the endpoint and the field are recorded as added
// against run 1; the missed endpoint records no removal and stays in the inventory; a replay is a no-op.
func TestAPIPartialObservationRecordsPositiveChanges(t *testing.T) {
	d := apiTestDB(t, "apipartialpos")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialpos")

	r1 := apiTestRevisionOps(sid, "scan", "n1", "partial", "observation", []int{1, 2})
	res, err := d.IngestAPIRevision(ctx, r1)
	if err != nil || res.Diff.Comparison != "initial" || len(res.Diff.Changes) != 0 {
		t.Fatalf("run 1: %+v, %v", res.Diff, err)
	}
	if _, st := apiChangesStatus(t, d, sid, "scan", "n1"); st != "no_baseline" {
		t.Errorf("run 1 changes_status %q, want no_baseline", st)
	}

	// Run 2: o1 (with a new field "limit"), o3 new, o2 missed.
	r2 := apiTestRevisionOps(sid, "scan", "n2", "partial", "observation", []int{1, 3})
	o1, o2, o3 := apiTestOpKey(t, sid, "observation", 1), apiTestOpKey(t, sid, "observation", 2), apiTestOpKey(t, sid, "observation", 3)
	r2.Parameters = append(r2.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: o1, Direction: "request", Location: "query", Name: "limit"}})
	res, err = d.IngestAPIRevision(ctx, r2)
	if err != nil {
		t.Fatal(err)
	}
	want := apiSortedChanges([]asm.APIRevisionChange{
		{Kind: "added_to_source", Entity: "operation", ID: o3},
		{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o1, "limit"), ParentID: o1},
		{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o3, "q"), ParentID: o3},
	})
	if res.Diff.Comparison != "compared" || res.Diff.BaselineID != "n1" || res.Diff.NegativeAllowed || apiSortedChanges(res.Diff.Changes) != want {
		t.Fatalf("run 2 diff %+v\nwant changes %s", res.Diff, want)
	}
	if got := apiSortedChanges(apiStoredChanges(t, d, sid, "scan", "n2")); got != want {
		t.Errorf("stored changes %s, want %s", got, want)
	}
	row, st := apiChangesStatus(t, d, sid, "scan", "n2")
	if st != "recorded" || row.Comparison != "compared" || row.BaselineID != "n1" || row.BaselineCoverage != "partial" {
		t.Errorf("run 2 ledger %+v status %q, want compared against the partial n1, recorded", row, st)
	}
	// The missed endpoint stays in the inventory.
	found := false
	for _, o := range apiAllOps(t, d, sid) {
		found = found || o.ID == o2
	}
	if !found {
		t.Error("the endpoint run 2 missed left the inventory")
	}

	// A replay is a no-op: same seq, no further change rows, stored history unchanged.
	before := apiTotals(t, d, sid)
	res, err = d.IngestAPIRevision(ctx, r2)
	if err != nil || !res.Replay || res.Seq != 2 || res.Diff.Comparison != "replay" || len(res.Diff.Changes) != 0 {
		t.Fatalf("replay: %+v, %v", res, err)
	}
	if after := apiTotals(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("replay wrote: %v -> %v", before, after)
	}
	if got := apiSortedChanges(apiStoredChanges(t, d, sid, "scan", "n2")); got != want {
		t.Errorf("replay changed the stored changes: %s", got)
	}

	// Run 3 observes o1 and o2 again: both were known, nothing is added (an identical rescan records no change).
	res, err = d.IngestAPIRevision(ctx, apiTestRevisionOps(sid, "scan", "n3", "partial", "observation", []int{1, 2}))
	if err != nil || res.Diff.BaselineID != "n2" || res.Diff.Comparison != "compared" || len(res.Diff.Changes) != 0 {
		t.Fatalf("run 3: %+v, %v", res.Diff, err)
	}
	// A failed run is never a baseline: run 5 is recorded against run 3.
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "scan", "n4", "failed", "observation", 0)); err != nil {
		t.Fatal(err)
	}
	if _, st := apiChangesStatus(t, d, sid, "scan", "n4"); st != "incomparable" {
		t.Errorf("failed run changes_status %q, want incomparable", st)
	}
	res, err = d.IngestAPIRevision(ctx, apiTestRevisionOps(sid, "scan", "n5", "partial", "observation", []int{1, 2}))
	if err != nil || res.Diff.BaselineID != "n3" || res.Diff.Comparison != "compared" || len(res.Diff.Changes) != 0 {
		t.Fatalf("run 5: %+v, %v", res.Diff, err)
	}
	if n := apiCount(t, d, "asm_api_revision_changes", sid); n != 3 {
		t.Errorf("%d change rows, want the 3 of run 2", n)
	}
}

// A native scan writes one revision per observed operation under one source per origin. The changes of run 2 are what
// the source did not know yet, not the difference to the previous single-operation revision, and they stay exact when
// the retention keeps fewer revisions than a run writes (the details of run 1 are gone).
func TestAPIPartialObservationOneOperationPerRevision(t *testing.T) {
	d := apiTestDB(t, "apipartialperop")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialperop")
	ingest := func(in APIRevisionInput) APIIngestResult {
		t.Helper()
		in.Retain = 2
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for i := 1; i <= 3; i++ { // run 1: o1, o2, o3
		ingest(apiTestRevisionOps(sid, "scan", fmt.Sprintf("a%d", i), "partial", "observation", []int{i}))
	}
	o2, o4 := apiTestOpKey(t, sid, "observation", 2), apiTestOpKey(t, sid, "observation", 4)

	// Run 2: o1 unchanged, o2 with a new field, o3 missed, o4 new.
	if res := ingest(apiTestRevisionOps(sid, "scan", "b1", "partial", "observation", []int{1})); res.Diff.Comparison != "compared" ||
		res.Diff.BaselineID != "a3" || len(res.Diff.Changes) != 0 {
		t.Errorf("unchanged o1: %+v", res.Diff)
	}
	b2 := apiTestRevisionOps(sid, "scan", "b2", "partial", "observation", []int{2})
	b2.Parameters = append(b2.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: o2, Direction: "request", Location: "query", Name: "limit"}})
	want := apiSortedChanges([]asm.APIRevisionChange{{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o2, "limit"), ParentID: o2}})
	if res := ingest(b2); res.Diff.Comparison != "compared" || res.Diff.BaselineID != "b1" || apiSortedChanges(res.Diff.Changes) != want {
		t.Errorf("o2 with a new field: %+v, want %s", res.Diff, want)
	}
	want = apiSortedChanges([]asm.APIRevisionChange{
		{Kind: "added_to_source", Entity: "operation", ID: o4},
		{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o4, "q"), ParentID: o4},
	})
	if res := ingest(apiTestRevisionOps(sid, "scan", "b4", "partial", "observation", []int{4})); res.Diff.Comparison != "compared" ||
		apiSortedChanges(res.Diff.Changes) != want {
		t.Errorf("new o4: %+v, want %s", res.Diff, want)
	}
	if n := len(apiAllOps(t, d, sid)); n != 4 {
		t.Errorf("%d operations, want 4 (the missed o3 stays)", n)
	}
	if n := apiCount(t, d, "asm_api_revision_changes", sid); n != 3 {
		t.Errorf("%d change rows, want 3 (no removal, nothing for the unchanged o1)", n)
	}
}

// The retention removed the details of the baseline: the comparison still uses what the source knew (the inventory is
// never pruned), and the revision says that its baseline's details are gone.
func TestAPIPartialObservationBaselinePruned(t *testing.T) {
	d := apiTestDB(t, "apipartialpruned")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialpruned")
	ingest := func(in APIRevisionInput) APIIngestResult {
		t.Helper()
		in.Retain = 1
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	ingest(apiTestRevision(sid, "scan", "p1", "partial", "observation", 1))
	ingest(apiTestRevision(sid, "scan", "f1", "failed", "observation", 0)) // keeps only f1: the details of p1 are pruned
	res := ingest(apiTestRevisionOps(sid, "scan", "p2", "partial", "observation", []int{1, 2}))
	if res.Diff.Comparison != "compared" || res.Diff.BaselineID != "p1" || len(res.Diff.Changes) != 2 {
		t.Fatalf("p2 against the pruned p1: %+v, want o2 and its parameter added", res.Diff)
	}
	row, st := apiChangesStatus(t, d, sid, "scan", "p2")
	if st != "recorded" || !row.BaselineDetailsPruned || row.BaselineID != "p1" || row.BaselineCoverage != "partial" {
		t.Errorf("p2 ledger %+v status %q, want recorded with baseline_details_pruned", row, st)
	}
	// p3's ingest prunes p2: p2's own changes are then unknown, and the read says so.
	ingest(apiTestRevisionOps(sid, "scan", "p3", "partial", "observation", []int{1, 2, 3}))
	if _, st := apiChangesStatus(t, d, sid, "scan", "p2"); st != "unknown_details_pruned" {
		t.Errorf("p2 after pruning: changes_status %q", st)
	}
	// Another scope is incomparable.
	other := apiTestRevisionOps(sid, "scan", "p4", "partial", "observation", []int{1})
	other.ScopeRevision = "scope2"
	if res := ingest(other); res.Diff.Comparison != "incomparable" || res.Diff.BaselineID != "p3" {
		t.Fatalf("p4: %+v", res.Diff)
	}
	if _, st := apiChangesStatus(t, d, sid, "scan", "p4"); st != "incomparable" {
		t.Errorf("p4 changes_status %q, want incomparable", st)
	}
}

// A complete specification keeps its behaviour (golden): additions and documented removals against the latest complete
// revision; a partial specification is still compared with that complete revision, never with a partial one.
func TestAPICompleteSpecificationDiffIsUnchanged(t *testing.T) {
	d := apiTestDB(t, "apispecgolden")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "specgolden")
	ingest := func(in APIRevisionInput) APIIngestResult {
		t.Helper()
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	op := func(i int) string { return apiTestOpKey(t, sid, "specification", i) }
	param := func(i int) string { return apiTestParamKey(t, sid, op(i), "q") }
	ingest(apiTestRevisionOps(sid, "spec", "s1", "complete", "specification", []int{1, 2, 3}))
	res := ingest(apiTestRevisionOps(sid, "spec", "s2", "complete", "specification", []int{1, 2, 4}))
	golden := apiSortedChanges([]asm.APIRevisionChange{
		{Kind: "added_to_source", Entity: "operation", ID: op(4)},
		{Kind: "added_to_source", Entity: "parameter", ID: param(4), ParentID: op(4)},
		{Kind: "documented_removed", Entity: "operation", ID: op(3)},
		{Kind: "documented_removed", Entity: "parameter", ID: param(3), ParentID: op(3)},
	})
	if res.Diff.Comparison != "compared" || res.Diff.BaselineID != "s1" || !res.Diff.NegativeAllowed || apiSortedChanges(res.Diff.Changes) != golden {
		t.Fatalf("s2: %+v\nwant %s", res.Diff, golden)
	}
	ingest(apiTestRevisionOps(sid, "spec", "s3", "partial", "specification", []int{1}))
	res = ingest(apiTestRevisionOps(sid, "spec", "s4", "partial", "specification", []int{1, 5}))
	want := apiSortedChanges([]asm.APIRevisionChange{
		{Kind: "added_to_source", Entity: "operation", ID: op(5)},
		{Kind: "added_to_source", Entity: "parameter", ID: param(5), ParentID: op(5)},
	})
	if res.Diff.Comparison != "compared" || res.Diff.BaselineID != "s2" || res.Diff.NegativeAllowed || apiSortedChanges(res.Diff.Changes) != want {
		t.Fatalf("s4 (partial): %+v\nwant %s", res.Diff, want)
	}
	if row, st := apiChangesStatus(t, d, sid, "spec", "s4"); st != "recorded" || row.BaselineCoverage != "complete" {
		t.Errorf("s4 ledger %+v status %q", row, st)
	}
}

// The first run of a source records no change: what it observes is first observed, not changed, and every revision of
// that run is initial (no_baseline). Run 2 records each operation and field first observed since run 1 exactly once.
func TestAPIPartialObservationFirstRunIsTheBaseline(t *testing.T) {
	d := apiTestDB(t, "apipartialfirstrun")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "partialfirstrun")
	newRun := func() *int64 {
		t.Helper()
		run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunQueued})
		if err != nil {
			t.Fatal(err)
		}
		return &run.ID
	}
	ingest := func(run *int64, in APIRevisionInput) APIIngestResult {
		t.Helper()
		in.RunID = run
		res, err := d.IngestAPIRevision(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	run1 := newRun()
	for i := 1; i <= 3; i++ {
		rev := fmt.Sprintf("a%d", i)
		if res := ingest(run1, apiTestRevisionOps(sid, "scan", rev, "partial", "observation", []int{i})); res.Diff.Comparison != "initial" || len(res.Diff.Changes) != 0 {
			t.Errorf("run 1 %s: %+v, want initial", rev, res.Diff)
		}
		if _, st := apiChangesStatus(t, d, sid, "scan", rev); st != "no_baseline" {
			t.Errorf("run 1 %s changes_status %q, want no_baseline", rev, st)
		}
	}
	if n := apiCount(t, d, "asm_api_revision_changes", sid); n != 0 {
		t.Fatalf("the first run recorded %d changes", n)
	}

	run2 := newRun()
	o2, o4 := apiTestOpKey(t, sid, "observation", 2), apiTestOpKey(t, sid, "observation", 4)
	// o1 unchanged: compared with run 1, nothing added.
	if res := ingest(run2, apiTestRevisionOps(sid, "scan", "b1", "partial", "observation", []int{1})); res.Diff.Comparison != "compared" ||
		res.Diff.BaselineID != "a3" || len(res.Diff.Changes) != 0 {
		t.Errorf("unchanged o1: %+v", res.Diff)
	}
	// o4 is new: the operation and its parameter, once.
	b4 := apiTestRevisionOps(sid, "scan", "b4", "partial", "observation", []int{4})
	want := apiSortedChanges([]asm.APIRevisionChange{
		{Kind: "added_to_source", Entity: "operation", ID: o4},
		{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o4, "q"), ParentID: o4},
	})
	if res := ingest(run2, b4); res.Diff.Comparison != "compared" || apiSortedChanges(res.Diff.Changes) != want {
		t.Errorf("new o4: %+v, want %s", res.Diff, want)
	}
	// A replay of b4 is a no-op.
	if res := ingest(run2, b4); !res.Replay || len(res.Diff.Changes) != 0 {
		t.Errorf("replay of b4: %+v", res)
	}
	// o4 observed again later in run 2 (another revision): not added a second time.
	if res := ingest(run2, apiTestRevisionOps(sid, "scan", "b4again", "partial", "observation", []int{4})); res.Diff.Comparison != "compared" ||
		len(res.Diff.Changes) != 0 {
		t.Errorf("o4 again in run 2: %+v, want no change", res.Diff)
	}
	// o2 gains a field.
	b2 := apiTestRevisionOps(sid, "scan", "b2", "partial", "observation", []int{2})
	b2.Parameters = append(b2.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: o2, Direction: "request", Location: "query", Name: "limit"}})
	want = apiSortedChanges([]asm.APIRevisionChange{{Kind: "added_to_source", Entity: "parameter", ID: apiTestParamKey(t, sid, o2, "limit"), ParentID: o2}})
	if res := ingest(run2, b2); apiSortedChanges(res.Diff.Changes) != want {
		t.Errorf("o2 with a new field: %+v, want %s", res.Diff, want)
	}
	if n := apiCount(t, d, "asm_api_revision_changes", sid); n != 3 {
		t.Errorf("%d change rows, want 3 (o4, its parameter, the new field)", n)
	}
}
