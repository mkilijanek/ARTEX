package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mkilijanek/artex/asm"
)

// Tests of the limits, the retention/replay contract, the concurrency contract and the trust contract of the API
// inventory storage (issue #320). They need PostgreSQL (ARTEX_PG_DSN); a missing server skips them and a skip is not a
// pass. The limits are injected through apiIngestOptions: no production constant is touched and there is no package state.

// apiShapeRevision builds an observation revision of opCount operations /v1/o<opFrom..> with paramCount query parameters
// p<paramFrom..> each. Coverage is partial, so the revision needs no baseline comparison.
func apiShapeRevision(sid int64, source, revision string, opFrom, opCount, paramFrom, paramCount int) APIRevisionInput {
	in := APIRevisionInput{ScheduleID: sid, SourceID: source, SourceKind: "observation", RevisionID: revision, ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "partial", ObservedAt: apiT0}
	origin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.example.test", BasePath: "/"}
	for i := opFrom; i < opFrom+opCount; i++ {
		id := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "svc1", Method: "GET", Kind: asm.APIObservedSafePath, SafePath: fmt.Sprintf("/v1/o%d", i)}
		key, err := asm.APIOperationKey(id)
		if err != nil {
			panic(err)
		}
		in.Operations = append(in.Operations, APIIngestOperation{Identity: id, Origin: &origin})
		for j := paramFrom; j < paramFrom+paramCount; j++ {
			in.Parameters = append(in.Parameters, APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key,
				Direction: "request", Location: "query", Name: fmt.Sprintf("p%d", j)}})
		}
	}
	return in
}

func apiSameTotals(t *testing.T, what string, before, after map[string]int) {
	t.Helper()
	if fmt.Sprint(before) != fmt.Sprint(after) {
		t.Errorf("%s: the rows changed: %v -> %v (a rejected ingest must leave nothing)", what, before, after)
	}
}

func TestAPIInventoryReplayAfterRetentionIsNoOp(t *testing.T) {
	d := apiTestDB(t, "apiinvreplayret")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "replayret")
	var first APIRevisionInput
	for i := 1; i <= 4; i++ {
		in := apiTestRevision(sid, "spec", fmt.Sprintf("r%d", i), "complete", "specification", i)
		in.Retain = 1
		if i == 2 {
			first = in
		}
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if apiRevisionObservations(t, d, sid, "r2") != 0 {
		t.Fatal("r2 still has details: the retention did not run")
	}
	before, seq := apiTotals(t, d, sid), apiLastSeq(t, d, sid, "spec")

	// An exact replay of a revision whose details are pruned: a no-op with the original sequence; the details stay pruned.
	res, err := d.IngestAPIRevision(ctx, first)
	if err != nil || !res.Replay || !res.DetailsPruned || res.Seq != 2 {
		t.Fatalf("replay of a pruned revision: %+v, %v; want Replay, DetailsPruned, seq 2", res, err)
	}
	apiSameTotals(t, "replay of a pruned revision", before, apiTotals(t, d, sid))
	if got := apiLastSeq(t, d, sid, "spec"); got != seq {
		t.Errorf("the replay moved last_seq %d -> %d", seq, got)
	}
	// The replay of a revision that still has its details is a replay without the pruned flag.
	if res, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "spec", "r4", "complete", "specification", 4)); err != nil || !res.Replay || res.DetailsPruned {
		t.Errorf("replay of a kept revision: %+v, %v", res, err)
	}

	// The same id with another content, coverage or origin is a conflict, never a new revision.
	other := first
	other.Operations, other.Parameters = apiTestRevision(sid, "spec", "r2", "complete", "specification", 3).Operations, apiTestRevision(sid, "spec", "r2", "complete", "specification", 3).Parameters
	partial := first
	partial.Coverage = "partial"
	moved := apiTestRevision(sid, "spec", "r2", "complete", "specification", 2)
	for i := range moved.Operations {
		moved.Operations[i].Origin = &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "other.example.test", BasePath: "/"}
	}
	policy := first
	policy.PolicyRevision = "policy2"
	for name, in := range map[string]APIRevisionInput{"content": other, "coverage": partial, "origin": moved, "policy revision": policy} {
		if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIRevisionConflict) {
			t.Errorf("replay of a pruned revision with another %s: %v, want ErrAPIRevisionConflict", name, err)
		}
	}
	apiSameTotals(t, "conflicting replays", before, apiTotals(t, d, sid))
	if got := apiLastSeq(t, d, sid, "spec"); got != seq {
		t.Errorf("a conflicting replay moved last_seq %d -> %d", seq, got)
	}

	// The ledger row keeps what identifies the revision.
	revs, _, err := d.ListAPISourceRevisions(ctx, sid, "spec", 0, 10)
	if err != nil || len(revs) != 4 {
		t.Fatalf("ledger: %+v, %v", revs, err)
	}
	for _, v := range revs {
		if v.ScopeRevision != "scope1" || v.ParserRevision != "parser1" || v.PolicyRevision != "policy1" || v.Coverage != "complete" || v.Operations == 0 {
			t.Errorf("ledger row %s lost its identity: %+v", v.RevisionID, v)
		}
	}
	var digests int
	if err := d.QueryRow(`SELECT count(DISTINCT digest) FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&digests); err != nil || digests != 4 {
		t.Errorf("%d distinct digests, want 4 (%v)", digests, err)
	}
}

func TestAPIInventoryLedgerHasItsOwnLimit(t *testing.T) {
	d := apiTestDB(t, "apiinvledger")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "ledger")
	opt := apiIngestOptions{maxLedger: 3}
	for i := 1; i <= 3; i++ {
		in := apiTestRevision(sid, "scan", fmt.Sprintf("s%d", i), "partial", "observation", 1)
		in.Retain = 1
		if _, err := d.ingestAPIRevision(ctx, in, opt); err != nil {
			t.Fatal(err)
		}
	}
	before := apiTotals(t, d, sid)
	if _, err := d.ingestAPIRevision(ctx, apiTestRevision(sid, "scan", "s4", "partial", "observation", 1), opt); !errors.Is(err, ErrAPILedgerFull) {
		t.Fatalf("the fourth revision: %v, want ErrAPILedgerFull", err)
	}
	apiSameTotals(t, "ledger full", before, apiTotals(t, d, sid))
	// A known revision is still a replay even though its details were pruned and the ledger is full.
	if res, err := d.ingestAPIRevision(ctx, apiTestRevision(sid, "scan", "s1", "partial", "observation", 1), opt); err != nil || !res.Replay || !res.DetailsPruned {
		t.Errorf("replay on a full ledger: %+v, %v", res, err)
	}
	// Another source has its own ledger.
	if _, err := d.ingestAPIRevision(ctx, apiTestRevision(sid, "scan2", "s1", "partial", "observation", 1), opt); err != nil {
		t.Errorf("another source: %v", err)
	}
}

func TestAPIInventoryScheduleLimitsAtTheBoundary(t *testing.T) {
	d := apiTestDB(t, "apiinvlimit")
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "limita"), apiTestSchedule(t, d, "limitb")
	opt := apiIngestOptions{maxOperations: 10, maxParameters: 20}
	ingest := func(sid int64, in APIRevisionInput) error {
		_, err := d.ingestAPIRevision(ctx, in, opt)
		return err
	}

	// Operations: exactly the limit is accepted, one more is rejected and leaves nothing.
	if err := ingest(a, apiShapeRevision(a, "scan", "o1", 0, 10, 0, 0)); err != nil {
		t.Fatalf("exactly 10 operations: %v", err)
	}
	before, seq := apiTotals(t, d, a), apiLastSeq(t, d, a, "scan")
	if err := ingest(a, apiShapeRevision(a, "scan", "o2", 10, 1, 0, 0)); !errors.Is(err, ErrAPIInventoryLimit) {
		t.Fatalf("operation 11: %v, want ErrAPIInventoryLimit", err)
	}
	apiSameTotals(t, "operation limit+1", before, apiTotals(t, d, a))
	if got := apiLastSeq(t, d, a, "scan"); got != seq {
		t.Errorf("a rejected revision consumed a sequence number: %d -> %d", seq, got)
	}
	// A revision that only re-observes known operations succeeds at the limit and moves last_seen.
	re := apiShapeRevision(a, "scan", "o3", 0, 10, 0, 0)
	re.ObservedAt = apiT0.Add(time.Hour)
	if err := ingest(a, re); err != nil {
		t.Fatalf("re-observing the 10 known operations at the limit: %v", err)
	}
	// A mix of known and one new operation is rejected as a whole (the known ones are not partially written).
	before = apiTotals(t, d, a)
	mix := apiShapeRevision(a, "scan", "o4", 5, 6, 0, 0) // o5..o10, o10 is new
	mix.ObservedAt = apiT0.Add(2 * time.Hour)
	if err := ingest(a, mix); !errors.Is(err, ErrAPIInventoryLimit) {
		t.Fatalf("known plus one new operation: %v, want ErrAPIInventoryLimit", err)
	}
	apiSameTotals(t, "mixed revision over the limit", before, apiTotals(t, d, a))
	var last time.Time
	if err := d.QueryRow(`SELECT max(observed_last_at) FROM asm_api_operations WHERE schedule_id = $1`, a).Scan(&last); err != nil || !last.Equal(apiT0.Add(time.Hour)) {
		t.Errorf("observed_last_at %v (%v): the rejected revision moved it", last, err)
	}
	// The limit is per schedule: another schedule is unaffected.
	if err := ingest(b, apiShapeRevision(b, "scan", "o1", 0, 10, 0, 0)); err != nil {
		t.Errorf("another schedule at the same count: %v", err)
	}

	// Parameters: 5 operations x 4 parameters is exactly the limit of 20.
	if err := ingest(b, apiShapeRevision(b, "scan", "p1", 0, 5, 0, 4)); err != nil {
		t.Fatalf("exactly 20 parameters: %v", err)
	}
	before, seq = apiTotals(t, d, b), apiLastSeq(t, d, b, "scan")
	// One new parameter under an operation that exists: parameter 21, no new operation.
	if err := ingest(b, apiShapeRevision(b, "scan", "p2", 0, 1, 4, 1)); !errors.Is(err, ErrAPIInventoryLimit) {
		t.Fatalf("parameter 21: %v, want ErrAPIInventoryLimit", err)
	}
	apiSameTotals(t, "parameter limit+1", before, apiTotals(t, d, b))
	if got := apiLastSeq(t, d, b, "scan"); got != seq {
		t.Errorf("a rejected revision consumed a sequence number: %d -> %d", seq, got)
	}
	if err := ingest(b, apiShapeRevision(b, "scan", "p3", 0, 5, 0, 4)); err != nil {
		t.Errorf("re-observing the 20 known parameters at the limit: %v", err)
	}
}

// Many sources of one schedule ingest at once; each alone fits, together they exceed the limit. The schedule lock makes the
// count exact: exactly the revisions that fit are stored, the others are rejected and leave no row in any table.
func TestAPIInventoryParallelIngestRespectsTheScheduleLimit(t *testing.T) {
	d := apiTestDB(t, "apiinvparlimit")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "parlimit")
	opt := apiIngestOptions{maxOperations: 5}
	const sources = 8
	errs := make([]error, sources)
	var wg sync.WaitGroup
	for i := 0; i < sources; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = d.ingestAPIRevision(ctx, apiShapeRevision(sid, fmt.Sprintf("src%d", i), "r1", i, 1, 0, 2), opt)
		}(i)
	}
	wg.Wait()
	ok, limited := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrAPIInventoryLimit):
			limited++
		default:
			t.Errorf("source %d: %v", i, err)
		}
	}
	if ok != 5 || limited != 3 {
		t.Fatalf("%d accepted and %d rejected, want 5 and 3", ok, limited)
	}
	totals := apiTotals(t, d, sid)
	if totals["asm_api_operations"] != 5 || totals["asm_api_source_revisions"] != 5 || totals["asm_api_operation_observations"] != 5 ||
		totals["asm_api_parameters"] != 10 || totals["asm_api_parameter_observations"] != 10 {
		t.Errorf("rows after the race: %v", totals)
	}
	// A rejected ingest leaves not even its source row behind.
	if n := apiCount(t, d, "asm_api_sources", sid); n != 5 {
		t.Errorf("%d source rows, want 5 (the rejected ones rolled back)", n)
	}
}

// The deterministic form of the same race: the first ingest holds the schedule lock and waits until the second is blocked
// on it; then the first commits and the second must see its rows and be rejected. Without a per-schedule lock the second
// would not block and the hook would time out.
func TestAPIInventorySecondSourceWaitsForTheScheduleLock(t *testing.T) {
	d := apiTestDB(t, "apiinvlockorder")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "lockorder")
	opt := apiIngestOptions{maxOperations: 6}
	reached := make(chan struct{})
	var once sync.Once
	winner := opt
	winner.fault = func(stage string) error {
		if stage != "after_inventory" {
			return nil
		}
		once.Do(func() { close(reached) })
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var waiting int
			if err := d.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event = 'advisory'`).Scan(&waiting); err != nil {
				return err
			}
			if waiting > 0 {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return errors.New("the second ingest never waited for the schedule lock")
	}
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, errA = d.ingestAPIRevision(ctx, apiShapeRevision(sid, "srcA", "r1", 0, 4, 0, 1), winner)
	}()
	<-reached
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, errB = d.ingestAPIRevision(ctx, apiShapeRevision(sid, "srcB", "r1", 4, 4, 0, 1), opt)
	}()
	wg.Wait()
	if errA != nil {
		t.Fatalf("first ingest: %v", errA)
	}
	if !errors.Is(errB, ErrAPIInventoryLimit) {
		t.Fatalf("second ingest: %v, want ErrAPIInventoryLimit", errB)
	}
	totals := apiTotals(t, d, sid)
	if totals["asm_api_operations"] != 4 || totals["asm_api_parameters"] != 4 || totals["asm_api_source_revisions"] != 1 || totals["asm_api_sources"] != 1 {
		t.Errorf("rows after the rejected second ingest: %v (only the first revision may remain)", totals)
	}
}

func TestAPIInventoryRetriesDeadlocksAFixedNumberOfTimes(t *testing.T) {
	d := apiTestDB(t, "apiinvdeadlock")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "deadlock")
	abort := &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}

	// One abort: the transaction is repeated and the result is as if nothing had happened (no duplicate rows, seq 1).
	var calls atomic.Int32
	once := apiIngestOptions{fault: func(stage string) error {
		if stage == "after_inventory" && calls.Add(1) == 1 {
			return abort
		}
		return nil
	}}
	res, err := d.ingestAPIRevision(ctx, apiTestRevision(sid, "spec", "r1", "complete", "specification", 3), once)
	if err != nil || res.Replay || res.Seq != 1 {
		t.Fatalf("ingest after one deadlock: %+v, %v", res, err)
	}
	if totals := apiTotals(t, d, sid); totals["asm_api_source_revisions"] != 1 || totals["asm_api_operations"] != 3 || totals["asm_api_operation_observations"] != 3 {
		t.Errorf("rows after a retried ingest: %v", totals)
	}

	// Always aborted: a bounded number of attempts, then an explicit error and nothing written.
	var attempts atomic.Int32
	always := apiIngestOptions{fault: func(stage string) error {
		if stage == "after_inventory" {
			attempts.Add(1)
			return &pgconn.PgError{Code: "40001"}
		}
		return nil
	}}
	before := apiTotals(t, d, sid)
	_, err = d.ingestAPIRevision(ctx, apiTestRevision(sid, "spec", "r2", "complete", "specification", 5), always)
	if !errors.Is(err, ErrAPIIngestAborted) {
		t.Fatalf("always aborted: %v, want ErrAPIIngestAborted", err)
	}
	if got := attempts.Load(); got != apiIngestAttempts {
		t.Errorf("%d attempts, want %d", got, apiIngestAttempts)
	}
	apiSameTotals(t, "aborted ingest", before, apiTotals(t, d, sid))

	// Another error is not retried; a canceled context is not retried even for a deadlock.
	attempts.Store(0)
	cctx, cancel := context.WithCancel(ctx)
	cancelling := apiIngestOptions{fault: func(stage string) error {
		if stage == "after_inventory" {
			attempts.Add(1)
			cancel()
			return abort
		}
		return nil
	}}
	if _, err := d.ingestAPIRevision(cctx, apiTestRevision(sid, "spec", "r3", "complete", "specification", 2), cancelling); err == nil || errors.Is(err, ErrAPIIngestAborted) {
		t.Errorf("deadlock with a canceled context: %v, want the plain error", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("%d attempts after the cancellation, want 1", got)
	}
	attempts.Store(0)
	plain := apiIngestOptions{fault: func(stage string) error {
		if stage == "after_inventory" {
			attempts.Add(1)
			return errors.New("not a database abort")
		}
		return nil
	}}
	if _, err := d.ingestAPIRevision(ctx, apiTestRevision(sid, "spec", "r4", "complete", "specification", 2), plain); err == nil || attempts.Load() != 1 {
		t.Errorf("a plain error: %v after %d attempts, want one attempt", err, attempts.Load())
	}
}

// The repository stores what an already authorized caller hands it. It is not an authority for authorization or for
// completeness: a successful ingest says "this sanitized revision is stored" and nothing else. The caller (the scan
// lifecycle or the import path) authorizes the source and the scope and reports coverage honestly.
func TestAPIInventoryRepositoryIsNotAnAuthorizationOrCompletenessAuthority(t *testing.T) {
	d := apiTestDB(t, "apiinvtrust")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "trust")

	// Any well-formed source id and scope revision is accepted: the repository does not know which sources or scope
	// revisions are authorized for the schedule.
	in := apiTestRevision(sid, "never-authorized-source", "r1", "complete", "observation", 3)
	in.ScopeRevision = "scope-that-was-never-checked"
	if res, err := d.IngestAPIRevision(ctx, in); err != nil || res.Replay {
		t.Fatalf("ingest of an unauthorized-looking source: %+v, %v (the repository cannot know)", res, err)
	}
	// A "complete" claim is stored as claimed: a later complete revision with fewer operations is accepted, and it does
	// not remove anything: absence is not removal, whatever the caller claims.
	smaller := apiTestRevision(sid, "never-authorized-source", "r2", "complete", "observation", 1)
	smaller.ScopeRevision = "another-unchecked-scope"
	if _, err := d.IngestAPIRevision(ctx, smaller); err != nil {
		t.Fatalf("a complete revision with fewer operations: %v", err)
	}
	if n := len(apiAllOps(t, d, sid)); n != 3 {
		t.Errorf("%d operations remain, want 3: a claimed-complete revision must not remove any", n)
	}
	revs, _, _ := d.ListAPISourceRevisions(ctx, sid, "never-authorized-source", 0, 5)
	if len(revs) != 2 || revs[0].Coverage != "complete" || revs[0].ScopeRevision != "another-unchecked-scope" {
		t.Errorf("the claim is recorded as given: %+v", revs)
	}
	// What the repository does enforce is structure and scope isolation: another schedule's identities are refused.
	other := apiTestSchedule(t, d, "trustother")
	foreign := apiTestRevision(other, "s", "r1", "complete", "observation", 1)
	foreign.ScheduleID = sid
	if _, err := d.IngestAPIRevision(ctx, foreign); !errors.Is(err, ErrAPIRevisionInvalid) {
		t.Errorf("identities of another schedule: %v, want ErrAPIRevisionInvalid", err)
	}
}

// Full scale of the documented limits: 25 revisions of 2000 operations and 20000 parameters fill exactly 50000 operations
// and 500000 parameters. The next operation, and the next parameter, are rejected. It took about 400 s, more than the 60 s
// budget of the default run, so it is opt-in (ARTEX_API_FULLSCALE=1); a skip is not a pass.
func TestAPIInventoryFullScaleScheduleLimits(t *testing.T) {
	if os.Getenv("ARTEX_API_FULLSCALE") != "1" {
		t.Skip("full-scale limit test (about 7 minutes on PostgreSQL 16) runs only with ARTEX_API_FULLSCALE=1; the boundary tests use injected limits")
	}
	d := apiTestDB(t, "apiinvfull")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "full")
	start := time.Now()
	for i := 0; i < 25; i++ {
		in := apiShapeRevision(sid, "scan", fmt.Sprintf("f%d", i), i*2000, 2000, 0, 10)
		in.Retain = 1
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatalf("revision %d of 25: %v", i, err)
		}
	}
	t.Logf("filled the schedule to its limits in %v", time.Since(start).Round(time.Second))
	var ops, params int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1), (SELECT count(*) FROM asm_api_parameters WHERE schedule_id = $1)`, sid).Scan(&ops, &params); err != nil || ops != apiMaxOperationsPerSchedule || params != apiMaxParametersPerSchedule {
		t.Fatalf("operations %d, parameters %d (%v), want 50000 and 500000", ops, params, err)
	}
	before := apiTotals(t, d, sid)
	if _, err := d.IngestAPIRevision(ctx, apiShapeRevision(sid, "scan", "over-ops", 50000, 1, 0, 0)); !errors.Is(err, ErrAPIInventoryLimit) {
		t.Errorf("operation 50001: %v, want ErrAPIInventoryLimit", err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiShapeRevision(sid, "scan", "over-params", 0, 1, 10, 1)); !errors.Is(err, ErrAPIInventoryLimit) {
		t.Errorf("parameter 500001: %v, want ErrAPIInventoryLimit", err)
	}
	apiSameTotals(t, "full-scale limit+1", before, apiTotals(t, d, sid))
	// Re-observing known members at the limit still works.
	if _, err := d.IngestAPIRevision(ctx, apiShapeRevision(sid, "scan", "again", 0, 2000, 0, 10)); err != nil {
		t.Errorf("re-observation at the full-scale limit: %v", err)
	}
}
