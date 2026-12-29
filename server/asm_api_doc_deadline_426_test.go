package server

// Issue #426 variant (a) on the ASM discovery path (owner decision on #801): a document fetched by declared-metadata
// discovery (asm_api_doc.go) is ingested through asmIngestSpec with the same class deadlines as an offline import, and
//
//	(a) a large discovered document gets the 30 s deadline, a normal one 10 s;
//	(b) a deadline that passes in the middle of the ingest transaction leaves no partial data, and discovery goes on and
//	    records the failure;
//	(c) stopping the run during an ingest aborts it promptly, the transaction rolls back and the run ends partial
//	    "stopped"; the import context derives from the run's context (its values and its cancel cause);
//	(d) the run's own budget (its window) still bounds the ingest: a large document with less than 30 s of window left
//	    gets the window's end, not start+30 s.
//
// The waits are made deterministic with row locks held from another connection and observed in pg_stat_activity.
// Synthetic data only (asm-t.example, 203.0.113.0/24).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmDocCap is a discovery document of n GET operations with ten $ref'd required query parameters each (31 rows an
// operation; asmImportCapDoc as OpenAPI 3.0.3, the version the discovery fixtures serve).
func asmDocCap(n, variant int) string {
	return string(bytes.Replace(asmImportCapDoc(n, 10, 0, variant), []byte(`"openapi":"3.1.0"`), []byte(`"openapi":"3.0.3"`), 1))
}

// asmIngestSeen is what the asmImportBeforeIngest hook saw of one ingest.
type asmIngestSeen struct {
	at       time.Time // when the hook ran (after the normalization started)
	deadline time.Time
	rows     int
	ctx      context.Context
}

// asmRecordIngests installs a hook that records every ingest and then calls then (nil: go on with the ingest).
func asmRecordIngests(t *testing.T, then func(ctx context.Context, in db.APIRevisionInput) error) (seen func() []asmIngestSeen) {
	t.Helper()
	var mu sync.Mutex
	var out []asmIngestSeen
	asmImportBeforeIngest = func(ctx context.Context, in db.APIRevisionInput) error {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("the ingest context has no deadline")
		}
		mu.Lock()
		out = append(out, asmIngestSeen{at: time.Now(), deadline: dl, rows: asmImportRows(in), ctx: ctx})
		mu.Unlock()
		if then != nil {
			return then(ctx, in)
		}
		return nil
	}
	t.Cleanup(func() { asmImportBeforeIngest = nil })
	return func() []asmIngestSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]asmIngestSeen(nil), out...)
	}
}

// asmAPITableDigests is a content digest of every asm_api_* table: md5 of its rows as text in a fixed order, so a
// partial UPDATE is seen as well as an insert or delete. A table with a schedule_id column is read for the schedule's
// rows; one without (a child table) is read whole (the tests of this file are the only writers while they run).
func asmAPITableDigests(t *testing.T, pg *db.DB, sid int64) map[string]string {
	t.Helper()
	rows, err := pg.Query(`SELECT t.table_name, EXISTS (SELECT 1 FROM information_schema.columns c
WHERE c.table_schema = t.table_schema AND c.table_name = t.table_name AND c.column_name = 'schedule_id')
FROM information_schema.tables t WHERE t.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
AND t.table_name LIKE 'asm\_api\_%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	type tbl struct {
		name  string
		sched bool
	}
	var tables []tbl
	for rows.Next() {
		var x tbl
		if err := rows.Scan(&x.name, &x.sched); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, x)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tables) < 14 {
		t.Fatalf("found only %d asm_api_* tables", len(tables))
	}
	out := map[string]string{}
	for _, x := range tables {
		q := `SELECT count(*), coalesce(md5(string_agg(r::text, '|' ORDER BY r::text)), '') FROM ` + x.name + ` r`
		args := []any{}
		if x.sched {
			q += ` WHERE r.schedule_id = $1`
			args = append(args, sid)
		}
		var n int
		var d string
		if err := pg.QueryRow(q, args...).Scan(&n, &d); err != nil {
			t.Fatal(err)
		}
		out[x.name] = fmt.Sprintf("%d:%s", n, d)
	}
	return out
}

// asmAPIDigestsEqual reports every table whose digest changed.
func asmAPIDigestsEqual(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for tbl, b := range before {
		if after[tbl] != b {
			t.Errorf("%s: %s changed (rows:md5 %s -> %s)", what, tbl, b, after[tbl])
		}
	}
	if len(after) != len(before) {
		t.Errorf("%s: %d tables before, %d after", what, len(before), len(after))
	}
}

// asmHoldLock runs lockSQL ($1 = schedule id) in a transaction of another connection and watches pg_stat_activity
// until a backend waits for a lock on a statement containing waitFor. waiting is closed when that was seen; release
// rolls the lock back (idempotent) and reports whether the wait was seen.
func asmHoldLock(t *testing.T, pg *db.DB, sid int64, lockSQL, waitFor string) (waiting <-chan struct{}, release func() bool) {
	t.Helper()
	tx, err := pg.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(lockSQL, sid); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	w := make(chan struct{})
	stop := make(chan struct{})
	done := make(chan bool, 1)
	go func() {
		ok := false
		defer func() { done <- ok }()
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			select {
			case <-stop:
				return
			default:
			}
			var n int
			if err := pg.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
AND wait_event_type = 'Lock' AND position($1 in query) > 0`, waitFor).Scan(&n); err != nil {
				return
			}
			if n > 0 {
				ok = true
				close(w)
				return
			}
		}
	}()
	var once sync.Once
	var seen bool
	return w, func() bool {
		once.Do(func() {
			close(stop)
			seen = <-done
			_ = tx.Rollback()
		})
		return seen
	}
}

// next ends the doc fixture's run and starts another one that observes the documentation host again.
func (x *asmDocFix) next() int64 {
	x.t.Helper()
	if _, err := x.s.m.pg.FailASMRun(context.Background(), x.run, "test"); err != nil { // one active run per schedule
		x.t.Fatal(err)
	}
	ctx, run := x.asmFixture.run()
	x.ctx, x.run = ctx, run.ID
	x.observe(ctx)
	return run.ID
}

// asmAPIDocLargeTimeout is the deadline a large discovered document gets under the discovery switch.
func asmAPIDocLargeTimeout() time.Duration {
	if asmAPIDocLargeClass {
		return asmImportLargeTimeout
	}
	return asmImportTimeout
}

// (a) Through discovery: a large document's ingest gets start+30 s, a normal one's start+10 s.
//
// The start of the import window is pinned with asmImportNow ten minutes ahead, and the deadline is asserted exactly
// against it. The class assignment is what this test checks, through the real discovery path and a real ingest; how
// long a 15,500-row ingest takes is a property of the machine (a hosted runner's 499-operation ingest once ran into
// the real 10 s deadline, run 52589614698), measured by the #426 boundary measurement, not here. The run's window
// (3 h ahead in the fixture) does not bind.
func TestASMAPIDocDiscoveryClassDeadline(t *testing.T) {
	x := newASMDocFix(t)
	seen := asmRecordIngests(t, nil)
	t.Cleanup(func() { asmImportNow = time.Now })
	for i, c := range []struct {
		ops   int
		large bool
		want  time.Duration
	}{
		{500, true, asmAPIDocLargeTimeout()},
		{499, false, asmImportTimeout},
	} {
		if i == 0 {
			x.observe(x.ctx)
		} else {
			x.next()
		}
		x.doc.set("/openapi.json", asmDocJSON(asmDocCap(c.ops, i)))
		start := time.Now().Add(10 * time.Minute)
		asmImportNow = func() time.Time { return start }
		sum := x.discover(x.run)
		got := seen()
		if len(got) != i+1 {
			t.Fatalf("%d operations: %d ingests seen in total, want %d", c.ops, len(got), i+1)
		}
		s := got[i]
		if (s.rows >= asmImportLargeRows) != c.large {
			t.Fatalf("%d operations: %d rows, large=%v wanted", c.ops, s.rows, c.large)
		}
		if !s.deadline.Equal(start.Add(c.want)) {
			t.Errorf("%d operations (%d rows): ingest deadline %v after the pinned start of the normalization, want exactly %v",
				c.ops, s.rows, s.deadline.Sub(start), c.want)
		}
		if sum.Ingested != 1 {
			t.Fatalf("%d operations: summary %+v, want one ingested revision", c.ops, sum)
		}
		if e := x.covEntry(x.run, chk(0), x.endpoint()); e.Outcome != asm.CoverageOK || e.Detail != asmDocIngested {
			t.Fatalf("%d operations: coverage %+v", c.ops, e)
		}
	}
}

// (b) The 10 s deadline of a normal discovered document passes while its ingest waits inside the transaction (after
// the origin and operation upserts, at the parameter upsert, whose rows another connection holds). The ingest fails,
// nothing of it stays (every asm_api_* table of the schedule as before), discovery goes on to the other approved paths
// and records the failure, and the next run ingests the document.
func TestASMAPIDocDiscoveryDeadlineMidTransactionLeavesNothing(t *testing.T) {
	x := newASMDocFix(t)
	pg, sid := x.s.m.pg, x.sched.ID
	x.doc.set("/openapi.json", asmDocJSON(asmDocCap(20, 0)))
	x.observe(x.ctx)
	if sum := x.discover(x.run); sum.Ingested != 1 {
		t.Fatalf("first run %+v", sum)
	}
	// Second run: five more operations (and their parameters), and other parameter types.
	x.next()
	x.doc.set("/openapi.json", asmDocJSON(asmDocCap(25, 1)))
	before := asmAPITableDigests(t, pg, sid)
	seen := asmRecordIngests(t, nil)
	_, release := asmHoldLock(t, pg, sid, `SELECT 1 FROM asm_api_parameters WHERE schedule_id = $1 FOR UPDATE`, "INSERT INTO asm_api_parameters")
	began := time.Now()
	sum, err := x.s.asmRunAPIDocDiscovery(context.Background(), x.session(x.run))
	took := time.Since(began)
	waited := release()
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	if !waited {
		t.Fatal("the ingest was never seen waiting at the parameter upsert: the deadline was not hit inside the transaction")
	}
	if s := seen(); len(s) != 1 || s[0].rows >= asmImportLargeRows || s[0].deadline.Sub(s[0].at) > asmImportTimeout {
		t.Fatalf("ingests %+v, want one of the 10 s class", s)
	}
	if took < asmImportTimeout-time.Second || took > asmImportTimeout+15*time.Second {
		t.Errorf("discovery took %v: the ingest should have waited until its 10 s deadline", took)
	}
	if sum.Ingested != 0 {
		t.Fatalf("summary %+v: nothing may be ingested", sum)
	}
	if e := x.covEntry(x.run, chk(0), x.endpoint()); e.Outcome != asm.CoverageFailed || e.Detail != asmDocStoreFailed {
		t.Fatalf("coverage of the failed ingest %+v", e)
	}
	if cov := x.docCov(x.run); len(cov) != len(asm.DefaultAPIDocPaths()) {
		t.Errorf("discovery did not go on to every approved path after the failure: %v", cov)
	}
	asmAPIDigestsEqual(t, "after the deadline", before, asmAPITableDigests(t, pg, sid))
	// The lock is gone: the next run stores the document.
	x.next()
	if sum := x.discover(x.run); sum.Ingested != 1 {
		t.Fatalf("next run %+v, want the document ingested", sum)
	}
}

// (c) and (d) through a whole run: a large document is discovered with 20 s of the run's window left. Its ingest gets
// the window's end, not start+30 s (d). The run is stopped while the ingest waits inside its transaction: the ingest
// returns promptly, nothing of it stays, the run ends partial "stopped", and the ingest's context carries the run's
// values and the run's cancel cause (c).
func TestASMAPIDocRunStopAbortsTheIngest(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) { in.Scope = []byte(asmActiveScope) })
	pg, sid, rt := f.s.m.pg, f.sched.ID, f.s.asmRT()
	web := &asmDocWeb{routes: map[string]http.HandlerFunc{}}
	srv := httptest.NewServer(web)
	t.Cleanup(srv.Close)
	nf := &asmNetFix{routes: map[string]string{}}
	nf.route("203.0.113.30:80", srv)
	rt.dial = nf.dial
	f.res.mu.Lock()
	f.res.names["api.asm-t.example"] = []string{"203.0.113.30"}
	f.res.mu.Unlock()
	web.set("/openapi.json", asmDocJSON(asmDocCap(500, 0)))
	f.drive(func(context.Context, *db.Conversation) error { return nil })
	f.clock.set(f.window.Add(-20 * time.Second))

	before := asmAPITableDigests(t, pg, sid)
	var mu sync.Mutex
	var runDeadline time.Time
	var runID int64
	var runAcct any
	var waiting <-chan struct{}
	var release func() bool
	ingestDone := make(chan time.Time, 1)
	// The lock on the schedule row is taken right before the ingest (so no earlier write of the run waits for it): the
	// source upsert's foreign key check waits for it inside the ingest transaction.
	seen := asmRecordIngests(t, func(ctx context.Context, _ db.APIRevisionInput) error {
		mu.Lock()
		waiting, release = asmHoldLock(t, pg, sid, `SELECT 1 FROM asm_schedules WHERE id = $1 FOR UPDATE`, "INSERT INTO asm_api_sources")
		mu.Unlock()
		return nil
	})
	rt.pipeline = func(ctx context.Context, ses *asmSession) string {
		dl, _ := ctx.Deadline()
		mu.Lock()
		runDeadline, runID = dl, ses.run.ID
		runAcct, _ = asmTokenAccts.Load(ses.run.ID)
		mu.Unlock()
		for _, c := range [][2]string{{"asm_record_asset", `{"host":"api.asm-t.example"}`}, {"asm_http_fingerprint", `{"host":"api.asm-t.example","scheme":"http"}`}} {
			if text, refused := f.tool(ctx, c[0], c[1]); refused {
				t.Errorf("%s: %s", c[0], text)
				return "test_error"
			}
		}
		err := f.s.asmRunDiscovery(ctx, ses)
		ingestDone <- time.Now()
		if err != nil {
			return asmStageStop("discovery", ctx, err)
		}
		return ""
	}
	t.Cleanup(func() { rt.pipeline = nil })

	run, err := f.start(ASMRunRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var w <-chan struct{}
	for deadline := time.Now().Add(60 * time.Second); w == nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		w = waiting
		mu.Unlock()
	}
	if w == nil {
		t.Fatal("the run never reached the ingest")
	}
	select {
	case <-w:
	case <-time.After(15 * time.Second):
		t.Fatal("the ingest was never seen waiting inside its transaction")
	}
	stopped := time.Now()
	f.s.cancelConversation(*run.ConversationID)
	// The ingest's statement stops waiting (it was cancelled) while the lock is still held: that is the abort, not the
	// release. The lock is released only then, so the run's later writes are not held up by it.
	aborted := time.Time{}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
AND wait_event_type = 'Lock' AND position('INSERT INTO asm_api_sources' in query) > 0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			aborted = time.Now()
			break
		}
	}
	mu.Lock()
	rel := release
	mu.Unlock()
	if !rel() {
		t.Error("the lock watcher did not see the ingest wait")
	}
	if aborted.IsZero() {
		t.Fatal("the ingest still waited 10 s after the run was stopped")
	}
	if d := aborted.Sub(stopped); d > 3*time.Second {
		t.Errorf("the ingest stopped waiting %v after the run was stopped: not promptly", d)
	}
	select {
	case <-ingestDone:
	case <-time.After(30 * time.Second):
		t.Fatal("the stopped run's discovery did not return")
	}
	run = f.runDone(run)

	s := seen()
	if len(s) != 1 || s[0].rows < asmImportLargeRows {
		t.Fatalf("ingests %+v, want one large one", s)
	}
	// (d) the window's end, not start+30 s.
	mu.Lock()
	rd, rid := runDeadline, runID
	mu.Unlock()
	if rd.IsZero() || rid != run.ID {
		t.Fatalf("the pipeline saw run %d with deadline %v", rid, rd)
	}
	if s[0].deadline.After(rd) {
		t.Errorf("ingest deadline %v is after the run's %v", s[0].deadline, rd)
	}
	if s[0].deadline.Sub(s[0].at) > 21*time.Second {
		t.Errorf("ingest deadline %v after the hook: the run's 20 s did not bound the 30 s class", s[0].deadline.Sub(s[0].at))
	}
	// (c) derived from the run's context: its token account (a value only the run's context carries) and the stop.
	ictx := s[0].ctx
	mu.Lock()
	acct := runAcct
	mu.Unlock()
	if acct == nil {
		t.Fatal("the run had no token account")
	}
	if v := ictx.Value(asmTokensKey{}); v == nil || v != acct {
		t.Errorf("the ingest context carries token account %v, want the run's %v: it is not derived from the run's context", v, acct)
	}
	if ictx.Err() == nil {
		t.Error("the ingest context is not done after the run was stopped")
	} else if c := context.Cause(ictx); !errors.Is(c, agent.AbortChatStoppedByUser) {
		t.Errorf("the ingest context ended with %v, want the run's stop cause", c)
	}
	asmAPIDigestsEqual(t, "after the stop", before, asmAPITableDigests(t, pg, sid))
	if run.Status != db.ASMRunPartial || run.StopReason != "stopped" {
		t.Fatalf("run %+v, want partial stopped", run)
	}
}
