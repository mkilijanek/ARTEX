package db

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Durable discovery work items (issue #388). Synthetic data only: example.test, 192.0.2.0/24.

var (
	workTestRev  = asm.WorkRevision{Scope: "scope1", Policy: "policy1"}
	workTestRev2 = asm.WorkRevision{Scope: "scope1", Policy: "policy2"}
)

func workTestDB(t *testing.T, name string) (*DB, string) {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), name)
	return startup(t, tmp.DSN), tmp.DSN
}

func workTestRun(t *testing.T, d *DB, schedule int64) int64 {
	t.Helper()
	run, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: schedule, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	return run.ID
}

// workTestProbe is an endpoint_probe item of ip:443/tcp/https of the asset www.example.test of the schedule.
func workTestProbe(t *testing.T, schedule int64, ip, vhost string) asm.WorkItem {
	t.Helper()
	ak, err := asm.AssetKey(schedule, "www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: 3, Origin: "dns_resolve:www.example.test", Endpoint: asm.EndpointIdentity{
		ScheduleID: schedule, AssetKey: ak, IP: netip.MustParseAddr(ip), Port: 443, Transport: "tcp", Scheme: "https", VHost: vhost}}
}

func workTestDNS(n int) []asm.WorkItem {
	var out []asm.WorkItem
	for i := 0; i < n; i++ {
		out = append(out, asm.WorkItem{Kind: asm.WorkDNSResolve, Target: fmt.Sprintf("h%02d.example.test", i), Depth: 1, Origin: "ct_names:example.test"})
	}
	return out
}

func mustEnqueue(t *testing.T, d *DB, run int64, rev asm.WorkRevision, capItems, maxAttempts int, items []asm.WorkItem) ASMWorkEnqueue {
	t.Helper()
	r, err := d.EnqueueASMWork(context.Background(), run, rev, capItems, maxAttempts, items)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustClaim(t *testing.T, d *DB, run int64, rev asm.WorkRevision, n int) []asm.DurableWorkItem {
	t.Helper()
	got, err := d.ClaimASMWork(context.Background(), run, rev, n)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func mustSettle(t *testing.T, d *DB, run int64, w asm.DurableWorkItem, o asm.CoverageOutcome) asm.DurableWorkItem {
	t.Helper()
	got, err := d.SettleASMWork(context.Background(), run, w.ID, w.Attempts, o, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func workByID(t *testing.T, d *DB, run int64) map[string]asm.DurableWorkItem {
	t.Helper()
	items, _, err := d.ASMRunWork(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]asm.DurableWorkItem{}
	for _, w := range items {
		m[w.ID] = w
	}
	return m
}

// Enqueueing is idempotent: a replay of the same call (in another order and spelling) writes nothing and reports
// duplicates; the stored items are the asm model's.
func TestASMWorkEnqueueIsIdempotent(t *testing.T) {
	d, _ := workTestDB(t, "workidem")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "idem")
	run := workTestRun(t, d, sid)
	items := append(workTestDNS(3), workTestProbe(t, sid, "192.0.2.1", ""), asm.WorkItem{Kind: asm.WorkRDAPASN, Target: "as64496"})
	if r := mustEnqueue(t, d, run, workTestRev, 0, 0, items); r != (ASMWorkEnqueue{Inserted: 5}) {
		t.Fatalf("first enqueue %+v", r)
	}
	first, totals, err := d.ASMRunWork(ctx, run)
	if err != nil || len(first) != 5 || totals != (ASMWorkTotals{Items: 5}) {
		t.Fatalf("stored %d items, totals %+v, %v", len(first), totals, err)
	}
	var stamp string
	if err := d.QueryRow(`SELECT string_agg(item_id || updated_at::text, ',' ORDER BY item_id) FROM asm_discovery_work`).Scan(&stamp); err != nil {
		t.Fatal(err)
	}
	replay := []asm.WorkItem{items[4], items[3], items[2], items[1], items[0]}
	replay[4].Target = "H00.Example.Test."
	if r := mustEnqueue(t, d, run, workTestRev, 0, 0, replay); r != (ASMWorkEnqueue{Duplicates: 5}) {
		t.Errorf("replay %+v, want 5 duplicates and nothing written", r)
	}
	again, totals, err := d.ASMRunWork(ctx, run)
	if err != nil || len(again) != 5 || totals != (ASMWorkTotals{Items: 5}) {
		t.Fatalf("after the replay: %d items, totals %+v, %v", len(again), totals, err)
	}
	var stamp2 string
	if err := d.QueryRow(`SELECT string_agg(item_id || updated_at::text, ',' ORDER BY item_id) FROM asm_discovery_work`).Scan(&stamp2); err != nil || stamp2 != stamp {
		t.Errorf("the replay rewrote rows (%v)", err)
	}
	for i := range first {
		want, err := asm.NewDurableWork(sid, run, workTestRev, first[i].Item, 0)
		if err != nil || want != first[i] || again[i] != first[i] {
			t.Errorf("item %d: stored %+v, asm %+v (%v), replayed %+v", i, first[i], want, err, again[i])
		}
	}
	// The stored order is the claim order of asm.SortWork.
	sorted := append([]asm.DurableWorkItem(nil), first...)
	asm.SortWork(sorted)
	for i := range sorted {
		if sorted[i].ID != first[i].ID {
			t.Errorf("stored order differs from asm.SortWork at %d", i)
		}
	}
}

// A restart resumes: the running item of the old process is interrupted (planned again within its bound), the
// planned ones stay, the done one is never claimed again and a replayed enqueue does not bring it back.
func TestASMWorkRestartResumesWithoutRepeatingDone(t *testing.T) {
	d, dsn := workTestDB(t, "workrestart")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "restart")
	run := workTestRun(t, d, sid)
	items := workTestDNS(4)
	mustEnqueue(t, d, run, workTestRev, 0, 0, items)
	claimed := mustClaim(t, d, run, workTestRev, 2)
	if len(claimed) != 2 || claimed[0].Item.Target != "h00.example.test" || claimed[1].Item.Target != "h01.example.test" {
		t.Fatalf("claimed %v, want h00 and h01 in order", claimed)
	}
	done := mustSettle(t, d, run, claimed[0], asm.CoverageOK)

	// "Restart": a new handle on the same database; the old process's claim of h01 is gone.
	d2 := startup(t, dsn)
	if n, err := d2.RecoverASMWork(ctx, run); err != nil || n != 1 {
		t.Fatalf("recover: %d %v, want 1", n, err)
	}
	if n, err := d2.RecoverASMWork(ctx, run); err != nil || n != 0 {
		t.Errorf("a second recover: %d %v, want 0", n, err)
	}
	if r := mustEnqueue(t, d2, run, workTestRev, 0, 0, items); r != (ASMWorkEnqueue{Duplicates: 4}) {
		t.Errorf("replayed enqueue after the restart %+v", r)
	}
	var resumed []asm.DurableWorkItem
	for {
		got := mustClaim(t, d2, run, workTestRev, 1)
		if len(got) == 0 {
			break
		}
		resumed = append(resumed, got[0])
		mustSettle(t, d2, run, got[0], asm.CoverageOK)
	}
	if len(resumed) != 3 || resumed[0].Item.Target != "h01.example.test" || resumed[0].Attempts != 2 {
		t.Fatalf("resumed %v, want h01 (second attempt), h02, h03", resumed)
	}
	for _, w := range resumed {
		if w.ID == done.ID {
			t.Error("the done item was claimed again")
		}
	}
	all := workByID(t, d2, run)
	if all[done.ID].State != asm.WorkDone || all[done.ID].Attempts != 1 {
		t.Errorf("the done item changed: %+v", all[done.ID])
	}
	for _, w := range all {
		if w.State != asm.WorkDone {
			t.Errorf("%s is %s after the resumed run", w.Item.Target, w.State)
		}
	}
}

// The lifecycle is enforced: a done item is never settled, claimed, recovered or retired again, and nothing is written
// by a refused transition.
func TestASMWorkLifecycleTransitionsValidated(t *testing.T) {
	d, _ := workTestDB(t, "worklife")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "life")
	run := workTestRun(t, d, sid)
	mustEnqueue(t, d, run, workTestRev, 0, 0, workTestDNS(1))
	w := mustClaim(t, d, run, workTestRev, 1)[0]
	if _, err := d.SettleASMWork(ctx, run, w.ID, w.Attempts, asm.CoverageNotRun, "", ""); !errors.Is(err, asm.ErrWorkInvalid) {
		t.Errorf("settle as not_run: %v", err)
	}
	done := mustSettle(t, d, run, w, asm.CoverageOK)
	for _, o := range []asm.CoverageOutcome{asm.CoverageFailed, asm.CoverageOK} {
		if _, err := d.SettleASMWork(ctx, run, w.ID, w.Attempts, o, "", ""); !errors.Is(err, asm.ErrWorkTransition) {
			t.Errorf("settle of a done item as %s: %v, want ErrWorkTransition", o, err)
		}
	}
	if got := mustClaim(t, d, run, workTestRev, 5); len(got) != 0 {
		t.Errorf("claimed %v after everything was done", got)
	}
	if n, err := d.RecoverASMWork(ctx, run); err != nil || n != 0 {
		t.Errorf("recover touched %d items (%v)", n, err)
	}
	if n, err := d.RetireStaleASMWork(ctx, run, workTestRev2); err != nil || n != 0 {
		t.Errorf("retire touched %d items (%v)", n, err)
	}
	if got := workByID(t, d, run)[w.ID]; got != done {
		t.Errorf("the done item is %+v, want %+v", got, done)
	}
	if _, err := d.SettleASMWork(ctx, run, "0000000000000000000000000000000000000000000000000000000000000000", 1, asm.CoverageOK, "", ""); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("settle of an unknown item: %v", err)
	}
}

// The retry bound: a retryable outcome plans the item again until its attempts are spent, then it is failed and never
// claimed again.
func TestASMWorkRetryBoundEnforced(t *testing.T) {
	d, _ := workTestDB(t, "workretry")
	sid := apiTestSchedule(t, d, "retry")
	run := workTestRun(t, d, sid)
	mustEnqueue(t, d, run, workTestRev, 0, 2, workTestDNS(1))
	for i, o := range []asm.CoverageOutcome{asm.CoverageTimeout, asm.CoverageFailed} {
		got := mustClaim(t, d, run, workTestRev, 1)
		if len(got) != 1 || got[0].Attempts != i+1 {
			t.Fatalf("claim %d: %v", i+1, got)
		}
		s := mustSettle(t, d, run, got[0], o)
		want := asm.WorkPlanned
		if i == 1 {
			want = asm.WorkFailed
		}
		if s.State != want {
			t.Errorf("after attempt %d (%s): %s, want %s", i+1, o, s.State, want)
		}
	}
	if got := mustClaim(t, d, run, workTestRev, 1); len(got) != 0 {
		t.Errorf("a failed item was claimed again: %v", got)
	}
}

// The claim fence: a worker whose claim was interrupted (restart) and re-claimed cannot settle the newer claim, and
// two concurrent claimers get disjoint items that together are every item, each exactly once.
func TestASMWorkClaimFenceAndConcurrentClaimers(t *testing.T) {
	d, _ := workTestDB(t, "workfence")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "fence")
	run := workTestRun(t, d, sid)
	mustEnqueue(t, d, run, workTestRev, 0, 3, workTestDNS(1))
	stale := mustClaim(t, d, run, workTestRev, 1)[0]
	if _, err := d.RecoverASMWork(ctx, run); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SettleASMWork(ctx, run, stale.ID, stale.Attempts, asm.CoverageOK, "", ""); !errors.Is(err, asm.ErrWorkTransition) {
		t.Errorf("the stale worker settled a planned item: %v", err)
	}
	current := mustClaim(t, d, run, workTestRev, 1)[0]
	if _, err := d.SettleASMWork(ctx, run, stale.ID, stale.Attempts, asm.CoverageOK, "", ""); !errors.Is(err, asm.ErrWorkFenced) {
		t.Errorf("the stale worker settled the re-claimed item: %v, want ErrWorkFenced", err)
	}
	if got := workByID(t, d, run)[current.ID]; got.State != asm.WorkRunning || got.Attempts != 2 {
		t.Errorf("the fenced settle changed the item: %+v", got)
	}
	mustSettle(t, d, run, current, asm.CoverageEmpty)

	run2 := workTestRun(t, d, sid)
	const n = 24
	mustEnqueue(t, d, run2, workTestRev, 0, 0, workTestDNS(n))
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for c := 0; c < 2; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				got, err := d.ClaimASMWork(ctx, run2, workTestRev, 2)
				if err != nil {
					errs <- err
					return
				}
				if len(got) == 0 {
					return
				}
				for _, w := range got {
					mu.Lock()
					seen[w.ID]++
					mu.Unlock()
					if _, err := d.SettleASMWork(ctx, run2, w.ID, w.Attempts, asm.CoverageOK, "", ""); err != nil {
						errs <- err
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(seen) != n {
		t.Errorf("the claimers saw %d items, want %d", len(seen), n)
	}
	for id, c := range seen {
		if c != 1 {
			t.Errorf("item %s was claimed %d times", id, c)
		}
	}
}

// Attribution: an endpoint of another schedule is refused at enqueue (nothing written), a run of another schedule
// never claims or settles the items of this run, and a run that is not running is refused.
func TestASMWorkCrossScheduleRejected(t *testing.T) {
	d, _ := workTestDB(t, "workcross")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "a")
	other := apiTestSchedule(t, d, "b")
	run := workTestRun(t, d, sid)
	otherRun := workTestRun(t, d, other)
	items := append(workTestDNS(1), workTestProbe(t, other, "192.0.2.1", ""))
	if _, err := d.EnqueueASMWork(ctx, run, workTestRev, 0, 0, items); !errors.Is(err, asm.ErrWorkCrossSchedule) {
		t.Errorf("an endpoint of another schedule: %v, want ErrWorkCrossSchedule", err)
	}
	if got, _, _ := d.ASMRunWork(ctx, run); len(got) != 0 {
		t.Errorf("a refused enqueue wrote %v", got)
	}
	mustEnqueue(t, d, run, workTestRev, 0, 0, workTestDNS(1))
	if got := mustClaim(t, d, otherRun, workTestRev, 5); len(got) != 0 {
		t.Errorf("a run of another schedule claimed %v", got)
	}
	w := mustClaim(t, d, run, workTestRev, 1)[0]
	if _, err := d.SettleASMWork(ctx, otherRun, w.ID, w.Attempts, asm.CoverageOK, "", ""); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("a run of another schedule settled the item: %v", err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE asm_runs SET status='complete' WHERE id=$1`, otherRun); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnqueueASMWork(ctx, otherRun, workTestRev, 0, 0, workTestDNS(1)); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("enqueue on a complete run: %v", err)
	}
	if _, err := d.ClaimASMWork(ctx, otherRun, workTestRev, 1); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("claim on a complete run: %v", err)
	}
	if _, err := d.EnqueueASMWork(ctx, otherRun+1000, workTestRev, 0, 0, workTestDNS(1)); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("enqueue on an unknown run: %v", err)
	}
}

// A change of the policy revision makes the items of the old one stale (ADR 0021 resume rule): none is claimed under
// the new revision, an item done under the old one does not count under the new one (the same item is planned again
// under the new revision), and the stale planned items can be retired as skipped while the done one stays history.
func TestASMWorkPolicyRevisionChangeMakesItemsStale(t *testing.T) {
	d, _ := workTestDB(t, "workstale")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "stale")
	run := workTestRun(t, d, sid)
	items := workTestDNS(3)
	mustEnqueue(t, d, run, workTestRev, 0, 0, items)
	old := mustSettle(t, d, run, mustClaim(t, d, run, workTestRev, 1)[0], asm.CoverageOK)
	if got := mustClaim(t, d, run, workTestRev2, 5); len(got) != 0 {
		t.Fatalf("items of the old revision were claimed under the new one: %v", got)
	}
	if r := mustEnqueue(t, d, run, workTestRev2, 0, 0, items); r != (ASMWorkEnqueue{Inserted: 3}) {
		t.Errorf("enqueue under the new revision %+v, want all 3 new", r)
	}
	if n, err := d.RetireStaleASMWork(ctx, run, workTestRev2); err != nil || n != 2 {
		t.Errorf("retired %d stale items (%v), want the 2 planned ones", n, err)
	}
	all := workByID(t, d, run)
	if all[old.ID].State != asm.WorkDone {
		t.Errorf("the done item of the old revision is %s", all[old.ID].State)
	}
	var retired, fresh int
	for _, w := range all {
		switch {
		case w.Revision == workTestRev && w.State == asm.WorkSkipped && w.Detail == asm.WorkDetailStaleRevision && w.Outcome == asm.CoverageNotRun:
			retired++
		case w.Revision == workTestRev2 && w.State == asm.WorkPlanned:
			fresh++
		}
	}
	if retired != 2 || fresh != 3 {
		t.Errorf("%d retired and %d planned under the new revision, want 2 and 3", retired, fresh)
	}
	got := mustClaim(t, d, run, workTestRev2, 5)
	if len(got) != 3 || got[0].Item.Target != "h00.example.test" {
		t.Errorf("claimed under the new revision %v, want the 3 items again, h00 first", got)
	}
}

// Two virtual hosts on one ip:port are two durable items (asm.EndpointKey identity, not host:port), each with its own
// coverage outcome; both check the same ip:port target.
func TestASMWorkTwoVHostsOnOneIPPortAreTwoItems(t *testing.T) {
	d, _ := workTestDB(t, "workvhost")
	sid := apiTestSchedule(t, d, "vhost")
	run := workTestRun(t, d, sid)
	items := []asm.WorkItem{workTestProbe(t, sid, "192.0.2.10", "a.example.test"), workTestProbe(t, sid, "::ffff:192.0.2.10", "b.example.test")}
	if r := mustEnqueue(t, d, run, workTestRev, 0, 0, items); r != (ASMWorkEnqueue{Inserted: 2}) {
		t.Fatalf("enqueue %+v, want 2 items", r)
	}
	claimed := mustClaim(t, d, run, workTestRev, 5)
	if len(claimed) != 2 || claimed[0].Item.Endpoint.VHost != "a.example.test" || claimed[1].Item.Endpoint.VHost != "b.example.test" {
		t.Fatalf("claimed %v", claimed)
	}
	mustSettle(t, d, run, claimed[0], asm.CoverageOK)
	mustSettle(t, d, run, claimed[1], asm.CoverageTimeout)
	all := workByID(t, d, run)
	if len(all) != 2 {
		t.Fatalf("%d items, want 2", len(all))
	}
	a, b := all[claimed[0].ID], all[claimed[1].ID]
	if a.Item.Target != "192.0.2.10:443" || b.Item.Target != "192.0.2.10:443" {
		t.Errorf("targets %q %q, want the ip:port", a.Item.Target, b.Item.Target)
	}
	if a.State != asm.WorkDone || a.Outcome != asm.CoverageOK || b.State != asm.WorkPlanned || b.Outcome != asm.CoverageTimeout {
		t.Errorf("outcomes: a %s/%s, b %s/%s; want done/ok and planned/timeout", a.State, a.Outcome, b.State, b.Outcome)
	}
	// A stored endpoint whose parts no longer give its key is refused on read.
	if _, err := d.Exec(`UPDATE asm_discovery_work SET vhost='c.example.test' WHERE item_id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.ASMRunWork(context.Background(), run); err == nil {
		t.Error("a tampered endpoint was read back")
	}
}

// The cap is explicit: items over the cap are recorded as truncated (skipped, budget_exhausted, TRUNCATED) up to the
// cap again, then only counted; which items are truncated does not depend on the order of the call; a replay changes
// nothing.
func TestASMWorkCapTruncatesExplicitly(t *testing.T) {
	d, _ := workTestDB(t, "workcap")
	sid := apiTestSchedule(t, d, "cap")
	run := workTestRun(t, d, sid)
	items := workTestDNS(7)
	rev := []asm.WorkItem{}
	for i := len(items) - 1; i >= 0; i-- {
		rev = append(rev, items[i])
	}
	if r := mustEnqueue(t, d, run, workTestRev, 2, 0, rev); r != (ASMWorkEnqueue{Inserted: 2, Truncated: 5}) {
		t.Errorf("enqueue over the cap %+v, want 2 inserted and 5 truncated", r)
	}
	all, totals, err := d.ASMRunWork(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if totals != (ASMWorkTotals{Items: 2, Truncated: 2, TruncatedUnrecorded: 3}) {
		t.Errorf("totals %+v, want 2 items, 2 truncated rows, 3 unrecorded", totals)
	}
	var planned, truncated []string
	for _, w := range all {
		switch {
		case w.State == asm.WorkPlanned:
			planned = append(planned, w.Item.Target)
		case w.State == asm.WorkSkipped && w.Outcome == asm.CoverageBudgetExhausted && w.Detail == asm.WorkDetailTruncated:
			truncated = append(truncated, w.Item.Target)
		default:
			t.Errorf("unexpected item %+v", w)
		}
	}
	sort.Strings(planned)
	sort.Strings(truncated)
	if fmt.Sprint(planned) != "[h00.example.test h01.example.test]" || fmt.Sprint(truncated) != "[h02.example.test h03.example.test]" {
		t.Errorf("planned %v, truncated %v; want the first two of the claim order planned and the next two truncated", planned, truncated)
	}
	// A replay of the accepted and recorded items is a no-op; the truncated ones stay truncated (never claimed).
	if r := mustEnqueue(t, d, run, workTestRev, 2, 0, items[:4]); r != (ASMWorkEnqueue{Duplicates: 4}) {
		t.Errorf("replay %+v", r)
	}
	if got := mustClaim(t, d, run, workTestRev, 10); len(got) != 2 {
		t.Errorf("claimed %d items, want the 2 under the cap", len(got))
	}
	if _, totals2, _ := d.ASMRunWork(context.Background(), run); totals2 != totals {
		t.Errorf("totals after the replay %+v, want %+v", totals2, totals)
	}
}

// SkipASMWork closes a planned item, attempted or not, without a further attempt (out_of_scope, or not_run with a fixed
// detail); a running or terminal item, an invalid outcome or detail and an unknown item are refused and change nothing.
func TestASMWorkSkipClosesOnlyPlannedItems(t *testing.T) {
	d, _ := workTestDB(t, "workskip")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "skip")
	run := workTestRun(t, d, sid)
	mustEnqueue(t, d, run, workTestRev, 0, 0, workTestDNS(4))
	claimed := mustClaim(t, d, run, workTestRev, 2)
	retried := mustSettle(t, d, run, claimed[1], asm.CoverageInterrupted) // planned again, attempted once
	if retried.State != asm.WorkPlanned || retried.Attempts != 1 {
		t.Fatalf("retried %+v", retried)
	}
	if _, err := d.SkipASMWork(ctx, run, claimed[0].ID, asm.CoverageNotRun, asm.ReasonWindowClosed); !errors.Is(err, asm.ErrWorkTransition) {
		t.Fatalf("skip of a running item: %v", err)
	}
	if _, err := d.SkipASMWork(ctx, run, retried.ID, asm.CoverageOK, ""); !errors.Is(err, asm.ErrWorkInvalid) {
		t.Fatalf("skip with outcome ok: %v", err)
	}
	if _, err := d.SkipASMWork(ctx, run, "nope", asm.CoverageNotRun, asm.ReasonWindowClosed); !errors.Is(err, ErrASMNotFound) {
		t.Fatalf("skip of an unknown item: %v", err)
	}
	got, err := d.SkipASMWork(ctx, run, retried.ID, asm.CoverageNotRun, asm.ReasonWindowClosed)
	if err != nil || got.State != asm.WorkSkipped || got.Outcome != asm.CoverageNotRun || got.Detail != asm.ReasonWindowClosed || got.Attempts != 1 {
		t.Fatalf("skip %+v %v", got, err)
	}
	if stored := workByID(t, d, run)[retried.ID]; stored != got {
		t.Fatalf("stored %+v, returned %+v", stored, got)
	}
	if _, err := d.SkipASMWork(ctx, run, retried.ID, asm.CoverageOutOfScope, asm.ReasonOutOfScope); !errors.Is(err, asm.ErrWorkTransition) {
		t.Fatalf("skip of a skipped item: %v", err)
	}
	if w := workByID(t, d, run)[claimed[0].ID]; w.State != asm.WorkRunning {
		t.Fatalf("the running item changed: %+v", w)
	}
}
