package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// A host whose resolution returns more addresses of a family than an observation holds (owner decision D3-a on #386,
// 2026-12-24): the limit stays, the observation is stored truncated with the count it left out, the run's
// addresses_truncated counter and summary.md report it, and the projection passes the host to asm.Diff as
// DiffOptions.TruncatedIPs at finalize and at recovery. Synthetic data only: example.test, 192.0.2.0/24, 2001:db8::/32.

// asmTruncV4 is 192.0.2.<from>..<to>.
func asmTruncV4(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("192.0.2.%d", i))
	}
	return out
}

// asmTruncV6 is n owned IPv6 addresses (2001:db8:1::/48) of 35 characters: 32 of them do not fit the byte cap.
func asmTruncV6(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("2001:db8:1:2222:3333:4444:5555:%x", 0x1000+i))
	}
	return out
}

func asmTruncAddrs(t *testing.T, ss ...[]string) []netip.Addr {
	t.Helper()
	var out []netip.Addr
	for _, s := range ss {
		for _, x := range s {
			out = append(out, netip.MustParseAddr(x))
		}
	}
	return out
}

// asmTruncFields is the fields of the observation of kind among obs, as JSON (the canonical form the inventory sizes).
func asmTruncFields(t *testing.T, obs []db.ASMObservationInput, kind string) (addrs []string, omitted any, size int) {
	t.Helper()
	for _, o := range obs {
		if o.Kind != kind {
			continue
		}
		b, err := json.Marshal(o.Fields)
		if err != nil {
			t.Fatal(err)
		}
		return o.Fields["addrs"].([]string), o.Fields["omitted"], len(b)
	}
	t.Fatalf("no %s observation in %v", kind, obs)
	return nil, nil, 0
}

// The selection: deduplicated (an IPv4-mapped address is its IPv4 address), the baseline's addresses first, then
// address order; the stored list in address order; at most 32 and within the byte cap; omitted is what was left out;
// the same answer in any order stores the same observation.
func TestASMResolutionObservationsTruncate(t *testing.T) {
	asset := db.ASMAssetInput{Host: "big.example.test", Ownership: asm.OwnershipOwned}
	calls := 0
	none := func() map[netip.Addr]bool { calls++; return nil }

	t.Run("a complete set carries no omitted field and does not read the baseline", func(t *testing.T) {
		calls = 0
		obs, omitted := asmResolutionObservations(asset, asmTruncAddrs(t, asmTruncV4(1, 32), []string{"2001:db8::1"}), [2]int{}, none)
		if len(obs) != 2 || omitted != 0 || calls != 0 {
			t.Fatalf("%d observations, omitted %d, baseline read %d times; want 2, 0, 0", len(obs), omitted, calls)
		}
		for _, o := range obs {
			if _, ok := o.Fields["omitted"]; ok {
				t.Errorf("%s of a complete set has an omitted field: %v", o.Kind, o.Fields)
			}
		}
	})

	t.Run("IPv4 with duplicates, no baseline", func(t *testing.T) {
		calls = 0
		in := asmTruncAddrs(t, asmTruncV4(1, 40), []string{"192.0.2.7", "::ffff:192.0.2.5", "192.0.2.40"})
		obs, omitted := asmResolutionObservations(asset, in, [2]int{}, none)
		addrs, om, _ := asmTruncFields(t, obs, "dns_a")
		if want := asmTruncV4(1, 32); !slices.Equal(addrs, want) || om != 8 || omitted != 8 || calls != 1 {
			t.Errorf("addrs %v omitted %v (total %d, baseline read %d); want %v, 8 (40 distinct addresses), read once", addrs, om, omitted, calls, want)
		}
	})

	t.Run("IPv4, the baseline's addresses are kept first", func(t *testing.T) {
		// .39 and .40 sort past position 32: only the preference keeps them. 198.51.100.9 is not in the answer.
		pref := func() map[netip.Addr]bool {
			return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.40"): true, netip.MustParseAddr("192.0.2.39"): true, netip.MustParseAddr("198.51.100.9"): true}
		}
		obs, omitted := asmResolutionObservations(asset, asmTruncAddrs(t, asmTruncV4(1, 40)), [2]int{}, pref)
		addrs, om, _ := asmTruncFields(t, obs, "dns_a")
		if want := append(asmTruncV4(1, 30), "192.0.2.39", "192.0.2.40"); !slices.Equal(addrs, want) || om != 8 || omitted != 8 {
			t.Errorf("addrs %v omitted %v; want %v and 8", addrs, om, want)
		}
	})

	t.Run("IPv6 is cut to the byte cap", func(t *testing.T) {
		obs, omitted := asmResolutionObservations(asset, asmTruncAddrs(t, asmTruncV6(40)), [2]int{}, none)
		addrs, om, size := asmTruncFields(t, obs, "dns_aaaa")
		if size > db.ASMObservationFieldsMaxBytes || len(addrs) >= asmObsMaxAddrs || len(addrs) == 0 {
			t.Fatalf("%d addresses in %d bytes: want fewer than %d within %d bytes", len(addrs), size, asmObsMaxAddrs, db.ASMObservationFieldsMaxBytes)
		}
		if om != 40-len(addrs) || omitted != int64(40-len(addrs)) || !slices.Equal(addrs, asmTruncV6(len(addrs))) {
			t.Errorf("addrs %v omitted %v (total %d); want the first %d in order and %d omitted", addrs, om, omitted, len(addrs), 40-len(addrs))
		}
		// One more address would not fit: the cut is the largest that does.
		if asmAddrsFit(asmTruncAddrs(t, asmTruncV6(len(addrs)+1)), 40-len(addrs)-1) {
			t.Errorf("%d addresses would fit: the cut is not the largest", len(addrs)+1)
		}
	})

	t.Run("a mixed answer truncates each family on its own", func(t *testing.T) {
		calls = 0
		obs, omitted := asmResolutionObservations(asset, asmTruncAddrs(t, asmTruncV6(3), asmTruncV4(1, 33)), [2]int{}, none)
		v4, om4, _ := asmTruncFields(t, obs, "dns_a")
		v6, om6, _ := asmTruncFields(t, obs, "dns_aaaa")
		if len(v4) != 32 || om4 != 1 || len(v6) != 3 || om6 != nil || omitted != 1 || calls != 1 {
			t.Errorf("v4 %d omitted %v, v6 %d omitted %v, total %d, baseline read %d; want 32/1, 3/none, 1, read once", len(v4), om4, len(v6), om6, omitted, calls)
		}
	})

	t.Run("the same answer in any order stores the same observations", func(t *testing.T) {
		in := asmTruncAddrs(t, asmTruncV4(1, 45), asmTruncV6(40), []string{"192.0.2.3", "::ffff:192.0.2.44"})
		pref := func() map[netip.Addr]bool { return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.45"): true} }
		want, wantN := asmResolutionObservations(asset, slices.Clone(in), [2]int{}, pref)
		rnd := rand.New(rand.NewSource(386))
		for i := 0; i < 50; i++ {
			p := slices.Clone(in)
			rnd.Shuffle(len(p), func(a, b int) { p[a], p[b] = p[b], p[a] })
			if got, n := asmResolutionObservations(asset, p, [2]int{}, pref); !reflect.DeepEqual(got, want) || n != wantN {
				t.Fatalf("permutation %d: %v (%d), want %v (%d)", i, got, n, want, wantN)
			}
		}
	})
}

// asmTruncFixture is the switch fixture with big.example.test resolving to answer and the options of every diff a
// finalize or recovery runs.
type asmTruncFixture struct {
	*asmActive
	mu    sync.Mutex
	diffs map[int64][]asm.DiffOptions
}

func newASMTruncFixture(t *testing.T) *asmTruncFixture {
	x := &asmTruncFixture{asmActive: newASMSwitchFixture(t), diffs: map[int64][]asm.DiffOptions{}}
	x.s.asmRT().diffed = func(runID int64, o asm.DiffOptions) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.diffs[runID] = append(x.diffs[runID], o)
	}
	return x
}

func (x *asmTruncFixture) answer(addrs ...[]string) {
	x.res.mu.Lock()
	defer x.res.mu.Unlock()
	x.res.names["big.example.test"] = slices.Concat(addrs...)
}

func (x *asmTruncFixture) truncatedSeen(runID int64) [][]string {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out [][]string
	for _, o := range x.diffs[runID] {
		out = append(out, o.TruncatedIPs)
	}
	return out
}

// scan is the switch fixture's complete-eligible run plus big.example.test.
func (x *asmTruncFixture) scan(ctx context.Context) {
	x.asmSwitchScan(ctx)
	x.mustOK(ctx, "asm_record_asset", `{"host":"big.example.test"}`)
}

// stored is the dns_a and dns_aaaa fields of big.example.test stored by run runID.
func (x *asmTruncFixture) stored(runID int64) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, r := range x.observations() {
		if r.RunID == runID && r.Host == "big.example.test" && strings.HasPrefix(r.Kind, "dns_") {
			out[r.Kind] = r.Fields
		}
	}
	return out
}

func asmTruncIPs(t *testing.T, a *asmActive, runID int64) []string {
	t.Helper()
	big, ok := asmSwitchFind(asmAssetsOf(t, a, runID), "big.example.test")
	if !ok {
		t.Fatalf("run %d: big.example.test is not in assets.json", runID)
	}
	return big.IPs
}

// A run whose host resolved to more addresses than fit is complete, not observation_missing: the observation is stored
// truncated, the counter and summary.md report the addresses left out, and finalize's diff gets the host. The next run,
// whose answer adds lower addresses, keeps the baseline's stored set (the preference), so the asset's ips do not churn;
// nothing is removed or pending, no new asset appears. Every answer here has at most 64 entries, the guard's cut
// (TestASMTruncatedResolutionPastTheGuardCut is the case beyond it).
func TestASMTruncatedResolutionRunsComplete(t *testing.T) {
	x := newASMTruncFixture(t)
	v6 := asmTruncV6(22)
	x.answer(asmTruncV4(81, 120), v6, []string{"192.0.2.100", "::ffff:192.0.2.81"}) // 64 entries: 40 IPv4 (two duplicates), 22 IPv6
	x.scan(x.ctx)
	if fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"run 1"}`); fin["status"] != "complete" {
		t.Fatalf("finish run 1: %v, want complete: a truncation is not a missing observation", fin)
	}
	run1 := x.reload(&db.ASMRun{ID: x.run})
	st := x.stored(run1.ID)
	a4, _ := st["dns_a"]["addrs"].([]any)
	a6, _ := st["dns_aaaa"]["addrs"].([]any)
	_, om6 := st["dns_aaaa"]["omitted"]
	if len(a4) != 32 || st["dns_a"]["omitted"] != float64(8) || len(a6) != 22 || om6 {
		t.Fatalf("stored resolution of big %v: want 32 IPv4 with omitted 8 and the 22 IPv6 without", st)
	}
	c := parseASMCounters(run1.Counters)
	if c[asmAddressesTruncated] != 8 || c[asmObservationWriteFailures] != 0 {
		t.Errorf("counters %v: want %s 8 and no observation write failure", c, asmAddressesTruncated)
	}
	if sum := x.artifact(run1, "summary.md"); !strings.Contains(sum, "- Resolved addresses truncated: 8 left out") {
		t.Errorf("summary.md does not report the truncation:\n%s", sum)
	}
	if got := x.truncatedSeen(run1.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("finalize's diff got TruncatedIPs %v, want [[big.example.test]]", got)
	}
	ips1 := asmTruncIPs(t, x.asmActive, run1.ID)
	if want := append(asmTruncV4(81, 112), v6...); !slices.Equal(ips1, want) {
		t.Errorf("assets.json ips of big %v, want the stored set %v", ips1, want)
	}

	// Run 2: the answer adds 192.0.2.57..80, which sort before the stored set (64 entries). The baseline's 32 are kept.
	x.clock.set(x.clock.Now().Add(7 * 24 * time.Hour))
	x.window = x.clock.Now().Add(3 * time.Hour)
	x.answer(asmTruncV4(57, 120))
	ctx2, run2 := x.asmFixture.run()
	x.scan(ctx2)
	if fin := x.mustOK(ctx2, "asm_finish_run", `{"summary":"run 2"}`); fin["status"] != "complete" {
		t.Fatalf("finish run 2: %v, want complete", fin)
	}
	if ips2 := asmTruncIPs(t, x.asmActive, run2.ID); !slices.Equal(ips2, asmTruncV4(81, 112)) {
		t.Errorf("run 2 ips of big %v, want the baseline's stored IPv4 set (the baseline's addresses first)", ips2)
	}
	if st2 := x.stored(run2.ID); st2["dns_a"]["omitted"] != float64(32) {
		t.Errorf("run 2 dns_a %v: want omitted 32 of 64", st2["dns_a"])
	}
	ch := asmChangesOf(t, x.asmActive, run2.ID)
	if !ch.Complete || len(ch.NewAssets)+len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.OwnershipChanges)+len(ch.ResolvedFindings) != 0 {
		t.Errorf("run 2 changes %+v: want a complete run without a new, removed, pending or resolved entry", ch)
	}
	if got := x.truncatedSeen(run2.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("run 2 finalize's diff got TruncatedIPs %v", got)
	}
}

// A write that fails is still a missing observation: the truncated resolution that is not stored ends the run partial,
// observation_missing, as before D3-a; the truncation itself is still counted.
func TestASMTruncatedResolutionWriteFailureIsObservationMissing(t *testing.T) {
	x := newASMTruncFixture(t)
	x.answer(asmTruncV4(81, 120))
	pg := x.s.m.pg
	x.s.asmRT().recordObs = func(ctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
		if in.Asset.Host == "big.example.test" && in.Kind == "dns_a" {
			return db.ASMObservationResult{}, context.DeadlineExceeded
		}
		return pg.RecordASMObservation(ctx, in)
	}
	x.scan(x.ctx)
	fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"lost write"}`)
	run := x.reload(&db.ASMRun{ID: x.run})
	c := parseASMCounters(run.Counters)
	if fin["status"] != "partial" || run.StopReason != asmObservationMissing || c[asmObservationWriteFailures] != 1 || c[asmAddressesTruncated] != 8 {
		t.Errorf("finish %v, stop %q, counters %v: want partial, %s, one write failure, 8 truncated", fin, run.StopReason, c, asmObservationMissing)
	}
}

// Recovery of an interrupted run passes the stored truncation to its diff as finalize does, and its assets.json holds
// the stored set.
func TestASMTruncatedResolutionRecovery(t *testing.T) {
	x := newASMTruncFixture(t)
	x.answer(asmTruncV4(81, 120), asmTruncV6(2))
	ctx, cancel := context.WithCancel(x.ctx)
	x.mustOK(ctx, "asm_record_asset", `{"host":"www.example.test"}`)
	x.mustOK(ctx, "asm_record_asset", `{"host":"big.example.test"}`)
	cancel()
	x.s.asmDropBuf(x.run) // the process died
	ended, err := x.s.asmRecoverInterrupted(context.Background(), x.run)
	if err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	run := x.reload(&db.ASMRun{ID: x.run})
	if run.Status != db.ASMRunPartial || run.StopReason != "interrupted" {
		t.Fatalf("recovered run %+v", run)
	}
	if got := x.truncatedSeen(run.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("recovery's diff got TruncatedIPs %v, want [[big.example.test]]", got)
	}
	if ips := asmTruncIPs(t, x.asmActive, run.ID); !slices.Equal(ips, append(asmTruncV4(81, 112), asmTruncV6(2)...)) {
		t.Errorf("recovered ips of big %v", ips)
	}
}

// Upgrade from v0.8.9m: its last complete run wrote assets.json from the buffer, with every resolved address (40). The
// first run of this binary stores 32 of them, the baseline's first (the answer, 64 entries, now also holds lower ones), and is
// complete; big is neither removed nor pending nor new, and the legacy import of the baseline, which cannot store more
// than 32 addresses of a family, rejects that fact without failing.
func TestASMTruncatedResolutionAfterAV089mBaseline(t *testing.T) {
	x := newASMTruncFixture(t)
	ctx, pg := context.Background(), x.s.m.pg
	seen := x.clock.Now().Add(-7 * 24 * time.Hour).UTC()
	legacy := []asm.Asset{
		{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen},
		{Host: "big.example.test", IPs: asmTruncV4(81, 120), Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen},
	}
	base := legacyServerRun(t, x.s, x.sched.ID, seen.Add(-time.Hour), legacy, nil)
	if _, err := pg.PutASMRunArtifact(ctx, base.ID, "findings.json", []byte("[]")); err != nil {
		t.Fatal(err)
	}
	res := x.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{x.sched.ID})
	if len(res.Failed) != 0 || len(res.Imported) != 1 || res.Imported[0].Counts.FactsRejected != 1 {
		t.Fatalf("legacy import: %+v, want one schedule imported with big's 40-address dns_a rejected (one fact)", res)
	}
	if latest, err := pg.LatestCompleteASMRun(ctx, x.sched.ID, x.run); err != nil || latest == nil || latest.ID != base.ID {
		t.Fatalf("baseline %+v (%v), want the v0.8.9m run %d", latest, err, base.ID)
	}

	x.answer(asmTruncV4(57, 120)) // 64 entries, the guard's cut
	x.scan(x.ctx)
	if fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"first run after the upgrade"}`); fin["status"] != "complete" {
		t.Fatalf("finish: %v, want complete", fin)
	}
	if ips := asmTruncIPs(t, x.asmActive, x.run); !slices.Equal(ips, asmTruncV4(81, 112)) {
		t.Errorf("ips of big %v, want the first 32 of the baseline's 40", ips)
	}
	ch := asmChangesOf(t, x.asmActive, x.run)
	keys := slices.Concat(ch.NewAssets, ch.RemovedAssets)
	for _, p := range ch.PendingRemoval {
		keys = append(keys, p.Asset)
	}
	for _, k := range keys {
		if k == "big.example.test" {
			t.Errorf("changes %+v name big as new, removed or pending", ch)
		}
	}
	if c := parseASMCounters(x.reload(&db.ASMRun{ID: x.run}).Counters); c[asmAddressesTruncated] != 32 {
		t.Errorf("counters %v: want 32 addresses truncated", c)
	}
}

// Past the guard's cut (64 entries in the resolver's order, asm.Guard.Check): what the guard left out is counted as
// omitted, so a family that fits after the cut is still stored as incomplete and the host reaches the diff. Here 32 IPv4
// and 33 IPv6 addresses: the guard keeps 32 of each, both fit, and only the cut says that one IPv6 address is missing.
// Which addresses the guard keeps follows the resolver's order; the baseline preference and the order independence hold
// only within them (open question on #386: changing the cut changes what the guard classifies).
func TestASMTruncatedResolutionPastTheGuardCut(t *testing.T) {
	x := newASMTruncFixture(t)
	var v6 []string
	for i := 1; i <= 33; i++ {
		v6 = append(v6, fmt.Sprintf("2001:db8:1::%x", i))
	}
	x.answer(asmTruncV4(1, 32), v6)
	x.scan(x.ctx)
	if fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"past the cut"}`); fin["status"] != "complete" {
		t.Fatalf("finish: %v, want complete", fin)
	}
	st := x.stored(x.run)
	a6, _ := st["dns_aaaa"]["addrs"].([]any)
	if _, om4 := st["dns_a"]["omitted"]; om4 || len(a6) != 32 || st["dns_aaaa"]["omitted"] != float64(1) {
		t.Errorf("stored resolution of big %v: want 32 IPv4 complete and 32 IPv6 with omitted 1 (the guard's cut)", st)
	}
	if c := parseASMCounters(x.reload(&db.ASMRun{ID: x.run}).Counters); c[asmAddressesTruncated] != 1 {
		t.Errorf("counters %v: want 1 address truncated", c)
	}
	if got := x.truncatedSeen(x.run); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("finalize's diff got TruncatedIPs %v, want [[big.example.test]]", got)
	}
}

// D3-a.2 (owner decision of 2026-12-24): a family the guard cut entirely is stored as an empty addrs with its count, so
// the host is named truncated. That observation states incompleteness only: it makes nothing present, and it is no
// absence, no coverage and no NXDOMAIN.
func TestASMCutFamilyIsIncompletenessOnly(t *testing.T) {
	asset := db.ASMAssetInput{Host: "big.example.test", Ownership: asm.OwnershipOwned}
	obs, omitted := asmResolutionObservations(asset, asmTruncAddrs(t, asmTruncV4(1, 3)), [2]int{0, 4}, nil)
	if len(obs) != 2 || omitted != 4 || obs[1].Kind != "dns_aaaa" || len(obs[1].Fields["addrs"].([]string)) != 0 || obs[1].Fields["omitted"] != 4 {
		t.Fatalf("observations %v (omitted %d): want the IPv4 set and an empty dns_aaaa with omitted 4", obs, omitted)
	}
	if _, ok := obs[0].Fields["omitted"]; ok {
		t.Errorf("the IPv4 set is complete: %v", obs[0].Fields)
	}

	// The projection: an empty set alone makes no asset; next to another observation it only names the asset truncated.
	at := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	row := func(host, kind string, fields map[string]any) db.ASMRunObservation {
		return db.ASMRunObservation{Host: host, Ownership: asm.OwnershipOwned, Kind: kind, Basis: "observed", Source: "asm_record_asset", Fields: fields, ObservedAt: at}
	}
	p := asmProject([]db.ASMRunObservation{
		row("only.example.test", "dns_aaaa", map[string]any{"addrs": []any{}, "omitted": float64(3)}),
		row("big.example.test", "dns_a", map[string]any{"addrs": []any{"192.0.2.1"}}),
		row("big.example.test", "dns_aaaa", map[string]any{"addrs": []any{}, "omitted": float64(3)}),
	})
	if len(p.Assets) != 1 || p.Assets[0].Host != "big.example.test" || !slices.Equal(p.Assets[0].IPs, []string{"192.0.2.1"}) {
		t.Errorf("projected assets %+v: want big only, with its IPv4 address (an empty set is no presence)", p.Assets)
	}
	if !slices.Equal(p.TruncatedIPs, []string{"big.example.test"}) {
		t.Errorf("TruncatedIPs %v, want [big.example.test]", p.TruncatedIPs)
	}
}

// End to end: 30 IPv4 addresses repeated past the guard's 64-entry cut, then 3 IPv6 ones the guard cuts entirely. The run
// stores the complete IPv4 set and an empty IPv6 set with omitted 3, is complete, and names big truncated. The resolution's
// coverage is the guard's (dns_resolve ok, never empty: no NXDOMAIN), the empty set adds no entry, and a second identical
// run neither misses nor removes nor announces big.
func TestASMCutFamilyEndToEnd(t *testing.T) {
	x := newASMTruncFixture(t)
	v4 := asmTruncV4(81, 110)
	answer := slices.Concat(v4, v4, v4[:4], []string{"2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"}) // 64 IPv4 entries, then IPv6
	x.answer(answer)
	x.scan(x.ctx)
	if fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"cut family"}`); fin["status"] != "complete" {
		t.Fatalf("finish: %v, want complete", fin)
	}
	run1 := x.reload(&db.ASMRun{ID: x.run})
	st := x.stored(run1.ID)
	a6, _ := st["dns_aaaa"]["addrs"].([]any)
	if _, om4 := st["dns_a"]["omitted"]; om4 || len(a6) != 0 || st["dns_aaaa"]["omitted"] != float64(3) {
		t.Fatalf("stored %v: want the complete IPv4 set and an empty IPv6 set with omitted 3", st)
	}
	if got := x.truncatedSeen(run1.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("finalize's diff got TruncatedIPs %v", got)
	}
	if ips := asmTruncIPs(t, x.asmActive, run1.ID); !slices.Equal(ips, v4) {
		t.Errorf("ips %v, want the IPv4 set only", ips)
	}
	m, err := x.s.m.pg.ASMRunCoverage(context.Background(), run1.ID)
	if err != nil {
		t.Fatal(err)
	}
	var cov []string
	for _, e := range m.Entries {
		if e.Target == "big.example.test" {
			cov = append(cov, e.Check+"="+string(e.Outcome))
		}
	}
	if !slices.Equal(cov, []string{asm.CheckDNS + "=" + string(asm.CoverageOK)}) {
		t.Errorf("coverage of big %v: want the guard's dns_resolve ok only", cov)
	}

	x.clock.set(x.clock.Now().Add(7 * 24 * time.Hour))
	x.window = x.clock.Now().Add(3 * time.Hour)
	ctx2, run2 := x.asmFixture.run()
	x.scan(ctx2)
	if fin := x.mustOK(ctx2, "asm_finish_run", `{"summary":"again"}`); fin["status"] != "complete" {
		t.Fatalf("finish run 2: %v", fin)
	}
	big, _ := asmSwitchFind(asmAssetsOf(t, x.asmActive, run2.ID), "big.example.test")
	ch := asmChangesOf(t, x.asmActive, run2.ID)
	if big.MissedRuns != 0 || slices.Contains(ch.NewAssets, "big.example.test") || slices.Contains(ch.RemovedAssets, "big.example.test") ||
		slices.ContainsFunc(ch.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == "big.example.test" }) {
		t.Errorf("run 2 big %+v, changes %+v: want present, no miss, not new, not removed or pending", big, ch)
	}
}
