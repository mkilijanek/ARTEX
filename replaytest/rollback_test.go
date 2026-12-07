package replaytest

import (
	"testing"
)

// The rollback drill (#33, docs/rollout-acceptance.md "Rollback checklist"): after the four opt-in
// flags have been on and are switched back, the requests the host sends are the requests of the
// legacy build (variant B, every flag unset). Switching back means setting a flag to 0 or removing
// it; the drill also covers the empty value and values that are not "on" (an operator who typed
// "off" or "false" for a flag that only knows "1" must still get the legacy request).
//
// What this proves: the wire requests of the three variant fixtures (worker launch, trace paging,
// planner round with the cache prefix) are byte-identical in size and equal in normalised
// structure to a legacy run of the same drill (every flag unset). What it does not prove: anything
// about a model, tokens or cost, and nothing about ARTEX_COMPACTION_MEMO: none of the three
// fixtures runs a compaction, so the memo is not exercised here (its test is
// TestScenarioCompactionMemoCountsWireRequests in package agent). The drill runs the flags ON
// first, in the same process and on the same graph, so that a flag that leaves state behind in a
// part these fixtures do reach (the worker launch, the trace paging, the planner snapshot and
// goal placement) would show up as a difference in the runs after it.
func TestRollbackDrillOptInFlagsReturnToTheLegacyRequests(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("rollback drill goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	n := normaliser{dirs: []string{r.dir}}

	optIn := []string{"ARTEX_WORKER_CONTEXT", "ARTEX_BOUNDED_CONTEXT", "ARTEX_CACHE_PREFIX", "ARTEX_COMPACTION_MEMO"}
	all := func(value string) map[string]string {
		m := map[string]string{}
		for _, f := range optIn {
			m[f] = value
		}
		return m
	}
	// every flag on, then each way of switching back
	on := variant{name: "on", flags: all("1")}
	back := []variant{
		{name: "back-zero", flags: all("0")},
		{name: "back-unset", flags: nil},
		{name: "back-empty", flags: all("")},
		{name: "back-off", flags: all("off")},
		{name: "back-false", flags: all("false")},
	}

	for _, sc := range variantScenarios() {
		t.Run(sc.id, func(t *testing.T) {
			base := observe(r.sub(t), sd, sc, variants[0])
			if len(base.reqs) == 0 || base.counts.Unmatched != 0 {
				t.Fatalf("baseline: %d requests, %d unmatched", len(base.reqs), base.counts.Unmatched)
			}
			// the flags really do something here, or the drill proves nothing
			flagged := observe(r.sub(t), sd, sc, on)
			// (each fixture is exercised by one of the four flags: TestVariantTable)
			if measureOf(flagged.reqs) == measureOf(base.reqs) {
				t.Errorf("all flags on changed nothing for %s: the drill would be vacuous", sc.id)
			}
			for _, v := range back {
				got := observe(r.sub(t), sd, sc, v)
				if got.counts.Unmatched != 0 {
					t.Errorf("%s: %d unmatched requests", v.name, got.counts.Unmatched)
				}
				identical(t, sc.id+" after switching back ("+v.name+")", n, base, got)
			}
		})
	}
}
