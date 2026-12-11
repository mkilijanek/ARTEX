package benchmark

import (
	"errors"
	"reflect"
	"testing"
)

func series(vals ...float64) []Sample {
	var s []Sample
	for _, v := range vals {
		s = append(s, ok(v))
	}
	return s
}

func ident() Identity {
	return Identity{Suite: "A", CaseID: "A02", FixtureDigest: "fd1", OracleRevision: "o1", Algorithm: "nearest-rank/v1", Workload: "small;seed=1;rep=5",
		Settings: map[string]string{"model": "m1", "ARTEX_TOOL_RAG": "observe"}}
}

func res(samples ...float64) CaseResult {
	return CaseResult{Identity: ident(), Run: true, Samples: map[string][]Sample{"latency_ms": series(samples...)}}
}

var latency = []MetricSpec{{Name: "latency_ms", Unit: "ms", Direction: LowerIsBetter, Timing: true}}

func policy() Policy {
	return Policy{Version: "p1", MaxRegressionPct: map[string]float64{"latency_ms": 10}, MinSamples: 3, BootstrapSeed: 7, BootstrapIterations: 500}
}

func cmp(t *testing.T, b, c CaseResult, p Policy) CaseComparison {
	t.Helper()
	got, err := Compare(b, c, latency, p, p.Digest())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestComparePassFailInconclusive(t *testing.T) {
	base := res(100, 101, 99, 100, 102, 98)
	// clearly slower: +50%
	got := cmp(t, base, res(150, 151, 149, 150, 152, 148), policy())
	if got.Verdict != VerdictFail || got.Metrics[0].Verdict != VerdictFail {
		t.Fatalf("%+v", got)
	}
	m := got.Metrics[0]
	if *m.AbsoluteDelta != 50 || *m.RelativePct != 50 || m.Speedup == nil || *m.Speedup >= 1 {
		t.Errorf("deltas: %+v", m)
	}
	if m.DeltaCI95 == nil || m.DeltaCI95[0] <= 0 {
		t.Errorf("interval: %v", m.DeltaCI95)
	}
	// faster is a pass
	if got := cmp(t, base, res(50, 51, 49, 50, 52, 48), policy()); got.Verdict != VerdictPass || *got.Metrics[0].Speedup < 1.9 {
		t.Errorf("%+v", got)
	}
	// +5% stays within 10%
	if got := cmp(t, base, res(105, 106, 104, 105, 107, 103), policy()); got.Verdict != VerdictPass {
		t.Errorf("%+v", got)
	}
}

func TestCompareSmallNIsInconclusive(t *testing.T) {
	got := cmp(t, res(100, 100), res(200, 200), policy())
	if got.Verdict != VerdictInconclusive {
		t.Errorf("n below MinSamples: %+v", got)
	}
	// noisy: median over the threshold but the interval includes zero
	got = cmp(t, res(10, 100, 200, 20, 150, 90), res(20, 120, 210, 30, 160, 100), policy())
	if got.Verdict != VerdictInconclusive {
		t.Errorf("noisy: %+v", got.Metrics[0])
	}
}

func TestCompareMissingAndZeroBaseline(t *testing.T) {
	miss := CaseResult{Identity: ident(), Run: true, Samples: map[string][]Sample{"latency_ms": {
		{Phase: PhaseMeasured, Status: StatusSuccess, Source: SourceAbsent},
		{Phase: PhaseMeasured, Status: StatusFailed},
	}}}
	got := cmp(t, miss, res(1, 2, 3), policy())
	if got.Verdict != VerdictInconclusive || got.Metrics[0].AbsoluteDelta != nil || got.Metrics[0].RelativePct != nil {
		t.Errorf("missing baseline must not become zero: %+v", got.Metrics[0])
	}
	got = cmp(t, res(0, 0, 0), res(5, 5, 5), policy())
	m := got.Metrics[0]
	if m.RelativePct != nil || m.Speedup != nil || *m.AbsoluteDelta != 5 || got.Verdict != VerdictInconclusive {
		t.Errorf("zero baseline: %+v", m)
	}
}

func TestCompareWarmupExcluded(t *testing.T) {
	base := res(100, 100, 100)
	cand := res(100, 100, 100)
	cand.Samples["latency_ms"] = append(cand.Samples["latency_ms"], Sample{Phase: PhaseWarmup, Status: StatusSuccess, Value: f(9999), Source: SourceMeasuredTime})
	if got := cmp(t, base, cand, policy()); got.Verdict != VerdictPass {
		t.Errorf("%+v", got.Metrics[0])
	}
}

func TestCompareIncompatibleAndAllowed(t *testing.T) {
	b, c := res(1, 1, 1), res(1, 1, 1)
	c.Identity.FixtureDigest = "fd2"
	c.Identity.Settings = map[string]string{"model": "m2", "ARTEX_TOOL_RAG": "observe", "extra": "x"}
	got := cmp(t, b, c, policy())
	want := []string{"fixture_digest", "settings.extra", "settings.model"}
	if got.Verdict != VerdictIncompatible || !reflect.DeepEqual(got.DifferingFields, want) {
		t.Fatalf("%+v", got)
	}
	// an allowed difference is labelled, not rejected
	c.Identity.FixtureDigest = "fd1"
	p := policy()
	p.AllowedDifferences = []string{"model", "extra"}
	got = cmp(t, b, c, p)
	if got.Verdict != VerdictPass || !reflect.DeepEqual(got.AllowedFields, []string{"settings.extra", "settings.model"}) {
		t.Errorf("%+v", got)
	}
	// a setting that is present on one side only is a difference
	if d := DiffIdentity(Identity{Settings: map[string]string{"a": ""}}, Identity{}); !reflect.DeepEqual(d, []string{"settings.a"}) {
		t.Errorf("%v", d)
	}
}

func TestCompareNotRun(t *testing.T) {
	c := res(1, 1, 1)
	c.Run = false
	if got := cmp(t, res(1, 1, 1), c, policy()); got.Verdict != VerdictNotRun {
		t.Errorf("%+v", got)
	}
}

func TestCompareOracleFailureOverridesSpeedup(t *testing.T) {
	no := false
	c := res(10, 10, 10)
	c.OraclePassed = &no
	got := cmp(t, res(100, 100, 100), c, policy())
	if got.Verdict != VerdictFail || got.Metrics[0].Verdict != VerdictPass {
		t.Errorf("%+v", got)
	}
	p := policy()
	p.RequireOracle = true
	if got := cmp(t, res(100, 100, 100), res(10, 10, 10), p); got.Verdict != VerdictInconclusive {
		t.Errorf("required oracle missing: %+v", got)
	}
}

func TestComparePolicyFreeze(t *testing.T) {
	p := policy()
	frozen := p.Digest()
	p.MaxRegressionPct = map[string]float64{"latency_ms": 500} // loosened after the fact
	_, err := Compare(res(1, 1, 1), res(1, 1, 1), latency, p, frozen)
	if !errors.Is(err, ErrPolicyNotFrozen) {
		t.Errorf("err=%v", err)
	}
	// a gating metric without a threshold is rejected, not defaulted
	p = policy()
	delete(p.MaxRegressionPct, "latency_ms")
	if _, err := Compare(res(1, 1, 1), res(1, 1, 1), latency, p, p.Digest()); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("err=%v", err)
	}
	// digest is stable
	if policy().Digest() != policy().Digest() {
		t.Error("digest not deterministic")
	}
}

func TestHigherIsBetterAndInformational(t *testing.T) {
	specs := []MetricSpec{{Name: "ops", Unit: "ops/s", Direction: HigherIsBetter}, {Name: "rss", Unit: "bytes", Direction: Informational}}
	p := Policy{Version: "p", MaxRegressionPct: map[string]float64{"ops": 10}, MinSamples: 3, BootstrapSeed: 1, BootstrapIterations: 300}
	mk := func(ops, rss float64) CaseResult {
		return CaseResult{Identity: ident(), Run: true, Samples: map[string][]Sample{"ops": series(ops, ops+1, ops-1, ops, ops+2), "rss": series(rss, rss, rss)}}
	}
	got, _ := Compare(mk(1000, 1), mk(500, 1e9), specs, p, p.Digest())
	if got.Verdict != VerdictFail || got.Metrics[0].Speedup != nil || got.Metrics[1].Verdict != VerdictPass {
		t.Errorf("%+v", got)
	}
	got, _ = Compare(mk(1000, 1), mk(2000, 1e9), specs, p, p.Digest())
	if got.Verdict != VerdictPass {
		t.Errorf("%+v", got)
	}
}

func TestBootstrapIsDeterministic(t *testing.T) {
	a1, b1 := bootstrapMedianDelta([]float64{1, 2, 3, 4}, []float64{3, 4, 5, 6}, 42, 200)
	a2, b2 := bootstrapMedianDelta([]float64{1, 2, 3, 4}, []float64{3, 4, 5, 6}, 42, 200)
	if a1 != a2 || b1 != b2 || a1 >= b1 {
		t.Errorf("%v %v %v %v", a1, b1, a2, b2)
	}
}
