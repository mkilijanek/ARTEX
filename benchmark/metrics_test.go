package benchmark

import (
	"math"
	"testing"
)

func f(v float64) *float64 { return &v }

func ok(v float64) Sample {
	return Sample{Phase: PhaseMeasured, Status: StatusSuccess, Value: f(v), Source: SourceMeasuredTime}
}

func TestQuantileNearestRank(t *testing.T) {
	v := []float64{15, 20, 35, 40, 50}
	cases := []struct {
		p    float64
		want float64
	}{{0.05, 15}, {0.30, 20}, {0.40, 20}, {0.50, 35}, {0.90, 50}, {1, 50}}
	for _, c := range cases {
		got, okk := Quantile(v, c.p)
		if !okk || got != c.want {
			t.Errorf("p=%v: got %v,%v want %v", c.p, got, okk, c.want)
		}
	}
	if _, okk := Quantile(nil, 0.5); okk {
		t.Error("empty input must give no quantile")
	}
	if _, okk := Quantile(v, 0); okk {
		t.Error("p=0 is invalid")
	}
	if _, okk := Quantile(v, 1.5); okk {
		t.Error("p>1 is invalid")
	}
	// the input is left alone
	in := []float64{3, 1, 2}
	Quantile(in, 0.5)
	if in[0] != 3 || in[1] != 1 {
		t.Errorf("input modified: %v", in)
	}
}

func TestSummarizeEmptyAndSingle(t *testing.T) {
	a := Summarize(nil)
	if a.NTotal != 0 || a.P50 != nil || a.Mean != nil || a.SuccessRatio != nil {
		t.Errorf("n=0 must have no statistics: %+v", a)
	}
	a = Summarize([]Sample{ok(7)})
	if a.P50 == nil || *a.P50 != 7 || *a.Min != 7 || *a.Max != 7 || *a.Mean != 7 {
		t.Errorf("n=1: %+v", a)
	}
	if a.StdDev != nil {
		t.Error("sample SD needs n>=2")
	}
	if a.P99 != nil {
		t.Error("p99 needs n>=100")
	}
}

func TestSummarizeStdDevAndP99(t *testing.T) {
	a := Summarize([]Sample{ok(2), ok(4), ok(4), ok(4), ok(5), ok(5), ok(7), ok(9)})
	if a.StdDev == nil || math.Abs(*a.StdDev-2.138089935) > 1e-6 {
		t.Errorf("sample SD: %v", a.StdDev)
	}
	var s []Sample
	for i := 1; i <= 100; i++ {
		s = append(s, ok(float64(i)))
	}
	a = Summarize(s)
	if a.P99 == nil || *a.P99 != 99 || *a.P95 != 95 || *a.P90 != 90 || *a.P50 != 50 {
		t.Errorf("n=100 quantiles: %+v", a)
	}
	if b := Summarize(s[:99]); b.P99 != nil {
		t.Error("p99 must stay nil at n=99")
	}
}

func TestSummarizeWarmupFailedMissing(t *testing.T) {
	s := []Sample{
		{Phase: PhaseWarmup, Status: StatusSuccess, Value: f(1000), Source: SourceMeasuredTime},
		ok(10), ok(20),
		{Phase: PhaseMeasured, Status: StatusFailed},
		{Phase: PhaseMeasured, Status: StatusTimeout},
		{Phase: PhaseMeasured, Status: StatusCanceled},
		{Phase: PhaseMeasured, Status: StatusSkipped},
		{Phase: PhaseMeasured, Status: StatusSuccess, Source: SourceAbsent},
		{Phase: PhaseMeasured, Status: StatusSuccess, Value: f(0), Source: SourceReportedZero},
	}
	a := Summarize(s)
	if a.NWarmup != 1 || a.NTotal != 8 || a.NSuccess != 4 || a.NFailed != 3 || a.NSkipped != 1 || a.NMissing != 2 || a.NValues != 2 {
		t.Fatalf("counts: %+v", a)
	}
	if *a.Max != 20 {
		t.Errorf("warmup leaked into the aggregate: %v", *a.Max)
	}
	// failed samples stay in the denominator, skipped ones do not
	if a.SuccessRatio == nil || math.Abs(*a.SuccessRatio-4.0/7.0) > 1e-12 {
		t.Errorf("success ratio: %v", a.SuccessRatio)
	}
	if *a.Mean != 15 {
		t.Errorf("missing must not count as zero: mean=%v", *a.Mean)
	}
}

func TestSummarizeIgnoresNaNInf(t *testing.T) {
	a := Summarize([]Sample{ok(1), {Phase: PhaseMeasured, Status: StatusSuccess, Value: f(math.NaN()), Source: SourceMeasuredTime}, {Phase: PhaseMeasured, Status: StatusSuccess, Value: f(math.Inf(1)), Source: SourceMeasuredTime}})
	if a.NValues != 1 || a.NMissing != 2 || *a.Max != 1 {
		t.Errorf("%+v", a)
	}
}

func TestStreamTTFTIgnoresThinking(t *testing.T) {
	ms := int64(1e6)
	tm := DeriveStreamTimings([]StreamEvent{
		{EventThinking, 10 * ms}, {EventText, 30 * ms}, {EventText, 60 * ms}, {EventDone, 100 * ms},
	})
	if *tm.TTFTNs != 30*ms || *tm.FirstThinkingNs != 10*ms || *tm.FirstEventNs != 10*ms || *tm.LastTextNs != 60*ms || *tm.CompletionNs != 100*ms {
		t.Errorf("%+v", tm)
	}
	// no visible text: TTFT is null, not the thinking time and not zero
	tm = DeriveStreamTimings([]StreamEvent{{EventThinking, 10 * ms}, {EventDone, 50 * ms}})
	if tm.TTFTNs != nil || tm.LastTextNs != nil || *tm.CompletionNs != 50*ms {
		t.Errorf("%+v", tm)
	}
	// no completion (canceled): null
	tm = DeriveStreamTimings([]StreamEvent{{EventText, 5 * ms}})
	if tm.CompletionNs != nil || *tm.TTFTNs != 5*ms {
		t.Errorf("%+v", tm)
	}
	if tm := DeriveStreamTimings(nil); tm.FirstEventNs != nil || tm.TTFTNs != nil {
		t.Errorf("%+v", tm)
	}
}

func TestSourceValid(t *testing.T) {
	if !SourceCounted.Valid() || Source("made_up").Valid() {
		t.Error("Valid")
	}
}
