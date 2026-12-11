// Package benchmark holds the pure measurement, aggregation and comparison
// contracts of the Benchmark Center (issue #251). It has no database, network,
// process or clock access and imports only the standard library, so it can be
// used by the server, by a runner and by tests alike. It does not import the
// developer replay harness (llmreplay, replaytest): the provenance names below
// repeat the strings of artex.replay-report/v1 on purpose, so that a report of
// either kind reads the same, without coupling the shipped binary to the
// harness.
package benchmark

import (
	"math"
	"sort"
)

// Source says where a number comes from. Numbers of different sources are
// never combined and a missing number is never turned into zero.
type Source string

const (
	SourceCounted               Source = "counted"
	SourceMeasuredBytes         Source = "measured_bytes"
	SourceMeasuredTime          Source = "measured_time"
	SourceProviderReported      Source = "provider_reported"
	SourceRecordedNotApplicable Source = "recorded_not_applicable"
	SourceAbsent                Source = "absent"
	SourceReportedZero          Source = "reported_zero"
	SourceUnknown               Source = "unknown"
	SourceFixtureScripted       Source = "fixture_scripted"
	SourceLocalEstimate         Source = "local_estimate"
)

// Valid reports whether s is one of the known provenance names.
func (s Source) Valid() bool {
	switch s {
	case SourceCounted, SourceMeasuredBytes, SourceMeasuredTime, SourceProviderReported,
		SourceRecordedNotApplicable, SourceAbsent, SourceReportedZero, SourceUnknown,
		SourceFixtureScripted, SourceLocalEstimate:
		return true
	}
	return false
}

// hasNumber says whether a value with this source may carry a number.
func (s Source) hasNumber() bool {
	switch s {
	case SourceAbsent, SourceUnknown, SourceReportedZero, SourceRecordedNotApplicable:
		return false
	}
	return true
}

// Phase separates warmups, which never enter an aggregate, from measured
// repetitions.
type Phase string

const (
	PhaseWarmup   Phase = "warmup"
	PhaseMeasured Phase = "measured"
)

// Status is the outcome of one sample. It is an execution status, not a
// verdict.
type Status string

const (
	StatusSuccess  Status = "success"
	StatusFailed   Status = "failed"
	StatusTimeout  Status = "timeout"
	StatusCanceled Status = "canceled"
	StatusSkipped  Status = "skipped"
)

// Sample is one measurement of one metric. Value is nil when there is no
// number; a nil Value is "missing", never zero.
type Sample struct {
	Phase  Phase    `json:"phase"`
	Status Status   `json:"status"`
	Value  *float64 `json:"value"`
	Source Source   `json:"source"`
}

// usable reports whether the sample contributes a number to the statistics.
func (s Sample) usable() bool {
	return s.Status == StatusSuccess && s.Value != nil && s.Source.hasNumber() &&
		!math.IsNaN(*s.Value) && !math.IsInf(*s.Value, 0)
}

// P99MinSamples is the explicit sufficient-sample policy for p99.
const P99MinSamples = 100

// Aggregate is the summary of the measured samples of one metric. Fields that
// cannot be computed are nil. Statistics are over successful samples with a
// number (success-only); the outcome counts show what was left out.
type Aggregate struct {
	NTotal   int `json:"n_total"`   // measured samples, skipped ones included
	NSuccess int `json:"n_success"` // successful measured samples
	NFailed  int `json:"n_failed"`  // failed, timed out and canceled
	NSkipped int `json:"n_skipped"`
	NMissing int `json:"n_missing"` // successful but without a number
	NWarmup  int `json:"n_warmup"`  // excluded from everything else
	NValues  int `json:"n_values"`  // samples behind the statistics

	// SuccessRatio is NSuccess/(NTotal-NSkipped); nil when that is zero.
	SuccessRatio *float64 `json:"success_ratio"`

	Min    *float64 `json:"min"`
	P50    *float64 `json:"p50"`
	Mean   *float64 `json:"mean"`
	P90    *float64 `json:"p90"`
	P95    *float64 `json:"p95"`
	P99    *float64 `json:"p99"` // only with NValues >= P99MinSamples
	Max    *float64 `json:"max"`
	StdDev *float64 `json:"std_dev"` // sample SD, only with NValues >= 2

	// Sources lists the distinct provenance names of the numbers used.
	Sources []Source `json:"sources"`
}

// Quantile is the nearest-rank quantile of values for 0 < p <= 1: the value at
// 1-based rank ceil(p*n) of the sorted values. It returns false for an empty
// slice or a p outside (0,1]. The input is not modified.
func Quantile(values []float64, p float64) (float64, bool) {
	n := len(values)
	if n == 0 || !(p > 0 && p <= 1) {
		return 0, false
	}
	s := append([]float64(nil), values...)
	sort.Float64s(s)
	k := int(math.Ceil(p*float64(n) - 1e-9))
	if k < 1 {
		k = 1
	}
	if k > n {
		k = n
	}
	return s[k-1], true
}

func ptr(v float64) *float64 { return &v }

// Summarize builds the Aggregate of samples. Warmups are counted but excluded.
func Summarize(samples []Sample) Aggregate {
	var a Aggregate
	var vals []float64
	seen := map[Source]bool{}
	for _, s := range samples {
		if s.Phase == PhaseWarmup {
			a.NWarmup++
			continue
		}
		a.NTotal++
		switch s.Status {
		case StatusSuccess:
			a.NSuccess++
			if s.usable() {
				vals = append(vals, *s.Value)
				seen[s.Source] = true
			} else {
				a.NMissing++
			}
		case StatusSkipped:
			a.NSkipped++
		default:
			a.NFailed++
		}
	}
	if den := a.NTotal - a.NSkipped; den > 0 {
		a.SuccessRatio = ptr(float64(a.NSuccess) / float64(den))
	}
	for src := range seen {
		a.Sources = append(a.Sources, src)
	}
	sort.Slice(a.Sources, func(i, j int) bool { return a.Sources[i] < a.Sources[j] })
	a.NValues = len(vals)
	if len(vals) == 0 {
		return a
	}
	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	a.Min, a.Max = ptr(sorted[0]), ptr(sorted[len(sorted)-1])
	q := func(p float64) *float64 { v, _ := Quantile(sorted, p); return ptr(v) }
	a.P50, a.P90, a.P95 = q(0.50), q(0.90), q(0.95)
	if len(sorted) >= P99MinSamples {
		a.P99 = q(0.99)
	}
	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	mean := sum / float64(len(sorted))
	a.Mean = ptr(mean)
	if len(sorted) >= 2 {
		ss := 0.0
		for _, v := range sorted {
			ss += (v - mean) * (v - mean)
		}
		a.StdDev = ptr(math.Sqrt(ss / float64(len(sorted)-1)))
	}
	return a
}

// StreamEvent is one event of a provider stream as the runner saw it.
type StreamEvent struct {
	Kind      StreamEventKind
	ElapsedNs int64 // monotonic, from the start of the call
}

// StreamEventKind classifies a stream event.
type StreamEventKind string

const (
	EventThinking StreamEventKind = "thinking" // reasoning delta, never visible text
	EventText     StreamEventKind = "text"     // visible output delta
	EventDone     StreamEventKind = "done"
)

// StreamTimings are the latencies derived from a stream. A nil field means the
// event never happened; it is not zero.
type StreamTimings struct {
	FirstEventNs    *int64 `json:"first_event_ns"`
	FirstThinkingNs *int64 `json:"first_thinking_ns"`
	TTFTNs          *int64 `json:"ttft_ns"` // first visible text only
	LastTextNs      *int64 `json:"last_text_ns"`
	CompletionNs    *int64 `json:"completion_ns"`
}

// DeriveStreamTimings computes the timings of a stream. Time to first visible
// text ignores thinking events, so a stream with no visible text has no TTFT.
// Events are taken in the order given.
func DeriveStreamTimings(events []StreamEvent) StreamTimings {
	var t StreamTimings
	set := func(p **int64, v int64) {
		x := v
		*p = &x
	}
	for i, e := range events {
		if i == 0 {
			set(&t.FirstEventNs, e.ElapsedNs)
		}
		switch e.Kind {
		case EventThinking:
			if t.FirstThinkingNs == nil {
				set(&t.FirstThinkingNs, e.ElapsedNs)
			}
		case EventText:
			if t.TTFTNs == nil {
				set(&t.TTFTNs, e.ElapsedNs)
			}
			set(&t.LastTextNs, e.ElapsedNs)
		case EventDone:
			set(&t.CompletionNs, e.ElapsedNs)
		}
	}
	return t
}
