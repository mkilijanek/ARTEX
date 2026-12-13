package benchmark

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"sort"
)

// Verdict is the validation outcome of a comparison. It is separate from the
// execution status of a run: a completed job can yield a failed or an
// inconclusive verdict.
type Verdict string

const (
	VerdictPass         Verdict = "pass"
	VerdictFail         Verdict = "fail"
	VerdictInconclusive Verdict = "inconclusive"
	VerdictNotRun       Verdict = "not_run"
	VerdictIncompatible Verdict = "incompatible"
)

// Direction says which way is better for a metric.
type Direction string

const (
	LowerIsBetter  Direction = "lower_is_better"
	HigherIsBetter Direction = "higher_is_better"
	// Informational metrics are reported with a delta but never gate a verdict.
	Informational Direction = "informational"
)

// MetricSpec names a metric of a case, its unit and direction.
type MetricSpec struct {
	Name      string    `json:"name"`
	Unit      string    `json:"unit"`
	Direction Direction `json:"direction"`
	// Timing marks a duration, for which a speedup (baseline/candidate) is
	// reported. Throughput metrics have no speedup.
	Timing bool `json:"timing"`
}

// Identity is what makes two runs of a case comparable. Every field must be
// equal, except those named in Policy.AllowedDifferences, which are then
// labelled as allowed instead of rejected.
type Identity struct {
	Suite          string            `json:"suite"`
	CaseID         string            `json:"case_id"`
	FixtureDigest  string            `json:"fixture_digest"`
	OracleRevision string            `json:"oracle_revision"`
	Algorithm      string            `json:"algorithm"` // measurement algorithm and version
	Workload       string            `json:"workload"`  // size, seed, repetitions, concurrency
	Settings       map[string]string `json:"settings"`  // relevant flags, model, build, ...
}

// CaseResult is the input of a comparison for one case of one run.
type CaseResult struct {
	Identity Identity `json:"identity"`
	Run      bool     `json:"run"` // false: the case was not run
	// Samples holds the raw samples per metric name.
	Samples map[string][]Sample `json:"samples"`
	// OraclePassed is the mandatory correctness/scope result of the case; nil
	// means no oracle result exists.
	OraclePassed *bool `json:"oracle_passed"`
}

// Policy is the regression policy. It is versioned and frozen before the
// candidate runs: Digest is recorded with the baseline and Compare refuses a
// policy that no longer matches it. There are no universal thresholds; every
// metric that gates a verdict must have one.
type Policy struct {
	Version string `json:"version"`
	// MaxRegressionPct is the largest tolerated worsening, in percent of the
	// baseline p50, per metric name.
	MaxRegressionPct map[string]float64 `json:"max_regression_pct"`
	// MinSamples is the least number of usable samples on each side; below it
	// the metric is inconclusive.
	MinSamples int `json:"min_samples"`
	// AllowedDifferences names Identity.Settings keys that may differ, such as
	// "model" or "build".
	AllowedDifferences []string `json:"allowed_differences"`
	// RequireOracle makes a missing oracle result inconclusive.
	RequireOracle bool `json:"require_oracle"`
	// BootstrapSeed and BootstrapIterations fix the interval computation.
	BootstrapSeed       uint64 `json:"bootstrap_seed"`
	BootstrapIterations int    `json:"bootstrap_iterations"`
}

// Digest is the sha256 of the policy in canonical JSON (struct field order, map
// keys sorted by encoding/json).
func (p Policy) Digest() string {
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ErrPolicyNotFrozen is returned when the policy given differs from the frozen
// digest that was recorded before the candidate ran.
var ErrPolicyNotFrozen = errors.New("benchmark: the regression policy changed after it was frozen")

// ErrInvalidPolicy is returned for a policy that cannot gate anything.
var ErrInvalidPolicy = errors.New("benchmark: invalid regression policy")

// MetricComparison is the comparison of one metric.
type MetricComparison struct {
	Metric        MetricSpec `json:"metric"`
	Baseline      Aggregate  `json:"baseline"`
	Candidate     Aggregate  `json:"candidate"`
	AbsoluteDelta *float64   `json:"absolute_delta"` // candidate - baseline, p50, original unit
	RelativePct   *float64   `json:"relative_pct"`   // only for a nonzero baseline
	Speedup       *float64   `json:"speedup"`        // timing only: baseline/candidate
	// DeltaCI95 is a fixed-seed bootstrap 95% interval of the difference of
	// the medians; nil when a side has fewer than 2 samples.
	DeltaCI95 *[2]float64 `json:"delta_ci95"`
	Verdict   Verdict     `json:"verdict"`
	Reason    string      `json:"reason"`
}

// CaseComparison is the comparison of one case.
type CaseComparison struct {
	CaseID  string  `json:"case_id"`
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason"`
	// DifferingFields lists Identity fields that differ (settings as
	// "settings.<key>"); AllowedFields are those the policy permitted.
	DifferingFields []string           `json:"differing_fields"`
	AllowedFields   []string           `json:"allowed_fields"`
	Metrics         []MetricComparison `json:"metrics"`
	PolicyDigest    string             `json:"policy_digest"`
}

// DiffIdentity lists the fields in which a and b differ, sorted.
func DiffIdentity(a, b Identity) []string {
	var d []string
	add := func(name, x, y string) {
		if x != y {
			d = append(d, name)
		}
	}
	add("suite", a.Suite, b.Suite)
	add("case_id", a.CaseID, b.CaseID)
	add("fixture_digest", a.FixtureDigest, b.FixtureDigest)
	add("oracle_revision", a.OracleRevision, b.OracleRevision)
	add("algorithm", a.Algorithm, b.Algorithm)
	add("workload", a.Workload, b.Workload)
	keys := map[string]bool{}
	for k := range a.Settings {
		keys[k] = true
	}
	for k := range b.Settings {
		keys[k] = true
	}
	for k := range keys {
		x, xok := a.Settings[k]
		y, yok := b.Settings[k]
		if x != y || xok != yok {
			d = append(d, "settings."+k)
		}
	}
	sort.Strings(d)
	return d
}

func (p Policy) validate(specs []MetricSpec) error {
	if p.Version == "" || p.MinSamples < 1 || p.BootstrapIterations < 0 {
		return ErrInvalidPolicy
	}
	for _, s := range specs {
		if s.Direction == Informational {
			continue
		}
		if s.Direction != LowerIsBetter && s.Direction != HigherIsBetter {
			return ErrInvalidPolicy
		}
		t, ok := p.MaxRegressionPct[s.Name]
		if !ok || t < 0 || math.IsNaN(t) || math.IsInf(t, 0) {
			return ErrInvalidPolicy
		}
	}
	return nil
}

// Compare compares a candidate case with a baseline case. frozenDigest is the
// Policy.Digest recorded before the candidate ran; a different policy gives
// ErrPolicyNotFrozen. The result is a pure function of its arguments.
//
// Order of rules: not_run, incompatible, mandatory oracle failure (fail, which
// no performance improvement overrides), then per-metric verdicts. A metric is
// inconclusive when a side has fewer than MinSamples usable samples, when the
// baseline is missing, or when the regression exceeds the threshold but the
// bootstrap interval of the difference of medians still includes "no change".
func Compare(base, cand CaseResult, specs []MetricSpec, pol Policy, frozenDigest string) (CaseComparison, error) {
	if err := pol.validate(specs); err != nil {
		return CaseComparison{}, err
	}
	if pol.Digest() != frozenDigest {
		return CaseComparison{}, ErrPolicyNotFrozen
	}
	cc := CaseComparison{CaseID: cand.Identity.CaseID, PolicyDigest: frozenDigest}
	if !base.Run || !cand.Run {
		cc.Verdict, cc.Reason = VerdictNotRun, "the case was not run on one side"
		return cc, nil
	}
	allowed := map[string]bool{}
	for _, k := range pol.AllowedDifferences {
		allowed["settings."+k] = true
	}
	for _, d := range DiffIdentity(base.Identity, cand.Identity) {
		if allowed[d] {
			cc.AllowedFields = append(cc.AllowedFields, d)
		} else {
			cc.DifferingFields = append(cc.DifferingFields, d)
		}
	}
	if len(cc.DifferingFields) > 0 {
		cc.Verdict, cc.Reason = VerdictIncompatible, "the runs differ in fields that must match"
		return cc, nil
	}
	oracleFail := cand.OraclePassed != nil && !*cand.OraclePassed
	for _, spec := range specs {
		cc.Metrics = append(cc.Metrics, compareMetric(spec, base.Samples[spec.Name], cand.Samples[spec.Name], pol))
	}
	switch {
	case oracleFail:
		cc.Verdict, cc.Reason = VerdictFail, "the correctness oracle failed; performance cannot override it"
		return cc, nil
	case cand.OraclePassed == nil && pol.RequireOracle:
		cc.Verdict, cc.Reason = VerdictInconclusive, "no oracle result"
	default:
		cc.Verdict = VerdictPass
	}
	for _, m := range cc.Metrics {
		switch {
		case m.Verdict == VerdictFail:
			cc.Verdict, cc.Reason = VerdictFail, "metric "+m.Metric.Name+": "+m.Reason
			return cc, nil
		case m.Verdict == VerdictInconclusive && cc.Verdict == VerdictPass:
			cc.Verdict, cc.Reason = VerdictInconclusive, "metric "+m.Metric.Name+": "+m.Reason
		}
	}
	return cc, nil
}

func usableValues(s []Sample) []float64 {
	var v []float64
	for _, x := range s {
		if x.Phase != PhaseWarmup && x.usable() {
			v = append(v, *x.Value)
		}
	}
	return v
}

func compareMetric(spec MetricSpec, bs, cs []Sample, pol Policy) MetricComparison {
	m := MetricComparison{Metric: spec, Baseline: Summarize(bs), Candidate: Summarize(cs)}
	bv, cv := usableValues(bs), usableValues(cs)
	if m.Baseline.P50 == nil || m.Candidate.P50 == nil {
		m.Verdict, m.Reason = VerdictInconclusive, "a side has no usable value (missing is not zero)"
		return m
	}
	b, c := *m.Baseline.P50, *m.Candidate.P50
	d := c - b
	m.AbsoluteDelta = &d
	if b != 0 {
		r := 100 * d / b
		m.RelativePct = &r
	}
	if spec.Timing && b > 0 && c > 0 {
		sp := b / c
		m.Speedup = &sp
	}
	if pol.BootstrapIterations > 0 && len(bv) >= 2 && len(cv) >= 2 {
		lo, hi := bootstrapMedianDelta(bv, cv, pol.BootstrapSeed, pol.BootstrapIterations)
		m.DeltaCI95 = &[2]float64{lo, hi}
	}
	if spec.Direction == Informational {
		m.Verdict, m.Reason = VerdictPass, "informational; does not gate"
		return m
	}
	if len(bv) < pol.MinSamples || len(cv) < pol.MinSamples {
		m.Verdict, m.Reason = VerdictInconclusive, "fewer usable samples than the policy minimum"
		return m
	}
	if b == 0 {
		m.Verdict, m.Reason = VerdictInconclusive, "baseline is zero; no relative comparison"
		return m
	}
	worse := 100 * d / math.Abs(b) // positive: candidate is higher
	if spec.Direction == HigherIsBetter {
		worse = -worse
	}
	if worse <= pol.MaxRegressionPct[spec.Name] {
		m.Verdict, m.Reason = VerdictPass, "within the frozen threshold"
		return m
	}
	// Exceeds the threshold. Fail only when the interval agrees on the direction.
	if m.DeltaCI95 != nil {
		lo, hi := m.DeltaCI95[0], m.DeltaCI95[1]
		if (spec.Direction == LowerIsBetter && lo <= 0) || (spec.Direction == HigherIsBetter && hi >= 0) {
			m.Verdict, m.Reason = VerdictInconclusive, "over the threshold but the interval includes no change"
			return m
		}
	} else {
		m.Verdict, m.Reason = VerdictInconclusive, "over the threshold but no interval (too few samples)"
		return m
	}
	m.Verdict, m.Reason = VerdictFail, "regression beyond the frozen threshold"
	return m
}

// bootstrapMedianDelta returns the 2.5% and 97.5% (nearest rank) of the
// bootstrap distribution of median(cand)-median(base), with a fixed seed.
func bootstrapMedianDelta(base, cand []float64, seed uint64, iters int) (float64, float64) {
	rng := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
	med := func(src []float64, buf []float64) float64 {
		for i := range buf {
			buf[i] = src[rng.IntN(len(src))]
		}
		v, _ := Quantile(buf, 0.5)
		return v
	}
	bb, cb := make([]float64, len(base)), make([]float64, len(cand))
	deltas := make([]float64, iters)
	for i := range deltas {
		deltas[i] = med(cand, cb) - med(base, bb)
	}
	lo, _ := Quantile(deltas, 0.025)
	hi, _ := Quantile(deltas, 0.975)
	return lo, hi
}
