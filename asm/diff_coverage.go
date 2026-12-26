package asm

import (
	"sort"
	"strings"
)

// CoverageMissing is Result.CoverageError of a run created with coverage
// support whose manifest is missing or invalid (ADR 0022 C4).
const CoverageMissing = "coverage_missing"

// Status values of UnverifiedAbsence (ADR 0022 C1, last column).
const (
	AbsenceUnverified = "unverified"
	AbsenceOutOfScope = "out_of_scope"
)

// Reason values of UnverifiedAbsence: why the absence did not qualify.
const (
	AbsenceReasonCoverageMissing     = "coverage_missing"      // fail closed: no usable manifest
	AbsenceReasonNoTarget            = "no_target"             // the caller named no check target for the fact
	AbsenceReasonNotCapable          = "not_capable"           // the check cannot establish this absence (C1)
	AbsenceReasonNoEntry             = "no_entry"              // the capable check has no entry for the target
	AbsenceReasonIncomplete          = "incomplete"            // partial, interrupted, budget_exhausted or not_run
	AbsenceReasonFailed              = "failed"                // failed or timeout
	AbsenceReasonOutOfScope          = "out_of_scope"          // the guard refused the target
	AbsenceReasonCoverageNotAchieved = "coverage_not_achieved" // ok/empty, but the required coverage was not achieved
	AbsenceReasonRunIncomplete       = "run_incomplete"        // qualifying evidence, but the run is not complete
	AbsenceReasonProducerNotRun      = "producer_not_run"      // the check ran clean, but the finding's producer (the model) did not look again
	AbsenceReasonConflicting         = "conflicting"           // the asset's sources disagree on a lifecycle-relevant field (#561)
	AbsenceReasonCandidateNoCredit   = "candidate_no_credit"   // a candidate's name resolved: no coverage credit, not a miss either (C7, #386)
	AbsenceReasonCandidateDNSEmpty   = "candidate_dns_empty"   // a candidate's name did not resolve (empty, NXDOMAIN) in a complete run: not a miss (C7, #386 Q-B)
)

// conflict records, for a run with a coverage version, a fact of an asset
// with a conflicting lifecycle-relevant field (Asset.Conflicts, #561) whose
// absence was withheld. Without a coverage version it does nothing.
func (c *coverageDiff) conflict(u UnverifiedAbsence) {
	if c != nil {
		c.report(u, AbsenceReasonConflicting)
	}
}

// tlsMissing records, for a run with a coverage version, a baseline TLS value
// of asset key that the current run did not observe and that Diff carried
// (#654). No check is capable of a TLS value (CoverageCapable), so the reason
// is always not_capable. Without a coverage version it does nothing.
func (c *coverageDiff) tlsMissing(key string) {
	if c != nil {
		c.report(UnverifiedAbsence{Kind: FactTLS, Asset: key, Check: CheckTLS}, AbsenceReasonNotCapable)
	}
}

// UnverifiedAbsence is a fact the run did not observe and could not prove
// absent: it is carried over unchanged. Check and Target are the check and
// target that would have qualified the absence (empty when none applies);
// Outcome is that entry's effective outcome (empty without an entry).
type UnverifiedAbsence struct {
	Kind       FactKind        `json:"kind"`
	Asset      string          `json:"asset"`
	Port       int             `json:"port,omitempty"`
	Proto      string          `json:"proto,omitempty"`
	FindingID  string          `json:"finding_id,omitempty"`
	Check      string          `json:"check,omitempty"`
	Target     string          `json:"target,omitempty"`
	Outcome    CoverageOutcome `json:"outcome,omitempty"`
	Status     string          `json:"status"`
	Reason     string          `json:"reason"`
	MissedRuns int             `json:"missed_runs,omitempty"` // an asset's or a finding's unchanged counter
}

// coverageDiff is the coverage state of one Diff call with a coverage
// version. It reads the manifest through its own index and never changes it.
type coverageDiff struct {
	missing   bool // fail closed
	complete  bool
	entries   map[coverageKey]CoverageEntry
	scanned   map[string]map[int]bool
	endpoints map[PortRef]string
	findings  map[string]FindingCoverageRef
	model     func(CoverageAttempt) bool
	out       []UnverifiedAbsence
}

// newCoverageDiff returns nil for a legacy run (no coverage version).
func newCoverageDiff(opts DiffOptions) *coverageDiff {
	if opts.CoverageVersion == 0 {
		return nil
	}
	c := &coverageDiff{complete: opts.Complete}
	if opts.CoverageVersion != DiffCoverageVersion || opts.Coverage == nil {
		c.missing, c.complete = true, false
		return c
	}
	idx, _, err := opts.Coverage.buildIndex()
	if err != nil {
		c.missing, c.complete = true, false
		return c
	}
	c.entries = make(map[coverageKey]CoverageEntry, len(idx))
	for k, i := range idx {
		c.entries[k] = opts.Coverage.Entries[i]
	}
	c.scanned = map[string]map[int]bool{}
	for host, ports := range opts.ScannedPorts {
		k := assetKeyOf(host)
		if c.scanned[k] == nil {
			c.scanned[k] = map[int]bool{}
		}
		for _, p := range ports {
			c.scanned[k][p] = true
		}
	}
	c.endpoints = make(map[PortRef]string, len(opts.EndpointTargets))
	for r, t := range opts.EndpointTargets {
		c.endpoints[portRefKey(r.Asset, Port{Port: r.Port, Proto: r.Proto})] = t
	}
	c.findings = opts.FindingCoverage
	c.model = opts.ModelAttempt
	return c
}

func assetKeyOf(host string) string { return Asset{Host: host}.Key() }

func portRefKey(asset string, p Port) PortRef {
	return PortRef{Asset: assetKeyOf(asset), Port: p.Port, Proto: strings.ToLower(p.proto())}
}

func (c *coverageDiff) entry(check, target string) (CoverageEntry, bool) {
	t, err := normalizeCoverageTarget(target)
	if err != nil {
		return CoverageEntry{}, false
	}
	e, ok := c.entries[coverageKey{check, t}]
	return e, ok
}

// qualify classifies the absence of a fact (C1). It fills u's Check-derived
// fields and returns "" for qualifying negative evidence in a complete run,
// else the reason the absence is unverified. required, if set, checks the
// required coverage of an ok or empty entry.
func (c *coverageDiff) qualify(u *UnverifiedAbsence, class FindingClass, required func(CoverageEntry) bool) string {
	if c.missing {
		return AbsenceReasonCoverageMissing
	}
	if u.Check == "" || u.Target == "" {
		return AbsenceReasonNoTarget
	}
	if !CoverageCapable(u.Check, u.Kind, class) {
		return AbsenceReasonNotCapable
	}
	e, ok := c.entry(u.Check, u.Target)
	if !ok {
		return AbsenceReasonNoEntry
	}
	u.Outcome = e.Outcome
	switch e.Outcome {
	case CoverageOK, CoverageEmpty:
	case CoverageOutOfScope:
		return AbsenceReasonOutOfScope
	case CoverageFailed, CoverageTimeout:
		return AbsenceReasonFailed
	default:
		return AbsenceReasonIncomplete
	}
	if required != nil && !required(e) {
		return AbsenceReasonCoverageNotAchieved
	}
	if !c.complete {
		return AbsenceReasonRunIncomplete
	}
	return ""
}

func (c *coverageDiff) report(u UnverifiedAbsence, reason string) {
	u.Reason, u.Status = reason, AbsenceUnverified
	if reason == AbsenceReasonOutOfScope {
		u.Status = AbsenceOutOfScope
	}
	c.out = append(c.out, u)
}

// missedAsset handles a baseline asset the current run did not record and
// returns it as stored, or false when it leaves the inventory.
func (c *coverageDiff) missedAsset(ch *Changes, key string, b Asset, n int) (Asset, bool) {
	if !c.missing {
		if e, ok := c.entry(CheckDNS, key); ok && (e.Observed || e.Outcome == CoverageOK) {
			if b.Ownership == OwnershipUnverified {
				// A candidate earns no coverage credit (ADR 0022 C7, owner decision on #386 of 2026-12-23): its name
				// resolving does not prove it present, so MissedRuns is not reset; nor does it prove it absent, so no
				// miss is counted either. It is carried unchanged and listed as unverified.
				c.report(UnverifiedAbsence{Kind: FactAsset, Asset: key, Check: CheckDNS, Target: key, Outcome: e.Outcome,
					MissedRuns: b.MissedRuns}, AbsenceReasonCandidateNoCredit)
				return b, true
			}
			b.MissedRuns = 0 // positive observation (C2), also when a later attempt failed (C3)
			return b, true
		}
	}
	u := UnverifiedAbsence{Kind: FactAsset, Asset: key, Check: CheckDNS, Target: key}
	if _, ip, _ := NormalizeHost(key); ip.IsValid() {
		u.Check, u.Target = "", "" // nothing resolves an IP literal: no check establishes it absent
	}
	if reason := c.qualify(&u, "", nil); reason != "" {
		u.MissedRuns = b.MissedRuns
		c.report(u, reason)
		return b, true
	}
	if b.Ownership == OwnershipUnverified {
		// An empty dns_resolve (NXDOMAIN) of a candidate is a negative DNS result, not qualifying evidence of its
		// removal (ADR 0022 C7, owner decision Q-B on #386 of 2026-12-23): MissedRuns is neither reset nor incremented,
		// and the candidate is carried, a third-party one included. The bounded candidate retention is separate.
		u.MissedRuns = b.MissedRuns
		c.report(u, AbsenceReasonCandidateDNSEmpty)
		return b, true
	}
	if b.ThirdParty {
		return b, false // as in the legacy rule: dropped quietly
	}
	b.MissedRuns++
	if b.MissedRuns >= n {
		ch.RemovedAssets = append(ch.RemovedAssets, key)
		return b, false
	}
	ch.PendingRemoval = append(ch.PendingRemoval, PendingRemoval{Asset: key, MissedRuns: b.MissedRuns})
	return b, true
}

// inventoryAbsent reports whether the inventory entry k (a NormalizeHost key)
// that matches no observed asset may be listed as possibly decommissioned:
// the same qualification as a missed asset (#380). A name that dns_resolve
// observed is not listed and not unverified. An unqualified entry is reported
// unless a missed baseline asset of the same key already was.
func (c *coverageDiff) inventoryAbsent(k string) bool {
	if !c.missing {
		if e, ok := c.entry(CheckDNS, k); ok && (e.Observed || e.Outcome == CoverageOK) {
			return false // positive observation: the name resolves, it is not decommissioned
		}
	}
	u := UnverifiedAbsence{Kind: FactAsset, Asset: k, Check: CheckDNS, Target: k}
	if _, ip, _ := NormalizeHost(k); ip.IsValid() {
		u.Check, u.Target = "", ""
	}
	reason := c.qualify(&u, "", nil)
	if reason == "" {
		return true
	}
	for _, o := range c.out {
		if o.Kind == FactAsset && o.Asset == k {
			return false
		}
	}
	c.report(u, reason)
	return false
}

// portAbsent reports whether the baseline port p of asset key, not seen by
// the current run, may be reported closed.
func (c *coverageDiff) portAbsent(key string, p Port) bool {
	u := UnverifiedAbsence{Kind: FactPort, Asset: key, Port: p.Port, Proto: p.proto(), Check: CheckPortScan, Target: key}
	reason := c.qualify(&u, "", func(e CoverageEntry) bool {
		// A scan with a stop detail (FILTERED, a window or rate stop) did not
		// cover its port set; a port outside the scanned set was not scanned.
		return e.Detail == "" && strings.EqualFold(p.proto(), "tcp") && c.scanned[key][p.Port]
	})
	if reason != "" {
		c.report(u, reason)
		return false
	}
	return true
}

// serviceAbsent reports whether the baseline service of port old of asset
// key, empty in the current run, may be reported cleared.
func (c *coverageDiff) serviceAbsent(key string, old Port) bool {
	u := UnverifiedAbsence{Kind: FactService, Asset: key, Port: old.Port, Proto: old.proto(), Check: CheckService}
	if !c.missing {
		u.Target = c.endpoints[portRefKey(key, old)]
	}
	if reason := c.qualify(&u, "", nil); reason != "" {
		c.report(u, reason)
		return false
	}
	return true
}

// findingRef is the check reference of the baseline finding f: the caller's
// DiffOptions.FindingCoverage entry, else the reference the finding carries
// (Finding.Coverage) if this package understands its version. A finding with
// neither has none (no_target): nothing is inferred for it.
func (c *coverageDiff) findingRef(f Finding) FindingCoverageRef {
	if r, ok := c.findings[f.ID]; ok {
		return r
	}
	if r := f.Coverage; r != nil && r.Version == FindingCheckVersion {
		return FindingCoverageRef{Class: r.Class, Check: r.Check, Target: r.Target, Producer: r.Producer}
	}
	return FindingCoverageRef{}
}

// findingAbsent reports whether the absence of the baseline finding f, not
// seen by the current run, is qualifying negative evidence: one miss (C2).
func (c *coverageDiff) findingAbsent(f Finding) bool {
	r := c.findingRef(f)
	u := UnverifiedAbsence{Kind: FactFinding, Asset: assetKeyOf(f.Asset), FindingID: f.ID, Check: r.Check, Target: r.Target}
	reason := c.qualify(&u, r.Class, nil)
	if reason == "" && r.Producer != FindingProducerCheck && !c.modelLooked(r.Check, r.Target) {
		reason = AbsenceReasonProducerNotRun
	}
	if reason != "" {
		u.MissedRuns = f.MissedRuns
		c.report(u, reason)
		return false
	}
	return true
}

// modelLooked reports whether the (check, target) entry has an ok or empty
// attempt made by a model-driven tool call (DiffOptions.ModelAttempt): the
// producer of a model finding evaluated the check's result in this run. An
// attempt beyond the retained ones is not known, so it does not count.
func (c *coverageDiff) modelLooked(check, target string) bool {
	if c.model == nil {
		return false
	}
	e, ok := c.entry(check, target)
	if !ok {
		return false
	}
	for _, a := range e.Attempts {
		if (a.Outcome == CoverageOK || a.Outcome == CoverageEmpty) && c.model(a) {
			return true
		}
	}
	return false
}

// sorted returns the unverified absences in a fixed order.
func (c *coverageDiff) sorted() []UnverifiedAbsence {
	out := append([]UnverifiedAbsence{}, c.out...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.FindingID < b.FindingID
	})
	return out
}
