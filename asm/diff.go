package asm

import (
	"slices"
	"sort"
	"time"
)

// DefaultRemovalRuns is how many consecutive complete runs must miss an asset
// before it is reported removed. ADR 0018 section 11 item 5 and open question
// 15 PROPOSE N=2 (to absorb scan noise) against the issue's implicit 1; the
// owner has not answered, so the ADR's proposal is the default. Callers pass
// DiffOptions.RemovalAfterRuns to change it.
const DefaultRemovalRuns = 2

// DiffOptions parameterise Diff.
type DiffOptions struct {
	// Complete is true only for a complete run (ADR 5: asm_finish_run was
	// reached before window_end and the discovery phase ran). A partial run
	// never marks a finding resolved, never removes an asset, does not count
	// a miss and does not report closed ports (an unscanned port is not a
	// closed port).
	Complete bool
	// RemovalAfterRuns is N: an asset is removed after this many consecutive
	// complete runs without it. Values below 1 mean DefaultRemovalRuns.
	RemovalAfterRuns int
	// Now stamps LastSeen of observed assets and FirstSeen of new ones when
	// their own timestamps are zero. Zero Now leaves them as supplied.
	Now time.Time
	// Inventory is the host and IP column of inventory_export.csv (ADR 5:
	// "compared in the same asm.Diff step"). nil means no inventory was
	// uploaded and neither reconciliation list is computed; a non-nil empty
	// slice is an uploaded but empty inventory. Entries that are not a valid
	// host or IP are ignored. The CSV parsing and column mapping are not part
	// of this package.
	Inventory []string

	// CoverageVersion is the run's coverage version, written at run start
	// (ADR 0022 C4). 0 is a historical run without coverage support: Diff
	// applies the legacy rule (Complete and RemovalAfterRuns only) and
	// ignores every coverage field below. DiffCoverageVersion makes removal
	// and resolution coverage-qualified (see Diff). Any other value, or
	// DiffCoverageVersion with a nil or invalid Coverage, fails closed:
	// nothing is removed, resolved or closed, no MissedRuns is incremented,
	// the run is treated as not complete and Result.CoverageError is
	// CoverageMissing.
	CoverageVersion int
	// Coverage is the run's coverage manifest. Diff only reads it.
	Coverage *CoverageManifest
	// ScannedPorts is the TCP port set each port scan covered, by asset key
	// (Asset.Key form). A port absence qualifies only if the port was in
	// its host's scanned set (ADR 0022 C1 required coverage); an asset with
	// no entry has no port absence qualified.
	ScannedPorts map[string][]int
	// EndpointTargets is the coverage target (the endpoint key) of the
	// endpoint behind a port of an asset, for the per-endpoint checks. A
	// port with no entry has no service absence qualified: a host-level
	// outcome says nothing about one of its endpoints (ADR 0022 C3).
	EndpointTargets map[PortRef]string
	// FindingCoverage links a baseline finding (by ID) to the check and
	// target that would re-observe it. An entry here takes precedence over
	// the reference the finding carries itself (Finding.Coverage, #468); a
	// finding with neither is never resolved (no_target).
	FindingCoverage map[string]FindingCoverageRef
	// ModelAttempt reports whether a coverage attempt was made by a
	// model-driven tool call, as opposed to a deterministic executor item.
	// A finding whose producer is the model (FindingProducerModel) counts a
	// miss only when its (check, target) has an ok or empty attempt for which
	// ModelAttempt is true: the model looked again and did not report it. nil
	// treats no attempt as the model's, so no model finding counts a miss.
	ModelAttempt func(CoverageAttempt) bool
	// CandidatesUnknown says a baseline candidate's absence from the current
	// run is not, on its own, evidence of anything: the run's candidate set
	// was truncated by the per-run cap (owner decision Q-A on #386 of
	// 2026-12-23), or its candidate record was refused, had unstorable
	// entries, or was not written (ADR 0022 C7). A baseline asset that is not
	// owned and absent from the current run is carried unchanged, never
	// counted as a miss, under the legacy rule and with coverage (reason
	// incomplete).
	CandidatesUnknown bool
	// Listed are the keys of the owned IP literals the run listed without
	// observing them (SplitListed, ADR 0022 C7, owner decision on #386 of
	// 2026-12-23). A listing is scope membership only: such a literal is not in
	// the current snapshot, and a baseline entry of it is carried unchanged,
	// missed_runs neither reset nor incremented, never pending or removed.
	// With a coverage version an IP literal's absence never qualifies anyway
	// (nothing resolves it), so the entry is carried and listed as unverified
	// as before; this field changes only the legacy rule.
	Listed []string
	// TruncatedIPs are the keys of the current assets whose ips the run stored
	// truncated: the resolution returned more addresses of a family than an
	// observation holds, and the rest were left out (owner decision D3-a on
	// #386 of 2026-12-24). An omitted address is not absent. Inventory
	// reconciliation (Inventory) then does not call such an asset shadow IT
	// when none of its stored addresses matches (an omitted one may), and,
	// while any set is truncated, does not call an inventory IP address
	// possibly decommissioned (it may be one of the omitted). A match through
	// a stored address is kept. Nothing else in Diff reads it.
	TruncatedIPs []string
}

// FindingCoverageRef names the check that re-tests a finding and the exact
// target it addresses. Resolution needs Check to be capable of Class (see
// CoverageCapable) and the (Check, Target) entry to qualify.
type FindingCoverageRef struct {
	Class  FindingClass
	Check  string
	Target string
	// Producer is FindingProducerModel (also when empty or unknown) or
	// FindingProducerCheck; see FindingCheck.
	Producer string
}

// PortRef names a port on an asset.
type PortRef struct {
	Asset string `json:"asset"`
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

// VersionChange is a change of service or version on a port present in both
// runs. From or To is empty when one side had no value.
type VersionChange struct {
	Asset       string `json:"asset"`
	Port        int    `json:"port"`
	Proto       string `json:"proto"`
	FromService string `json:"from_service"`
	ToService   string `json:"to_service"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
}

// CertChange is a change of one certificate attribute: field is
// "fingerprint", "issuer" or "not_after" (RFC 3339 values).
type CertChange struct {
	Asset string `json:"asset"`
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// OwnershipChange is an asset whose ownership classification changed.
type OwnershipChange struct {
	Asset string `json:"asset"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// PendingRemoval is an asset missed by a complete run but not yet removed.
type PendingRemoval struct {
	Asset      string `json:"asset"`
	MissedRuns int    `json:"missed_runs"`
}

// PendingResolution is a finding with qualifying misses (ADR 0022 C2) that
// has not yet reached the threshold: it stays existing.
type PendingResolution struct {
	ID         string `json:"id"`
	Asset      string `json:"asset"`
	MissedRuns int    `json:"missed_runs"`
}

// FindingRef is the short form of a finding used in changes.json (the full
// object is in findings.json).
type FindingRef struct {
	ID       string   `json:"id"`
	Asset    string   `json:"asset"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
}

// Changes is changes.json ("diff versus baseline"). The issue fixes only the
// name and the content ("new/removed assets, new/closed ports, version
// changes, certificate changes, new findings, resolved findings"); the field
// layout is this package's. Every list is present and never null.
type Changes struct {
	// Initial is true when the baseline was empty (first run): everything is
	// then new. ADR 5.
	Initial  bool `json:"initial"`
	Complete bool `json:"complete"`
	// RemovalAfterRuns is the N that was applied.
	RemovalAfterRuns int `json:"removal_after_runs"`

	NewAssets          []string          `json:"new_assets"`
	RemovedAssets      []string          `json:"removed_assets"`
	PendingRemoval     []PendingRemoval  `json:"pending_removal"`
	OwnershipChanges   []OwnershipChange `json:"ownership_changes"`
	OpenedPorts        []PortRef         `json:"opened_ports"`
	ClosedPorts        []PortRef         `json:"closed_ports"`
	VersionChanges     []VersionChange   `json:"version_changes"`
	CertificateChanges []CertChange      `json:"certificate_changes"`
	NewFindings        []FindingRef      `json:"new_findings"`
	ExistingFindings   []FindingRef      `json:"existing_findings"`
	ResolvedFindings   []FindingRef      `json:"resolved_findings"`

	// Inventory reconciliation (ADR 5), empty unless DiffOptions.Inventory
	// was given. ShadowITCandidates: assets observed by this run that match
	// no inventory entry (by host or by any of the asset's IPs).
	// PossiblyDecommissioned: inventory entries that match no observed asset;
	// only computed for a complete run, since "not observed" in a partial run
	// says nothing.
	ShadowITCandidates     []string `json:"shadow_it_candidates"`
	PossiblyDecommissioned []string `json:"possibly_decommissioned"`

	// Coverage qualification (ADR 0022 C1, C4). All three are omitted for a
	// legacy run (DiffOptions.CoverageVersion 0), so its changes.json is
	// byte-identical to the legacy output (except that, since owner decision
	// Q-C on #386, an unverified candidate is no longer in NewAssets). CoverageVersion is the version the
	// run was diffed with; CoverageError is Result.CoverageError (the run
	// failed closed); Unverified is Result.Unverified: every fact carried over
	// because its absence was not proven, with the reason (no_target is a
	// fact the caller named no check target for, a missing mapping). Unlike
	// the lists above, Unverified is omitted when empty.
	CoverageVersion int                 `json:"coverage_version,omitempty"`
	CoverageError   string              `json:"coverage_error,omitempty"`
	Unverified      []UnverifiedAbsence `json:"unverified,omitempty"`
	// PendingResolution lists, for a run with a coverage version, the
	// baseline findings this run missed with qualifying negative evidence
	// that have not yet reached RemovalAfterRuns misses (C2); they stay in
	// ExistingFindings. Sorted by ID, omitted when empty.
	PendingResolution []PendingResolution `json:"pending_resolution,omitempty"`
}

func (c Changes) normalised() Changes {
	if c.NewAssets == nil {
		c.NewAssets = []string{}
	}
	if c.RemovedAssets == nil {
		c.RemovedAssets = []string{}
	}
	if c.PendingRemoval == nil {
		c.PendingRemoval = []PendingRemoval{}
	}
	if c.OwnershipChanges == nil {
		c.OwnershipChanges = []OwnershipChange{}
	}
	if c.OpenedPorts == nil {
		c.OpenedPorts = []PortRef{}
	}
	if c.ClosedPorts == nil {
		c.ClosedPorts = []PortRef{}
	}
	if c.VersionChanges == nil {
		c.VersionChanges = []VersionChange{}
	}
	if c.CertificateChanges == nil {
		c.CertificateChanges = []CertChange{}
	}
	if c.NewFindings == nil {
		c.NewFindings = []FindingRef{}
	}
	if c.ExistingFindings == nil {
		c.ExistingFindings = []FindingRef{}
	}
	if c.ResolvedFindings == nil {
		c.ResolvedFindings = []FindingRef{}
	}
	if c.ShadowITCandidates == nil {
		c.ShadowITCandidates = []string{}
	}
	if c.PossiblyDecommissioned == nil {
		c.PossiblyDecommissioned = []string{}
	}
	return c
}

// Result is the output of Diff.
type Result struct {
	Changes Changes
	// Assets is the inventory to store as this run's assets.json: observed
	// assets with first_seen carried over, plus assets that were missed but
	// are not yet removed (kept with an incremented missed_runs, last_seen
	// untouched) so the next run's baseline keeps counting.
	Assets []Asset
	// Findings is this run's findings.json: current findings with Status set
	// ("new" or "existing"), baseline findings that are gone with status
	// "resolved" (complete runs only), and, for a partial run, baseline
	// findings that were not re-observed, kept as "existing".
	Findings []Finding

	// Unverified lists, for a run with a coverage version, every fact the
	// run did not observe whose absence was not established by qualifying
	// negative evidence: it is carried over unchanged and is not a change.
	// Sorted; nil for a legacy run.
	Unverified []UnverifiedAbsence
	// CoverageError is CoverageMissing when the run has a coverage version
	// but no usable manifest (fail closed, ADR 0022 C4); empty otherwise.
	CoverageError string
	// CandidatesDropped is the number of unverified candidates
	// (Ownership unverified) left out of Assets by the
	// MaxCandidatesInAssetsArtifact cap (see capCandidates). Retention
	// only: a dropped candidate is in no list of Changes.
	CandidatesDropped int
}

// Diff compares the baseline (the previous complete run) with the current
// run's observations and computes changes.json, the inventory and the finding
// statuses. It is deterministic: all lists are sorted.
//
// Findings (ADR 4.4): matched by ID (the fingerprint). In the baseline and the
// current run -> existing; only in the current run -> new (also when the same
// fingerprint was "resolved" in the baseline: a reappearance is new again);
// only in the baseline -> resolved if the run is complete, otherwise left
// existing, so a stopped run cannot close findings. Baseline entries that were
// already "resolved" are history and are not carried or re-reported.
//
// Assets: matched by Asset.Key. Present in the current run -> observed
// (missed_runs reset to 0, first_seen carried over); present only in the
// current run -> new_assets, except a third-party asset and an unverified
// candidate (Ownership OwnershipUnverified): owner decision Q-C, variant B,
// on #386 of 2026-12-24 (ADR 0022 C7). A candidate is stored in the inventory
// as metadata but never produces a new_assets event, whether it is seen for
// the first time or again after the cap below dropped it; only an
// observation of a key as a verified asset with no baseline entry does. A
// baseline candidate the current run observes as owned is an ownership change
// (unverified to owned) only, not a new asset, and keeps its first_seen
// (owner decision on #386 of 2026-12-24, option 1 of the PR #611 question),
// as is every later flip while the key stays in the baseline. Absent from a complete
// run -> missed_runs+1; once it reaches RemovalAfterRuns the asset is reported
// removed and dropped from the inventory, before that it is reported as
// pending. Absent from a partial run -> kept unchanged. A baseline asset that
// is not owned and absent while opts.CandidatesUnknown is set (the run's
// candidate set was truncated, or its record refused, unstorable or missing;
// ADR 0022 C7, owner decision Q-A on #386) is kept unchanged, never a miss,
// under the legacy rule and with coverage. An owned IP literal the run only
// listed (DiffOptions.Listed) is not in current and is no miss: a baseline
// entry of it is kept unchanged. The current slice is not modified.
//
// Candidate cap (owner decision Q-C on #386): once every asset is decided,
// the inventory keeps at most MaxCandidatesInAssetsArtifact unverified
// candidates; the least recently seen beyond it are left out (ties by
// Asset.Key ascending, a zero LastSeen the oldest) and counted in
// Result.CandidatesDropped. This is retention only: Changes, Findings and
// Unverified are exactly those without the cap, so a dropped candidate is
// never a removal, a pending removal, a resolution, coverage or a scope
// change. Owned assets are never dropped or counted.
//
// TLS (#654): in a partial run (legacy rule included, so also a salvaged run)
// and in any run with a coverage version, a baseline TLS value the current
// asset lacks is carried, never a certificate change (see carryTLS). Only a
// legacy complete run compares a missing TLS as "". With a coverage version
// the carry ends, again without a certificate change, once every baseline
// port of the asset closed on qualifying evidence (tlsEndpointsClosed) or the
// asset is removed.
//
// The rules above are the legacy rule, applied exactly when
// opts.CoverageVersion is 0. With a coverage version (ADR 0022 C1, C2, C4)
// every removal and resolution also needs qualifying negative evidence for
// that fact in this run; coverage only ever withholds a change the legacy
// rule would make, never adds one. Per fact not seen in the current run:
//
//   - positive observation (an asset whose dns_resolve entry has an ok
//     attempt, Observed, even if another attempt failed): MissedRuns reset to
//     0, the asset kept. Not for a candidate (Ownership unverified, ADR 0022
//     C7): such an entry earns it no coverage credit, so it is carried
//     unchanged, MissedRuns neither reset nor incremented, and listed in
//     Result.Unverified with reason candidate_no_credit;
//   - qualifying negative evidence (the effective outcome of a check capable
//     of that fact, see CoverageCapable, is ok or empty for the exact target,
//     with its required coverage achieved) in a complete run: the legacy
//     effect (MissedRuns+1 and removal at the threshold, port closed, service
//     cleared) and, for a finding, Finding.MissedRuns+1 and resolution at the
//     same threshold. Not for a candidate: an empty dns_resolve (NXDOMAIN) is
//     a negative DNS result, not evidence of its removal (ADR 0022 C7, owner
//     decision Q-B on #386), so it is carried unchanged, MissedRuns neither
//     reset nor incremented, a third-party one included, and listed in
//     Result.Unverified with reason candidate_dns_empty. With coverage a
//     candidate therefore never counts a miss;
//   - anything else (no entry, an unrelated check, partial, failed, timeout,
//     interrupted, budget_exhausted, not_run, out_of_scope, a partial run):
//     the fact is carried over unchanged, MissedRuns neither incremented nor
//     reset, and it is listed in Result.Unverified.
//
// Fact targets: an asset is checked by dns_resolve on its key; a port by
// port_scan on the asset key, only for a TCP port in ScannedPorts and a scan
// entry without a stop detail (a FILTERED or otherwise stopped scan did not
// cover its port set); a service (an open port whose service or version
// went from a value to empty, with no other value observed) by service on
// EndpointTargets; a finding by the check and target of FindingCoverage, else
// of the finding's own Coverage reference (#468). Unlike the legacy rule (one
// complete run resolves a finding), a finding is resolved only once its
// MissedRuns reaches RemovalAfterRuns (ADR 0022 C2); before that it stays
// existing and is listed in Changes.PendingResolution. A finding the current
// run reports again is a positive observation: it is stored as reported, with
// MissedRuns 0.
//
// Conflicting sources (#561, ADR 0022 C1/C2/C7), under the legacy rule and
// with coverage alike. A field of a current asset listed in Conflicts has no
// verified value in this run: Diff stores the last verified baseline value of
// it (FieldConflict.Projected becomes ConflictLastVerified) and compares
// against that, so a conflict, or a winner that flips between runs, makes no
// version or certificate change; once the sources agree again, the change is
// measured against the last verified value, not a previous pick: a
// consensus that differs from it is one genuine change, on the consensus
// run; a consensus equal to it is none. A field that had no verified value
// before the conflict (FieldConflict.Projected stays ConflictWithheld over
// every conflicting run: a new port or certificate seen in conflict) is
// established by the first consensus without a change event, as a first
// observation is. The facts a
// conflicting field relates to are not qualifying evidence either:
//
//   - ips (every endpoint fact of the host is located by its addresses):
//     baseline ports and services the run lacks are carried, never closed or
//     cleared; the asset's MissedRuns is carried (neither reset nor
//     incremented); no finding of the asset is resolved;
//   - ports[].service or ports[].version: no finding of the asset whose check
//     is the service probe (or unknown) is resolved;
//   - tls.fingerprint or tls.not_after: no finding of the asset whose check is
//     the TLS inspection (or unknown) is resolved.
//
// A withheld finding keeps its MissedRuns. With a coverage version each
// withheld absence is listed in Unverified with reason conflicting. Unrelated
// facts of the asset (another port's closing, a new port) are still decided
// on their own evidence. Without Conflicts nothing changes.
func Diff(baseline, current Snapshot, opts DiffOptions) Result {
	return diff(baseline, current, opts, MaxCandidatesInAssetsArtifact)
}

// diff is Diff with the candidate cap as a parameter (below 0: no cap), so a
// test can compare a capped result with an uncapped one.
func diff(baseline, current Snapshot, opts DiffOptions, maxCandidates int) Result {
	n := opts.RemovalAfterRuns
	if n < 1 {
		n = DefaultRemovalRuns
	}
	cov := newCoverageDiff(opts)
	if cov != nil && cov.missing {
		opts.Complete = false // fail closed: a run without its manifest is not complete
	}
	ch := Changes{
		Complete:         opts.Complete,
		RemovalAfterRuns: n,
		Initial:          len(baseline.Assets) == 0 && len(baseline.Findings) == 0,
	}
	var res Result

	base := indexAssets(baseline.Assets)
	cur := indexAssets(current.Assets)
	conflicted := map[string]conflictSet{} // current assets with a conflicting field (#561)
	listed := map[string]bool{}
	for _, k := range opts.Listed {
		listed[k] = true
	}

	for _, key := range sortedKeys(cur) {
		a := cur[key]
		b, existed := base[key]
		cs := conflictsOf(a)
		if cs.any {
			conflicted[key] = cs
		}
		if !existed {
			if !a.ThirdParty && a.Ownership != OwnershipUnverified { // a candidate is never a new asset (Q-C variant B, #386)
				ch.NewAssets = append(ch.NewAssets, key)
			}
			if a.FirstSeen.IsZero() {
				a.FirstSeen = opts.Now
			}
		} else {
			a.FirstSeen = b.FirstSeen
			if a.FirstSeen.IsZero() {
				a.FirstSeen = opts.Now
			}
			a = diffAsset(&ch, key, firstVerified(b, a), keepVerified(a, b), opts.Complete, cov, cs.ips)
		}
		if a.LastSeen.IsZero() || !opts.Now.IsZero() {
			a.LastSeen = opts.Now
		}
		a.MissedRuns = 0
		if cs.ips && existed {
			a.MissedRuns = b.MissedRuns // conflicting addresses are not qualifying evidence: neither reset nor incremented (#561)
		}
		res.Assets = append(res.Assets, a)
	}

	for _, key := range sortedKeys(base) {
		if _, seen := cur[key]; seen {
			continue
		}
		b := base[key]
		if opts.CandidatesUnknown && b.Ownership != OwnershipOwned {
			// The run's candidates are not known completely: a candidate it lacks is unknown, not absent (ADR 0022 C7).
			if cov != nil {
				cov.report(UnverifiedAbsence{Kind: FactAsset, Asset: key, MissedRuns: b.MissedRuns}, AbsenceReasonIncomplete)
			}
			res.Assets = append(res.Assets, b)
			continue
		}
		if cov != nil {
			if kept, keep := cov.missedAsset(&ch, key, b, n); keep {
				res.Assets = append(res.Assets, kept)
			}
			continue
		}
		if listed[key] && IsOwnedIPLiteral(b) {
			// Listed by this run, not observed: no presence and no miss (ADR 0022 C7, #386 Q2).
			res.Assets = append(res.Assets, b)
			continue
		}
		if !opts.Complete {
			res.Assets = append(res.Assets, b)
			continue
		}
		if b.ThirdParty {
			continue // not the organisation's own: dropped quietly, never reported as removed or pending
		}
		b.MissedRuns++
		if b.MissedRuns >= n {
			ch.RemovedAssets = append(ch.RemovedAssets, key)
			continue
		}
		ch.PendingRemoval = append(ch.PendingRemoval, PendingRemoval{Asset: key, MissedRuns: b.MissedRuns})
		res.Assets = append(res.Assets, b)
	}
	if maxCandidates >= 0 {
		res.Assets, res.CandidatesDropped = capCandidates(res.Assets, maxCandidates)
	}

	baseF := map[string]Finding{}
	for _, f := range baseline.Findings {
		if f.Status == StatusResolved {
			continue
		}
		baseF[f.ID] = f
	}
	curF := map[string]Finding{}
	for _, f := range current.Findings {
		curF[f.ID] = f
	}
	for _, id := range sortedKeys(curF) {
		f := curF[id]
		if cov != nil {
			f.MissedRuns = 0 // positive observation (C2)
		}
		if _, ok := baseF[id]; ok {
			f.Status = StatusExisting
			ch.ExistingFindings = append(ch.ExistingFindings, ref(f))
		} else {
			f.Status = StatusNew
			ch.NewFindings = append(ch.NewFindings, ref(f))
		}
		res.Findings = append(res.Findings, f)
	}
	for _, id := range sortedKeys(baseF) {
		if _, ok := curF[id]; ok {
			continue
		}
		f := baseF[id]
		resolve := opts.Complete
		if conflicted[assetKeyOf(f.Asset)].related(findingCheck(opts, f)) {
			resolve = false // a field the finding's check relates to is in conflict: no qualifying evidence (#561)
			cov.conflict(UnverifiedAbsence{Kind: FactFinding, Asset: assetKeyOf(f.Asset), FindingID: f.ID, MissedRuns: f.MissedRuns})
		} else if cov != nil {
			resolve = false
			if cov.findingAbsent(f) { // also requires a complete run
				f.MissedRuns++
				resolve = f.MissedRuns >= n
				if !resolve {
					ch.PendingResolution = append(ch.PendingResolution, PendingResolution{ID: f.ID, Asset: f.Asset, MissedRuns: f.MissedRuns})
				}
			}
		}
		if resolve {
			f.Status = StatusResolved
			ch.ResolvedFindings = append(ch.ResolvedFindings, ref(f))
		} else {
			f.Status = StatusExisting
			ch.ExistingFindings = append(ch.ExistingFindings, ref(f))
		}
		res.Findings = append(res.Findings, f)
	}
	sortRefs(ch.NewFindings)
	sortRefs(ch.ExistingFindings)
	sortRefs(ch.ResolvedFindings)

	if opts.Inventory != nil {
		reconcile(&ch, cur, opts, cov)
	}

	if cov != nil {
		res.Unverified = cov.sorted()
		if cov.missing {
			res.CoverageError = CoverageMissing
		}
		ch.CoverageVersion, ch.CoverageError, ch.Unverified = opts.CoverageVersion, res.CoverageError, res.Unverified
	}
	res.Changes = ch.normalised()
	return res
}

// reconcile fills the two inventory reconciliation lists from the observed
// assets of the current run. With coverage (cov not nil) an inventory entry
// not observed is possibly decommissioned only on qualifying negative
// evidence for it, as for a missed asset: a dns_resolve of the entry that
// ran to completion in a complete run (an IP literal never qualifies).
// Otherwise it is listed in Result.Unverified, once per entry.
func reconcile(ch *Changes, cur map[string]Asset, opts DiffOptions, cov *coverageDiff) {
	inv := map[string]bool{}
	for _, e := range opts.Inventory {
		if k, _, ok := NormalizeHost(e); ok {
			inv[k] = true
		}
	}
	truncated := map[string]bool{}
	for _, k := range opts.TruncatedIPs {
		truncated[k] = true
	}
	seen := map[string]bool{}
	for _, key := range sortedKeys(cur) {
		a := cur[key]
		seen[key] = true
		matched := inv[key]
		for _, ip := range a.IPs {
			if k, _, ok := NormalizeHost(ip); ok {
				seen[k] = true
				matched = matched || inv[k]
			}
		}
		if !matched && !truncated[key] { // an omitted address may match (D3-a): unknown, not shadow IT
			ch.ShadowITCandidates = append(ch.ShadowITCandidates, key)
		}
	}
	// An inventory address no stored set holds may be one a truncated set omitted (D3-a): its absence is unknown. A
	// host name entry is matched by key, which truncation never hides.
	hidden := func(k string) bool {
		_, ip, _ := NormalizeHost(k)
		return ip.IsValid() && len(truncated) > 0
	}
	if cov != nil {
		// With coverage an inventory address never qualifies anyway (nothing resolves it): it is reported unverified,
		// reason no_target, by inventoryAbsent.
		for _, k := range sortedKeys(inv) {
			if !seen[k] && cov.inventoryAbsent(k) {
				ch.PossiblyDecommissioned = append(ch.PossiblyDecommissioned, k)
			}
		}
		return
	}
	if !opts.Complete {
		return
	}
	for _, k := range sortedKeys(inv) {
		if !seen[k] && !hidden(k) {
			ch.PossiblyDecommissioned = append(ch.PossiblyDecommissioned, k)
		}
	}
}

func ref(f Finding) FindingRef {
	return FindingRef{ID: f.ID, Asset: f.Asset, Severity: f.Severity, Title: f.Title}
}

func sortRefs(r []FindingRef) {
	sort.Slice(r, func(i, j int) bool { return r[i].ID < r[j].ID })
}

func indexAssets(as []Asset) map[string]Asset {
	m := make(map[string]Asset, len(as))
	for _, a := range as {
		m[a.Key()] = a // a later duplicate wins
	}
	return m
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// diffAsset records the changes between the baseline b and the current a of
// the asset key and returns a as it is stored. Without coverage (cov nil) a
// is returned unchanged; with coverage, baseline ports and services whose
// absence is unverified are carried into the returned copy (a.Ports of the
// input is never modified). With conflict (the asset's sources disagree on its
// addresses, #561) every baseline port and service the current run lacks is
// carried the same way, whatever the run and its coverage.
func diffAsset(ch *Changes, key string, b, a Asset, complete bool, cov *coverageDiff, conflict bool) Asset {
	if b.Ownership != a.Ownership && b.Ownership != "" && a.Ownership != "" {
		ch.OwnershipChanges = append(ch.OwnershipChanges, OwnershipChange{Asset: key, From: b.Ownership, To: a.Ownership})
	}

	bp, ap := map[string]Port{}, map[string]Port{}
	for _, p := range b.Ports {
		bp[p.key()] = p
	}
	for _, p := range a.Ports {
		ap[p.key()] = p
	}
	closed := 0                   // baseline ports reported closed by this run
	restored := map[string]Port{} // coverage: ports whose unverified service is kept from the baseline
	var carried []Port            // coverage: baseline ports whose absence is unverified
	versionUnknown := notRetained(a, b, NotRetainedVersion)
	for _, k := range sortedKeys(ap) {
		p := ap[k]
		old, had := bp[k]
		if !had {
			ch.OpenedPorts = append(ch.OpenedPorts, PortRef{Asset: key, Port: p.Port, Proto: p.proto()})
			continue
		}
		if versionUnknown {
			old.Version = p.Version // not retained on one side: unknown, never a change (ADR 0022 C7)
		}
		if old.Service != p.Service || old.Version != p.Version {
			if conflict && serviceCleared(old, p) {
				cov.conflict(UnverifiedAbsence{Kind: FactService, Asset: key, Port: old.Port, Proto: old.proto()})
				restored[k] = old
				continue
			}
			if cov != nil && serviceCleared(old, p) && !cov.serviceAbsent(key, old) {
				restored[k] = old
				continue
			}
			ch.VersionChanges = append(ch.VersionChanges, VersionChange{
				Asset: key, Port: p.Port, Proto: p.proto(),
				FromService: old.Service, ToService: p.Service,
				FromVersion: old.Version, ToVersion: p.Version,
			})
		}
	}
	if complete || cov != nil || conflict {
		for _, k := range sortedKeys(bp) {
			if _, still := ap[k]; !still {
				p := bp[k]
				if conflict {
					cov.conflict(UnverifiedAbsence{Kind: FactPort, Asset: key, Port: p.Port, Proto: p.proto()})
					carried = append(carried, p)
					continue
				}
				if cov != nil && !cov.portAbsent(key, p) {
					carried = append(carried, p)
					continue
				}
				ch.ClosedPorts = append(ch.ClosedPorts, PortRef{Asset: key, Port: p.Port, Proto: p.proto()})
				closed++
			}
		}
	}
	if len(restored) > 0 || len(carried) > 0 {
		ports := make([]Port, 0, len(a.Ports)+len(carried))
		for _, p := range a.Ports {
			if old, ok := restored[p.key()]; ok {
				p.Service, p.Version = old.Service, old.Version
			}
			ports = append(ports, p)
		}
		a.Ports = append(ports, carried...)
	}

	if b.TLS != nil && (cov != nil || !complete) {
		if a.TLS == nil && cov != nil && tlsEndpointsClosed(b, a, closed) {
			// Every endpoint the baseline TLS can belong to closed on qualifying evidence (owner decision Q2 on #654):
			// the value is no longer carried. The closure is in closed_ports; no certificate change to an empty value.
			return a
		}
		a = carryTLS(key, b, a, cov)
	}
	if b.TLS != nil || a.TLS != nil {
		bt, at := b.TLS, a.TLS
		if bt == nil {
			bt = &TLSInfo{}
		}
		if at == nil {
			at = &TLSInfo{}
		}
		add := func(field, from, to string) {
			if from != to {
				ch.CertificateChanges = append(ch.CertificateChanges, CertChange{Asset: key, Field: field, From: from, To: to})
			}
		}
		add("fingerprint", bt.Fingerprint, at.Fingerprint)
		if !notRetained(a, b, NotRetainedIssuer) { // not retained on one side: unknown, never a change (ADR 0022 C7)
			add("issuer", bt.Issuer, at.Issuer)
		}
		add("not_after", fmtTime(bt.NotAfter), fmtTime(at.NotAfter))
	}
	return a
}

// tlsEndpointsClosed reports whether every endpoint the baseline TLS of b
// can belong to was closed by this run on qualifying evidence (owner decision
// Q2 on #654). assets.json does not tie the TLS value to a port, so every
// baseline port is a relevant endpoint: the value stops being carried only
// when the baseline had at least one port, closed counts every one of them as
// reported closed (closed_ports, which with a coverage version needs a
// qualifying port_scan), and the current asset holds no port at all (none
// observed, none carried as unverified). A baseline without ports has no
// endpoint to tie the TLS to: no disappearance is inferred.
func tlsEndpointsClosed(b, a Asset, closed int) bool {
	return len(b.Ports) > 0 && closed == len(b.Ports) && len(a.Ports) == 0
}

// carryTLS returns the TLS of the current asset a to store and compare, for a
// partial run or a run with a coverage version (#654). The TLS inspection is
// capable of no fact but findings (CoverageCapable): no outcome of it, and no
// run that did not execute it, establishes a certificate value absent (ADR
// 0022 C1). A value the baseline b holds and the current run lacks (the whole
// tls, or an empty fingerprint, issuer or not_after) is missing, not changed:
// the baseline value is kept, so no certificate_changes entry follows, and
// with a coverage version it is listed in Unverified (kind tls, reason
// not_capable). An observed value that differs is still a change. a.TLS is
// never modified; a legacy complete run keeps the legacy rule.
func carryTLS(key string, b, a Asset, cov *coverageDiff) Asset {
	bt := b.TLS
	if a.TLS == nil {
		t := *bt
		cov.tlsMissing(key)
		a.TLS = &t
		if slices.Contains(b.NotRetained, NotRetainedIssuer) && !slices.Contains(a.NotRetained, NotRetainedIssuer) {
			a.NotRetained = append(slices.Clone(a.NotRetained), NotRetainedIssuer) // the carried tls keeps its mark
		}
		return a
	}
	t := *a.TLS
	missing := false
	if t.Fingerprint == "" && bt.Fingerprint != "" {
		t.Fingerprint, missing = bt.Fingerprint, true
	}
	if t.Issuer == "" && bt.Issuer != "" && !notRetained(a, b, NotRetainedIssuer) {
		t.Issuer, missing = bt.Issuer, true
	}
	if t.NotAfter.IsZero() && !bt.NotAfter.IsZero() {
		t.NotAfter, missing = bt.NotAfter, true
	}
	if missing {
		cov.tlsMissing(key)
	}
	a.TLS = &t
	return a
}

// notRetained reports whether a or b marks field as not retained (Asset.NotRetained).
func notRetained(a, b Asset, field string) bool {
	return slices.Contains(a.NotRetained, field) || slices.Contains(b.NotRetained, field)
}

// serviceCleared reports whether the change from old to p only clears
// fields (each changed field went from a value to empty): an absence, not an
// observed change.
func serviceCleared(old, p Port) bool {
	return (p.Service == "" || p.Service == old.Service) && (p.Version == "" || p.Version == old.Version)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// conflictSet is what the Conflicts of a current asset withhold (#561).
type conflictSet struct {
	any, ips, service, tls bool
}

func conflictsOf(a Asset) conflictSet {
	var c conflictSet
	for _, f := range a.Conflicts {
		c.any = true
		switch f.Field {
		case "ips":
			c.ips = true
		case "ports[].service", "ports[].version":
			c.service = true
		case "tls.fingerprint", "tls.not_after":
			c.tls = true
		default:
			c.ips = true // a field this package does not know: withhold everything (fail closed)
		}
	}
	return c
}

// related reports whether a baseline finding whose check is check (empty
// when unknown) must not be resolved while the asset has these conflicts.
func (c conflictSet) related(check string) bool {
	switch {
	case !c.any:
		return false
	case c.ips || check == "":
		return true
	case check == CheckService:
		return c.service
	case check == CheckTLS:
		return c.tls
	}
	return false
}

// findingCheck is the check that re-tests the baseline finding f: the
// caller's FindingCoverage entry, else the finding's own reference; empty
// when neither names one.
func findingCheck(opts DiffOptions, f Finding) string {
	if r, ok := opts.FindingCoverage[f.ID]; ok {
		return r.Check
	}
	if f.Coverage != nil {
		return f.Coverage.Check
	}
	return ""
}

// keepVerified returns a copy of the current asset a in which every
// conflicting field that the baseline b holds is replaced by b's value, the
// last verified one (#561), so that Diff compares and stores no unverified
// value. A field with no baseline value stays as projected (withheld, or the
// observed candidates of ips). a is not modified.
func keepVerified(a, b Asset) Asset {
	if len(a.Conflicts) == 0 {
		return a
	}
	cs := append([]FieldConflict{}, a.Conflicts...)
	ports := append([]Port{}, a.Ports...)
	var tls *TLSInfo
	if a.TLS != nil {
		t := *a.TLS
		tls = &t
	}
	bp := map[string]Port{}
	for _, p := range b.Ports {
		bp[p.key()] = p
	}
	// A field the baseline itself holds withheld was never verified: there is no value to keep, and it stays
	// withheld until a consensus establishes it (firstVerified).
	unverified := map[string]bool{}
	for _, c := range b.Conflicts {
		if c.Projected == ConflictWithheld {
			unverified[c.Field+"|"+Port{Port: c.Port, Proto: c.Proto}.key()] = true
		}
	}
	for i, c := range cs {
		if unverified[c.Field+"|"+Port{Port: c.Port, Proto: c.Proto}.key()] {
			continue
		}
		switch c.Field {
		case "ips":
			a.IPs = append([]string{}, b.IPs...)
		case "ports[].service", "ports[].version":
			k := Port{Port: c.Port, Proto: c.Proto}.key()
			old, ok := bp[k]
			if !ok {
				continue
			}
			for j := range ports {
				if ports[j].key() != k {
					continue
				}
				if c.Field == "ports[].service" {
					ports[j].Service = old.Service
				} else {
					ports[j].Version = old.Version
				}
			}
		case "tls.fingerprint", "tls.not_after":
			if b.TLS == nil {
				continue
			}
			if tls == nil {
				tls = &TLSInfo{}
			}
			if c.Field == "tls.fingerprint" {
				tls.Fingerprint = b.TLS.Fingerprint
			} else {
				tls.NotAfter = b.TLS.NotAfter
			}
		default:
			continue
		}
		cs[i].Projected = ConflictLastVerified
	}
	a.Ports, a.TLS, a.Conflicts = ports, tls, cs
	return a
}

// firstVerified returns a copy of the baseline b in which every field b
// marks ConflictWithheld (in conflict, never verified) and the current a no
// longer marks takes a's value, so that its first verified value makes no
// change event (#561). b is not modified.
func firstVerified(b, a Asset) Asset {
	cur := map[string]bool{}
	for _, c := range a.Conflicts {
		cur[c.Field+"|"+Port{Port: c.Port, Proto: c.Proto}.key()] = true
	}
	var ports []Port
	var tls *TLSInfo
	for _, c := range b.Conflicts {
		k := Port{Port: c.Port, Proto: c.Proto}.key()
		if c.Projected != ConflictWithheld || cur[c.Field+"|"+k] {
			continue
		}
		switch c.Field {
		case "ports[].service", "ports[].version":
			if ports == nil {
				ports = append([]Port{}, b.Ports...)
			}
			for _, ap := range a.Ports {
				if ap.key() != k {
					continue
				}
				for i := range ports {
					if ports[i].key() != k {
						continue
					}
					if c.Field == "ports[].service" {
						ports[i].Service = ap.Service
					} else {
						ports[i].Version = ap.Version
					}
				}
			}
		case "tls.fingerprint", "tls.not_after":
			if a.TLS == nil {
				continue
			}
			if tls == nil {
				tls = &TLSInfo{}
				if b.TLS != nil {
					*tls = *b.TLS
				}
			}
			if c.Field == "tls.fingerprint" {
				tls.Fingerprint = a.TLS.Fingerprint
			} else {
				tls.NotAfter = a.TLS.NotAfter
			}
		}
	}
	if ports != nil {
		b.Ports = ports
	}
	if tls != nil {
		b.TLS = tls
	}
	return b
}
