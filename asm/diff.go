package asm

import (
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
// (missed_runs reset to 0, first_seen carried over). Absent from a complete
// run -> missed_runs+1; once it reaches RemovalAfterRuns the asset is reported
// removed and dropped from the inventory, before that it is reported as
// pending. Absent from a partial run -> kept unchanged. The current slice is
// not modified.
func Diff(baseline, current Snapshot, opts DiffOptions) Result {
	n := opts.RemovalAfterRuns
	if n < 1 {
		n = DefaultRemovalRuns
	}
	ch := Changes{
		Complete:         opts.Complete,
		RemovalAfterRuns: n,
		Initial:          len(baseline.Assets) == 0 && len(baseline.Findings) == 0,
	}
	var res Result

	base := indexAssets(baseline.Assets)
	cur := indexAssets(current.Assets)

	for _, key := range sortedKeys(cur) {
		a := cur[key]
		b, existed := base[key]
		if !existed {
			if !a.ThirdParty {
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
			diffAsset(&ch, key, b, a, opts.Complete)
		}
		if a.LastSeen.IsZero() || !opts.Now.IsZero() {
			a.LastSeen = opts.Now
		}
		a.MissedRuns = 0
		res.Assets = append(res.Assets, a)
	}

	for _, key := range sortedKeys(base) {
		if _, seen := cur[key]; seen {
			continue
		}
		b := base[key]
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
		if opts.Complete {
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
		reconcile(&ch, cur, opts)
	}

	res.Changes = ch.normalised()
	return res
}

// reconcile fills the two inventory reconciliation lists from the observed
// assets of the current run.
func reconcile(ch *Changes, cur map[string]Asset, opts DiffOptions) {
	inv := map[string]bool{}
	for _, e := range opts.Inventory {
		if k, _, ok := NormalizeHost(e); ok {
			inv[k] = true
		}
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
		if !matched {
			ch.ShadowITCandidates = append(ch.ShadowITCandidates, key)
		}
	}
	if !opts.Complete {
		return
	}
	for _, k := range sortedKeys(inv) {
		if !seen[k] {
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

func diffAsset(ch *Changes, key string, b, a Asset, complete bool) {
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
	for _, k := range sortedKeys(ap) {
		p := ap[k]
		old, had := bp[k]
		if !had {
			ch.OpenedPorts = append(ch.OpenedPorts, PortRef{Asset: key, Port: p.Port, Proto: p.proto()})
			continue
		}
		if old.Service != p.Service || old.Version != p.Version {
			ch.VersionChanges = append(ch.VersionChanges, VersionChange{
				Asset: key, Port: p.Port, Proto: p.proto(),
				FromService: old.Service, ToService: p.Service,
				FromVersion: old.Version, ToVersion: p.Version,
			})
		}
	}
	if complete {
		for _, k := range sortedKeys(bp) {
			if _, still := ap[k]; !still {
				p := bp[k]
				ch.ClosedPorts = append(ch.ClosedPorts, PortRef{Asset: key, Port: p.Port, Proto: p.proto()})
			}
		}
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
		add("issuer", bt.Issuer, at.Issuer)
		add("not_after", fmtTime(bt.NotAfter), fmtTime(at.NotAfter))
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
