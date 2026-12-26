package server

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// assets.json as a projection of the durable model (#386 [ASM-CORE-M3], parent #246 step 4, ADR 0022 C7).
//
// asmProjectAssets builds, from the observations one run wrote to the inventory tables (#383, #384), the assets that run
// observed, in the shape of assets.json (asm.Asset). It is the durable counterpart of the run's buffer snapshot, the
// "current" input of asm.Diff; asm.MarshalAssets renders it deterministically (sorted, byte-stable for the same model
// state). The contract is schema and semantic compatibility with the buffer, not byte compatibility.
//
// What the durable model reproduces, and so what the projection fills:
//
//	host, ownership, third_party, external_hosting  the asset row (its newest classification, #383)
//	ips                                             dns_a and dns_aaaa of the run; for an IP literal the literal itself
//	                                                (the guard does not resolve a literal; its key, not a stored value)
//	ports[].port, ports[].proto                     port_open of the run, one entry per (port, transport) over all addresses
//	ports[].service                                 service (observed) of the endpoint, else service_hint (inferred)
//	tls.fingerprint, tls.not_after, tls.protocols,  tls of the run (ciphers: the suite each accepted version
//	tls.ciphers                                     negotiated, a fixed vocabulary, #386)
//	http.status                                     final_status of the run's http (the final same-host hop); without it,
//	                                                status when redirect_count is 0, else not retained (D1, #386)
//	http.requested_status                           status of the run's http (the response to the requested URL)
//	first_seen                                      the earliest observed_at of the run for the asset: the start of the
//	                                                presence epoch when it is new to the baseline (Diff keeps the
//	                                                baseline's otherwise); for an imported legacy run the asset row's
//	last_seen                                       the newest observed_at of the run for the asset
//	conflicts                                       the conflict-sensitive fields its sources disagree on, with every
//	                                                competing value and its provenance (#561)
//	not_retained                                    ports[].version for an asset with ports, tls.issuer for one with TLS:
//	                                                values the model never holds, which Diff reads as unknown (#386)
//	(candidates)                                    host, ips, ownership unverified, third_party, external_hosting and
//	                                                first/last seen of the run's stored candidates (asm_candidates.go)
//
// assets.json is asm.Diff(baseline, current).Assets; the projection is the durable counterpart of current only, so
// first_seen, last_seen, missed_runs and the carry-over of baseline entries are stamped by Diff whichever input it gets.
// The producer (#386): asmFinalize writes assets.json and changes.json as Diff over this projection, read in the
// finalize transaction (asmProjectRunTx); asmRecoverInterrupted (asm_salvage.go) writes a recovered run's the same way
// from the pool. What the projection gives up against the former buffer producer (asmProjectionAccepted in
// asm_legacy_import_test.go, with the classification of each; asmProjectionBlockers stays empty). Decided (ADR 0022
// section 2.4, "C7 bounds and non-retained values"): candidates (stored at finalize as unverified metadata),
// ports[].version and tls.issuer (not retained, marked not_retained, which Diff reads as unknown), and first_seen (the
// presence epoch, as the buffer has it). Decided by the owner on #386 of 2026-12-23 ("C7 listed record for an owned IP
// literal"): an owned IP literal has no row before its first stored observation and is no asset of the projection until
// then; the run's listing of it is read back from asm_listed_addresses into asmProjection.Listed, and the buffer applies
// the same rule (asm.SplitListed, asm_listed.go: the live view and a failed run's salvage). Accepted (c) omissions,
// which no consumer decides anything from: tls.subject, tls.sans, http.title, http.server, http.headers,
// http.redirects, and the protocols and suites of a cut TLS sweep. The parity test (Diff over the buffer against Diff
// over the projection, assets and changes) stays as the regression of the switch: it fails when a difference appears
// that is not accepted, or an accepted one disappears.
//
// Observed and inferred stay apart: assets.json has one service field, so the projection reports in Inferred every
// value it filled from an inferred observation (service_hint), and never lets an inferred value replace an observed one.
//

// Several sources (#542, #561, ADR 0022 C7): the model keeps every source's observation of a subject and kind side by
// side, and the projection reads them all. How each field combines them is fixed in asmProjectionFields; nothing ever
// names a source or ranks one above another, and neither a newer observed_at nor a smaller source name is evidence
// of truth.
//   - A descriptive field is display-only (no code decides anything from it, audited for #561). It follows the
//     newest-wins rule below, where the source in byte order only breaks an exact tie of observed_at on the same
//     endpoint, so that the result is deterministic.
//   - A lifecycle field decides existence, coverage, finding identity, absence or remediation, scope, or a change
//     event (version_changes, certificate_changes). It is never newest-wins. Either its sources cannot disagree (the
//     one schedule-wide asset row; a presence with no value), or it is conflict-sensitive: the observations of one
//     subject (the asset for ips, the endpoint for the others) and kind by several sources are compared after
//     canonicalization (asmCanonical), and where they differ the asset gets an asm.FieldConflict with every competing
//     value, its source and its observed_at (bounded, sorted). A source that has no row, or a row without the field,
//     reported nothing: unknown is no disagreement, and observations of different subjects (two addresses of one port)
//     are complementary, not competing. No winner is picked: a conflicting scalar is withheld (empty) and asm.Diff
//     keeps the last verified baseline value; conflicting ips stay the union, labelled as observed candidates
//     (asm.ConflictObservedCandidates), never an authoritative resolved set and never a reason to widen scope
//     (asmObservationsInScope leaves an asset out when any source reported an address outside it).
//
// A run with one source never has a conflict, so its assets.json is byte-identical to the output before #561
// (conflicts is omitted while empty). The marker is additive (ADR 0022 C7): a consumer that ignores it keeps working,
// and the marker itself is the evidence of the disagreement. asm.ParseSnapshot knows the field; a binary from before
// #561 would refuse a file that carries it. Since the producer switch (#386) a complete run, a baseline, can carry it
// (and not_retained): a downgrade past the switch reads such a baseline as unreadable, and nothing resets it; the way
// back is the pre-upgrade backup (docs/schema-upgrade.md, "Going back below the producer switch").

// asmFieldClass is the class of a field the projection fills (#561).
type asmFieldClass string

const (
	// asmFieldDescriptive: display-only; nothing decides anything from it.
	asmFieldDescriptive asmFieldClass = "descriptive"
	// asmFieldLifecycle: used for existence, coverage, finding identity, absence or remediation, authorization and
	// scope, or a change event. Never newest-wins.
	asmFieldLifecycle asmFieldClass = "lifecycle"
)

// asmFieldMerge is how the projection combines the observations of several sources for one field.
type asmFieldMerge string

const (
	asmMergeAssetRow asmFieldMerge = "asset_row" // one schedule-wide asset row joined onto every observation: one value
	asmMergeLatest   asmFieldMerge = "latest"    // the newest observed_at of the run (an aggregate, no source picked)
	asmMergePresence asmFieldMerge = "presence"  // present when any source observed it; the kind carries no value
	asmMergeConflict asmFieldMerge = "conflict"  // compared per subject; a disagreement is marked with its candidates
	asmMergeNewest   asmFieldMerge = "newest"    // observed over inferred, newest, smallest endpoint key, then source
	asmMergeMarker   asmFieldMerge = "marker"    // derived from the asmMergeConflict fields, not from one observation
	asmMergeEarliest asmFieldMerge = "earliest"  // the earliest observed_at of the run (an aggregate, no source picked)
)

// asmProjectedField is the class of one projected field and how its sources combine. valueless marks a
// conflict-sensitive field whose value the projection does not fill (only its conflict marker).
type asmProjectedField struct {
	class     asmFieldClass
	merge     asmFieldMerge
	valueless bool
}

// asmProjectionFields is the reviewed table of every assets.json field the projection fills or marks, by JSON path
// (#561). There is no default class: TestASMProjectionFieldTable fails when the projection fills a field missing here.
// A lifecycle field is never asmMergeNewest, a descriptive one never asmMergeConflict.
var asmProjectionFields = map[string]asmProjectedField{
	// host is Asset.Key: the identity Diff matches assets, findings (Finding.Asset) and inventory entries by. It comes
	// from the asset row, so sources cannot disagree on it.
	"host": {class: asmFieldLifecycle, merge: asmMergeAssetRow},
	// ownership decides scope (an unverified asset is not the organisation's) and feeds ownership_changes. Asset row.
	"ownership": {class: asmFieldLifecycle, merge: asmMergeAssetRow},
	// third_party gates removal: Diff never reports a third-party asset new, removed or pending. Asset row.
	"third_party": {class: asmFieldLifecycle, merge: asmMergeAssetRow},
	// external_hosting is "information only" in Diff today, but it is the output of the scope classification (an owned
	// name on addresses outside the owned networks), so it is classified lifecycle as the conservative choice. Asset
	// row: sources cannot disagree on it.
	"external_hosting": {class: asmFieldLifecycle, merge: asmMergeAssetRow},
	// first_seen is display bookkeeping: Diff replaces it with the baseline's value for a known asset. For a new one it
	// is the start of the presence epoch (ADR 0022 C7): the earliest observed_at of the run over every source, an
	// aggregate rather than a pick; an imported legacy run keeps the asset row's (the artifact's) value.
	"first_seen": {class: asmFieldDescriptive, merge: asmMergeEarliest},
	// last_seen is display bookkeeping (Diff stamps it from its clock when it has one); the newest observed_at of the
	// run over every source, an aggregate rather than a pick.
	"last_seen": {class: asmFieldDescriptive, merge: asmMergeLatest},
	// ips: the run's scope is decided on the addresses (asmObservationsInScope) and Diff matches inventory entries by
	// them (shadow_it_candidates, possibly_decommissioned); every endpoint fact of the host is located by them.
	// Conflict-sensitive per address kind (dns_a, dns_aaaa); the value is the union, labelled observed candidates.
	"ips": {class: asmFieldLifecycle, merge: asmMergeConflict},
	// ports[].port and ports[].proto: an open port exists when a completed dial recorded port_open. Diff closes a port
	// on its absence. port_open has no value fields, so sources cannot disagree on a port; a source without a row is no
	// observation, not a disagreeing one, and the presence is the union.
	"ports[].port":  {class: asmFieldLifecycle, merge: asmMergePresence},
	"ports[].proto": {class: asmFieldLifecycle, merge: asmMergePresence},
	// ports[].service drives version_changes and the service-absence rule (ADR 0022 C3). Conflict-sensitive per
	// endpoint, among the observations of the strongest basis there (an inferred hint never competes with an observed
	// name: that is the basis of an observation, not a source rank).
	"ports[].service": {class: asmFieldLifecycle, merge: asmMergeConflict},
	// ports[].version drives version_changes. The projection fills no version (#386 blocker), but two sources' service
	// observations with different versions of one endpoint are still a conflict, so the marker carries them.
	"ports[].version": {class: asmFieldLifecycle, merge: asmMergeConflict, valueless: true},
	// tls.fingerprint and tls.not_after drive certificate_changes. Conflict-sensitive per endpoint.
	"tls.fingerprint": {class: asmFieldLifecycle, merge: asmMergeConflict},
	"tls.not_after":   {class: asmFieldLifecycle, merge: asmMergeConflict},
	// tls.protocols and tls.ciphers: display-only. No Go code and no web view reads them from assets.json (audited for
	// #561: Diff compares fingerprint, issuer and not_after only; TLS findings come from the inspection's own output).
	"tls.protocols": {class: asmFieldDescriptive, merge: asmMergeNewest},
	"tls.ciphers":   {class: asmFieldDescriptive, merge: asmMergeNewest},
	// http.status (the final same-host hop) and http.requested_status (the requested URL's response): display-only; no
	// Diff rule, finding or view decides anything from them (owner decision D1 on #386, asmProjectHTTP).
	"http.status":           {class: asmFieldDescriptive, merge: asmMergeNewest},
	"http.requested_status": {class: asmFieldDescriptive, merge: asmMergeNewest},
	// conflicts is the marker of this table's asmMergeConflict fields.
	"conflicts": {class: asmFieldLifecycle, merge: asmMergeMarker},
	// not_retained marks the fields the model never holds (ports[].version, tls.issuer): Diff reports no change of a
	// marked field (ADR 0022 C7). Derived from the presence of ports and TLS, not from one observation.
	"not_retained": {class: asmFieldLifecycle, merge: asmMergeMarker},
}

// asmProjection is the projection of one run.
type asmProjection struct {
	Assets []asm.Asset
	// Inferred lists the values taken from an inferred observation, as "host port/transport service=name".
	Inferred []string
	// CandidatesUnknown: a baseline candidate may be missing from the run's stored candidates without being absent
	// (asmCandidatesUnknown); a diff over this projection passes it as asm.DiffOptions.CandidatesUnknown.
	CandidatesUnknown bool
	// Listed are the keys of the owned IP literals the run listed (asm_listed_addresses) that the projection has no asset
	// for: listed without a qualifying observation. A diff over this projection passes them as asm.DiffOptions.Listed,
	// as asmFinalize does for the buffer (asm_listed.go). They are never an asset of the projection.
	Listed []string
	// TruncatedIPs are the keys of the assets whose ips a stored dns_a or dns_aaaa observation holds truncated (its
	// omitted field, owner decision D3-a on #386), sorted. A diff over this projection passes them as
	// asm.DiffOptions.TruncatedIPs, at finalize and at recovery: an omitted address is not absent.
	TruncatedIPs []string
	// open are the endpoints of owned assets the run stored a port_open for: what a finalize checks against the run's
	// last scan of each address (asmRunBuf.divergedLocked, review B1).
	open []asmOpenEndpoint
}

// asmProjectAssets is the assets.json view of what run runID of schedule scheduleID observed, from the durable model.
func (s *Server) asmProjectAssets(ctx context.Context, scheduleID, runID int64) ([]asm.Asset, error) {
	p, err := s.asmProjectRun(ctx, scheduleID, runID)
	if err != nil {
		return nil, err
	}
	return p.Assets, nil
}

func (s *Server) asmProjectRun(ctx context.Context, scheduleID, runID int64) (asmProjection, error) {
	pg := s.m.pg
	return asmProjectFrom(asmProjectionReader{
		observations: func() ([]db.ASMRunObservation, error) { return pg.ListASMRunObservations(ctx, scheduleID, runID) },
		candidates: func() ([]db.ASMRunCandidate, *db.ASMCandidateNotice, error) {
			return pg.ListASMRunCandidates(ctx, scheduleID, runID)
		},
		listed: func() ([]db.ASMRunListed, error) { return pg.ListASMRunListed(ctx, scheduleID, runID) },
	})
}

// asmProjectRunTx is the projection of the run locked by t, read in t: the producer of assets.json at finalize
// (asmFinalize). It reads the candidates and the listing t stored before it commits, and the observations as one
// consistent cut (db.ASMRunTx.RunObservations). rt.projectTx replaces it in tests.
func (s *Server) asmProjectRunTx(t *db.ASMRunTx) (asmProjection, error) {
	if f := s.asmRT().projectTx; f != nil {
		return f(t)
	}
	return asmProjectFrom(asmProjectionReader{observations: t.RunObservations, candidates: t.RunCandidates, listed: t.RunListed})
}

// asmProjectTxReader builds the projection of the run a finalize transaction holds; nil in the runtime means
// asmProjectRunTx's own read.
type asmProjectTxReader func(*db.ASMRunTx) (asmProjection, error)

// asmProjectionReader reads the durable rows of one run: on the pool (asmProjectRun) or in the run's transaction
// (asmProjectRunTx).
type asmProjectionReader struct {
	observations func() ([]db.ASMRunObservation, error)
	candidates   func() ([]db.ASMRunCandidate, *db.ASMCandidateNotice, error)
	listed       func() ([]db.ASMRunListed, error)
}

func asmProjectFrom(r asmProjectionReader) (asmProjection, error) {
	obs, err := r.observations()
	if err != nil {
		return asmProjection{}, err
	}
	cands, notice, err := r.candidates()
	if err != nil {
		return asmProjection{}, err
	}
	listed, err := r.listed()
	if err != nil {
		return asmProjection{}, err
	}
	p := asmProject(obs, cands...)
	p.CandidatesUnknown = asmCandidatesUnknown(notice)
	p.Listed = asmProjectedListed(listed, p.Assets)
	return p, nil
}

// asmCandidatesUnknown reports whether a baseline candidate's absence from a run's stored candidates is, on its own,
// no evidence of anything: when the run stored no record (a recovered run, a run before the candidate tables, an
// unreadable baseline), when the record was refused, when some candidates were unstorable (one of them can be a
// baseline reference), or when the record was truncated by the per-run cap. A truncated record kept every baseline
// reference (asm.SelectCandidates selects them first or refuses), but the owner decided (Q-A on #386, 2026-12-23) that
// a candidate's absence from a truncated set must not, on its own, count a miss. asmFinalize diffs its projection with
// this value, read from the notice it has just stored.
func asmCandidatesUnknown(n *db.ASMCandidateNotice) bool {
	return n == nil || n.Refused || n.Unstorable > 0 || n.Truncated > 0
}

// asmConflictSubject is one subject and conflict-sensitive field of an asset whose sources are compared.
type asmConflictSubject struct {
	field   string // assets.json path, as asmProjectionFields
	port    int    // for a ports[] field: the port and transport (key of the asset's port)
	proto   string
	subject string // the asset kind for ips (dns_a, dns_aaaa), else the endpoint key
	basis   string // service: the basis tier compared (observed, inferred)
}

// asmCanonical is one source's canonical value of a conflict-sensitive field of a subject.
type asmCanonical struct {
	vals []string
	at   time.Time
}

// asmProject is the pure projection of a run's observations (in the order db.ListASMRunObservations returns them) and
// of its stored candidates (unverified metadata: host, addresses and classification, no port, TLS or HTTP; a host the
// observations have is not a candidate).
// Where several observations of the run fill one descriptive value (a port probed on two addresses, or two sources of
// one fact), the observed one wins over the inferred one, then the newest, then the smallest endpoint key, then the
// smallest source in byte order, so the single values do not depend on row order. A conflict-sensitive value whose
// sources disagree on one subject is withheld and marked instead (see asmProjectionFields).
func asmProject(obs []db.ASMRunObservation, cands ...db.ASMRunCandidate) asmProjection {
	type portAcc struct {
		port      asm.Port
		svcBasis  string
		svcAt     time.Time
		svcKey    string
		svcSrc    string
		inferred  bool
		hasPortOp bool
	}
	type assetAcc struct {
		a      asm.Asset
		v4, v6 []string
		ports  map[string]*portAcc
		tlsAt  time.Time
		tlsKey string
		tlsSrc string
		httpAt time.Time
		httpK  string
		httpS  string
		// cands is, per subject of a conflict-sensitive field, each source's canonical value (#561).
		cands map[asmConflictSubject]map[string]asmCanonical
		// runFirst is the earliest observed_at of the run; imported is true while every observation is a legacy import.
		runFirst time.Time
		imported bool
		// truncated: a dns_a or dns_aaaa observation left addresses out (its omitted field, owner decision D3-a on #386).
		truncated bool
		// httpFinalUnknown: the projected http observation followed a redirect and holds no final_status (an observation
		// written before owner decision D1 on #386): its http.status is not retained, never the root's.
		httpFinalUnknown bool
	}
	newer := func(at time.Time, key, src string, curAt time.Time, curKey, curSrc string) bool {
		return at.After(curAt) || (at.Equal(curAt) && (curKey == "" || key < curKey || (key == curKey && src < curSrc)))
	}
	byHost := map[string]*assetAcc{}
	var order []string
	// cutOnly: hosts with a dns_a or dns_aaaa observation whose every address was left out (an empty addrs with omitted,
	// owner decision D3-a.2). Such an observation makes nothing present: it only names an asset that other observations
	// make present as truncated.
	cutOnly := map[string]bool{}
	var open []asmOpenEndpoint
	for _, o := range obs {
		if (o.Kind == "dns_a" || o.Kind == "dns_aaaa") && len(asmFieldStrings(o.Fields["addrs"])) == 0 {
			if asmFieldPositive(o.Fields["omitted"]) {
				cutOnly[o.Host] = true
			}
			continue
		}
		acc := byHost[o.Host]
		if acc == nil {
			acc = &assetAcc{a: asm.Asset{Host: o.Host, Ownership: o.Ownership, ThirdParty: o.ThirdParty,
				ExternalHosting: o.ExternalHosting, FirstSeen: o.AssetFirstSeen}, ports: map[string]*portAcc{},
				cands: map[asmConflictSubject]map[string]asmCanonical{}, runFirst: o.ObservedAt, imported: true}
			byHost[o.Host] = acc
			order = append(order, o.Host)
		}
		if o.ObservedAt.Before(acc.runFirst) {
			acc.runFirst = o.ObservedAt
		}
		acc.imported = acc.imported && o.Source == db.ASMLegacyImportSource
		if o.ObservedAt.After(acc.a.LastSeen) {
			acc.a.LastSeen = o.ObservedAt
		}
		// candidate records source o.Source's canonical value of a field of a subject; a source with no value for the
		// field (vals empty) reported nothing and records nothing.
		candidate := func(subj asmConflictSubject, vals []string) {
			if len(vals) == 0 {
				return
			}
			m := acc.cands[subj]
			if m == nil {
				m = map[string]asmCanonical{}
				acc.cands[subj] = m
			}
			if cur, ok := m[o.Source]; ok {
				vals = asmCanonicalSet(append(slices.Clone(cur.vals), vals...))
			}
			m[o.Source] = asmCanonical{vals: vals, at: o.ObservedAt}
		}
		endpoint := func(field string) asmConflictSubject {
			return asmConflictSubject{field: field, port: o.Port, proto: strings.ToLower(o.Transport), subject: o.EndpointKey}
		}
		pk := func() *portAcc {
			k := strings.ToLower(o.Transport) + "/" + strconv.Itoa(o.Port)
			p := acc.ports[k]
			if p == nil {
				p = &portAcc{port: asm.Port{Port: o.Port, Proto: o.Transport}}
				acc.ports[k] = p
			}
			return p
		}
		switch o.Kind {
		case "dns_a", "dns_aaaa":
			vals := asmFieldStrings(o.Fields["addrs"])
			if o.Kind == "dns_a" {
				acc.v4 = asmAppendUnique(acc.v4, vals...)
			} else {
				acc.v6 = asmAppendUnique(acc.v6, vals...)
			}
			candidate(asmConflictSubject{field: "ips", subject: o.Kind}, asmCanonicalSet(vals))
			acc.truncated = acc.truncated || asmFieldPositive(o.Fields["omitted"])
		case "port_open":
			pk().hasPortOp = true
			if o.Ownership == asm.OwnershipOwned && o.IP.IsValid() {
				open = append(open, asmOpenEndpoint{asset: o.Host, ip: o.IP, port: o.Port, proto: asmPortProto(asm.Port{Proto: o.Transport})})
			}
		case "service", "service_hint":
			p := pk()
			name, _ := o.Fields["name"].(string)
			if name == "" {
				continue
			}
			svc := endpoint("ports[].service")
			svc.basis = o.Basis
			candidate(svc, asmCanonicalScalar(strings.ToLower(name)))
			if v, _ := o.Fields["version"].(string); v != "" {
				ver := endpoint("ports[].version")
				ver.basis = o.Basis
				candidate(ver, asmCanonicalScalar(v))
			}
			observed := o.Basis == "observed"
			switch {
			case p.svcBasis == "observed" && !observed:
				continue // an inferred name never replaces an observed one
			case p.svcBasis == o.Basis && !newer(o.ObservedAt, o.EndpointKey, o.Source, p.svcAt, p.svcKey, p.svcSrc):
				continue
			}
			p.port.Service, p.svcBasis, p.svcAt, p.svcKey, p.svcSrc, p.inferred = name, o.Basis, o.ObservedAt, o.EndpointKey, o.Source, !observed
		case "tls":
			fp, _ := o.Fields["fingerprint"].(string)
			candidate(endpoint("tls.fingerprint"), asmCanonicalScalar(strings.ToLower(fp)))
			var na time.Time
			if s, ok := o.Fields["not_after"].(string); ok {
				if t, err := time.Parse(time.RFC3339, s); err == nil {
					na = t.UTC()
					candidate(endpoint("tls.not_after"), []string{na.Format(time.RFC3339)})
				}
			}
			if !newer(o.ObservedAt, o.EndpointKey, o.Source, acc.tlsAt, acc.tlsKey, acc.tlsSrc) {
				continue
			}
			t := &asm.TLSInfo{Protocols: asmFieldStrings(o.Fields["protocols"]), Ciphers: asmFieldStrings(o.Fields["ciphers"]),
				Fingerprint: fp, NotAfter: na}
			acc.a.TLS, acc.tlsAt, acc.tlsKey, acc.tlsSrc = t, o.ObservedAt, o.EndpointKey, o.Source
		case "http":
			if !newer(o.ObservedAt, o.EndpointKey, o.Source, acc.httpAt, acc.httpK, acc.httpS) {
				continue
			}
			h, finalKnown := asmProjectHTTP(o.Fields)
			acc.a.HTTP, acc.httpAt, acc.httpK, acc.httpS = h, o.ObservedAt, o.EndpointKey, o.Source
			acc.httpFinalUnknown = !finalKnown
		}
	}
	out := asmProjection{open: open}
	for _, h := range order {
		acc := byHost[h]
		acc.a.IPs = append(append([]string{}, acc.v4...), acc.v6...)
		if !acc.imported {
			// The start of the presence epoch (ADR 0022 C7): Diff keeps the baseline's first_seen for an asset that stayed
			// present. The durable first sighting stays on the asset row. An imported run keeps its artifact's value.
			acc.a.FirstSeen = acc.runFirst
		}
		if _, lit, ok := asm.NormalizeHost(acc.a.Host); ok && lit.IsValid() && len(acc.a.IPs) == 0 {
			// An IP literal is not resolved: the guard's one address of it is the literal itself (asm.Guard.Check), and
			// that is what the buffer records as its ips. It is the asset's key, not an observed value.
			acc.a.IPs = []string{lit.String()}
		}
		acc.a.Conflicts = asmConflicts(acc.cands)
		for _, c := range acc.a.Conflicts {
			// No winner: a conflicting scalar is withheld (asm.Diff keeps the last verified baseline value); ips stay
			// the union of the observed candidates.
			switch c.Field {
			case "ips":
				// The observed candidates in canonical order (IPv4, then IPv6, each sorted), not in the order the
				// sources happened to be read: no candidate comes first because of its source.
				acc.a.IPs = append(asmCanonicalSet(acc.v4), asmCanonicalSet(acc.v6)...)
			case "ports[].service":
				if p := acc.ports[c.Proto+"/"+strconv.Itoa(c.Port)]; p != nil {
					p.port.Service, p.inferred = "", false
				}
			case "tls.fingerprint":
				if acc.a.TLS != nil {
					acc.a.TLS.Fingerprint = ""
				}
			case "tls.not_after":
				if acc.a.TLS != nil {
					acc.a.TLS.NotAfter = time.Time{}
				}
			}
		}
		acc.a.Ports = []asm.Port{}
		keys := make([]string, 0, len(acc.ports))
		for k, p := range acc.ports {
			if p.hasPortOp { // a service, tls or http row alone does not open a port: only a completed dial does
				keys = append(keys, k)
			}
		}
		slices.SortFunc(keys, func(a, b string) int {
			pa, pb := acc.ports[a].port, acc.ports[b].port
			if pa.Port != pb.Port {
				return pa.Port - pb.Port
			}
			return strings.Compare(pa.Proto, pb.Proto)
		})
		for _, k := range keys {
			p := acc.ports[k]
			acc.a.Ports = append(acc.a.Ports, p.port)
			if p.inferred {
				out.Inferred = append(out.Inferred, acc.a.Host+" "+strconv.Itoa(p.port.Port)+"/"+p.port.Proto+" service="+p.port.Service)
			}
		}
		if len(acc.a.Ports) > 0 {
			acc.a.NotRetained = append(acc.a.NotRetained, asm.NotRetainedVersion)
		}
		if acc.a.HTTP != nil && acc.httpFinalUnknown {
			acc.a.NotRetained = append(acc.a.NotRetained, asm.NotRetainedHTTPStatus)
		}
		if acc.a.TLS != nil {
			acc.a.NotRetained = append(acc.a.NotRetained, asm.NotRetainedIssuer)
		}
		out.Assets = append(out.Assets, acc.a)
		if acc.truncated || cutOnly[h] {
			out.TruncatedIPs = append(out.TruncatedIPs, acc.a.Key())
		}
	}
	for _, c := range cands {
		if _, ok := byHost[c.Host]; ok {
			continue // observed as owned in this run: not a candidate
		}
		var ips []string
		if len(c.IPs) > 0 {
			ips = slices.Clone(c.IPs)
		}
		out.Assets = append(out.Assets, asm.Asset{Host: c.Host, IPs: ips, Ownership: asm.OwnershipUnverified, ThirdParty: c.ThirdParty,
			ExternalHosting: c.ExternalHosting, FirstSeen: c.ObservedAt, LastSeen: c.ObservedAt})
	}
	slices.SortStableFunc(out.Assets, func(a, b asm.Asset) int { return strings.Compare(a.Key(), b.Key()) })
	slices.Sort(out.TruncatedIPs)
	return out
}

// asmConflicts turns the per-subject candidates of one asset into its conflict markers (#561): a subject whose
// sources' canonical values differ is a conflict of its field. For ports[].service and ports[].version only the
// strongest basis present on the endpoint competes. The conflicts of one field (and port) over several subjects are
// one marker with every competing candidate. Deterministic: sorted by field, port, transport; candidates by asm.
func asmConflicts(cands map[asmConflictSubject]map[string]asmCanonical) []asm.FieldConflict {
	type fkey struct {
		field string
		port  int
		proto string
	}
	observedAt := map[asmConflictSubject]bool{}
	for s := range cands {
		if s.basis == "observed" {
			k := s
			k.basis = ""
			observedAt[k] = true
		}
	}
	merged := map[fkey][]asm.ConflictCandidate{}
	for s, bySrc := range cands {
		if s.basis == "inferred" {
			k := s
			k.basis = ""
			if observedAt[k] {
				continue // an inferred hint never competes with an observed value of the endpoint
			}
		}
		if len(bySrc) < 2 {
			continue
		}
		distinct := map[string]bool{}
		for _, c := range bySrc {
			distinct[strings.Join(c.vals, "\x00")] = true
		}
		if len(distinct) < 2 {
			continue // agreement after canonicalization
		}
		k := fkey{s.field, s.port, s.proto}
		for src, c := range bySrc {
			merged[k] = append(merged[k], asm.ConflictCandidate{Source: src, ObservedAt: c.at, Values: c.vals})
		}
	}
	if len(merged) == 0 {
		return nil
	}
	out := make([]asm.FieldConflict, 0, len(merged))
	for k, cs := range merged {
		projected := asm.ConflictWithheld
		if k.field == "ips" {
			projected = asm.ConflictObservedCandidates
		}
		out = append(out, asm.NewFieldConflict(k.field, k.port, k.proto, projected, cs))
	}
	slices.SortFunc(out, func(a, b asm.FieldConflict) int {
		if c := strings.Compare(a.Field, b.Field); c != 0 {
			return c
		}
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Proto, b.Proto)
	})
	return out
}

// asmCanonicalScalar is the canonical form of one scalar value (trimmed; empty is no value). Service names and
// fingerprints are lower-cased by the caller; the database admits only lower-case ones (asmServiceRE, apiDigestRE),
// so an agreed value is projected in one spelling and cannot flip between nights. A version is compared as stored.
func asmCanonicalScalar(v string) []string {
	if v = strings.TrimSpace(v); v == "" {
		return nil
	}
	return []string{v}
}

// asmCanonicalSet is the canonical form of an address set: netip form, sorted, without duplicates; order is never a
// disagreement.
func asmCanonicalSet(vals []string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			v = a.Unmap().String()
		}
		out = append(out, v)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func asmFieldStrings(v any) []string {
	in, _ := v.([]any)
	out := make([]string, 0, len(in))
	for _, e := range in {
		if s, ok := e.(string); ok {
			if a, err := netip.ParseAddr(s); err == nil {
				s = a.String()
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func asmAppendUnique(dst []string, vals ...string) []string {
	for _, v := range vals {
		if !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

// asmFieldPositive reports whether a stored integer field is above zero: a number as the database reads it back (float64)
// or as a writer set it (int, int64).
func asmFieldPositive(v any) bool {
	switch x := v.(type) {
	case float64:
		return x > 0
	case int:
		return x > 0
	case int64:
		return x > 0
	}
	return false
}

// asmProjectHTTP is the http of an http observation's fields (owner decision D1 on #386, 2026-12-25): status is the
// final same-host hop (final_status; the meaning of the released assets.json), requested_status the response to the
// requested URL (status). An observation without final_status (every one written before D1) holds the final status only
// when it followed no redirect (redirect_count 0: the root is the final hop); otherwise the final status is unknown
// (finalKnown false: the caller marks http.status not retained) and is never taken from the root.
func asmProjectHTTP(f map[string]any) (h *asm.HTTPInfo, finalKnown bool) {
	root, _ := f["status"].(float64)
	h = &asm.HTTPInfo{RequestedStatus: int(root)}
	switch final, ok := f["final_status"].(float64); {
	case ok:
		h.Status = int(final)
	case !asmFieldPositive(f["redirect_count"]):
		h.Status = int(root)
	default:
		return h, false
	}
	return h, true
}
