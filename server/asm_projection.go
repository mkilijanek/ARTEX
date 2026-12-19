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
//	http.status                                     http of the run
//	first_seen                                      the asset row's first_seen (schedule-wide)
//	last_seen                                       the newest observed_at of the run for the asset
//	conflicts                                       the lifecycle-relevant fields its sources disagree on (#561)
//
// assets.json is asm.Diff(baseline, current).Assets; the projection is the durable counterpart of current only, so
// first_seen, last_seen, missed_runs and the carry-over of baseline entries are stamped by Diff whichever input it gets.
// What a switched producer would still lack (asmProjectionBlockers and asmProjectionAccepted in
// asm_legacy_import_test.go, with the classification of each, #386). Blockers: unverified candidates and an owned IP
// literal (#384 writes no row for a candidate, and no observation records an IP literal before its first open port);
// ports[].version and tls.issuer (values the model must never hold, but Diff reads an omitted one as a change against a
// baseline that has it); the first_seen of an asset that returns to the baseline after its removal (the durable first
// sighting, where the buffer restarts it). Accepted (c) omissions, which no consumer decides anything from:
// tls.subject, tls.sans, http.title, http.server, http.headers, http.redirects, and the protocols and suites of a cut
// TLS sweep. So asmFinalize keeps writing assets.json from asm.Diff over the buffer, unchanged. The parity test (Diff
// over the buffer against Diff over the projection, assets and changes) fails when a difference appears that is in
// neither list or a listed one disappears, so the lists stay the exact condition of a switch.
// asmRecoverInterrupted (asm_salvage.go) already writes a recovered run's assets.json as Diff over this projection.
//
// Observed and inferred stay apart: assets.json has one service field, so the projection reports in Inferred every
// value it filled from an inferred observation (service_hint), and never lets an inferred value replace an observed one.
//
// Several sources (#542, #561, ADR 0022 C7): the model keeps every source's observation of a subject and kind side by
// side, and the projection reads them all. How each field combines them is fixed by its class in asmProjectionFields;
// nothing ever names a source or ranks one above another.
//   - A descriptive field (a single value) follows the newest-wins rule below. The source in byte order only breaks an
//     exact tie of observed_at on the same endpoint, so that the result is deterministic; it is no preference.
//   - A lifecycle-relevant field is one Diff or the run's scope uses to decide existence, coverage, finding identity,
//     absence or remediation, or authorization. No winner is picked for it. Either its sources cannot disagree (one
//     schedule-wide asset row; a presence with no value), or, where they can (ips), a disagreement after normalization
//     is recorded as an asm.FieldConflict on the asset (asset.conflicts: the field and the sorted, bounded list of the
//     disagreeing sources). The value stays the union of what the sources observed, so nothing is dropped, and
//     asm.Diff treats every fact of a conflicting asset as not qualifying evidence: no removal, port close, service
//     clear or finding resolution, and no MissedRuns increment or reset.
//
// A run with one source never has a conflict, so its assets.json is byte-identical to the output before #561
// (conflicts is omitted while empty). The marker is additive (ADR 0022 C7): a consumer that ignores it keeps working,
// and the marker itself is the evidence of the disagreement. asm.ParseSnapshot knows the field; a binary from before
// #561 would refuse a file that carries it, but only a recovered run (partial, never a baseline) writes assets.json
// from this projection.

// asmFieldClass is the class of a field the projection fills (#561).
type asmFieldClass string

const (
	// asmFieldDescriptive: shown to the operator, compared at most into a change report (version_changes,
	// certificate_changes); never decides existence, coverage, finding identity, absence, remediation or scope.
	asmFieldDescriptive asmFieldClass = "descriptive"
	// asmFieldLifecycle: used for existence, coverage, finding identity, absence or remediation, or authorization and
	// scope. Never newest-wins.
	asmFieldLifecycle asmFieldClass = "lifecycle"
)

// asmFieldMerge is how the projection combines the observations of several sources for one field.
type asmFieldMerge string

const (
	asmMergeAssetRow asmFieldMerge = "asset_row" // one schedule-wide asset row joined onto every observation: one value
	asmMergeLatest   asmFieldMerge = "latest"    // the newest observed_at of the run (an aggregate, no source picked)
	asmMergePresence asmFieldMerge = "presence"  // present when any source observed it; the kind carries no value
	asmMergeConflict asmFieldMerge = "conflict"  // the union of the values; a disagreement is marked, no winner
	asmMergeNewest   asmFieldMerge = "newest"    // observed over inferred, newest, smallest endpoint key, then source
	asmMergeMarker   asmFieldMerge = "marker"    // derived from the asmMergeConflict fields, not from one observation
)

// asmProjectedField is the class of one projected field and how its sources combine.
type asmProjectedField struct {
	class asmFieldClass
	merge asmFieldMerge
}

// asmProjectionFields is the reviewed table of every assets.json field the projection fills, by JSON path (#561).
// There is no default class: TestASMProjectionFieldTable fails when the projection fills a field missing here.
// A lifecycle field is never asmMergeNewest.
var asmProjectionFields = map[string]asmProjectedField{
	// host is Asset.Key: the identity Diff matches assets, findings (Finding.Asset) and inventory entries by. It comes
	// from the asset row, so sources cannot disagree on it.
	"host": {asmFieldLifecycle, asmMergeAssetRow},
	// ownership decides scope (an unverified asset is not the organisation's) and feeds ownership_changes. Asset row.
	"ownership": {asmFieldLifecycle, asmMergeAssetRow},
	// third_party gates removal: Diff never reports a third-party asset new, removed or pending. Asset row.
	"third_party": {asmFieldLifecycle, asmMergeAssetRow},
	// external_hosting is "information only" in Diff today, but it is the output of the scope classification (an owned
	// name on addresses outside the owned networks), so it is classified lifecycle as the conservative choice. Asset
	// row: sources cannot disagree on it.
	"external_hosting": {asmFieldLifecycle, asmMergeAssetRow},
	// first_seen is display bookkeeping: Diff replaces it with the baseline's value for a known asset. Asset row.
	"first_seen": {asmFieldDescriptive, asmMergeAssetRow},
	// last_seen is display bookkeeping (Diff stamps it from its clock when it has one); the newest observed_at of the
	// run over every source, an aggregate rather than a pick.
	"last_seen": {asmFieldDescriptive, asmMergeLatest},
	// ips are the asset's resolved addresses: the run's scope is decided on them (asmObservationsInScope) and Diff
	// matches inventory entries by them (shadow_it_candidates, possibly_decommissioned). Two sources can report
	// different address sets for one name, so a disagreement is a conflict.
	"ips": {asmFieldLifecycle, asmMergeConflict},
	// ports[].port and ports[].proto: an open port exists when a completed dial recorded port_open. Diff closes a port
	// on its absence. port_open has no value fields, so sources cannot disagree on a port; a source without a row is no
	// observation, not a disagreeing one, and the presence is the union.
	"ports[].port":  {asmFieldLifecycle, asmMergePresence},
	"ports[].proto": {asmFieldLifecycle, asmMergePresence},
	// ports[].service: the name reaches Diff only through version_changes, a change report. Its absence (an empty
	// value) is what the service-absence rule (ADR 0022 C3) qualifies, but two sources that name different services
	// both observed a service, so that presence never conflicts. Finding identity takes the component from the
	// finding, not from this field. The observed-over-inferred rule is the basis of an observation, not a source rank.
	"ports[].service": {asmFieldDescriptive, asmMergeNewest},
	// tls.*: certificate and protocol display metadata. Diff compares fingerprint and not_after only into
	// certificate_changes; TLS findings come from the inspection's own output, not from this projection.
	"tls.fingerprint": {asmFieldDescriptive, asmMergeNewest},
	"tls.not_after":   {asmFieldDescriptive, asmMergeNewest},
	"tls.protocols":   {asmFieldDescriptive, asmMergeNewest},
	"tls.ciphers":     {asmFieldDescriptive, asmMergeNewest},
	// http.status: display metadata; no Diff rule reads it.
	"http.status": {asmFieldDescriptive, asmMergeNewest},
	// conflicts is the marker of this table's asmMergeConflict fields. Diff withholds every absence of a marked asset.
	"conflicts": {asmFieldLifecycle, asmMergeMarker},
}

// asmProjection is the projection of one run.
type asmProjection struct {
	Assets []asm.Asset
	// Inferred lists the values taken from an inferred observation, as "host port/transport service=name".
	Inferred []string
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
	obs, err := s.m.pg.ListASMRunObservations(ctx, scheduleID, runID)
	if err != nil {
		return asmProjection{}, err
	}
	return asmProject(obs), nil
}

// asmProject is the pure projection of a run's observations (in the order db.ListASMRunObservations returns them).
// Where several observations of the run fill one descriptive value (a port probed on two addresses, or two sources of
// one fact), the observed one wins over the inferred one, then the newest, then the smallest endpoint key, then the
// smallest source in byte order, so the single values do not depend on row order. A lifecycle value is never picked:
// see asmProjectionFields.
func asmProject(obs []db.ASMRunObservation) asmProjection {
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
		// addrsBySrc is, per address kind (dns_a, dns_aaaa), the normalized address set each source reported (#561).
		addrsBySrc map[string]map[string][]string
		ports      map[string]*portAcc
		tlsAt      time.Time
		tlsKey     string
		tlsSrc     string
		httpAt     time.Time
		httpK      string
		httpS      string
	}
	newer := func(at time.Time, key, src string, curAt time.Time, curKey, curSrc string) bool {
		return at.After(curAt) || (at.Equal(curAt) && (curKey == "" || key < curKey || (key == curKey && src < curSrc)))
	}
	byHost := map[string]*assetAcc{}
	var order []string
	for _, o := range obs {
		acc := byHost[o.Host]
		if acc == nil {
			acc = &assetAcc{a: asm.Asset{Host: o.Host, Ownership: o.Ownership, ThirdParty: o.ThirdParty,
				ExternalHosting: o.ExternalHosting, FirstSeen: o.AssetFirstSeen}, ports: map[string]*portAcc{}}
			byHost[o.Host] = acc
			order = append(order, o.Host)
		}
		if o.ObservedAt.After(acc.a.LastSeen) {
			acc.a.LastSeen = o.ObservedAt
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
			if acc.addrsBySrc == nil {
				acc.addrsBySrc = map[string]map[string][]string{}
			}
			if acc.addrsBySrc[o.Kind] == nil {
				acc.addrsBySrc[o.Kind] = map[string][]string{}
			}
			acc.addrsBySrc[o.Kind][o.Source] = asmAppendUnique(acc.addrsBySrc[o.Kind][o.Source], vals...)
		case "port_open":
			pk().hasPortOp = true
		case "service", "service_hint":
			p := pk()
			name, _ := o.Fields["name"].(string)
			if name == "" {
				continue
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
			if !newer(o.ObservedAt, o.EndpointKey, o.Source, acc.tlsAt, acc.tlsKey, acc.tlsSrc) {
				continue
			}
			t := &asm.TLSInfo{Protocols: asmFieldStrings(o.Fields["protocols"]), Ciphers: asmFieldStrings(o.Fields["ciphers"])}
			t.Fingerprint, _ = o.Fields["fingerprint"].(string)
			if s, ok := o.Fields["not_after"].(string); ok {
				if na, err := time.Parse(time.RFC3339, s); err == nil {
					t.NotAfter = na.UTC()
				}
			}
			acc.a.TLS, acc.tlsAt, acc.tlsKey, acc.tlsSrc = t, o.ObservedAt, o.EndpointKey, o.Source
		case "http":
			if !newer(o.ObservedAt, o.EndpointKey, o.Source, acc.httpAt, acc.httpK, acc.httpS) {
				continue
			}
			st, _ := o.Fields["status"].(float64)
			acc.a.HTTP, acc.httpAt, acc.httpK, acc.httpS = &asm.HTTPInfo{Status: int(st)}, o.ObservedAt, o.EndpointKey, o.Source
		}
	}
	var out asmProjection
	for _, h := range order {
		acc := byHost[h]
		acc.a.IPs = append(append([]string{}, acc.v4...), acc.v6...)
		if _, lit, ok := asm.NormalizeHost(acc.a.Host); ok && lit.IsValid() && len(acc.a.IPs) == 0 {
			// An IP literal is not resolved: the guard's one address of it is the literal itself (asm.Guard.Check), and
			// that is what the buffer records as its ips. It is the asset's key, not an observed value.
			acc.a.IPs = []string{lit.String()}
		}
		if c, ok := asmAddrConflict(acc.addrsBySrc); ok {
			acc.a.Conflicts = []asm.FieldConflict{c}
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
		out.Assets = append(out.Assets, acc.a)
	}
	slices.SortStableFunc(out.Assets, func(a, b asm.Asset) int { return strings.Compare(a.Key(), b.Key()) })
	return out
}

// asmAddrConflict reports the ips conflict of one asset (#561): for each address kind (dns_a, dns_aaaa), the sources
// that reported it disagree when their normalized address sets (netip form, order and duplicates ignored) differ. A
// source with no row of a kind reported nothing and does not disagree. The sources of every disagreeing kind are
// listed, sorted in byte order and bounded by asm.MaxConflictSources.
func asmAddrConflict(bySrc map[string]map[string][]string) (asm.FieldConflict, bool) {
	var srcs []string
	for _, kind := range []string{"dns_a", "dns_aaaa"} {
		m := bySrc[kind]
		if len(m) < 2 {
			continue
		}
		sets := map[string]bool{}
		for _, v := range m {
			s := slices.Clone(v)
			slices.Sort(s)
			sets[strings.Join(slices.Compact(s), ",")] = true
		}
		if len(sets) < 2 {
			continue
		}
		for src := range m {
			srcs = asmAppendUnique(srcs, src)
		}
	}
	if len(srcs) == 0 {
		return asm.FieldConflict{}, false
	}
	return asm.NewFieldConflict("ips", srcs), true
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
