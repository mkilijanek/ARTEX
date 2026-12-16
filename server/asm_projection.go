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
// Several sources (#542, ADR 0022 C7): the model keeps every source's observation of a subject and kind side by side, and
// the projection reads them all. A set value (ips, ports) is the union over the sources, in the order of
// db.ListASMRunObservations (which ends with the source, so the order is fixed). A single value (ports[].service, tls,
// http) follows the rule below, which never names a source: the source in byte order only breaks an exact tie of
// observed_at on the same endpoint, so that the result is deterministic. It is no preference among sources; none is
// defined yet.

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
// Where several observations of the run fill one value (a port probed on two addresses, or two sources of one fact), the
// observed one wins over the inferred one, then the newest, then the smallest endpoint key, then the smallest source in
// byte order, so the single values do not depend on row order.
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
		ports  map[string]*portAcc
		tlsAt  time.Time
		tlsKey string
		tlsSrc string
		httpAt time.Time
		httpK  string
		httpS  string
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
		case "dns_a":
			acc.v4 = asmAppendUnique(acc.v4, asmFieldStrings(o.Fields["addrs"])...)
		case "dns_aaaa":
			acc.v6 = asmAppendUnique(acc.v6, asmFieldStrings(o.Fields["addrs"])...)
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
