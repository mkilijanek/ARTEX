package server

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Projection divergence (#386, review B1, owner decision of 2026-12-24: option B for v0.9.0m).
//
// The durable model keeps one observation per run, source, subject and kind (db.RecordASMObservation): a later probe of
// the same endpoint by the same tool in the same run is a conflict and is not stored, and a port a later scan found
// closed leaves no row at all. The projection then holds the run's first value while the run's buffer holds its last: a
// port that closed between two scans of a host stays open in the projection, and a service, TLS or HTTP value that
// changed between two probes keeps its first value. Exact parity needs durable ordered observations (option A, #614,
// with a schema review).
//
// Until then a finalize detects it: the buffer is compared with the projection for the owned assets present in both,
// only to detect, never to produce (assets.json and changes.json stay Diff over the projection; evidence and provenance
// are untouched). A material divergence makes the run partial with stop reason projection_divergence, counts the
// diverging keys in projection_divergences and lists them in summary.md. Like observation_missing, such a run is not
// complete: it removes, closes and resolves nothing and is never a baseline.
//
// What is compared, per owned asset present in both (asmProjectionDivergence):
//   - a port open in the projection that the buffer no longer has (a later scan found it closed);
//   - per port present in both: the service name;
//   - TLS, when both have it: the fingerprint and not_after, and protocols and ciphers when both hold a sweep;
//   - HTTP, when both have it: the status.
//
// What is not compared, explicitly (the accepted differences; a test per class in asm_divergence_test.go):
//   - the values the durable model does not retain (asmProjectionAccepted): ports[].version, tls.issuer, tls.subject,
//     tls.sans, http.title, http.server, http.headers, http.redirects, and the protocols and ciphers of a cut sweep (the
//     projection stores none);
//   - a field withheld because sources disagree (its conflicts marker, #561): the projection states no winner;
//   - ips: a set stored truncated (D3-a) or a conflict differs from the buffer by design;
//   - candidates (C7) and other assets that are not owned, and owned IP literals the run only listed (not present);
//   - what the projection lacks (an asset, a port, a TLS or HTTP value the buffer has): a missing observation, which
//     asmProjectionMissing and observation_write_failures report as observation_missing.
//
// A recovered run (asmRecoverInterrupted) has no buffer: the process that held it died. Nothing can be compared there;
// a recovered run is partial (interrupted) and never a baseline anyway.

// asmProjectionDivergenceStop is the stop reason of a run whose projection diverges from what the run last observed.
const asmProjectionDivergenceStop = "projection_divergence"

// asmCtrProjectionDivergences counts the diverging keys of a run (asmProjectionDivergence).
const asmCtrProjectionDivergences = "projection_divergences"

// asmDivergenceSummaryMax bounds the keys summary.md lists.
const asmDivergenceSummaryMax = 50

// asmStoredValues are the service, TLS and HTTP values a run stored for one asset, over all its endpoints and sources.
// The projection states one of them (the newest, or none when sources conflict); the buffer holds the last one the run
// observed, which may be another endpoint's (a second TLS port, http next to https, a second address). A buffer value
// among them is no divergence: only a value the run observed and could not store (a later probe of one endpoint by the
// same tool, refused as a conflict) is.
type asmStoredValues struct {
	services map[string][]string // "port/proto" -> names
	tls      []asm.TLSInfo
	http     []int
}

func (v *asmStoredValues) addService(port int, proto, name string) {
	if v.services == nil {
		v.services = map[string][]string{}
	}
	k := strconv.Itoa(port) + "/" + asmPortProto(asm.Port{Proto: proto})
	v.services[k] = append(v.services[k], name)
}

// asmStoredOf is the stored values of p: those the projection read, or, without them (a projection built elsewhere), the
// one value p states.
func asmStoredOf(p asm.Asset, stored map[string]asmStoredValues) asmStoredValues {
	if v, ok := stored[p.Key()]; ok {
		return v
	}
	var v asmStoredValues
	for _, x := range p.Ports {
		if x.Service != "" {
			v.addService(x.Port, x.Proto, x.Service)
		}
	}
	if p.TLS != nil {
		v.tls = []asm.TLSInfo{*p.TLS}
	}
	if p.HTTP != nil {
		v.http = []int{p.HTTP.Status}
	}
	return v
}

// asmProjectionDivergence lists, sorted, what the run last observed that it did not store, for the owned assets present
// in the buffer and the projection (see above). buffer is the run's present assets (asmRunBuf.presentLocked); stored is
// asmProjection.stored (nil: the values projected states).
func asmProjectionDivergence(buffer, projected []asm.Asset, stored map[string]asmStoredValues) []string {
	byKey := make(map[string]asm.Asset, len(projected))
	for _, p := range projected {
		byKey[p.Key()] = p
	}
	var out []string
	for _, b := range buffer {
		if b.Ownership != asm.OwnershipOwned {
			continue // a candidate (C7) or another asset the durable model does not observe as owned
		}
		p, ok := byKey[b.Key()]
		if !ok {
			continue // missing from the projection: observation_missing (asmProjectionMissing)
		}
		key := b.Key()
		sv := asmStoredOf(p, stored)
		withheld := func(field string, port int, proto string) bool {
			return slices.ContainsFunc(p.Conflicts, func(c asm.FieldConflict) bool {
				return c.Field == field && (port == 0 || (c.Port == port && strings.EqualFold(c.Proto, proto)))
			})
		}
		bports := map[string]asm.Port{}
		for _, x := range b.Ports {
			bports[strconv.Itoa(x.Port)+"/"+asmPortProto(x)] = x
		}
		for _, x := range p.Ports {
			k := strconv.Itoa(x.Port) + "/" + asmPortProto(x)
			y, ok := bports[k]
			switch {
			case !ok:
				out = append(out, key+" "+k+": open in the projection, not in the run's last scan")
			case y.Service != "" && x.Service != y.Service && !withheld("ports[].service", x.Port, asmPortProto(x)) &&
				!slices.Contains(sv.services[k], y.Service):
				out = append(out, key+" "+k+": service")
			}
		}
		if b.TLS != nil && p.TLS != nil {
			stored := func(match func(asm.TLSInfo) bool) bool { return slices.ContainsFunc(sv.tls, match) }
			if !withheld("tls.fingerprint", 0, "") && !strings.EqualFold(b.TLS.Fingerprint, p.TLS.Fingerprint) &&
				!stored(func(t asm.TLSInfo) bool { return strings.EqualFold(t.Fingerprint, b.TLS.Fingerprint) }) {
				out = append(out, key+" tls.fingerprint")
			}
			na := b.TLS.NotAfter.Truncate(time.Second)
			if !withheld("tls.not_after", 0, "") && !na.Equal(p.TLS.NotAfter.Truncate(time.Second)) &&
				!stored(func(t asm.TLSInfo) bool { return t.NotAfter.Truncate(time.Second).Equal(na) }) {
				out = append(out, key+" tls.not_after")
			}
			if (len(p.TLS.Protocols) > 0 || len(p.TLS.Ciphers) > 0) && (len(b.TLS.Protocols) > 0 || len(b.TLS.Ciphers) > 0) &&
				(!slices.Equal(b.TLS.Protocols, p.TLS.Protocols) || !slices.Equal(b.TLS.Ciphers, p.TLS.Ciphers)) &&
				!stored(func(t asm.TLSInfo) bool {
					return slices.Equal(t.Protocols, b.TLS.Protocols) && slices.Equal(t.Ciphers, b.TLS.Ciphers)
				}) {
				out = append(out, key+" tls.protocols")
			}
		}
		if b.HTTP != nil && p.HTTP != nil && b.HTTP.Status != p.HTTP.Status && !slices.Contains(sv.http, b.HTTP.Status) {
			out = append(out, key+" http.status")
		}
	}
	slices.Sort(out)
	return out
}

// asmSummaryDivergence is the summary.md section of a run whose projection diverged: the keys, at most
// asmDivergenceSummaryMax of them.
func asmSummaryDivergence(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Projection divergence\n\n%d values the run last observed differ from the stored observations "+
		"assets.json is written from (a port that closed, or a service, TLS or HTTP value that changed, between two probes of "+
		"one tool in this run; assets.json keeps the first). The run is not complete: nothing is removed, closed or resolved, "+
		"and it is not a baseline.\n\n", len(keys))
	for i, k := range keys {
		if i == asmDivergenceSummaryMax {
			fmt.Fprintf(&b, "- ... %d more\n", len(keys)-i)
			break
		}
		fmt.Fprintf(&b, "- %s\n", k)
	}
	return b.String()
}
