package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"reflect"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Projection divergence (#386, review B1, owner decision of 2026-12-24: option B for v0.9.0m).
//
// The durable model keeps one observation per run, source, subject and kind (db.RecordASMObservation): a later probe of
// the same endpoint by the same tool in the same run is a conflict and is not stored, and a port a later scan found
// closed leaves no row at all. The projection then holds the run's first value where the run last observed another:
// a port that closed between two scans of an address stays open in the projection, and a service, TLS or HTTP value
// that changed between two probes of an endpoint keeps its first value. Exact parity needs durable ordered observations
// (option A, #614, with a schema review).
//
// Until then the run detects it, per endpoint, only to detect, never to produce (assets.json and changes.json stay Diff
// over the projection; evidence and provenance are untouched). A material divergence makes the run partial with stop
// reason projection_divergence, counts the diverging keys in projection_divergences and lists them in summary.md. Like
// observation_missing, such a run is not complete: it removes, closes and resolves nothing and is never a baseline.
//
// What is detected, for owned assets:
//   - a value change (asmNoteConflict): a write refused as a conflict is compared with the observation stored under the
//     same key (the same endpoint, kind and tool), on the material fields only (asmMaterialChange): the service name;
//     the TLS fingerprint and not_after, and protocols and ciphers when both hold a complete sweep; the HTTP requested
//     status (root with root) and final same-host status (final with final, when both rows hold one: a historical row
//     without final_status never diverges). Both sides are observations of one endpoint, so like is compared with
//     like, and no value of another endpoint, address or scheme. A repeat that differs only in its time or evidence
//     reference is no divergence;
//   - a port closure (asmRunBuf.divergedLocked): a port_open the run stored for an address whose last completed scan
//     in the run found the port closed. Per address and port: a refused dial on one address of a round-robin host says
//     nothing about another address.
//
// Not detected, explicitly (each is accepted by design):
//   - the values the durable model does not retain (asmProjectionAccepted) and a cut TLS sweep (no protocols stored);
//   - ips (truncation, D3-a), candidates (C7, not owned), owned IP literals the run only listed (no observation);
//   - what the projection lacks: a missing observation, which asmProjectionMissing and observation_write_failures report
//     as observation_missing.
//
// A recovered run (asmRecoverInterrupted) has no buffer: the process that held it died, and with it the run's
// detection state. Nothing can be detected there; a recovered run is partial (interrupted) and never a baseline anyway.

// asmProjectionDivergenceStop is the stop reason of a run whose projection diverges from what the run last observed.
const asmProjectionDivergenceStop = "projection_divergence"

// asmCtrProjectionDivergences counts the diverging keys of a run.
const asmCtrProjectionDivergences = "projection_divergences"

// asmDivergenceSummaryMax bounds the keys summary.md lists.
const asmDivergenceSummaryMax = 50

// asmOpenEndpoint is an endpoint of an owned asset the run stored a port_open for (asmProjection.open).
type asmOpenEndpoint struct {
	asset string
	ip    netip.Addr
	port  int
	proto string
}

// asmScanKey is the key of an address and port in the run's last-scan record (asmRunBuf.noteEndpointScan). A port
// outside 1..65535 has no key (ok false): it is never recorded as scanned and never compared, so malformed input earns
// no closure and raises no divergence.
func asmScanKey(ip netip.Addr, port int, proto string) (string, bool) {
	if port < 1 || port > 65535 {
		return "", false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String() + "/" + proto, true
}

// asmDivEndpoint names an observation's endpoint in a divergence key: the scheme when the endpoint has one, the
// address, port and transport.
func asmDivEndpoint(e *db.ASMEndpointInput) string {
	if e == nil {
		return ""
	}
	k, ok := asmScanKey(e.IP, e.Port, asmPortProto(asm.Port{Proto: e.Transport}))
	if !ok {
		return ""
	}
	if e.Scheme != "" {
		k = e.Scheme + " " + k
	}
	return " " + k
}

// asmMaterialChange lists the material fields in which an observation of kind refused as a conflict (now, as the tool
// would have written it) differs from the one stored under its key (stored, as the database reads it back). The
// fields the durable model compares for divergence only; anything else (redirect_count, san_count, the time and the
// evidence reference) is no divergence. stored nil (unreadable) is reported, so an unknown value fails closed.
func asmMaterialChange(kind string, stored, now map[string]any) []string {
	switch kind {
	case "service", "service_hint", "tls", "http":
	default:
		return nil
	}
	if stored == nil {
		return []string{kind + ": the stored value cannot be read"}
	}
	var cur map[string]any // the same decoding as the stored side: numbers are float64, lists []any
	if b, err := json.Marshal(now); err != nil || json.Unmarshal(b, &cur) != nil {
		return []string{kind + ": the observed value cannot be read"}
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	var out []string
	switch kind {
	case "service", "service_hint":
		if !strings.EqualFold(str(stored, "name"), str(cur, "name")) {
			out = append(out, "service")
		}
	case "tls":
		if !strings.EqualFold(str(stored, "fingerprint"), str(cur, "fingerprint")) {
			out = append(out, "tls.fingerprint")
		}
		if str(stored, "not_after") != str(cur, "not_after") {
			out = append(out, "tls.not_after")
		}
		// A sweep cut before every version was tried stores no protocols: only two complete sweeps are compared.
		_, sp := stored["protocols"]
		_, cp := cur["protocols"]
		if sp && cp && (!reflect.DeepEqual(stored["protocols"], cur["protocols"]) || !reflect.DeepEqual(stored["ciphers"], cur["ciphers"])) {
			out = append(out, "tls.protocols")
		}
	case "http":
		// Like with like (owner decision D1 on #386): the requested URL's response with the requested URL's, the final
		// same-host hop with the final hop. A final status the stored row does not hold (written before D1) is unknown,
		// never a divergence.
		if stored["status"] != cur["status"] {
			out = append(out, "http.requested_status")
		}
		sf, sok := stored["final_status"]
		cf, cok := cur["final_status"]
		if sok && cok && sf != cf {
			out = append(out, "http.status")
		}
	}
	return out
}

// asmConflictDivergences are the divergence keys of in, a write refused as a conflict (err): for an owned asset, one
// per material field in which in differs from the observation the run stored under its key (asmMaterialChange). A
// candidate or any other asset that is not owned yields none (the durable model does not observe it as owned).
func asmConflictDivergences(in db.ASMObservationInput, err error) []string {
	if in.Asset.Ownership != asm.OwnershipOwned {
		return nil
	}
	var stored map[string]any
	var ce *db.ASMObservationConflictError
	if errors.As(err, &ce) {
		stored = ce.Stored
	}
	var out []string
	for _, f := range asmMaterialChange(in.Kind, stored, in.Fields) {
		out = append(out, in.Asset.Host+asmDivEndpoint(in.Endpoint)+" "+f+": changed between two probes of "+in.Source)
	}
	return out
}

// asmNoteConflict records the divergences of in, a write refused as a conflict (asmConflictDivergences), in the run's
// buffer: detection state only. It reports false when a divergence could not be recorded (the buffer cannot be read):
// the caller then counts an observation write failure, so the run fails closed (observation_missing) instead of
// dropping the divergence and ending complete.
func (s *Server) asmNoteConflict(ctx context.Context, ses *asmSession, in db.ASMObservationInput, err error) bool {
	keys := asmConflictDivergences(in, err)
	if len(keys) == 0 {
		return true
	}
	buf, berr := s.asmBuf(ctx, ses.run.ID)
	if berr != nil {
		log.Printf("[asm] run=%d divergence of %s/%s not recorded: %v; counted as an observation write failure", ses.run.ID, in.Source, in.Kind, berr)
		return false
	}
	for _, k := range keys {
		buf.noteDiverged(k)
	}
	return true
}

// asmSummaryDivergence is the summary.md section of a run whose projection diverged: the keys, at most
// asmDivergenceSummaryMax of them. stop is the run's stop reason: when another one won, the section says so.
func asmSummaryDivergence(keys []string, stop string) string {
	if len(keys) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Projection divergence\n\n%d values the run last observed differ from the stored observations "+
		"assets.json is written from (a port that closed, or a service, TLS or HTTP value that changed, between two probes of "+
		"one tool in this run; assets.json keeps the first). The run is not complete: nothing is removed, closed or resolved, "+
		"and it is not a baseline.\n\n", len(keys))
	if stop != asmProjectionDivergenceStop {
		fmt.Fprintf(&b, "The run's stop reason is %s, which takes precedence; the divergence is listed for information.\n\n", stop)
	}
	for i, k := range keys {
		if i == asmDivergenceSummaryMax {
			fmt.Fprintf(&b, "- ... %d more\n", len(keys)-i)
			break
		}
		fmt.Fprintf(&b, "- %s\n", k)
	}
	return b.String()
}
