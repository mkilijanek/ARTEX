package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Durable observations (#384 [ASM-CORE-O1], parent #246 step 3, ADR 0022 sections 2.3 and 2.4).
//
// Each completed unit of an ASM tool (an open port of a scan, a service probe, a TLS inspection, an HTTP fingerprint,
// the resolution of a recorded asset) writes its observation to the schedule's inventory tables (db.RecordASMObservation,
// #383) at once, in addition to the run's in-memory buffer (asm_buf.go). A server that dies mid-run so keeps every
// observation committed before it died. These rows are what assets.json and changes.json are written from at the run's
// end (asmFinalize over the projection, #386); the buffer keeps the findings and the log.
//
// Rules:
//   - an observation is written only after the buffer mutation of the unit succeeded, so a refused, failed or late call
//     (a closed buffer) writes nothing, and only for a target the gate allowed: asmActiveTarget for the active tools, an
//     owned Guard decision for asm_record_asset. A candidate, third-party, excluded or control-plane host has no row;
//   - the write is synchronous, inside the call, with the detached context of #334 (the values of ctx without its
//     cancellation, bounded by asmWriteTimeout): a probe that completed is stored even when the run is cut right after
//     it, and a probe that did not complete (a cut dial, a failed handshake) yields nothing;
//   - only the typed, allow-listed fields of the kind are stored (numbers, enums, digests, addresses), never a banner,
//     header, title or body; the observed time is the runtime clock at the unit's completion, the same instant the
//     buffer stores as last_seen; the source is the tool name; the evidence reference is the tool use id of the call;
//   - a write failure is logged and counted in observation_write_failures; it never fails the tool call and never drops
//     the in-memory copy. A conflict (the same subject and kind already observed in this run by the same source, with
//     other content) is not a failure: the run's first observation is durable, and it is logged only. Another source's
//     observation of the same subject and kind is stored beside it (#542, ADR 0022 C7).

// asmObservationWriteFailures is the run counter of observations that could not be stored. Since the projection of the
// durable rows is the producer of assets.json (#386), a run with one is not complete (asmObservationMissing).
const asmObservationWriteFailures = "observation_write_failures"

// asmObservationMissing is the stop reason of a run whose durable rows lack an observation the run made (a write that
// failed or was cut, or a fact of the buffer the projection does not have, asmProjectionMissing): the run is partial.
const asmObservationMissing = "observation_missing"

// asmEvidenceRefRE is the form of an evidence reference the inventory accepts (db: [A-Za-z0-9_-]{1,128} or empty).
var asmEvidenceRefRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// asmObsWriter stores one observation; nil in the runtime means the database.
type asmObsWriter func(ctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error)

func (s *Server) asmObsWrite(ctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
	if w := s.asmRT().recordObs; w != nil {
		return w(ctx, in)
	}
	return s.m.pg.RecordASMObservation(ctx, in)
}

// asmObsAsset is the asset part of an observation, from the asset as the run's buffer records it.
func asmObsAsset(a asm.Asset) db.ASMAssetInput {
	return db.ASMAssetInput{Host: a.Key(), Ownership: a.Ownership, ThirdParty: a.ThirdParty, ExternalHosting: a.ExternalHosting}
}

// asmObsEndpoint is the bare TCP endpoint (no scheme, no virtual host) of a checked address and a port.
func asmObsEndpoint(ip netip.Addr, port int) *db.ASMEndpointInput {
	return &db.ASMEndpointInput{IP: ip, Port: port, Transport: "tcp"}
}

// asmRecordObservations writes the observations of one completed unit, in order, with one detached context, and
// returns the counters to add to the call's delta (nil when every write succeeded). The schedule, run, source, evidence
// reference and observed time of each input are set here.
func (s *Server) asmRecordObservations(ctx context.Context, ses *asmSession, source string, at time.Time, obs []db.ASMObservationInput) asmCounters {
	if len(obs) == 0 {
		return nil
	}
	ref := asmToolUseID(ctx)
	if !asmEvidenceRefRE.MatchString(ref) {
		ref = ""
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWriteTimeout)
	defer cancel()
	var failed int64
	// The observations of a call that returns after the run's end are late (asm_pipeline.go): none is stored.
	s.asmUnlessSettled(ses.run.ID, func() {
		for i, in := range obs {
			in.ScheduleID, in.RunID, in.Source, in.EvidenceRef, in.ObservedAt = ses.run.ScheduleID, ses.run.ID, source, ref, at.UTC()
			if wctx.Err() != nil { // the write budget of the unit is spent: the rest is not stored
				failed += int64(len(obs) - i)
				log.Printf("[asm] run=%d observation %s/%s not stored: %v (%d left)", ses.run.ID, source, in.Kind, wctx.Err(), len(obs)-i)
				break
			}
			_, err := s.asmObsWrite(wctx, in)
			switch {
			case err == nil:
				s.asmNoteObserved(ctx, ses, in)
			case errors.Is(err, db.ErrASMObservationConflict):
				log.Printf("[asm] run=%d observation %s/%s already stored in this run with other content; the first is kept", ses.run.ID, source, in.Kind)
				s.asmNoteObserved(ctx, ses, in)
				if !s.asmNoteConflict(ctx, ses, in, err) { // a changed value is a projection divergence (asm_divergence.go)
					failed++ // not recorded: fail closed (observation_missing), never a silent complete run
				}
			default:
				failed++
				log.Printf("[asm] run=%d observation %s/%s not stored: %v", ses.run.ID, source, in.Kind, err)
			}
		}
	})
	if failed == 0 {
		return nil
	}
	return asmCounters{asmObservationWriteFailures: failed}
}

// asmNoteObserved tells the run's buffer that an observation of an owned IP literal is stored: the literal is present
// from its first stored observation on, and only then (asm.SplitListed, owner decision on #386 of 2026-12-23, Q3 and
// Q4). The buffer path and the projection of the durable model so apply one rule: an owned literal without a stored
// observation of the run is listed only. Any other asset is not noted.
func (s *Server) asmNoteObserved(ctx context.Context, ses *asmSession, in db.ASMObservationInput) {
	k, ok := asmObservedLiteral(in.Asset.Host, in.Asset.Ownership)
	if !ok {
		return
	}
	if buf, err := s.asmBuf(ctx, ses.run.ID); err == nil {
		buf.noteObserved(k, in.ObservedAt)
	}
}

// asmObservedLiterals maps the key of every owned IP literal that run runID of schedule scheduleID has a stored
// observation of to the time of its first one: the presence epochs of the durable model (asm.SplitListed). An owned
// literal without an entry was listed only. nil when there is none.
func (s *Server) asmObservedLiterals(ctx context.Context, scheduleID, runID int64) (map[string]time.Time, error) {
	obs, err := s.m.pg.ListASMRunObservations(ctx, scheduleID, runID)
	if err != nil {
		return nil, err
	}
	var out map[string]time.Time
	for _, o := range obs {
		k, ok := asmObservedLiteral(o.Host, o.Ownership)
		if !ok {
			continue
		}
		if cur, seen := out[k]; !seen || o.ObservedAt.Before(cur) {
			if out == nil {
				out = map[string]time.Time{}
			}
			out[k] = o.ObservedAt.UTC()
		}
	}
	return out, nil
}

// asmObservedLiteral is the asset key of host when it is an owned IP literal.
func asmObservedLiteral(host, ownership string) (string, bool) {
	a := asm.Asset{Host: host, Ownership: ownership}
	if !asm.IsOwnedIPLiteral(a) {
		return "", false
	}
	return a.Key(), true
}

// asmAddDelta adds extra to delta (which may be nil) and returns it.
func asmAddDelta(delta, extra asmCounters) asmCounters {
	if len(extra) == 0 {
		return delta
	}
	if delta == nil {
		delta = asmCounters{}
	}
	for k, v := range extra {
		delta[k] += v
	}
	return delta
}

// asmResolutionObservations are the dns_a and dns_aaaa observations of the resolution the guard made for an owned host
// name. An IP literal was not resolved and yields none; so does a family without addresses.
//
// A family whose distinct addresses do not fit one observation (more than asmObsMaxAddrs, or more than the inventory's
// byte cap of the fields) is stored truncated, with the count of the addresses left out in its omitted field (owner
// decision D3-a on #386, 2026-12-24). The addresses are deduplicated first (an IPv4-mapped IPv6 address is its IPv4
// address); the ones kept are those of preferred (the baseline's addresses of the host, asked only when a family does not
// fit), then the rest, each group in address order, and the stored list is in address order. The same answer and baseline
// so store the same observation whatever order the resolver returned. cut is what the guard's own cut of the resolution
// left out before this (asm.Decision.CutV4, CutV6): it is counted as omitted too, so a family the guard cut is never
// stored as complete. An omitted address is not absent: the projection names the host in asm.DiffOptions.TruncatedIPs.
// omitted is the number of addresses left out over both families, for the run's addresses_truncated counter; a
// truncation is not a write failure.
//
// Limit (owner decision D3-a.1 on #386): the guard keeps the first 64 entries in the resolver's order, before this
// selection, and classifies only those. The selection is fully deterministic only within that limit: for a longer answer
// the resolver's order decides which addresses arrive here. Omitted addresses grant nothing (no classification,
// authorization or scope). A family the guard cut entirely is an observation with an empty addrs and its count
// (D3-a.2).
func asmResolutionObservations(asset db.ASMAssetInput, addrs []netip.Addr, cut [2]int, preferred func() map[netip.Addr]bool) (obs []db.ASMObservationInput, omitted int64) {
	if _, ip, ok := asm.NormalizeHost(asset.Host); !ok || ip.IsValid() {
		return nil, 0
	}
	var v4, v6 []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.Zone() != "" || seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	var pref map[netip.Addr]bool
	prefRead := false
	for _, f := range []struct {
		kind  string
		addrs []netip.Addr
		cut   int
	}{{"dns_a", v4, cut[0]}, {"dns_aaaa", v6, cut[1]}} {
		if len(f.addrs) == 0 {
			if f.cut > 0 {
				// A family the guard cut entirely (owner decision D3-a.2): an empty addrs with the count, so the host is
				// still named truncated. It states incompleteness only: never presence, absence, coverage or NXDOMAIN.
				left := min(f.cut, db.ASMObservationMaxOmittedAddrs)
				obs = append(obs, db.ASMObservationInput{Asset: asset, Kind: f.kind, Fields: map[string]any{"addrs": []string{}, "omitted": left}})
				omitted += int64(f.cut)
			}
			continue
		}
		slices.SortFunc(f.addrs, netip.Addr.Compare)
		kept := f.addrs
		if !asmAddrsFit(kept, f.cut) {
			if !prefRead && preferred != nil {
				pref, prefRead = preferred(), true
			}
			// The baseline's addresses first, then the rest; each group stays in address order (a stable sort).
			slices.SortStableFunc(f.addrs, func(a, b netip.Addr) int {
				switch {
				case pref[a] == pref[b]:
					return 0
				case pref[a]:
					return -1
				}
				return 1
			})
			n := 0
			for n < len(f.addrs) && asmAddrsFit(f.addrs[:n+1], len(f.addrs)-n-1+f.cut) {
				n++
			}
			kept = slices.Clone(f.addrs[:n])
			slices.SortFunc(kept, netip.Addr.Compare)
		}
		fields := map[string]any{"addrs": asmAddrStrings(kept)}
		if left := len(f.addrs) - len(kept) + f.cut; left > 0 {
			fields["omitted"] = min(left, db.ASMObservationMaxOmittedAddrs)
			omitted += int64(left)
		}
		obs = append(obs, db.ASMObservationInput{Asset: asset, Kind: f.kind, Fields: fields})
	}
	return obs, omitted
}

// asmAddrsFit reports whether the addresses fit one dns_a or dns_aaaa observation that leaves omitted addresses out: at
// most asmObsMaxAddrs, and fields within the inventory's byte cap (db.ASMObservationFieldsMaxBytes, the canonical JSON).
func asmAddrsFit(addrs []netip.Addr, omitted int) bool {
	if len(addrs) > asmObsMaxAddrs {
		return false
	}
	fields := map[string]any{"addrs": asmAddrStrings(addrs)}
	if omitted > 0 {
		fields["omitted"] = min(omitted, db.ASMObservationMaxOmittedAddrs)
	}
	b, err := json.Marshal(fields)
	return err == nil && len(b) <= db.ASMObservationFieldsMaxBytes
}

func asmAddrStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// asmObsMaxAddrs is the most addresses of one family a dns_a or dns_aaaa observation holds (db asmMaxAddrs).
const asmObsMaxAddrs = 32

// asmAddressesTruncated is the run counter of the resolved addresses a dns_a or dns_aaaa observation left out
// (asmResolutionObservations, owner decision D3-a on #386). The run stays complete; summary.md names the count.
const asmAddressesTruncated = "addresses_truncated"

// asmServiceObservation is the observation of a service probe: service when a banner named the service (observed),
// service_hint when only the well-known port did (inferred, not proof), none when neither did. The version is not
// stored: it is banner or header text.
func asmServiceObservation(asset db.ASMAssetInput, ip netip.Addr, port int, banner, service string) []db.ASMObservationInput {
	if service == "" {
		return nil
	}
	kind := "service_hint"
	if fromBanner, _ := asmGuessService(0, banner); fromBanner != "" && fromBanner == service { // port 0 has no well-known name
		kind = "service"
	}
	return []db.ASMObservationInput{{Asset: asset, Endpoint: asmObsEndpoint(ip, port), Kind: kind, Fields: map[string]any{"name": service}}}
}

// asmHTTPObservation is the http observation of a fingerprint: the status of the answer to base (the URL the tool
// chose, dialled to ip), the status of the final same-host hop (own: what assets.json states as http.status, owner
// decision D1 on #386) and how many redirects were followed from base. Title, headers, body and redirect URLs are not
// stored. The endpoint carries the scheme and, for a host name, the virtual host the request was sent to.
func asmHTTPObservation(asset db.ASMAssetInput, ip netip.Addr, base *url.URL, root, own *asmHTTPResp, hops int) []db.ASMObservationInput {
	if root == nil || base == nil || root.Status < 100 || root.Status > 599 {
		return nil
	}
	port := 443
	if base.Scheme == "http" {
		port = 80
	}
	if p := base.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		port = n
	}
	ep := asmObsEndpoint(ip, port)
	ep.Scheme = base.Scheme
	if _, lit, ok := asm.NormalizeHost(asset.Host); ok && !lit.IsValid() {
		ep.VHost = asset.Host
	}
	fields := map[string]any{"status": root.Status, "redirect_count": min(max(hops-1, 0), 20)}
	if own != nil && own.Status >= 100 && own.Status <= 599 {
		fields["final_status"] = own.Status
	}
	return []db.ASMObservationInput{{Asset: asset, Endpoint: ep, Kind: "http", Fields: fields}}
}

// asmBaselineAddrs are the addresses the baseline's asset key holds (nil when it has none): the stored set of the last
// complete run, which asmResolutionObservations keeps first.
func asmBaselineAddrs(base asm.Snapshot, key string) map[netip.Addr]bool {
	var out map[netip.Addr]bool
	for _, a := range base.Assets {
		if a.Key() != key {
			continue
		}
		for _, s := range a.IPs {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			if out == nil {
				out = map[netip.Addr]bool{}
			}
			out[ip.Unmap()] = true
		}
	}
	return out
}

// asmDiffed hands the options of a finalize's or a recovery's diff to the test hook (asmRuntime.diffed); nothing in
// production.
func (s *Server) asmDiffed(runID int64, opts asm.DiffOptions) {
	if f := s.asmRT().diffed; f != nil {
		f(runID, opts)
	}
}
