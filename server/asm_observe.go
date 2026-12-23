package server

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"net/url"
	"regexp"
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
// name. An IP literal was not resolved and yields none; so does a family without addresses. A family with more
// addresses than the inventory accepts is not cut (that would state a partial answer as the whole): it is returned as
// an overflow count, which the caller counts as a write failure.
func asmResolutionObservations(asset db.ASMAssetInput, addrs []netip.Addr) (obs []db.ASMObservationInput, overflow int64) {
	if _, ip, ok := asm.NormalizeHost(asset.Host); !ok || ip.IsValid() {
		return nil, 0
	}
	var v4, v6 []string
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() {
			v4 = append(v4, a.String())
		} else if a.IsValid() && a.Zone() == "" {
			v6 = append(v6, a.String())
		}
	}
	for _, f := range []struct {
		kind  string
		addrs []string
	}{{"dns_a", v4}, {"dns_aaaa", v6}} {
		switch {
		case len(f.addrs) == 0:
		case len(f.addrs) > asmObsMaxAddrs:
			overflow++
		default:
			obs = append(obs, db.ASMObservationInput{Asset: asset, Kind: f.kind, Fields: map[string]any{"addrs": f.addrs}})
		}
	}
	return obs, overflow
}

// asmObsMaxAddrs is the most addresses of one family a dns_a or dns_aaaa observation holds (db asmMaxAddrs).
const asmObsMaxAddrs = 32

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
// chose, dialled to ip) and how many redirects were followed from it. Title, headers and body are not stored. The
// endpoint carries the scheme and, for a host name, the virtual host the request was sent to.
func asmHTTPObservation(asset db.ASMAssetInput, ip netip.Addr, base *url.URL, root *asmHTTPResp, hops int) []db.ASMObservationInput {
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
	return []db.ASMObservationInput{{Asset: asset, Endpoint: ep, Kind: "http",
		Fields: map[string]any{"status": root.Status, "redirect_count": min(max(hops-1, 0), 20)}}}
}
