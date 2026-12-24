package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The one-time legacy history import seen from the server (#386 [ASM-CORE-M3], ADR 0022 C7), and the parity of the
// assets.json projection with the legacy producer.

// The assets.json contract of the producer switch (ADR 0022 C7): assets.json is asm.Diff(baseline, current).Assets, and
// the switch (#386) replaced only the current input, the run's buffer, with the projection of the run's durable rows
// (asmFinalize, asmProjectRunTx). The parity test compares Diff over the buffer with Diff over the projection, for the
// same baseline and the same options, on the assets and on the changes Diff reports from them (the consumers of
// assets.json are the next run's Diff, through the baseline, and the readers of the artifact). first_seen, last_seen,
// missed_runs and the carry-over of baseline entries are stamped by Diff in both paths and are not gaps. Since the
// switch it is the regression of the producer: the buffer is still filled by the same tools (the live view, the
// findings, the scanned port sets and a failed run's salvage read it), so a difference between the two that is not
// accepted is a change of assets.json that nobody decided. TestASMFinalizeWritesTheProjection pins that the stored
// artifact is the projection side.
//
// Each gap is classified (#386):
//   - (a) closed in the projection from data the model holds: the ips of an IP literal (the literal itself, as the
//     guard records it); tls.ciphers (b, now written by asm_tls_inspect as a fixed vocabulary next to the protocols);
//     udp ports (no live tool records a udp port in the buffer: the port scan of asm_active.go records tcp only, so
//     both paths agree, and a udp port of a legacy baseline is carried or closed by Diff in both alike).
//   - (c) accepted omissions (asmProjectionAccepted): values the durable model must never hold (raw text, ADR 0022 C7)
//     and that no consumer decides anything from. Diff reads none of them (TestASMAcceptedOmissionsDoNotChangeDiff),
//     asm.ParseSnapshot accepts their absence (they are omitempty), and the other readers of assets.json, the
//     agent's asm_get_baseline page and the baseline download, pass them on as data only: they would show them absent.
//     tls.protocols and tls.ciphers of a cut sweep are left out on purpose (a partial set is not stated as the whole).
//   - (d) decided (ADR 0022 section 2.4, "C7 bounds and non-retained values", owner decision of 2026-12-22): candidates
//     are unverified metadata that finalize stores in their own tables, so the projection has them as the buffer does;
//     ports[].version and tls.issuer are not retained and the projection marks them (not_retained), which Diff reads as
//     unknown: the assets differ (asmProjectionAccepted), the changes do not, and an unmarked omission is still an
//     UNEXPECTED change; first_seen is the start of the current presence epoch on both paths (the projection gives an
//     asset its first observation of the run, Diff keeps the baseline's), the durable rows keep the first sighting.
//   - blockers (asmProjectionBlockers), each of which keeps the producer on the buffer: none is left. The owned IP
//     literal was the last (record_asset writes no observation for it: without an open port it has no row, and its
//     first observation is its first port, not its recording). Decided by the owner on #386 of 2026-12-23 (Q1 to Q5,
//     ADR 0022 section 2.4, "C7 listed record for an owned IP literal"): a literal the run only listed is scope
//     membership, never a present asset, on both paths (asm.SplitListed on the buffer, no row in the projection; the
//     listing is stored in asm_listed_addresses and a baseline entry of it is carried unchanged, DiffOptions.Listed),
//     and a literal is present from its first stored observation, which starts its presence epoch on both paths. The
//     buffer path was corrected to this rule (Q4), so the gap no longer appears and its entry is removed (Q5). With no
//     blocker left the producer was switched (#386 delivery plan); the list must stay empty.
//   - decided rule gap (owner decision on #386 of 2026-12-23): with a coverage version, an ok dns_resolve entry for a
//     baseline candidate the run lacks reset its missed_runs, coverage credit for a candidate (ADR 0022 C7: a candidate
//     earns none). asm.Diff now carries such a candidate unchanged (unverified, candidate_no_credit); asmRuleGaps keeps
//     the scenario: the gap is no longer a blocker, and its closed row in asmSwitchGaps fails if it reappears.
//
// The producer is the projection (asmFinalize). The test fails on a difference that is in neither list, on a listed one
// that no longer appears, and on any blocker, so the accepted list stays the exact difference of assets.json from the
// former buffer producer.
var asmProjectionBlockers = []string{}

// asmProjectionAccepted are the (c) omissions and the (d) not-retained values the assets.json contract accepts (see
// above).
var asmProjectionAccepted = []string{
	"http.headers", "http.redirects", "http.server", "http.title",
	asmGapHTTPRootStatus,
	asmGapIssuerNotRetained,
	asmGapVersionNotRetained,
	"tls.protocols and tls.ciphers of a cut sweep: a partial set is not stored",
	"tls.sans", "tls.subject",
}

// asmLegacyImportGaps is what the projection of an imported legacy run lacks compared with that run's assets.json, on
// top of the raw values the durable model never stores: what the artifact does not pin to an endpoint is not imported
// (db.ImportASMLegacyHistory), and an entry the run did not observe (carried over from its baseline) is not an
// observation of it. None of these can be filled without manufacturing an endpoint or an observation (ADR 0022 C7).
var asmLegacyImportGaps = []string{
	"candidates: an unverified asset has no row (#384 writes none)",
	"http: no endpoint in the artifact",
	asmGapIPLiteral,
	"missed_runs: a carried-over baseline entry is not an observation of the run",
	"ports of a host name: no endpoint in the artifact",
	"tls: no endpoint in the artifact",
}

const (
	asmGapCandidates         = "candidates: an unverified asset has no row (#384 writes none)"
	asmGapIPLiteral          = "ip literal: record_asset writes no observation for it (no row without an open port, first_seen is its first port's)"
	asmGapVersionNotRetained = "ports[].version: not retained (marked not_retained)"
	asmGapIssuerNotRetained  = "tls.issuer: not retained (marked not_retained)"
	// asmGapHTTPRootStatus: the buffer's http.status is the final same-host hop of the redirect chain, the projection's
	// the root response the http observation stores (asmHTTPObservation). Which one assets.json states is an open owner
	// question on #386 (review B-1); until it is decided the projection's root status is listed here, not hidden.
	asmGapHTTPRootStatus = "http.status of a same-host redirect: the root response, not the final same-host hop (owner question on #386)"
	// asmGapCandidateCoverageCredit was a rule gap of asm.Diff on both paths, not a parity difference (asmRuleGaps);
	// closed by the owner decision on #386 of 2026-12-23.
	asmGapCandidateCoverageCredit = "candidate coverage credit: an ok dns_resolve resets a baseline candidate's missed_runs"
)

// asmRuleGaps returns the listed rule gaps the current code still shows. Each is decided by a fixed scenario through
// asm.Diff, the same on the buffer and the projection path, so it pins the behaviour: a gap that disappears is no longer
// returned, and the parity and switch tests then fail until its blocker entry goes too.
func asmRuleGaps() []string {
	var out []string
	// A baseline candidate absent from a complete run with a coverage version, whose dns_resolve entry is ok: if the
	// miss counter were reset (the positive-observation rule of an owned asset), the candidate would earn coverage
	// credit. Since #386 (2026-12-23) it is carried unchanged, so this returns nothing.
	at := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	cand := asm.Asset{Host: "cand.example.test", IPs: []string{"192.0.2.200"}, Ownership: asm.OwnershipUnverified, FirstSeen: at, LastSeen: at, MissedRuns: 1}
	var m asm.CoverageManifest
	if err := m.Add(asm.CoverageEntry{Check: asm.CheckDNS, Target: "cand.example.test", Outcome: asm.CoverageOK}); err != nil {
		panic(err)
	}
	r := asm.Diff(asm.Snapshot{Assets: []asm.Asset{cand}}, asm.Snapshot{},
		asm.DiffOptions{Complete: true, Now: at, CoverageVersion: asm.DiffCoverageVersion, Coverage: &m})
	if i := slices.IndexFunc(r.Assets, func(a asm.Asset) bool { return a.Host == "cand.example.test" }); i >= 0 && r.Assets[i].MissedRuns == 0 {
		out = append(out, asmGapCandidateCoverageCredit)
	}
	return out
}

// asmParityAssetGap is the gap that explains any difference on the whole entry of legacy asset l, or "" when its
// entry must match field by field.
func asmParityAssetGap(l asm.Asset) string {
	if l.Ownership != asm.OwnershipOwned {
		return asmGapCandidates
	}
	if _, lit, _ := asm.NormalizeHost(l.Host); lit.IsValid() && len(l.Ports) == 0 {
		return asmGapIPLiteral
	}
	return ""
}

// asmParityGaps compares the legacy assets.json entries with the projected ones and names every difference: a listed
// gap, or "UNEXPECTED ..." for anything else.
func asmParityGaps(legacy, projected []asm.Asset) []string {
	set := map[string]bool{}
	add := func(s string) { set[s] = true }
	byKey := map[string]asm.Asset{}
	for _, p := range projected {
		byKey[p.Key()] = p
	}
	for _, l := range legacy {
		p, ok := byKey[l.Key()]
		delete(byKey, l.Key())
		_, lit, _ := asm.NormalizeHost(l.Host)
		if g := asmParityAssetGap(l); g != "" {
			if !ok || !reflect.DeepEqual(l, p) {
				add(g)
			}
			continue
		}
		switch {
		case !ok && l.MissedRuns > 0:
			add("missed_runs: a carried-over baseline entry is not an observation of the run")
			continue
		case !ok:
			add("UNEXPECTED missing asset " + l.Host)
			continue
		}
		if !slices.Equal(slices.Sorted(slices.Values(l.IPs)), slices.Sorted(slices.Values(p.IPs))) {
			add("UNEXPECTED ips of " + l.Host)
		}
		if !l.FirstSeen.Equal(p.FirstSeen) {
			switch {
			case p.FirstSeen.Before(l.FirstSeen):
				add("first_seen of a returning asset: the durable first sighting, not the run's record time")
			case lit.IsValid():
				add(asmGapIPLiteral)
			default:
				add("UNEXPECTED first_seen of " + l.Host)
			}
		}
		if !l.LastSeen.Equal(p.LastSeen) {
			add("UNEXPECTED last_seen of " + l.Host)
		}
		if l.MissedRuns != p.MissedRuns {
			add("UNEXPECTED missed_runs of " + l.Host)
		}
		if l.Ownership != p.Ownership || l.ThirdParty != p.ThirdParty || l.ExternalHosting != p.ExternalHosting {
			add("UNEXPECTED classification of " + l.Host)
		}
		pp := map[string]asm.Port{}
		for _, x := range p.Ports {
			pp[strconv.Itoa(x.Port)+"/"+x.Proto] = x
		}
		for _, x := range l.Ports {
			proto := x.Proto
			if proto == "" {
				proto = "tcp"
			}
			y, ok := pp[strconv.Itoa(x.Port)+"/"+proto]
			delete(pp, strconv.Itoa(x.Port)+"/"+proto)
			switch {
			case !ok && len(p.Ports) == 0 && !lit.IsValid() && l.MissedRuns == 0:
				add("ports of a host name: no endpoint in the artifact")
			case !ok:
				add("UNEXPECTED missing port " + strconv.Itoa(x.Port) + "/" + proto + " of " + l.Host)
			default:
				if x.Service != y.Service {
					add("UNEXPECTED service of " + l.Host)
				}
				switch {
				case x.Version == y.Version:
				case y.Version == "" && slices.Contains(p.NotRetained, asm.NotRetainedVersion):
					add(asmGapVersionNotRetained)
				case y.Version == "":
					add("ports[].version: banner text")
				default:
					add("UNEXPECTED version of " + l.Host)
				}
			}
		}
		for k := range pp {
			add("UNEXPECTED extra port " + k + " of " + l.Host)
		}
		switch {
		case l.TLS == nil && p.TLS != nil:
			add("UNEXPECTED tls of " + l.Host)
		case l.TLS != nil && p.TLS == nil:
			add("tls: no endpoint in the artifact")
		case l.TLS != nil:
			if l.TLS.Fingerprint != p.TLS.Fingerprint || !l.TLS.NotAfter.Equal(p.TLS.NotAfter) {
				add("UNEXPECTED tls of " + l.Host)
			}
			switch {
			case slices.Equal(l.TLS.Protocols, p.TLS.Protocols) && slices.Equal(l.TLS.Ciphers, p.TLS.Ciphers):
			case len(p.TLS.Protocols) == 0 && len(p.TLS.Ciphers) == 0:
				add("tls.protocols and tls.ciphers of a cut sweep: a partial set is not stored")
			default:
				add("UNEXPECTED tls protocols or ciphers of " + l.Host)
			}
			switch {
			case l.TLS.Issuer == p.TLS.Issuer:
			case p.TLS.Issuer == "" && slices.Contains(p.NotRetained, asm.NotRetainedIssuer):
				add(asmGapIssuerNotRetained)
			default:
				add("tls.issuer")
			}
			for name, gap := range map[string]bool{"tls.subject": l.TLS.Subject != p.TLS.Subject,
				"tls.sans": !slices.Equal(l.TLS.SANs, p.TLS.SANs)} {
				if gap {
					add(name)
				}
			}
		}
		switch {
		case l.HTTP == nil && p.HTTP != nil:
			add("UNEXPECTED http of " + l.Host)
		case l.HTTP != nil && p.HTTP == nil:
			add("http: no endpoint in the artifact")
		case l.HTTP != nil:
			switch {
			case l.HTTP.Status == p.HTTP.Status:
			case len(l.HTTP.Redirects) > 1 && asmRootStatus(*l.HTTP) == p.HTTP.Status:
				add(asmGapHTTPRootStatus)
			default:
				add("UNEXPECTED http status of " + l.Host)
			}
			for name, gap := range map[string]bool{"http.title": l.HTTP.Title != p.HTTP.Title, "http.server": l.HTTP.Server != p.HTTP.Server,
				"http.headers": !reflect.DeepEqual(l.HTTP.Headers, p.HTTP.Headers), "http.redirects": !slices.Equal(l.HTTP.Redirects, p.HTTP.Redirects)} {
				if gap {
					add(name)
				}
			}
		}
	}
	for k := range byKey {
		add("UNEXPECTED extra asset " + k)
	}
	return slices.Sorted(maps.Keys(set))
}

// asmParityChangeGaps compares the changes Diff reports over the buffer (legacy) and over the projection, element by
// element, and names every difference: the gap of the asset it is about (a candidate, an IP literal without a port),
// the (c) value whose omission Diff reads as a change (a version, an issuer), or "UNEXPECTED ...".
func asmParityChangeGaps(legacy, projected asm.Changes, assets []asm.Asset) []string {
	set := map[string]bool{}
	byKey := map[string]asm.Asset{}
	for _, a := range assets {
		byKey[a.Key()] = a
	}
	elems := func(c asm.Changes) map[string]map[string]bool {
		raw, err := json.Marshal(c)
		if err != nil {
			panic(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			panic(err)
		}
		out := map[string]map[string]bool{}
		for field, v := range m {
			out[field] = map[string]bool{}
			var list []json.RawMessage
			if json.Unmarshal(v, &list) != nil {
				out[field][string(v)] = true // a scalar (initial, complete, removal_after_runs)
				continue
			}
			for _, e := range list {
				out[field][string(e)] = true
			}
		}
		return out
	}
	le, pe := elems(legacy), elems(projected)
	explain := func(field, e string) string {
		var ref struct {
			Asset       string `json:"asset"`
			Field       string `json:"field"`
			FromService string `json:"from_service"`
			ToService   string `json:"to_service"`
			FromVersion string `json:"from_version"`
			ToVersion   string `json:"to_version"`
		}
		if json.Unmarshal([]byte(e), &ref) != nil {
			if err := json.Unmarshal([]byte(e), &ref.Asset); err != nil {
				return "UNEXPECTED " + field + " " + e
			}
		}
		if a, ok := byKey[ref.Asset]; ok {
			if g := asmParityAssetGap(a); g != "" {
				return g
			}
		}
		switch {
		case field == "version_changes" && ref.FromService == ref.ToService && (ref.FromVersion == "" || ref.ToVersion == ""):
			return "ports[].version: banner text"
		case field == "certificate_changes" && ref.Field == "issuer":
			return "tls.issuer"
		}
		return "UNEXPECTED " + field + " " + e
	}
	for field := range le {
		for e := range le[field] {
			if !pe[field][e] {
				set[explain(field, e)] = true
			}
		}
		for e := range pe[field] {
			if !le[field][e] {
				set[explain(field, e)] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// asmLegacyFixtures are the legacy Diff golden cases and one synthetic run that has every field the legacy producer
// writes (udp, versions, certificate and HTTP text, IP literals with and without a port, a candidate, a carried-over
// entry).
func asmLegacyFixtures(t *testing.T) map[string][]asm.Asset {
	t.Helper()
	raw, err := os.ReadFile("../asm/testdata/diff_legacy_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string      `json:"name"`
		Assets []asm.Asset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	out := map[string][]asm.Asset{}
	for _, c := range cases {
		out[c.Name] = c.Assets
	}
	first, seen := time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC), time.Date(2026, 12, 8, 2, 40, 0, 0, time.UTC)
	out["synthetic_every_field"] = []asm.Asset{
		{Host: "www.example.test", IPs: []string{"203.0.113.10", "2001:db8::10"}, Ownership: asm.OwnershipOwned,
			Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}, {Port: 443, Proto: "tcp", Service: "https"}, {Port: 161, Proto: "udp", Service: "snmp"}},
			TLS: &asm.TLSInfo{Fingerprint: strings.Repeat("ab", 32), Issuer: "CN=CA", Subject: "CN=www", SANs: []string{"www.example.test"},
				NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Protocols: []string{"TLS1.2", "TLS1.3"},
				Ciphers: []string{"TLS1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS1.3 TLS_AES_128_GCM_SHA256"}},
			HTTP:      &asm.HTTPInfo{Status: 200, Title: "Home", Server: "nginx", Headers: map[string]string{"x-frame-options": "DENY"}, Redirects: []string{"https://www.example.test/"}},
			FirstSeen: first, LastSeen: seen},
		{Host: "203.0.113.20", IPs: []string{"203.0.113.20"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 8080, Proto: "tcp", Service: "http"}},
			FirstSeen: first, LastSeen: seen},
		{Host: "203.0.113.21", IPs: []string{"203.0.113.21"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{}, FirstSeen: first, LastSeen: seen},
		{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true, FirstSeen: seen, LastSeen: seen},
		{Host: "old.example.test", IPs: []string{"203.0.113.30"}, Ownership: asm.OwnershipOwned, FirstSeen: first, LastSeen: first, MissedRuns: 1},
	}
	// Same-host redirects as asm_http_fingerprint records them (review B-1): the chain is "status url" per hop, the
	// buffer's status is the final same-host hop's, the stored observation the root's.
	out["synthetic_same_host_redirect"] = []asm.Asset{
		{Host: "app.example.test", IPs: []string{"203.0.113.40"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 443, Proto: "tcp", Service: "https"}},
			HTTP:      &asm.HTTPInfo{Status: 200, Redirects: []string{"302 https://app.example.test/", "200 https://app.example.test/login"}},
			FirstSeen: first, LastSeen: seen},
		{Host: "plain.example.test", IPs: []string{"203.0.113.41"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 80, Proto: "tcp", Service: "http"}},
			HTTP:      &asm.HTTPInfo{Status: 200, Redirects: []string{"301 http://plain.example.test/", "200 https://plain.example.test/"}},
			FirstSeen: first, LastSeen: seen},
	}
	return out
}

// asmParityRun is one run of a parity case: the buffer as the live tools fill it, and the projection of what #384
// writes for it and of the candidates and listings finalize stores (asmWriteCandidates, asmWriteListed). Both sides are
// returned as asmFinalize and a switched producer feed them to Diff: the buffer through the listed rule
// (asm.SplitListed over the run's stored observations of owned literals, as asmNoteObserved notes them) with its listed
// keys, the projection with the listed keys it reads back (asmProjectedListed).
// The asset is recorded at at (its dns observation has the same instant); the tools complete later, at probed. The
// durable first sighting of an asset is durableFirst when the model saw it in an earlier run, else its first
// observation of this run. cutTLS is a TLS sweep cut before every version was tried.
func asmParityRun(legacy []asm.Asset, at, probed, durableFirst time.Time, cutTLS bool) (buffer []asm.Asset, bufListed []string, projected []asm.Asset, projListed []string) {
	var obs []db.ASMRunObservation
	var cands []db.ASMRunCandidate
	var raw []asm.Asset // the buffer as recorded, before the listed rule
	for _, a := range legacy {
		if a.MissedRuns > 0 {
			continue // carried over from the baseline: not in the run's buffer, not an observation of the run
		}
		// The buffer of a new run starts empty: an entry is recorded at at (first_seen and last_seen), the ips of an IP
		// literal are the literal (asm_record_asset stores the guard's addresses, and the guard does not resolve a
		// literal; the Diff golden cases have hand-written ips there), and only tcp ports are recorded by a live tool
		// (asm_active.go, the port scan).
		b := a
		b.FirstSeen, b.LastSeen, b.MissedRuns = at, at, 0
		if _, lit, _ := asm.NormalizeHost(a.Host); lit.IsValid() {
			b.IPs = []string{lit.String()}
		}
		b.Ports = slices.DeleteFunc(slices.Clone(a.Ports), func(p asm.Port) bool { return p.Proto != "" && p.Proto != "tcp" })
		raw = append(raw, b)
		if a.Ownership != asm.OwnershipOwned {
			// A candidate is stored at finalize as unverified metadata, from the buffer: its addresses and classification.
			cands = append(cands, db.ASMRunCandidate{Host: b.Host, IPs: slices.Clone(b.IPs), ThirdParty: b.ThirdParty,
				ExternalHosting: b.ExternalHosting, Source: "asm_record_asset", ObservedAt: at, AssetFirstSeen: durableFirst, AssetLastSeen: at})
			continue
		}
		first := durableFirst
		if _, lit, _ := asm.NormalizeHost(a.Host); lit.IsValid() && durableFirst.Equal(at) {
			first = probed // no observation records an IP literal: its first row is its first port
		}
		for _, o := range asmObservationsOf(b, at) {
			if o.Kind != "dns_a" && o.Kind != "dns_aaaa" {
				o.ObservedAt = probed
			}
			if o.Kind == "tls" && cutTLS {
				delete(o.Fields, "protocols")
				delete(o.Fields, "ciphers")
			}
			o.AssetFirstSeen = first
			obs = append(obs, o)
		}
	}
	// The buffer side: the presence epochs of owned literals are their stored observations (asmNoteObserved).
	observed := map[string]time.Time{}
	for _, o := range obs {
		if k, ok := asmObservedLiteral(o.Host, o.Ownership); ok {
			if cur, seen := observed[k]; !seen || o.ObservedAt.Before(cur) {
				observed[k] = o.ObservedAt
			}
		}
	}
	present, listed := asm.SplitListed(raw, observed)
	// The durable side: the listings finalize stores for the run (asmListedInputs), read back.
	var rows []db.ASMRunListed
	for _, l := range asmListedInputs(raw) {
		rows = append(rows, db.ASMRunListed{Address: l.Address, Source: asmListedSource, ListedAt: l.ListedAt})
	}
	projected = asmProject(obs, cands...).Assets
	return present, asm.ListedKeys(listed), projected, asmProjectedListed(rows, projected)
}

// Parity of the switched producer with the legacy producer (ADR 0022 C7): for every legacy fixture, with an empty
// baseline, with the fixture as the baseline and with an asset the durable model saw before, complete and partial,
// Diff over the projection differs from Diff over the buffer exactly by the accepted gaps, in the assets and in the
// changes (#386).
func TestASMProjectionParityWithLegacyProducer(t *testing.T) {
	at := time.Date(2026, 12, 8, 2, 30, 0, 0, time.UTC) // a tool's completion time, the buffer's record time
	end := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC) // the run's end, Diff's Now
	union := map[string]bool{}
	for name, legacy := range asmLegacyFixtures(t) {
		var baseline []asm.Asset
		for _, a := range legacy {
			b := a
			if b.MissedRuns > 0 {
				b.MissedRuns--
			}
			baseline = append(baseline, b)
		}
		for _, c := range []struct {
			name         string
			baseline     []asm.Asset
			durableFirst time.Time
			cutTLS       bool
		}{
			{"first run", nil, at, false},
			{"with baseline", baseline, at, false},
			{"returning assets", nil, at.Add(-30 * 24 * time.Hour), false},
			{"cut tls sweep", baseline, at, true},
		} {
			buffer, bufListed, projected, projListed := asmParityRun(legacy, at, at.Add(5*time.Minute), c.durableFirst, c.cutTLS)
			for _, complete := range []bool{true, false} {
				opts := asm.DiffOptions{Complete: complete, Now: end}
				base := asm.Snapshot{Assets: c.baseline}
				lopts, popts := opts, opts
				lopts.Listed, popts.Listed = bufListed, projListed
				l := asm.Diff(base, asm.Snapshot{Assets: buffer}, lopts)
				p := asm.Diff(base, asm.Snapshot{Assets: projected}, popts)
				all := append(append([]asm.Asset{}, legacy...), buffer...)
				gaps := append(asmParityGaps(l.Assets, p.Assets), asmParityChangeGaps(l.Changes, p.Changes, all)...)
				for _, g := range gaps {
					if !slices.Contains(asmProjectionBlockers, g) && !slices.Contains(asmProjectionAccepted, g) {
						t.Errorf("%s, %s, complete=%v: a difference that is not a listed gap: %s", name, c.name, complete, g)
					}
					union[g] = true
				}
				// Byte stability: the switched producer renders the same bytes for the same model state, whatever the
				// order the observations are read in.
				rev := slices.Clone(projected)
				slices.Reverse(rev)
				b1, err1 := asm.MarshalAssets(p.Assets)
				b2, err2 := asm.MarshalAssets(asm.Diff(base, asm.Snapshot{Assets: rev}, popts).Assets)
				if err1 != nil || err2 != nil || string(b1) != string(b2) {
					t.Errorf("%s, %s: the projected assets.json is not byte-stable (%v %v)", name, c.name, err1, err2)
				}
			}
		}
	}
	for _, g := range asmRuleGaps() {
		union[g] = true
	}
	for _, g := range append(slices.Clone(asmProjectionBlockers), asmProjectionAccepted...) {
		if !union[g] {
			t.Errorf("the listed gap %q no longer appears: remove it from its list", g)
		}
	}
	// The producer is switched (#386): asmFinalize writes Diff over the projection. A blocker is a difference the
	// projection may not have against the buffer; with the projection the producer, a new one is a regression of
	// assets.json, never a reason to go back to the buffer.
	if len(asmProjectionBlockers) != 0 {
		t.Errorf("blockers %q: the projection is the assets.json producer (#386), so a difference that is not accepted is a regression to fix, not a blocker", asmProjectionBlockers)
	}
}

// The consumers of assets.json accept the (c) omissions: Diff reports exactly the same changes and the same assets
// apart from the omitted values, whether they are absent from the current run, from the baseline or from both, and
// the strict reader parses the document without them. Version and issuer are the counter-example (blockers): their
// omission is reported as a change.
func TestASMAcceptedOmissionsDoNotChangeDiff(t *testing.T) {
	strip := func(in []asm.Asset, blockers bool) []asm.Asset {
		out := make([]asm.Asset, 0, len(in))
		for _, a := range in {
			if a.TLS != nil {
				tl := *a.TLS
				tl.Subject, tl.SANs, tl.Protocols, tl.Ciphers = "", nil, nil, nil
				if blockers {
					tl.Issuer = ""
				}
				a.TLS = &tl
			}
			if a.HTTP != nil {
				h := *a.HTTP
				h.Title, h.Server, h.Headers, h.Redirects = "", "", nil, nil
				a.HTTP = &h
			}
			if blockers {
				a.Ports = slices.Clone(a.Ports)
				for i := range a.Ports {
					a.Ports[i].Version = ""
				}
			}
			out = append(out, a)
		}
		return out
	}
	now := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	for name, legacy := range asmLegacyFixtures(t) {
		var current []asm.Asset
		for _, a := range legacy {
			if a.MissedRuns == 0 {
				current = append(current, a)
			}
		}
		for _, complete := range []bool{true, false} {
			opts := asm.DiffOptions{Complete: complete, Now: now}
			full := asm.Diff(asm.Snapshot{Assets: legacy}, asm.Snapshot{Assets: current}, opts)
			for variant, r := range map[string]asm.Result{
				"current":  asm.Diff(asm.Snapshot{Assets: legacy}, asm.Snapshot{Assets: strip(current, false)}, opts),
				"baseline": asm.Diff(asm.Snapshot{Assets: strip(legacy, false)}, asm.Snapshot{Assets: current}, opts),
				"both":     asm.Diff(asm.Snapshot{Assets: strip(legacy, false)}, asm.Snapshot{Assets: strip(current, false)}, opts),
			} {
				if g := asmParityChangeGaps(full.Changes, r.Changes, legacy); len(g) != 0 {
					t.Errorf("%s, %s omitted, complete=%v: the changes differ: %v", name, variant, complete, g)
				}
				if !reflect.DeepEqual(strip(full.Assets, false), strip(r.Assets, false)) {
					t.Errorf("%s, %s omitted, complete=%v: the assets differ beyond the omitted values", name, variant, complete)
				}
				doc, err := asm.MarshalAssets(r.Assets)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := asm.ParseSnapshot(doc, nil); err != nil {
					t.Errorf("%s, %s omitted: the strict reader refuses the document: %v", name, variant, err)
				}
			}
		}
	}
	// The counter-example: an unmarked omission of version and issuer is a change.
	legacy := asmLegacyFixtures(t)["synthetic_every_field"]
	r := asm.Diff(asm.Snapshot{Assets: legacy}, asm.Snapshot{Assets: strip(legacy, true)}, asm.DiffOptions{Complete: true, Now: now})
	if len(r.Changes.VersionChanges) == 0 || !slices.ContainsFunc(r.Changes.CertificateChanges, func(c asm.CertChange) bool { return c.Field == "issuer" }) {
		t.Errorf("omitting version and issuer: version changes %v, certificate changes %v, want both reported", r.Changes.VersionChanges, r.Changes.CertificateChanges)
	}
	// The same omission marked not_retained (what the projection writes) is unknown: no change, and the strict reader
	// accepts the marker.
	marked := strip(legacy, true)
	for i := range marked {
		marked[i].NotRetained = []string{asm.NotRetainedVersion, asm.NotRetainedIssuer}
	}
	for _, complete := range []bool{true, false} {
		r = asm.Diff(asm.Snapshot{Assets: legacy}, asm.Snapshot{Assets: marked}, asm.DiffOptions{Complete: complete, Now: now})
		if g := asmParityChangeGaps(asm.Diff(asm.Snapshot{Assets: legacy}, asm.Snapshot{Assets: legacy}, asm.DiffOptions{Complete: complete, Now: now}).Changes, r.Changes, legacy); len(g) != 0 {
			t.Errorf("marked not_retained, complete=%v: the changes differ: %v", complete, g)
		}
		doc, err := asm.MarshalAssets(r.Assets)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := asm.ParseSnapshot(doc, nil); err != nil {
			t.Errorf("the strict reader refuses the marker: %v", err)
		}
	}
}

// The ips of an IP literal come from its key (the guard records the literal itself), tls.ciphers from the stored suite
// list; the projection never fills them for a host name without a dns row, nor from an inferred value.
func TestASMProjectionIPLiteralAndCiphers(t *testing.T) {
	at := time.Date(2026, 12, 8, 2, 30, 0, 0, time.UTC)
	base := db.ASMRunObservation{Ownership: asm.OwnershipOwned, ObservedAt: at, AssetFirstSeen: at, Basis: "observed", Source: "fixture",
		EndpointKey: "ep", Port: 443, Transport: "tcp"}
	lit := base
	lit.Host, lit.IP, lit.Kind, lit.Fields = "2001:db8::5", netip.MustParseAddr("2001:db8::5"), "port_open", map[string]any{}
	tlsObs := lit
	tlsObs.Kind, tlsObs.Fields = "tls", map[string]any{"fingerprint": strings.Repeat("cd", 32), "protocols": []any{"TLS1.3"}, "ciphers": []any{"TLS1.3 TLS_AES_256_GCM_SHA384"}}
	name := base
	name.Host, name.IP, name.Kind, name.Fields = "nodns.example.test", netip.MustParseAddr("203.0.113.9"), "port_open", map[string]any{}
	got := asmProject([]db.ASMRunObservation{lit, tlsObs, name}).Assets
	if len(got) != 2 {
		t.Fatalf("assets %+v", got)
	}
	for _, a := range got {
		switch a.Host {
		case "2001:db8::5":
			if !slices.Equal(a.IPs, []string{"2001:db8::5"}) || a.TLS == nil || !slices.Equal(a.TLS.Ciphers, []string{"TLS1.3 TLS_AES_256_GCM_SHA384"}) {
				t.Errorf("IP literal: %+v %+v", a.IPs, a.TLS)
			}
		case "nodns.example.test":
			if len(a.IPs) != 0 {
				t.Errorf("a host name without a dns row has ips %v: an address it was dialled on is not its resolution", a.IPs)
			}
		default:
			t.Errorf("unexpected asset %s", a.Host)
		}
	}
}

// legacyServerRun stores a finished legacy run (no coverage marker, no observation) with its assets.json.
func legacyServerRun(t *testing.T, s *Server, sid int64, started time.Time, assets []asm.Asset, raw []byte) *db.ASMRun {
	t.Helper()
	ctx := context.Background()
	fin := started.Add(time.Hour)
	r, err := s.m.pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: db.ASMRunComplete, StartedAt: started, FinishedAt: &fin, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		if raw, err = asm.MarshalAssets(assets); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.pg.PutASMRunArtifact(ctx, r.ID, "assets.json", raw); err != nil {
		t.Fatal(err)
	}
	return r
}

// The startup pass imports each pending schedule in its own transaction: a schedule with a malformed artifact is left
// for the next start while the others are imported. The projection of an imported run equals its assets.json up to the
// listed import gaps, its service names are reported as inferred, and the imported facts never qualify an absence in
// the coverage diff of a later run.
func TestASMLegacyImportStartupPassAndCoverage(t *testing.T) {
	f := newASMFixture(t, "")
	ctx := context.Background()
	pg := f.s.m.pg
	legacy := asmLegacyFixtures(t)["synthetic_every_field"]
	started := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	good := legacyServerRun(t, f.s, f.sched.ID, started, legacy, nil)

	bad, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: f.sched.Name + "-bad", Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00",
		WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, bad.ID) })
	legacyServerRun(t, f.s, bad.ID, started, nil, []byte(`{"not":"an array"`))

	res := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{bad.ID, f.sched.ID})
	if len(res.Imported) != 1 || res.Imported[0].ScheduleID != f.sched.ID || res.Failed[bad.ID] == nil || len(res.Failed) != 1 {
		t.Fatalf("pass result %+v", res)
	}
	var marked int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1`, bad.ID).Scan(&marked); err != nil || marked != 0 {
		t.Errorf("the failed schedule has %d markers (%v), want 0", marked, err)
	}
	again := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{f.sched.ID})
	if len(again.Imported) != 0 || len(again.Failed) != 0 {
		t.Errorf("a second pass imported again: %+v", again)
	}

	p, err := f.s.asmProjectRun(ctx, f.sched.ID, good.ID)
	if err != nil {
		t.Fatal(err)
	}
	gaps := asmParityGaps(legacy, p.Assets)
	if strings.Join(gaps, "\n") != strings.Join(asmLegacyImportGaps, "\n") {
		t.Errorf("import gaps:\n%s\nwant\n%s", strings.Join(gaps, "\n"), strings.Join(asmLegacyImportGaps, "\n"))
	}
	if strings.Join(p.Inferred, ",") != "203.0.113.20 8080/tcp service=http" {
		t.Errorf("inferred %v: an imported service name is never stated as observed", p.Inferred)
	}
	for _, a := range p.Assets {
		if !a.LastSeen.Equal(time.Date(2026, 12, 8, 2, 40, 0, 0, time.UTC)) || !a.FirstSeen.Equal(time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: first/last seen %v %v, want the artifact's times", a.Host, a.FirstSeen, a.LastSeen)
		}
	}
	if v := f.s.asmCoverageVersion(ctx, good); v != 0 {
		t.Errorf("the imported run has coverage version %d, want 0 (legacy)", v)
	}

	// A later run with coverage: its manifest holds only what it recorded, so the imported www is an unverified absence,
	// carried over, never removed.
	_, live := f.run()
	if _, err := pg.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, live.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordASMCoverage(ctx, live.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: "203.0.113.20", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}
	buf, err := f.s.asmBuf(ctx, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts := asm.DiffOptions{Complete: true, Now: started.Add(7 * 24 * time.Hour)}
	buf.mu.Lock()
	f.s.asmCoverageOptions(ctx, live, buf, &opts)
	buf.mu.Unlock()
	if opts.Coverage == nil || len(opts.Coverage.Entries) != 1 {
		t.Fatalf("the live run's manifest: %+v, want its one entry and nothing imported", opts.Coverage)
	}
	r := asm.Diff(asm.Snapshot{Assets: p.Assets}, asm.Snapshot{}, opts)
	if slices.Contains(r.Changes.RemovedAssets, "www.example.test") || !slices.ContainsFunc(r.Unverified, func(u asm.UnverifiedAbsence) bool {
		return u.Asset == "www.example.test" && u.Kind == asm.FactAsset
	}) {
		t.Errorf("the imported www without coverage in the live run: removed %v, unverified %+v", r.Changes.RemovedAssets, r.Unverified)
	}
}
