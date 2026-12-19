package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Conflict-aware multi-source projection (#561, follow-up to #542/#548, ADR 0022 C1/C2/C7). Every case is synthetic:
// names under example.test and addresses in 192.0.2.0/24.

// asmProjectionNotFilled are the assets.json fields the projection never fills (the #386 blockers and accepted
// omissions, and missed_runs, which only Diff stamps). Every other field of asm.Asset must be in asmProjectionFields.
var asmProjectionNotFilled = []string{"missed_runs", "ports[].version", "tls.issuer", "tls.subject", "tls.sans",
	"http.title", "http.server", "http.headers", "http.redirects"}

// asmJSONPaths lists the JSON paths of the fields of asm.Asset, as asmProjectionFields names them.
func asmJSONPaths(t reflect.Type, prefix string) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		ft := f.Type
		switch {
		case prefix == "" && ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct && name == "ports":
			out = append(out, asmJSONPaths(ft.Elem(), "ports[].")...)
		case prefix == "" && ft.Kind() == reflect.Pointer && ft.Elem().Kind() == reflect.Struct:
			out = append(out, asmJSONPaths(ft.Elem(), name+".")...)
		default:
			out = append(out, prefix+name)
		}
	}
	return out
}

// asmFilledPaths lists the JSON paths a marshalled assets.json actually holds.
func asmFilledPaths(t *testing.T, assets []asm.Asset) map[string]bool {
	t.Helper()
	b, err := asm.MarshalAssets(assets)
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, a := range raw {
		for k, v := range a {
			switch k {
			case "ports":
				for _, p := range v.([]any) {
					for pk := range p.(map[string]any) {
						out["ports[]."+pk] = true
					}
				}
			case "tls", "http":
				for sk := range v.(map[string]any) {
					out[k+"."+sk] = true
				}
			default:
				out[k] = true
			}
		}
	}
	return out
}

// asmFullRows is one run that fills every field the projection can fill: one source for every value, a second source
// agreeing on all of them.
func asmFullRows() []db.ASMRunObservation {
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	base := db.ASMRunObservation{Host: "www.example.test", Ownership: asm.OwnershipOwned, ThirdParty: true, ExternalHosting: true,
		AssetFirstSeen: t0, AssetLastSeen: t0, Basis: "observed", ObservedAt: t0}
	ep := base
	ep.EndpointKey, ep.IP, ep.Port, ep.Transport = strings.Repeat("a", 64), netip.MustParseAddr("192.0.2.10"), 443, "tcp"
	row := func(r db.ASMRunObservation, kind, src string, f map[string]any) db.ASMRunObservation {
		r.Kind, r.Source, r.Fields = kind, src, f
		return r
	}
	tls := map[string]any{"fingerprint": fmt.Sprintf("%064x", 1), "not_after": "2027-01-01T00:00:00Z",
		"protocols": []any{"TLS1.3"}, "ciphers": []any{"TLS_AES_128_GCM_SHA256"}}
	var out []db.ASMRunObservation
	for _, src := range []string{"src_a", "src_b"} {
		out = append(out,
			row(base, "dns_a", src, map[string]any{"addrs": []any{"192.0.2.10"}}),
			row(ep, "port_open", src, map[string]any{}),
			row(ep, "service", src, map[string]any{"name": "https", "version": "1.0"}),
			row(ep, "tls", src, tls),
			row(ep, "http", src, map[string]any{"status": float64(200)}))
	}
	return out
}

// asmConflictingRows is a run of two sources that disagree on every conflict-sensitive field of www.example.test.
func asmConflictingRows() []db.ASMRunObservation {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	var out []db.ASMRunObservation
	for i, src := range []string{"src_a", "src_b"} {
		out = append(out,
			asmSourceRow("dns_a", src, map[string]any{"addrs": []any{fmt.Sprintf("192.0.2.%d", 10+i)}}, at),
			asmSourceRow("port_open", src, map[string]any{}, at),
			asmSourceRow("service", src, map[string]any{"name": []string{"https", "http"}[i], "version": fmt.Sprintf("%d.0", i+1)}, at),
			asmSourceRow("tls", src, map[string]any{"fingerprint": fmt.Sprintf("%064x", i+1),
				"not_after": fmt.Sprintf("202%d-01-01T00:00:00Z", 7+i), "protocols": []any{"TLS1.3"}}, at),
			asmSourceRow("http", src, map[string]any{"status": float64(200 + i)}, at))
	}
	return out
}

// The table is complete: every field of asm.Asset is classified or explicitly never filled; every field a full
// projection fills is classified (there is no default class); every conflict-sensitive field is marked when its
// sources disagree; no lifecycle field is newest-wins and no descriptive field conflict-marked.
func TestASMProjectionFieldTable(t *testing.T) {
	for _, p := range asmJSONPaths(reflect.TypeOf(asm.Asset{}), "") {
		_, classified := asmProjectionFields[p]
		f := asmProjectionFields[p]
		if classified && f.valueless {
			classified = false // marked, never filled: it is also in the never-filled list
			if !slices.Contains(asmProjectionNotFilled, p) {
				t.Errorf("assets.json field %q is valueless but not listed as never filled", p)
			}
			continue
		}
		if classified == slices.Contains(asmProjectionNotFilled, p) {
			t.Errorf("assets.json field %q: classified=%v, never-filled=%v; it must be exactly one of them", p, classified, !classified)
		}
	}
	full := asmProject(asmFullRows()).Assets
	filled := asmFilledPaths(t, full)
	var missing []string
	for p := range filled {
		if _, ok := asmProjectionFields[p]; !ok {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the projection fills %v, which asmProjectionFields does not classify", missing)
	}
	conflicting := asmProject(asmConflictingRows()).Assets[0]
	marked := map[string]bool{}
	for _, c := range conflicting.Conflicts {
		marked[c.Field] = true
		if f, ok := asmProjectionFields[c.Field]; !ok || f.merge != asmMergeConflict {
			t.Errorf("the projection marks %q, which asmProjectionFields does not list as conflict-sensitive", c.Field)
		}
	}
	for p, f := range asmProjectionFields {
		switch {
		case f.merge == asmMergeConflict && !marked[p]:
			t.Errorf("%q is conflict-sensitive, but disagreeing sources are not marked", p)
		case p == "conflicts":
			if !filled[p] && len(conflicting.Conflicts) == 0 {
				t.Errorf("conflicts is never filled")
			}
		case !f.valueless && !filled[p]:
			t.Errorf("asmProjectionFields classifies %q, which the full fixture does not fill: extend the fixture", p)
		}
		switch {
		case f.class != asmFieldDescriptive && f.class != asmFieldLifecycle:
			t.Errorf("%s: class %q", p, f.class)
		case f.class == asmFieldLifecycle && f.merge == asmMergeNewest:
			t.Errorf("%s: a lifecycle field is never newest-wins", p)
		case f.class == asmFieldDescriptive && f.merge == asmMergeConflict:
			t.Errorf("%s: a descriptive field is newest-wins, not conflict-marked", p)
		}
	}
	if full[0].Conflicts != nil {
		t.Errorf("agreeing sources marked %+v", full[0].Conflicts)
	}
}

func asmMarshal(t *testing.T, a []asm.Asset) string {
	t.Helper()
	b, err := asm.MarshalAssets(a)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// asmSourceRow is one observation of www.example.test by source src (endpoint 192.0.2.10:443 for an endpoint kind).
func asmSourceRow(kind, src string, fields map[string]any, at time.Time) db.ASMRunObservation {
	// The asset row is one per schedule: its first and last seen are the same on every row.
	first := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	r := db.ASMRunObservation{Host: "www.example.test", Ownership: asm.OwnershipOwned, AssetFirstSeen: first, AssetLastSeen: first,
		Kind: kind, Basis: "observed", Source: src, Fields: fields, ObservedAt: at}
	if kind == "service_hint" {
		r.Basis = "inferred"
	}
	if kind != "dns_a" && kind != "dns_aaaa" {
		r.EndpointKey, r.IP, r.Port, r.Transport = strings.Repeat("b", 64), netip.MustParseAddr("192.0.2.10"), 443, "tcp"
	}
	return r
}

// Identical values from two sources agree after canonicalization (address order, case of a name or fingerprint): the
// output is byte-identical to that of one source, with no marker.
func TestASMProjectionAgreeingSourcesEqualSingleSource(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	fp := fmt.Sprintf("%064x", 0xab)
	one := []db.ASMRunObservation{
		asmSourceRow("dns_a", "src_a", map[string]any{"addrs": []any{"192.0.2.10", "192.0.2.11"}}, at),
		asmSourceRow("port_open", "src_a", map[string]any{}, at),
		asmSourceRow("tls", "src_a", map[string]any{"fingerprint": fp, "not_after": "2027-01-01T00:00:00Z"}, at),
		asmSourceRow("http", "src_a", map[string]any{"status": float64(200)}, at),
		asmSourceRow("service", "src_a", map[string]any{"name": "https", "version": "1.0"}, at),
	}
	two := append(slices.Clone(one),
		asmSourceRow("dns_a", "src_b", map[string]any{"addrs": []any{"192.0.2.11", "192.0.2.10"}}, at),
		asmSourceRow("port_open", "src_b", map[string]any{}, at),
		asmSourceRow("tls", "src_b", map[string]any{"fingerprint": strings.ToUpper(fp), "not_after": "2027-01-01T01:00:00+01:00"}, at),
		asmSourceRow("http", "src_b", map[string]any{"status": float64(200)}, at),
		asmSourceRow("service", "src_b", map[string]any{"name": "HTTPS", "version": "1.0"}, at),
	)
	want := asmMarshal(t, asmProject(one).Assets)
	if got := asmMarshal(t, asmProject(two).Assets); got != want {
		t.Fatalf("two agreeing sources:\n%s\nwant the single-source output:\n%s", got, want)
	}
	if strings.Contains(want, "conflicts") {
		t.Fatalf("single-source output carries a conflict marker:\n%s", want)
	}
}

// Missing or uncovered is unknown, not disagreement: a source without a row, or a row without the field (no version,
// no not_after), and observations of different endpoints of one port (complementary) are not a conflict; an inferred
// hint never competes with an observed name.
func TestASMProjectionMissingIsNoConflict(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	other := asmSourceRow("service", "src_b", map[string]any{"name": "http"}, at)
	other.EndpointKey, other.IP = strings.Repeat("c", 64), netip.MustParseAddr("192.0.2.11") // another address of 443
	rows := []db.ASMRunObservation{
		asmSourceRow("port_open", "src_a", map[string]any{}, at),
		asmSourceRow("service", "src_a", map[string]any{"name": "https", "version": "1.0"}, at),
		asmSourceRow("service", "src_c", map[string]any{"name": "https"}, at),    // no version: unknown
		asmSourceRow("service_hint", "src_d", map[string]any{"name": "ftp"}, at), // inferred vs observed
		asmSourceRow("tls", "src_a", map[string]any{"fingerprint": fmt.Sprintf("%064x", 1), "not_after": "2027-01-01T00:00:00Z"}, at),
		asmSourceRow("tls", "src_c", map[string]any{"fingerprint": fmt.Sprintf("%064x", 1)}, at), // no not_after: unknown
		other,
		asmSourceRow("dns_a", "src_a", map[string]any{"addrs": []any{"192.0.2.10"}}, at),
		asmSourceRow("dns_aaaa", "src_b", map[string]any{"addrs": []any{"2001:db8::1"}}, at), // another kind: complementary
	}
	if c := asmProject(rows).Assets[0].Conflicts; c != nil {
		t.Fatalf("conflicts %+v, want none: nothing here is a disagreement", c)
	}
}

// Disagreement in each conflict-sensitive field is marked with every candidate and its provenance, the scalars are
// withheld (no winner, no inferred report), the ips are the union labelled observed candidates; descriptive fields
// stay newest-wins with the deterministic tie-break; any row order at equal timestamps gives the same bytes.
func TestASMProjectionDisagreementInEachField(t *testing.T) {
	rows := asmConflictingRows()
	at := rows[0].ObservedAt
	var want string
	for i := range rows {
		perm := append(slices.Clone(rows[i:]), rows[:i]...)
		rev := slices.Clone(perm)
		slices.Reverse(rev)
		for _, order := range [][]db.ASMRunObservation{perm, rev} {
			p := asmProject(order)
			got := asmMarshal(t, p.Assets)
			if want == "" {
				want = got
			}
			if got != want {
				t.Fatalf("rotation %d differs:\n%s\n%s", i, want, got)
			}
		}
	}
	p := asmProject(rows)
	a := p.Assets[0]
	c := func(src string, v ...string) asm.ConflictCandidate {
		return asm.ConflictCandidate{Source: src, ObservedAt: at, Values: v}
	}
	wantC := []asm.FieldConflict{
		{Field: "ips", Projected: asm.ConflictObservedCandidates, Candidates: []asm.ConflictCandidate{c("src_a", "192.0.2.10"), c("src_b", "192.0.2.11")}},
		{Field: "ports[].service", Port: 443, Proto: "tcp", Projected: asm.ConflictWithheld, Candidates: []asm.ConflictCandidate{c("src_a", "https"), c("src_b", "http")}},
		{Field: "ports[].version", Port: 443, Proto: "tcp", Projected: asm.ConflictWithheld, Candidates: []asm.ConflictCandidate{c("src_a", "1.0"), c("src_b", "2.0")}},
		{Field: "tls.fingerprint", Port: 443, Proto: "tcp", Projected: asm.ConflictWithheld, Candidates: []asm.ConflictCandidate{c("src_a", fmt.Sprintf("%064x", 1)), c("src_b", fmt.Sprintf("%064x", 2))}},
		{Field: "tls.not_after", Port: 443, Proto: "tcp", Projected: asm.ConflictWithheld, Candidates: []asm.ConflictCandidate{c("src_a", "2027-01-01T00:00:00Z"), c("src_b", "2028-01-01T00:00:00Z")}},
	}
	if !reflect.DeepEqual(a.Conflicts, wantC) {
		t.Fatalf("conflicts\n got %+v\nwant %+v", a.Conflicts, wantC)
	}
	if !slices.Equal(a.IPs, []string{"192.0.2.10", "192.0.2.11"}) || a.Ports[0].Service != "" || a.TLS.Fingerprint != "" || !a.TLS.NotAfter.IsZero() {
		t.Fatalf("asset %s: want the ips union and every conflicting scalar withheld", want)
	}
	if a.HTTP == nil || a.HTTP.Status != 200 || !slices.Equal(a.TLS.Protocols, []string{"TLS1.3"}) || len(p.Inferred) != 0 {
		t.Fatalf("asset %s: descriptive http.status and tls.protocols stay newest-wins (tie: src_a)", want)
	}
}

// A descriptive field (http.status) is newest-wins and never marked; a newer observation wins whatever its source.
func TestASMProjectionDescriptiveNewestWins(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	rows := []db.ASMRunObservation{
		asmSourceRow("port_open", "src_a", map[string]any{}, at),
		asmSourceRow("http", "src_a", map[string]any{"status": float64(200)}, at),
		asmSourceRow("http", "src_b", map[string]any{"status": float64(503)}, at.Add(time.Minute)),
	}
	a := asmProject(rows).Assets[0]
	if a.HTTP == nil || a.HTTP.Status != 503 || a.Conflicts != nil {
		t.Fatalf("asset %+v, want the newest http status and no marker", a)
	}
}

// The candidate list is bounded.
func TestASMProjectionConflictIsBounded(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	var many []db.ASMRunObservation
	for i := 0; i < asm.MaxConflictCandidates+3; i++ {
		many = append(many, asmSourceRow("dns_a", fmt.Sprintf("src_%02d", i), map[string]any{"addrs": []any{fmt.Sprintf("192.0.2.%d", 20+i)}}, at))
	}
	c := asmProject(many).Assets[0].Conflicts
	if len(c) != 1 || len(c[0].Candidates) != asm.MaxConflictCandidates || c[0].CandidatesOmitted != 3 || c[0].Candidates[0].Source != "src_00" {
		t.Fatalf("conflicts %+v, want %d candidates in source order and 3 omitted", c, asm.MaxConflictCandidates)
	}
}

// ---- the database and the lifecycle paths ------------------------------------------------------------------------------

const asmConflictScope = `{"seed_domains":["example.test"],"owned_cidrs":["192.0.2.0/25"]}`

func newConflictFixture(t *testing.T) *asmFixture {
	return newRunFixture(t, func(in *db.ASMScheduleInput) { in.Scope = json.RawMessage(asmConflictScope) })
}

// asmConflictRecord writes, for www.example.test in a new run of f, one dns_a row per source (the address lists given)
// and port 443 open on 192.0.2.10, and returns the run.
func asmConflictRecord(t *testing.T, f *asmFixture, addrs map[string][]string) *db.ASMRun {
	t.Helper()
	pg := f.s.m.pg
	_, run := f.run()
	at := f.clock.Now().UTC().Truncate(time.Microsecond)
	host := db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned}
	srcs := make([]string, 0, len(addrs))
	for s := range addrs {
		srcs = append(srcs, s)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(srcs)))
	ins := []db.ASMObservationInput{{Asset: host, Endpoint: asmObsEndpoint(netip.MustParseAddr("192.0.2.10"), 443), Kind: "port_open",
		Source: "asm_port_scan", Fields: map[string]any{}}}
	for _, s := range srcs {
		ins = append(ins, db.ASMObservationInput{Asset: host, Kind: "dns_a", Source: s, Fields: map[string]any{"addrs": addrs[s]}})
	}
	for _, in := range ins {
		in.ScheduleID, in.RunID, in.ObservedAt = f.sched.ID, run.ID, at
		if res, err := pg.RecordASMObservation(context.Background(), in); err != nil || res.Replay {
			t.Fatalf("%s/%s: %+v %v, want a new row", in.Source, in.Kind, res, err)
		}
	}
	return run
}

// asmConflictBaseline is the previous complete run's view of www.example.test: ports 22 and 443 with services, one
// earlier qualifying miss, and a model finding on port 22 with one qualifying miss.
func asmConflictBaseline() asm.Snapshot {
	t0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	return asm.Snapshot{
		Assets: []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned,
			Ports:     []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh"}, {Port: 443, Proto: "tcp", Service: "https"}},
			FirstSeen: t0, LastSeen: t0, MissedRuns: 1}},
		Findings: []asm.Finding{{ID: "f-ssh", Asset: "www.example.test", Severity: asm.SeverityHigh, Title: "SSH exposed",
			Status: asm.StatusExisting, MissedRuns: 1}},
	}
}

// asmConflictOptions is a complete run with coverage that qualifies every absence of the baseline: DNS ok, a full port
// scan of 22 and 443, an empty service probe of 443 and an empty model-driven check of the finding.
func asmConflictOptions(t *testing.T) asm.DiffOptions {
	t.Helper()
	ep := strings.Repeat("c", 64)
	var m asm.CoverageManifest
	for _, e := range []asm.CoverageEntry{
		{Check: asm.CheckDNS, Target: "www.example.test", Outcome: asm.CoverageOK},
		{Check: asm.CheckPortScan, Target: "www.example.test", Outcome: asm.CoverageOK},
		{Check: asm.CheckService, Target: ep, Outcome: asm.CoverageEmpty},
	} {
		if err := m.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return asm.DiffOptions{Complete: true, Now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), RemovalAfterRuns: 2,
		CoverageVersion: asm.DiffCoverageVersion, Coverage: &m,
		ScannedPorts:    map[string][]int{"www.example.test": {22, 443}},
		EndpointTargets: map[asm.PortRef]string{{Asset: "www.example.test", Port: 443, Proto: "tcp"}: ep},
		FindingCoverage: map[string]asm.FindingCoverageRef{"f-ssh": {Class: asm.ClassExposedRDP, Check: asm.CheckService, Target: ep}},
		ModelAttempt:    func(asm.CoverageAttempt) bool { return true },
	}
}

func asmHasUnverified(us []asm.UnverifiedAbsence, kind asm.FactKind, port int, finding string) bool {
	return slices.ContainsFunc(us, func(u asm.UnverifiedAbsence) bool {
		return u.Kind == kind && u.Port == port && u.FindingID == finding && u.Reason == asm.AbsenceReasonConflicting
	})
}

// The negative tests on the lifecycle paths, from real multi-source rows in PostgreSQL. Schedule A's two sources
// disagree on the addresses of www.example.test; schedule B's agree (the control, and the unrelated schedule). The same
// baseline and a coverage manifest that qualifies every absence are diffed against both projections: B's run closes
// port 22, clears the unverified service of 443, resolves the finding and resets missed_runs; A's run, whose asset
// carries the conflict, does none of it, on the coverage path and on the legacy path alike.
func TestASMConflictWithholdsLifecycleTransitions(t *testing.T) {
	bg := context.Background()
	fa, fb := newConflictFixture(t), newConflictFixture(t)
	runA := asmConflictRecord(t, fa, map[string][]string{"asm_record_asset": {"192.0.2.10"}, "zz_passive_dns": {"192.0.2.10", "192.0.2.11"}})
	runB := asmConflictRecord(t, fb, map[string][]string{"asm_record_asset": {"192.0.2.10"}, "zz_passive_dns": {"192.0.2.10"}})
	pa, err := fa.s.asmProjectRun(bg, fa.sched.ID, runA.ID)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := fb.s.asmProjectRun(bg, fb.sched.ID, runB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.Assets) != 1 || len(pa.Assets[0].Conflicts) != 1 || pa.Assets[0].Conflicts[0].Field != "ips" ||
		pa.Assets[0].Conflicts[0].Projected != asm.ConflictObservedCandidates ||
		fmt.Sprint(asmCandidateValues(pa.Assets[0].Conflicts[0])) != "[asm_record_asset=192.0.2.10 zz_passive_dns=192.0.2.10,192.0.2.11]" {
		t.Fatalf("schedule A projection %+v, want the ips conflict with both sources' candidates", pa.Assets)
	}
	if len(pb.Assets) != 1 || pb.Assets[0].Conflicts != nil || !slices.Equal(pb.Assets[0].IPs, []string{"192.0.2.10"}) {
		t.Fatalf("schedule B projection %+v, want its own agreeing rows only (no conflict, no address of schedule A)", pb.Assets)
	}

	// Control: agreeing sources, every absence qualified.
	rb := asm.Diff(asmConflictBaseline(), asm.Snapshot{Assets: pb.Assets}, asmConflictOptions(t))
	if !reflect.DeepEqual(rb.Changes.ClosedPorts, []asm.PortRef{{Asset: "www.example.test", Port: 22, Proto: "tcp"}}) ||
		len(rb.Changes.VersionChanges) != 1 || !slices.Equal(refIDsOf(rb.Changes.ResolvedFindings), []string{"f-ssh"}) ||
		rb.Assets[0].MissedRuns != 0 {
		t.Fatalf("control diff: closed %+v versions %+v resolved %+v missed %d; the setup does not qualify the absences",
			rb.Changes.ClosedPorts, rb.Changes.VersionChanges, rb.Changes.ResolvedFindings, rb.Assets[0].MissedRuns)
	}

	legacy := asmConflictOptions(t)
	legacy.CoverageVersion, legacy.Coverage = 0, nil
	for name, opts := range map[string]asm.DiffOptions{"coverage": asmConflictOptions(t), "legacy": legacy} {
		r := asm.Diff(asmConflictBaseline(), asm.Snapshot{Assets: pa.Assets}, opts)
		ch := r.Changes
		if len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts)+len(ch.VersionChanges)+len(ch.ResolvedFindings)+len(ch.PendingResolution) != 0 {
			t.Errorf("%s: conflicting run changed lifecycle state: %+v", name, ch)
		}
		if len(r.Assets) != 1 || r.Assets[0].MissedRuns != 1 {
			t.Errorf("%s: assets %+v, want missed_runs 1 (neither reset nor incremented)", name, r.Assets)
		}
		want := []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh"}, {Port: 443, Proto: "tcp", Service: "https"}}
		if got := slices.Clone(r.Assets[0].Ports); !reflect.DeepEqual(sortPorts(got), want) {
			t.Errorf("%s: ports %+v, want the baseline's ports and services carried", name, r.Assets[0].Ports)
		}
		if len(r.Findings) != 1 || r.Findings[0].Status != asm.StatusExisting || r.Findings[0].MissedRuns != 1 {
			t.Errorf("%s: findings %+v, want f-ssh existing with missed_runs 1", name, r.Findings)
		}
		if name == "coverage" {
			if !asmHasUnverified(r.Unverified, asm.FactPort, 22, "") || !asmHasUnverified(r.Unverified, asm.FactService, 443, "") ||
				!asmHasUnverified(r.Unverified, asm.FactFinding, 0, "f-ssh") {
				t.Errorf("unverified %+v, want port 22, service 443 and f-ssh withheld as conflicting", r.Unverified)
			}
		}
		// The stored addresses are the last verified ones; every source's candidate stays in the marker.
		if c := r.Assets[0].Conflicts; !slices.Equal(r.Assets[0].IPs, []string{"192.0.2.10"}) || len(c) != 1 ||
			c[0].Projected != asm.ConflictLastVerified || len(c[0].Candidates) != 2 {
			t.Errorf("%s: ips %v conflicts %+v, want the last verified addresses and both candidates", name, r.Assets[0].IPs, c)
		}
	}
}

func refIDsOf(r []asm.FindingRef) []string {
	out := []string{}
	for _, f := range r {
		out = append(out, f.ID)
	}
	return out
}

func sortPorts(p []asm.Port) []asm.Port {
	slices.SortFunc(p, func(a, b asm.Port) int { return a.Port - b.Port })
	return p
}

// Replay, restart and the same source with another payload: every row is kept, a replay writes nothing, the same
// source's conflicting payload is still refused (ErrASMObservationConflict, #548), and the projection is the same bytes
// on every read, from a fresh read as after a restart.
func TestASMConflictReplayIsIdempotent(t *testing.T) {
	bg := context.Background()
	f := newConflictFixture(t)
	pg := f.s.m.pg
	run := asmConflictRecord(t, f, map[string][]string{"asm_record_asset": {"192.0.2.10"}, "zz_passive_dns": {"192.0.2.11"}})
	first, err := f.s.asmProjectRun(bg, f.sched.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := asmMarshal(t, first.Assets)
	if !strings.Contains(want, `"conflicts"`) {
		t.Fatalf("projection lacks the conflict marker:\n%s", want)
	}
	var rows []struct {
		src   string
		addrs []string
		at    time.Time
	}
	if err := func() error {
		r, err := pg.Query(`SELECT source, observed_at FROM asm_observations WHERE run_id = $1 AND kind = 'dns_a' ORDER BY source`, run.ID)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var s string
			var at time.Time
			if err := r.Scan(&s, &at); err != nil {
				return err
			}
			rows = append(rows, struct {
				src   string
				addrs []string
				at    time.Time
			}{s, map[string][]string{"asm_record_asset": {"192.0.2.10"}, "zz_passive_dns": {"192.0.2.11"}}[s], at})
		}
		return r.Err()
	}(); err != nil || len(rows) != 2 {
		t.Fatalf("stored dns_a rows %+v (%v), want one per source", rows, err)
	}
	host := db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned}
	for _, r := range rows {
		in := db.ASMObservationInput{ScheduleID: f.sched.ID, RunID: run.ID, Asset: host, Kind: "dns_a", Source: r.src,
			Fields: map[string]any{"addrs": r.addrs}, ObservedAt: r.at}
		if res, err := pg.RecordASMObservation(bg, in); err != nil || !res.Replay {
			t.Fatalf("replay of %s: %+v %v, want a replay that writes nothing", r.src, res, err)
		}
		in.Fields = map[string]any{"addrs": []string{"192.0.2.99"}}
		if _, err := pg.RecordASMObservation(bg, in); !errors.Is(err, db.ErrASMObservationConflict) {
			t.Fatalf("same source %s, other payload: %v, want ErrASMObservationConflict", r.src, err)
		}
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_observations WHERE run_id = $1`, run.ID).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d rows (%v), want 3: nothing written, merged or overwritten", n, err)
	}
	for i := 0; i < 3; i++ {
		obs, err := pg.ListASMRunObservations(bg, f.sched.ID, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := asmMarshal(t, asmProject(obs).Assets); got != want {
			t.Fatalf("read %d differs:\n%s\n%s", i, want, got)
		}
	}
}

// No authorization or scope effect: the recovery of a run whose sources disagree reads the schedule's scope and never
// changes it, makes no network call, and leaves out an asset of which any source reported an address outside the owned
// ranges; an in-scope conflicting asset is written with its marker.
func TestASMConflictHasNoScopeEffect(t *testing.T) {
	bg := context.Background()
	for _, tc := range []struct {
		name  string
		other []string
		kept  bool
	}{
		{"in scope", []string{"192.0.2.11"}, true},
		{"one source outside the owned ranges", []string{"192.0.2.200"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newConflictFixture(t)
			pg := f.s.m.pg
			run := asmConflictRecord(t, f, map[string][]string{"asm_record_asset": {"192.0.2.10"}, "zz_passive_dns": tc.other})
			before, err := pg.GetASMSchedule(bg, f.sched.ID)
			if err != nil {
				t.Fatal(err)
			}
			var nn asmNoNet
			nn.install(f.s)
			if ended, err := f.s.asmRecoverInterrupted(bg, run.ID); err != nil || !ended {
				t.Fatalf("recovery: ended=%v err=%v", ended, err)
			}
			if n := nn.n.Load(); n != 0 {
				t.Fatalf("%d network operations or writes, want none", n)
			}
			after, err := pg.GetASMSchedule(bg, f.sched.ID)
			if err != nil {
				t.Fatal(err)
			}
			if string(before.Scope) != string(after.Scope) {
				t.Fatalf("scope changed:\n%s\n%s", before.Scope, after.Scope)
			}
			assets := asmStoredArtifacts(t, f.s, run.ID)["assets.json"]
			if got := strings.Contains(assets, "www.example.test"); got != tc.kept {
				t.Fatalf("asset kept=%v, want %v:\n%s", got, tc.kept, assets)
			}
			if tc.kept && !strings.Contains(assets, `"conflicts"`) {
				t.Fatalf("recovered assets.json lacks the conflict marker:\n%s", assets)
			}
			// A restart that finds the run again: the recovery is idempotent and the artifact keeps its bytes.
			if ended, err := f.s.asmRecoverInterrupted(bg, run.ID); err != nil || ended {
				t.Fatalf("second recovery: ended=%v err=%v, want a no-op", ended, err)
			}
			if again := asmStoredArtifacts(t, f.s, run.ID)["assets.json"]; again != assets {
				t.Fatalf("the second recovery changed assets.json:\n%s\n%s", assets, again)
			}
		})
	}
}

// asmCandidateValues renders the candidates of a conflict as "source=v1,v2".
func asmCandidateValues(c asm.FieldConflict) []string {
	var out []string
	for _, k := range c.Candidates {
		out = append(out, k.Source+"="+strings.Join(k.Values, ","))
	}
	return out
}

// asmNightRecord writes, in a new run of f, port 443 open on 192.0.2.10 and one service and one tls observation of it
// per source (name and fingerprint number given), and returns the projection of the run.
func asmNightRecord(t *testing.T, f *asmFixture, night int, bySrc map[string][2]any) asmProjection {
	t.Helper()
	pg := f.s.m.pg
	_, run := f.run()
	at := f.clock.Now().UTC().Truncate(time.Microsecond).Add(time.Duration(night) * 24 * time.Hour)
	host := db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned}
	ep := asmObsEndpoint(netip.MustParseAddr("192.0.2.10"), 443)
	ins := []db.ASMObservationInput{
		{Asset: host, Kind: "dns_a", Source: "asm_record_asset", Fields: map[string]any{"addrs": []string{"192.0.2.10"}}},
		{Asset: host, Endpoint: ep, Kind: "port_open", Source: "asm_port_scan", Fields: map[string]any{}},
	}
	for src, v := range bySrc {
		ins = append(ins,
			db.ASMObservationInput{Asset: host, Endpoint: ep, Kind: "service", Source: src, Fields: map[string]any{"name": v[0]}},
			db.ASMObservationInput{Asset: host, Endpoint: ep, Kind: "tls", Source: src, Fields: map[string]any{"fingerprint": fmt.Sprintf("%064x", v[1])}})
	}
	for _, in := range ins {
		in.ScheduleID, in.RunID, in.ObservedAt = f.sched.ID, run.ID, at
		if _, err := pg.RecordASMObservation(context.Background(), in); err != nil {
			t.Fatalf("%s/%s: %v", in.Source, in.Kind, err)
		}
	}
	if _, err := pg.FailASMRun(context.Background(), run.ID, "test night done"); err != nil {
		t.Fatal(err)
	}
	p, err := f.s.asmProjectRun(context.Background(), f.sched.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Nights from real multi-source rows in PostgreSQL: the last verified state is https with certificate 1. Two sources
// then disagree for two nights with the winner flipping (newest-wins would report a version and a certificate change
// each night); Diff reports none and keeps the verified values. A night of consensus on the same values reports
// nothing, and a later consensus on new values reports the genuine change from the last verified values.
func TestASMConflictNightsFlipThenConsensus(t *testing.T) {
	f := newConflictFixture(t)
	fp := func(n int) string { return fmt.Sprintf("%064x", n) }
	base := asm.Snapshot{Assets: []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 443, Proto: "tcp", Service: "https"}}, TLS: &asm.TLSInfo{Fingerprint: fp(1)},
		FirstSeen: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)}}}
	opts := asm.DiffOptions{Complete: true, Now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	nights := []struct {
		srcs    map[string][2]any
		changes int
	}{
		{map[string][2]any{"src_a": {"https", 1}, "src_b": {"http", 2}}, 0},  // conflict
		{map[string][2]any{"src_a": {"http", 2}, "src_b": {"https", 1}}, 0},  // conflict, the winner flipped
		{map[string][2]any{"src_a": {"https", 1}, "src_b": {"https", 1}}, 0}, // consensus on the verified values
		{map[string][2]any{"src_a": {"http", 2}, "src_b": {"http", 2}}, 2},   // consensus on new values: genuine
	}
	for i, n := range nights {
		p := asmNightRecord(t, f, i, n.srcs)
		if (i < 2) != (len(p.Assets[0].Conflicts) == 2) {
			t.Fatalf("night %d: conflicts %+v", i, p.Assets[0].Conflicts)
		}
		r := asm.Diff(base, asm.Snapshot{Assets: p.Assets}, opts)
		got := len(r.Changes.VersionChanges) + len(r.Changes.CertificateChanges)
		if got != n.changes {
			t.Fatalf("night %d: versions %+v certs %+v, want %d change events", i, r.Changes.VersionChanges, r.Changes.CertificateChanges, n.changes)
		}
		if i < 2 && (r.Assets[0].Ports[0].Service != "https" || r.Assets[0].TLS.Fingerprint != fp(1)) {
			t.Fatalf("night %d: stored %+v, want the last verified service and certificate", i, r.Assets[0])
		}
		if i == 3 && (r.Changes.VersionChanges[0].FromService != "https" || r.Changes.CertificateChanges[0].From != fp(1)) {
			t.Fatalf("night %d: %+v, want the change measured from the last verified values", i, r.Changes)
		}
		base = asm.Snapshot{Assets: r.Assets}
	}
}
