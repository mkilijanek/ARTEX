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

// asmFullRows is one run of two sources that fills every field the projection can fill, with a conflict on ips.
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
	return []db.ASMRunObservation{
		row(base, "dns_a", "src_a", map[string]any{"addrs": []any{"192.0.2.10"}}),
		row(base, "dns_a", "src_b", map[string]any{"addrs": []any{"192.0.2.11"}}),
		row(ep, "port_open", "src_a", map[string]any{}),
		row(ep, "service", "src_a", map[string]any{"name": "https"}),
		row(ep, "tls", "src_a", map[string]any{"fingerprint": fmt.Sprintf("%064x", 1), "not_after": "2027-01-01T00:00:00Z",
			"protocols": []any{"TLS1.3"}, "ciphers": []any{"TLS_AES_128_GCM_SHA256"}}),
		row(ep, "http", "src_a", map[string]any{"status": float64(200)}),
	}
}

// The table is complete: every field of asm.Asset is classified or explicitly never filled, every field a full
// projection fills is classified (there is no default class), and no lifecycle field is newest-wins.
func TestASMProjectionFieldTable(t *testing.T) {
	for _, p := range asmJSONPaths(reflect.TypeOf(asm.Asset{}), "") {
		_, classified := asmProjectionFields[p]
		if classified == slices.Contains(asmProjectionNotFilled, p) {
			t.Errorf("assets.json field %q: classified=%v, never-filled=%v; it must be exactly one of them", p, classified, !classified)
		}
	}
	filled := asmFilledPaths(t, asmProject(asmFullRows()).Assets)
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
	for p := range asmProjectionFields {
		if !filled[p] {
			t.Errorf("asmProjectionFields classifies %q, which the full fixture does not fill: extend the fixture", p)
		}
	}
	for p, f := range asmProjectionFields {
		switch {
		case f.class != asmFieldDescriptive && f.class != asmFieldLifecycle:
			t.Errorf("%s: class %q", p, f.class)
		case f.class == asmFieldLifecycle && f.merge == asmMergeNewest:
			t.Errorf("%s: a lifecycle field is never newest-wins", p)
		case f.class == asmFieldDescriptive && f.merge == asmMergeConflict:
			t.Errorf("%s: a descriptive field is newest-wins, not conflict-marked", p)
		}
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

// asmSourceRow is one observation of www.example.test by source src.
func asmSourceRow(kind, src string, fields map[string]any, at time.Time) db.ASMRunObservation {
	// The asset row is one per schedule: its first and last seen are the same on every row.
	first := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	r := db.ASMRunObservation{Host: "www.example.test", Ownership: asm.OwnershipOwned, AssetFirstSeen: first, AssetLastSeen: first,
		Kind: kind, Basis: "observed", Source: src, Fields: fields, ObservedAt: at}
	if kind != "dns_a" && kind != "dns_aaaa" {
		r.EndpointKey, r.IP, r.Port, r.Transport = strings.Repeat("b", 64), netip.MustParseAddr("192.0.2.10"), 443, "tcp"
	}
	return r
}

// Identical values from two sources agree: the output is byte-identical to that of one source, with no marker. The
// address order is normalized away (the database already stores every address in netip form, unmapped).
func TestASMProjectionAgreeingSourcesEqualSingleSource(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	fp := fmt.Sprintf("%064x", 7)
	one := []db.ASMRunObservation{
		asmSourceRow("dns_a", "src_a", map[string]any{"addrs": []any{"192.0.2.10", "192.0.2.11"}}, at),
		asmSourceRow("port_open", "src_a", map[string]any{}, at),
		asmSourceRow("tls", "src_a", map[string]any{"fingerprint": fp}, at),
		asmSourceRow("http", "src_a", map[string]any{"status": float64(200)}, at),
		asmSourceRow("service", "src_a", map[string]any{"name": "https"}, at),
	}
	two := append(slices.Clone(one),
		asmSourceRow("dns_a", "src_b", map[string]any{"addrs": []any{"192.0.2.11", "192.0.2.10"}}, at),
		asmSourceRow("port_open", "src_b", map[string]any{}, at),
		asmSourceRow("tls", "src_b", map[string]any{"fingerprint": fp}, at),
		asmSourceRow("http", "src_b", map[string]any{"status": float64(200)}, at),
		asmSourceRow("service", "src_b", map[string]any{"name": "https"}, at),
	)
	want := asmMarshal(t, asmProject(one).Assets)
	if got := asmMarshal(t, asmProject(two).Assets); got != want {
		t.Fatalf("two agreeing sources:\n%s\nwant the single-source output:\n%s", got, want)
	}
	if strings.Contains(want, "conflicts") {
		t.Fatalf("single-source output carries a conflict marker:\n%s", want)
	}
}

// A conflicting descriptive field (http.status, tls.fingerprint, ports[].service) is newest-wins, never marked; an
// exact tie of observed_at goes to the smallest source in byte order whatever the row order.
func TestASMProjectionDescriptiveConflictNewestWins(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	rows := []db.ASMRunObservation{
		asmSourceRow("port_open", "src_a", map[string]any{}, at),
		asmSourceRow("http", "src_a", map[string]any{"status": float64(200)}, at),
		asmSourceRow("http", "src_b", map[string]any{"status": float64(503)}, at.Add(time.Minute)), // newest
		asmSourceRow("tls", "src_z", map[string]any{"fingerprint": fmt.Sprintf("%064x", 2)}, at),
		asmSourceRow("tls", "src_m", map[string]any{"fingerprint": fmt.Sprintf("%064x", 1)}, at), // exact tie: src_m < src_z
		asmSourceRow("service", "src_z", map[string]any{"name": "http"}, at),
		asmSourceRow("service", "src_m", map[string]any{"name": "https"}, at),
	}
	var want string
	for i := range rows {
		perm := append(slices.Clone(rows[i:]), rows[:i]...)
		p := asmProject(perm)
		got := asmMarshal(t, p.Assets)
		if i == 0 {
			want = got
			a := p.Assets[0]
			if a.HTTP == nil || a.HTTP.Status != 503 || a.TLS == nil || a.TLS.Fingerprint != fmt.Sprintf("%064x", 1) ||
				len(a.Ports) != 1 || a.Ports[0].Service != "https" || a.Conflicts != nil {
				t.Fatalf("projection %s: want the newest http, the tie's smallest source for tls and service, no marker", got)
			}
		}
		if got != want {
			t.Fatalf("rotation %d differs:\n%s\n%s", i, want, got)
		}
	}
}

// A conflicting lifecycle field (ips: two sources resolve the name to different addresses) is marked with the sorted
// sources and keeps both sources' addresses; equal timestamps and any row order give the same bytes; the source list
// is bounded.
func TestASMProjectionLifecycleConflictMarked(t *testing.T) {
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	rows := []db.ASMRunObservation{
		asmSourceRow("dns_a", "zz_passive", map[string]any{"addrs": []any{"192.0.2.10", "192.0.2.12"}}, at),
		asmSourceRow("dns_a", "asm_record_asset", map[string]any{"addrs": []any{"192.0.2.10"}}, at),
		asmSourceRow("dns_aaaa", "zz_passive", map[string]any{"addrs": []any{"2001:db8::1"}}, at), // one source: no disagreement
	}
	var want string
	for i := range rows {
		perm := append(slices.Clone(rows[i:]), rows[:i]...)
		a := asmProject(perm).Assets[0]
		got := asmMarshal(t, []asm.Asset{a})
		if i == 0 {
			want = got
			wantC := []asm.FieldConflict{{Field: "ips", Sources: []string{"asm_record_asset", "zz_passive"}}}
			if !reflect.DeepEqual(a.Conflicts, wantC) {
				t.Fatalf("conflicts %+v, want %+v", a.Conflicts, wantC)
			}
			if !slices.Contains(a.IPs, "192.0.2.12") || !slices.Contains(a.IPs, "192.0.2.10") {
				t.Fatalf("ips %v: no source's address may be dropped", a.IPs)
			}
		}
		if got != want {
			t.Fatalf("rotation %d differs:\n%s\n%s", i, want, got)
		}
	}

	var many []db.ASMRunObservation
	for i := 0; i < asm.MaxConflictSources+3; i++ {
		many = append(many, asmSourceRow("dns_a", fmt.Sprintf("src_%02d", i), map[string]any{"addrs": []any{fmt.Sprintf("192.0.2.%d", 20+i)}}, at))
	}
	c := asmProject(many).Assets[0].Conflicts
	if len(c) != 1 || len(c[0].Sources) != asm.MaxConflictSources || c[0].SourcesOmitted != 3 || c[0].Sources[0] != "src_00" {
		t.Fatalf("conflicts %+v, want %d sources in byte order and 3 omitted", c, asm.MaxConflictSources)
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
	if len(pa.Assets) != 1 || !reflect.DeepEqual(pa.Assets[0].Conflicts, []asm.FieldConflict{{Field: "ips", Sources: []string{"asm_record_asset", "zz_passive_dns"}}}) {
		t.Fatalf("schedule A projection %+v, want the ips conflict of both sources", pa.Assets)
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
		if !slices.Contains(r.Assets[0].IPs, "192.0.2.11") {
			t.Errorf("%s: ips %v, want every source's address kept", name, r.Assets[0].IPs)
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
