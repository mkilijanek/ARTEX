package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Durable observations (#384): every completed unit is in asm_observations when its call returns.

// asmObsRow is one stored observation, joined with its endpoint (zero port for an asset observation).
type asmObsRow struct {
	Kind, Basis, Source, Evidence, Host, IP, Scheme, VHost string
	Port                                                   int
	RunID                                                  int64
	Fields                                                 map[string]any
	ObservedAt                                             time.Time
}

func (r asmObsRow) String() string {
	return fmt.Sprintf("%s/%s %s:%d %s", r.Kind, r.Basis, r.IP, r.Port, r.Source)
}

// observations reads the stored observations of the fixture's schedule, ordered by kind and port.
func (a *asmActive) observations() []asmObsRow {
	a.t.Helper()
	rows, err := a.s.m.pg.Query(`SELECT o.kind, o.basis, o.source, o.evidence_ref, a.host, COALESCE(host(e.ip), ''), COALESCE(e.scheme, ''),
  COALESCE(e.vhost, ''), COALESCE(e.port, 0), o.run_id, o.fields::text, o.observed_at
FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 ORDER BY o.kind, COALESCE(e.port, 0), a.host`, a.sched.ID)
	if err != nil {
		a.t.Fatal(err)
	}
	defer rows.Close()
	var out []asmObsRow
	for rows.Next() {
		var r asmObsRow
		var fields string
		if err := rows.Scan(&r.Kind, &r.Basis, &r.Source, &r.Evidence, &r.Host, &r.IP, &r.Scheme, &r.VHost, &r.Port, &r.RunID, &fields, &r.ObservedAt); err != nil {
			a.t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(fields), &r.Fields); err != nil {
			a.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		a.t.Fatal(err)
	}
	return out
}

func (a *asmActive) obsCount(kind string) int {
	n := 0
	for _, r := range a.observations() {
		if kind == "" || r.Kind == kind {
			n++
		}
	}
	return n
}

// inventoryDump is every inventory row of the schedule as JSON text (for the redaction sweep).
func (a *asmActive) inventoryDump() string {
	a.t.Helper()
	var out []string
	for _, tbl := range []string{"asm_assets", "asm_endpoints", "asm_observations"} {
		rows, err := a.s.m.pg.Query(`SELECT row_to_json(t)::text FROM `+tbl+` t WHERE schedule_id = $1`, a.sched.ID)
		if err != nil {
			a.t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				a.t.Fatal(err)
			}
			out = append(out, tbl+" "+s)
		}
		rows.Close()
	}
	return strings.Join(out, "\n")
}

// Each unit's observation is committed when its call returns, before the next unit starts; the observed time is the
// clock at the unit, the source is the tool, the evidence reference is the tool use id, and observed and inferred are
// kept apart.
func TestASMObservationsAreDurablePerUnit(t *testing.T) {
	a := newASMActive(t, "")
	ctx := context.WithValue(a.ctx, asmToolUseKey{}, "toolu_obs_1")
	t0 := a.clock.Now().UTC()

	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example","source":"Set-Cookie: SECRET"}`)
	if got := a.observations(); len(got) != 1 || got[0].Kind != "dns_a" || got[0].Source != "asm_record_asset" || got[0].Evidence != "toolu_obs_1" ||
		fmt.Sprint(got[0].Fields["addrs"]) != "[203.0.113.10]" || got[0].RunID != a.run || !got[0].ObservedAt.Equal(t0) || got[0].Basis != "observed" {
		t.Fatalf("after record_asset: %+v", got)
	}

	a.clock.set(a.clock.Now().Add(time.Minute))
	t1 := a.clock.Now().UTC()
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	t1end := a.clock.Now().UTC() // the limiter waits on the fake clock: the scan ends after it started
	var ports []int
	for _, r := range a.observations() {
		if r.Kind == "port_open" {
			ports = append(ports, r.Port)
			if r.IP != "203.0.113.10" || r.Scheme != "" || r.Source != "asm_port_scan" || r.ObservedAt.Before(t1) || r.ObservedAt.After(t1end) || len(r.Fields) != 0 {
				t.Fatalf("port_open row %v scheme=%q at=%v fields=%v (want in [%v, %v])", r, r.Scheme, r.ObservedAt, r.Fields, t1, t1end)
			}
		}
	}
	if fmt.Sprint(ports) != "[22 80 443]" {
		t.Fatalf("port_open rows after the scan: %v", ports)
	}

	a.clock.set(a.clock.Now().Add(time.Minute))
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`)
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":443}`) // TLS port: the name comes from the port only
	a.mustOK(ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
	a.mustOK(ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`) // no observation kind

	byKind := map[string][]asmObsRow{}
	for _, r := range a.observations() {
		byKind[r.Kind] = append(byKind[r.Kind], r)
	}
	if s := byKind["service"]; len(s) != 1 || s[0].Port != 22 || s[0].Fields["name"] != "ssh" || s[0].Basis != "observed" || len(s[0].Fields) != 1 {
		t.Fatalf("service rows %+v", s)
	}
	if h := byKind["service_hint"]; len(h) != 1 || h[0].Port != 443 || h[0].Fields["name"] != "https" || h[0].Basis != "inferred" {
		t.Fatalf("service_hint rows %+v", h)
	}
	tl := byKind["tls"]
	if len(tl) != 1 || tl[0].Port != 443 || len(fmt.Sprint(tl[0].Fields["fingerprint"])) != 64 || tl[0].Fields["not_after"] == nil ||
		!strings.Contains(fmt.Sprint(tl[0].Fields["protocols"]), "TLS1.3") || tl[0].Fields["san_count"] == nil || len(tl[0].Fields) != 5 ||
		!strings.HasPrefix(fmt.Sprint(tl[0].Fields["ciphers"]), "[TLS1.") {
		t.Fatalf("tls rows %+v", tl)
	}
	ht := byKind["http"]
	if len(ht) != 1 || ht[0].Port != 80 || ht[0].Scheme != "http" || ht[0].VHost != "www.asm-t.example" || ht[0].Fields["status"] != float64(200) ||
		ht[0].Fields["redirect_count"] != float64(0) || ht[0].Fields["final_status"] != float64(200) || len(ht[0].Fields) != 3 {
		t.Fatalf("http rows %+v", ht)
	}
	if len(a.observations()) != 1+3+1+1+1+1 {
		t.Fatalf("observations %v", a.observations())
	}
	if c := a.counters(); c[asmObservationWriteFailures] != 0 {
		t.Fatalf("write failures counted: %v", c)
	}

	// Nothing from the target beyond the typed fields: no banner, header, title, body, cookie or model text.
	dump := a.inventoryDump()
	for _, needle := range []string{"OpenSSH", "Ubuntu", "fixture/1.0", "Fixture", "SECRET", "Set-Cookie", "do-not-store", "Landing", "hello"} {
		if strings.Contains(dump, needle) {
			t.Fatalf("the inventory holds %q:\n%s", needle, dump)
		}
	}

	// The JSON artifacts are unchanged by the durable writes.
	snap, err := asm.ParseSnapshot([]byte(a.assets()), nil)
	if err != nil || len(snap.Assets) != 1 || snap.Assets[0].HTTP == nil || snap.Assets[0].TLS == nil || len(snap.Assets[0].Ports) != 3 {
		t.Fatalf("assets.json: %v %+v", err, snap)
	}
}

// A run cut after three units, its buffer dropped (a crash), leaves exactly those three units' observations.
func TestASMObservationsSurviveACrashAfterThreeUnits(t *testing.T) {
	a := newASMActive(t, "")
	ctx, cancel := context.WithCancel(a.ctx)
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)            // unit 1: dns_a
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)               // unit 2: three port_open
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`) // unit 3: service
	cancel()
	a.s.asmDropBuf(a.run) // the in-memory state is gone

	got := map[string]int{}
	for _, r := range a.observations() {
		got[r.Kind]++
	}
	if fmt.Sprint(got) != "map[dns_a:1 port_open:3 service:1]" {
		t.Fatalf("durable observations after the crash: %v", got)
	}
	// Units after the crash are not started: the cancelled context stops the call before it is counted.
	if _, ref := a.call(ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`); ref == "" {
		t.Fatal("a call on the cancelled run succeeded")
	}
	if n := a.obsCount("tls"); n != 0 {
		t.Fatalf("%d tls rows from a call that did not run", n)
	}
}

// A failed write never changes the tool result, never drops the buffered copy, and is counted.
func TestASMObservationWriteFailureIsCountedNotFatal(t *testing.T) {
	ref := newASMActive(t, "")
	ref.record("www.asm-t.example")
	want := ref.mustOK(ref.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)

	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	var calls int
	var mu sync.Mutex
	a.s.asmRT().recordObs = func(context.Context, db.ASMObservationInput) (db.ASMObservationResult, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return db.ASMObservationResult{}, errors.New("injected: database unavailable")
	}
	before := a.counters()
	got := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	delete(got, "window_left_seconds")
	delete(want, "window_left_seconds")
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("result with a failing write %v, want %v", got, want)
	}
	after := a.counters()
	if calls != 3 || after[asmObservationWriteFailures]-before[asmObservationWriteFailures] != 3 {
		t.Fatalf("calls %d, counters before %v after %v", calls, before, after)
	}
	if after["active_probes"]-before["active_probes"] != 1 {
		t.Fatalf("the probe counter moved by %d", after["active_probes"]-before["active_probes"])
	}
	if p := a.openPorts("www.asm-t.example"); fmt.Sprint(p) != "[22 80 443]" {
		t.Fatalf("the buffered ports were dropped: %v", p)
	}
	if n := a.obsCount("port_open"); n != 0 {
		t.Fatalf("%d rows written by a failing writer", n)
	}
	// One failure per failed write: a single-unit tool adds exactly one.
	a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	if c := a.counters(); c[asmObservationWriteFailures] != 4 {
		t.Fatalf("counters %v", c)
	}
}

// A unit replayed with the same content (the same call id, the same clock) writes nothing more and is not a failure;
// the same unit again later in the run keeps the run's first observation and is not a failure either.
func TestASMObservationReplayIsIdempotent(t *testing.T) {
	a := newASMActive(t, "")
	ctx := context.WithValue(a.ctx, asmToolUseKey{}, "toolu_replay")
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	first := a.observations()
	var mu sync.Mutex
	var outcomes []string
	a.s.asmRT().recordObs = func(wctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
		res, err := a.s.m.pg.RecordASMObservation(wctx, in)
		mu.Lock()
		switch {
		case err == nil && res.Replay:
			outcomes = append(outcomes, "replay")
		case errors.Is(err, db.ErrASMObservationConflict):
			outcomes = append(outcomes, "conflict")
		default:
			outcomes = append(outcomes, fmt.Sprint("written ", err))
		}
		mu.Unlock()
		return res, err
	}
	// Replay: record_asset delivered again with the same call id at the same clock (it waits on no limiter, so the clock
	// does not move) is the same delivery of the same unit.
	a.clock.set(first[0].ObservedAt)
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	if fmt.Sprint(outcomes) != "[replay]" {
		t.Fatalf("replayed scan outcomes %v", outcomes)
	}
	outcomes = nil
	if got := a.observations(); fmt.Sprint(got) != fmt.Sprint(first) || len(got) != 4 {
		t.Fatalf("after a replay %v, want %v", got, first)
	}
	a.clock.set(a.clock.Now().Add(time.Minute))
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`) // later, other id: a conflict, the first stays
	if fmt.Sprint(outcomes) != "[conflict conflict conflict]" {
		t.Fatalf("later scan outcomes %v", outcomes)
	}
	a.s.asmRT().recordObs = nil
	got := a.observations()
	if len(got) != 4 {
		t.Fatalf("after a later scan %v", got)
	}
	for i := range got {
		if !got[i].ObservedAt.Equal(first[i].ObservedAt) || got[i].Evidence != "toolu_replay" {
			t.Fatalf("the first observation was replaced: %+v", got[i])
		}
	}
	if c := a.counters(); c[asmObservationWriteFailures] != 0 {
		t.Fatalf("a replay or conflict counted as a failure: %v", c)
	}

	// The helper itself: two deliveries of one unit leave one row.
	ses, err := a.s.asmSessionFor(a.ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := a.clock.Now()
	in := []db.ASMObservationInput{{Asset: db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned},
		Endpoint: asmObsEndpoint(netip.MustParseAddr("203.0.113.10"), 2222), Kind: "port_open"}}
	for range 2 {
		if d := a.s.asmRecordObservations(a.ctx, ses, "asm_port_scan", at, in); d != nil {
			t.Fatalf("delta %v", d)
		}
	}
	if n := a.obsCount("port_open"); n != 4 {
		t.Fatalf("%d port_open rows after a double delivery", n)
	}
}

// The context of the call is cancelled right before the write: a completed unit is still stored (detached write).
func TestASMObservationWrittenWhenCancelledBeforeWrite(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	a.s.asmRT().recordObs = func(wctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
		cancel()
		return a.s.m.pg.RecordASMObservation(wctx, in)
	}
	a.call(ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	if ctx.Err() == nil {
		t.Fatal("the writer was not called")
	}
	if n := a.obsCount("tls"); n != 1 {
		t.Fatalf("%d tls rows after a cancel right before the write", n)
	}
	if c := a.counters(); c[asmObservationWriteFailures] != 0 {
		t.Fatalf("counters %v", c)
	}
}

// A dial cut by the end of the run is not an observation: only the ports whose dial completed open are stored.
func TestASMObservationNoneForACutDial(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	cd := &asmCutDial{nf: a.nf, addr: "203.0.113.10:22"}
	a.s.asmRT().dial = cd.dial
	a.s.asmRT().connectTimeout = time.Minute
	cd.armed.Store(true)
	ctx, cancel := context.WithTimeout(a.ctx, 2*time.Second)
	defer cancel()
	a.call(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	var ports []int
	for _, r := range a.observations() {
		if r.Kind == "port_open" {
			ports = append(ports, r.Port)
		}
	}
	if slices.Contains(ports, 22) || !slices.Contains(ports, 80) {
		t.Fatalf("port_open rows after a cut scan: %v", ports)
	}
}

// Refused and out-of-scope targets never produce a row, nor do candidates recorded as unverified.
func TestASMObservationNoneForRefusedOrOutOfScope(t *testing.T) {
	a := newASMActive(t, "")
	for _, h := range []string{"cdn.asm-t.example", "mixed.asm-t.example", "meta.asm-t.example", "198.51.100.7", "other.example", "gone.asm-t.example"} {
		a.record(h) // recorded as candidates
	}
	a.mustRefuse(a.ctx, "asm_record_asset", `{"host":"secret.asm-t.example"}`, asm.ReasonExcluded)
	a.mustRefuse(a.ctx, "asm_record_asset", `{"host":"203.0.113.99"}`, asm.ReasonExcluded)
	for _, host := range []string{"cdn.asm-t.example", "mixed.asm-t.example", "198.51.100.7", "other.example", "meta.asm-t.example",
		"169.254.169.254", "secret.asm-t.example", "203.0.113.99", "gone.asm-t.example", "rebind.asm-t.example"} {
		for tool, args := range asmActiveCalls(host) {
			if _, ref := a.call(a.ctx, tool, args); ref == "" {
				t.Fatalf("%s %s was not refused", tool, host)
			}
		}
	}
	if d := a.inventoryDump(); d != "" {
		t.Fatalf("refused or candidate targets produced rows:\n%s", d)
	}
	if a.nf.count() != 0 {
		t.Fatalf("dials: %v", a.nf.addrs())
	}
}

// An owned IP literal was not resolved: it gets no dns row, but its probes are observed.
func TestASMObservationIPLiteralHasNoDNSRow(t *testing.T) {
	a := newASMActive(t, "")
	a.record("203.0.113.10")
	if d := a.inventoryDump(); d != "" {
		t.Fatalf("an IP literal produced rows at record time:\n%s", d)
	}
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"203.0.113.10"}`)
	for _, r := range a.observations() {
		if r.Kind != "port_open" || r.Host != "203.0.113.10" {
			t.Fatalf("row %+v", r)
		}
	}
	if n := a.obsCount("port_open"); n != 3 {
		t.Fatalf("%d port_open rows", n)
	}
}

// Parallel scans of two hosts (#337) write their observations concurrently without loss.
func TestASMObservationsParallelScans(t *testing.T) {
	a := newASMActive(t, "")
	plain := httptest.NewServer(a.web)
	t.Cleanup(plain.Close)
	a.nf.route("203.0.113.20:80", plain)
	a.record("www.asm-t.example")
	a.record("rebind.asm-t.example")
	var tools = a.s.asmTools()
	var scan func(ctx context.Context, in json.RawMessage) bool
	for _, tl := range tools {
		if tl.Name() == "asm_port_scan" {
			scan = func(ctx context.Context, in json.RawMessage) bool {
				res, err := tl.Call(ctx, in, nil)
				return err == nil && !res.IsError
			}
		}
	}
	var wg sync.WaitGroup
	ok := make([]bool, 2)
	for i, h := range []string{"www.asm-t.example", "rebind.asm-t.example"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok[i] = scan(a.ctx, json.RawMessage(fmt.Sprintf(`{"host":%q}`, h)))
		}()
	}
	wg.Wait()
	if !ok[0] || !ok[1] {
		t.Fatalf("scans: %v", ok)
	}
	var got []string
	for _, r := range a.observations() {
		if r.Kind == "port_open" {
			got = append(got, fmt.Sprintf("%s:%d", r.IP, r.Port))
		}
	}
	slices.Sort(got)
	if fmt.Sprint(got) != "[203.0.113.10:22 203.0.113.10:443 203.0.113.10:80 203.0.113.20:80]" {
		t.Fatalf("port_open rows %v", got)
	}
	if c := a.counters(); c[asmObservationWriteFailures] != 0 {
		t.Fatalf("counters %v", c)
	}
}

// A TLS sweep cut by the end of the window did not observe the accepted protocol set: the tls row keeps the certificate
// fields of the completed handshake and leaves the protocols out.
func TestASMObservationCutTLSSweepHasNoProtocols(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	var once sync.Once
	a.s.asmRT().dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := a.nf.dial(ctx, network, addr)
		if addr == "203.0.113.10:443" {
			once.Do(func() { a.clock.set(a.window.Add(time.Second)) }) // the window ends during the first handshake
		}
		return c, err
	}
	out := a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	if out["stopped_early"] != asm.ReasonWindowClosed {
		t.Fatalf("tls inspect %v", out)
	}
	rows := a.observations()
	var tl []asmObsRow
	for _, r := range rows {
		if r.Kind == "tls" {
			tl = append(tl, r)
		}
	}
	if len(tl) != 1 || tl[0].Fields["fingerprint"] == nil || tl[0].Fields["not_after"] == nil {
		t.Fatalf("tls rows %+v", tl)
	}
	if _, ok := tl[0].Fields["protocols"]; ok {
		t.Fatalf("a cut sweep stored protocols: %v", tl[0].Fields)
	}
	if c := a.counters(); c[asmObservationWriteFailures] != 0 {
		t.Fatalf("counters %v", c)
	}
}
