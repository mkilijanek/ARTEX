package db

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

var asmT0 = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

// asmTestObservation is an asset observation (dns_a) of host by run.
func asmTestObservation(sid, runID int64, host string, at time.Time) ASMObservationInput {
	return ASMObservationInput{ScheduleID: sid, RunID: runID, Kind: "dns_a", Source: "dns", ObservedAt: at,
		Asset:       ASMAssetInput{Host: host, Ownership: asm.OwnershipOwned},
		Fields:      map[string]any{"addrs": []string{"192.0.2.10"}},
		EvidenceRef: "ev-1"}
}

// asmTestEndpointObservation is an endpoint observation of kind on host's https endpoint at ip.
func asmTestEndpointObservation(sid, runID int64, host, ip, kind string, fields map[string]any, at time.Time) ASMObservationInput {
	return ASMObservationInput{ScheduleID: sid, RunID: runID, Kind: kind, Source: "active_scan", ObservedAt: at,
		Asset:    ASMAssetInput{Host: host, Ownership: asm.OwnershipOwned},
		Endpoint: &ASMEndpointInput{IP: netip.MustParseAddr(ip), Port: 443, Transport: "tcp", Scheme: "https", VHost: host},
		Fields:   fields}
}

func asmInvTestDB(t *testing.T, label string) (*DB, int64, int64) {
	t.Helper()
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), label).DSN)
	sid := apiTestSchedule(t, d, label)
	run, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	return d, sid, run.ID
}

// asmTestCounts returns the row counts of the three tables.
func asmTestCounts(t *testing.T, d *DB) [3]int {
	t.Helper()
	var c [3]int
	for i, tbl := range assetInventoryTables {
		if err := d.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&c[i]); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

type asmTestAssetRow struct {
	ownership            string
	thirdParty, external bool
	firstSeen, lastSeen  time.Time
}

func asmTestAsset(t *testing.T, d *DB, sid int64, key string) asmTestAssetRow {
	t.Helper()
	var r asmTestAssetRow
	if err := d.QueryRow(`SELECT ownership, third_party, external_hosting, first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND asset_key = $2`, sid, key).
		Scan(&r.ownership, &r.thirdParty, &r.external, &r.firstSeen, &r.lastSeen); err != nil {
		t.Fatal(err)
	}
	return r
}

func asmTestEndpointSeen(t *testing.T, d *DB, sid int64, key string) (time.Time, time.Time) {
	t.Helper()
	var first, last time.Time
	if err := d.QueryRow(`SELECT first_seen, last_seen FROM asm_endpoints WHERE schedule_id = $1 AND endpoint_key = $2`, sid, key).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	return first, last
}

// The keys are those of asm.AssetKey and asm.EndpointKey; the identity is stored normalized; the fields canonical.
func TestASMInventoryRecordsAssetEndpointAndObservation(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asminvrec")
	ctx := context.Background()
	res, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run, "WWW.Example.TEST.", "::ffff:192.0.2.10", "tls",
		map[string]any{"fingerprint": fmt.Sprintf("%064x", 7), "protocols": []any{"TLS1.2", "TLS1.3"}, "san_count": float64(2), "not_after": "2027-01-01T00:00:00+02:00",
			"ciphers": []any{"TLS1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS1.3 TLS_AES_128_GCM_SHA256"}}, asmT0))
	if err != nil {
		t.Fatal(err)
	}
	wantAsset, _ := asm.AssetKey(sid, "www.example.test")
	wantEndpoint, _ := asm.EndpointKey(asm.EndpointIdentity{ScheduleID: sid, AssetKey: wantAsset, IP: netip.MustParseAddr("192.0.2.10"),
		Port: 443, Transport: "tcp", Scheme: "https", VHost: "www.example.test"})
	if res.AssetKey != wantAsset || res.EndpointKey != wantEndpoint || res.Replay {
		t.Fatalf("result %+v, want asset %s endpoint %s", res, wantAsset, wantEndpoint)
	}
	var host, ip, vhost string
	if err := d.QueryRow(`SELECT a.host, host(e.ip), e.vhost FROM asm_assets a JOIN asm_endpoints e USING (schedule_id, asset_key) WHERE a.schedule_id = $1`, sid).Scan(&host, &ip, &vhost); err != nil {
		t.Fatal(err)
	}
	if host != "www.example.test" || ip != "192.0.2.10" || vhost != "www.example.test" {
		t.Errorf("stored identity %q %q %q, want the normalized forms", host, ip, vhost)
	}
	var fields, basis, subject string
	if err := d.QueryRow(`SELECT fields::text, basis, subject_key FROM asm_observations WHERE schedule_id = $1 AND kind = 'tls'`, sid).Scan(&fields, &basis, &subject); err != nil {
		t.Fatal(err)
	}
	if want := `{"ciphers": ["TLS1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS1.3 TLS_AES_128_GCM_SHA256"], "not_after": "2026-12-31T22:00:00Z", "protocols": ["TLS1.2", "TLS1.3"], "san_count": 2, "fingerprint": "` + fmt.Sprintf("%064x", 7) + `"}`; fields != want || basis != "observed" || subject != wantEndpoint {
		t.Errorf("observation fields %s basis %s subject %s, want %s observed %s", fields, basis, subject, want, wantEndpoint)
	}

	// The same endpoint has an observed service and an inferred hint side by side, never one for the other.
	if _, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "service_hint", map[string]any{"name": "https"}, asmT0)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "service", map[string]any{"name": "http", "product": "nginx", "version": "1.25.3"}, asmT0)); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Query(`SELECT kind, basis FROM asm_observations WHERE schedule_id = $1 AND subject_key = $2 ORDER BY kind`, sid, wantEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var k, b string
		if err := rows.Scan(&k, &b); err != nil {
			t.Fatal(err)
		}
		got = append(got, k+"="+b)
	}
	if fmt.Sprint(got) != "[service=observed service_hint=inferred tls=observed]" {
		t.Errorf("observations of the endpoint: %v", got)
	}
	if c := asmTestCounts(t, d); c != [3]int{1, 1, 3} {
		t.Errorf("row counts %v, want 1 asset, 1 endpoint, 3 observations", c)
	}
}

// A replay is a no-op: nothing changes, not even recorded_at; other content under the same key (the same source) is a
// conflict. Another source is another key (TestASMInventoryTwoSourcesSideBySide).
func TestASMInventoryReplayIsNoOp(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asminvreplay")
	ctx := context.Background()
	in := asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "http", map[string]any{"status": 200, "redirect_count": 1}, asmT0.Add(time.Nanosecond*1500))
	first, err := d.RecordASMObservation(ctx, in)
	if err != nil || first.Replay {
		t.Fatalf("first delivery: %+v %v", first, err)
	}
	snapshot := func() string {
		var s string
		if err := d.QueryRow(`SELECT (SELECT string_agg(row(a.*)::text, '|') FROM asm_assets a) || (SELECT string_agg(row(e.*)::text, '|') FROM asm_endpoints e) || (SELECT string_agg(row(o.*)::text, '|') FROM asm_observations o)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	// The same delivery with the field map spelled another way (float, other order) is the same observation.
	again := in
	again.Fields = map[string]any{"redirect_count": float64(1), "status": float64(200)}
	res, err := d.RecordASMObservation(ctx, again)
	if err != nil || !res.Replay || res.AssetKey != first.AssetKey || res.EndpointKey != first.EndpointKey {
		t.Fatalf("replay: %+v %v, want a no-op replay", res, err)
	}
	if after := snapshot(); after != before {
		t.Errorf("the replay changed the tables:\n%s\n%s", before, after)
	}
	for name, mod := range map[string]func(*ASMObservationInput){
		"other fields":      func(o *ASMObservationInput) { o.Fields = map[string]any{"status": 404} },
		"other evidence":    func(o *ASMObservationInput) { o.EvidenceRef = "ev-2" },
		"other observed_at": func(o *ASMObservationInput) { o.ObservedAt = asmT0.Add(time.Hour) },
	} {
		c := in
		mod(&c)
		if _, err := d.RecordASMObservation(ctx, c); !errors.Is(err, ErrASMObservationConflict) {
			t.Errorf("%s under the same key: %v, want ErrASMObservationConflict", name, err)
		}
	}
	if after := snapshot(); after != before {
		t.Errorf("a refused conflict changed the tables:\n%s\n%s", before, after)
	}
}

// Two sources observe the same fact in one run (#542, ADR 0022 C7): each is its own row, whether their content agrees
// or not, neither replaces the other, and the read returns both in a fixed order (source in byte order, whatever the
// order of arrival). An identical re-delivery of either source is still a replay that writes nothing; the same source
// with other content is still a conflict.
func TestASMInventoryTwoSourcesSideBySide(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asminvsources")
	ctx := context.Background()
	dnsA := asmTestObservation(sid, run, "www.example.test", asmT0) // source "dns"
	ctAgrees := dnsA
	ctAgrees.Source = "ct_passive" // sorts before "dns", recorded after it
	tlsFirst := asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "tls", map[string]any{"fingerprint": fmt.Sprintf("%064x", 1)}, asmT0)
	tlsOther := tlsFirst // source "active_scan"
	tlsOther.Source, tlsOther.Fields = "a_second_checker", map[string]any{"fingerprint": fmt.Sprintf("%064x", 2)}
	for _, in := range []ASMObservationInput{dnsA, ctAgrees, tlsFirst, tlsOther} {
		if res, err := d.RecordASMObservation(ctx, in); err != nil || res.Replay {
			t.Fatalf("%s/%s: %+v %v, want a new row", in.Source, in.Kind, res, err)
		}
	}
	if c := asmTestCounts(t, d); c != [3]int{1, 1, 4} {
		t.Fatalf("row counts %v, want 1 asset, 1 endpoint, 4 observations (two per fact)", c)
	}
	snapshot := func() string {
		var s string
		if err := d.QueryRow(`SELECT string_agg(row(o.*)::text, '|' ORDER BY o.kind, o.source COLLATE "C") FROM asm_observations o`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	for _, in := range []ASMObservationInput{dnsA, ctAgrees, tlsFirst, tlsOther} {
		if res, err := d.RecordASMObservation(ctx, in); err != nil || !res.Replay {
			t.Errorf("identical re-delivery of %s/%s: %+v %v, want a no-op replay", in.Source, in.Kind, res, err)
		}
	}
	other := tlsOther
	other.Fields = map[string]any{"fingerprint": fmt.Sprintf("%064x", 3)}
	_, err := d.RecordASMObservation(ctx, other)
	if !errors.Is(err, ErrASMObservationConflict) {
		t.Errorf("the same source with other content: %v, want ErrASMObservationConflict", err)
	}
	// The conflict carries the stored observation's fields, so a caller can tell a changed value from a repeat.
	var ce *ASMObservationConflictError
	if !errors.As(err, &ce) || ce.Stored["fingerprint"] != tlsOther.Fields["fingerprint"] {
		t.Errorf("the conflict %#v does not carry the stored fields %v", err, tlsOther.Fields)
	}
	if after := snapshot(); after != before {
		t.Errorf("a replay or a refused conflict changed the observations:\n%s\n%s", before, after)
	}
	var want []string
	for i := 0; i < 5; i++ {
		obs, err := d.ListASMRunObservations(ctx, sid, run)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, o := range obs {
			got = append(got, o.Kind+"/"+o.Source+"/"+fmt.Sprint(o.Fields))
		}
		if i == 0 {
			want = []string{
				"dns_a/ct_passive/map[addrs:[192.0.2.10]]", "dns_a/dns/map[addrs:[192.0.2.10]]",
				"tls/a_second_checker/map[fingerprint:" + fmt.Sprintf("%064x", 2) + "]", "tls/active_scan/map[fingerprint:" + fmt.Sprintf("%064x", 1) + "]",
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("read %d: %v, want %v", i, got, want)
		}
	}
}

// Out-of-order deliveries: first/last seen only move outwards and an older delivery does not roll the classification back.
func TestASMInventoryOutOfOrderKeepsLastSeenMonotonic(t *testing.T) {
	d, sid, run1 := asmInvTestDB(t, "asminvorder")
	ctx := context.Background()
	run2, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	run3, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	newer := asmTestEndpointObservation(sid, run1, "app.example.test", "2001:db8::10", "port_open", nil, asmT0.Add(2*time.Hour))
	newer.Asset = ASMAssetInput{Host: "app.example.test", Ownership: asm.OwnershipUnverified, ExternalHosting: true}
	res, err := d.RecordASMObservation(ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	// An older delivery that arrives later, with another classification.
	older := asmTestEndpointObservation(sid, run2.ID, "app.example.test", "2001:db8::10", "port_open", nil, asmT0)
	if _, err := d.RecordASMObservation(ctx, older); err != nil {
		t.Fatal(err)
	}
	a := asmTestAsset(t, d, sid, res.AssetKey)
	if !a.firstSeen.Equal(asmT0) || !a.lastSeen.Equal(asmT0.Add(2*time.Hour)) {
		t.Errorf("asset seen %v..%v, want %v..%v", a.firstSeen, a.lastSeen, asmT0, asmT0.Add(2*time.Hour))
	}
	if a.ownership != asm.OwnershipUnverified || !a.external || a.thirdParty {
		t.Errorf("the older delivery rolled the classification back: %+v", a)
	}
	if f, l := asmTestEndpointSeen(t, d, sid, res.EndpointKey); !f.Equal(asmT0) || !l.Equal(asmT0.Add(2*time.Hour)) {
		t.Errorf("endpoint seen %v..%v", f, l)
	}
	// A newer delivery takes the classification over.
	latest := asmTestEndpointObservation(sid, run3.ID, "app.example.test", "2001:db8::10", "port_open", nil, asmT0.Add(3*time.Hour))
	if _, err := d.RecordASMObservation(ctx, latest); err != nil {
		t.Fatal(err)
	}
	if a := asmTestAsset(t, d, sid, res.AssetKey); a.ownership != asm.OwnershipOwned || a.external || !a.lastSeen.Equal(asmT0.Add(3*time.Hour)) || !a.firstSeen.Equal(asmT0) {
		t.Errorf("after the newest delivery: %+v", a)
	}
}

// A run of another schedule, an unknown run and an unknown schedule are refused and write nothing.
func TestASMInventoryCrossScheduleRejected(t *testing.T) {
	d, sidA, runA := asmInvTestDB(t, "asminvcross")
	ctx := context.Background()
	sidB := apiTestSchedule(t, d, "other")
	runB, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sidB, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]ASMObservationInput{
		"a run of another schedule": asmTestObservation(sidA, runB.ID, "www.example.test", asmT0),
		"an unknown run":            asmTestObservation(sidA, runA+1000, "www.example.test", asmT0),
		"an unknown schedule":       asmTestObservation(sidB+1000, runA, "www.example.test", asmT0),
	} {
		if _, err := d.RecordASMObservation(ctx, in); !errors.Is(err, ErrASMInventoryNotFound) {
			t.Errorf("%s: %v, want ErrASMInventoryNotFound", name, err)
		}
	}
	if c := asmTestCounts(t, d); c != [3]int{} {
		t.Errorf("a refused delivery wrote rows: %v", c)
	}
	// The same host in two schedules is two assets with different keys.
	ra, err := d.RecordASMObservation(ctx, asmTestObservation(sidA, runA, "www.example.test", asmT0))
	if err != nil {
		t.Fatal(err)
	}
	rb, err := d.RecordASMObservation(ctx, asmTestObservation(sidB, runB.ID, "www.example.test", asmT0))
	if err != nil {
		t.Fatal(err)
	}
	if ra.AssetKey == rb.AssetKey {
		t.Error("the same host has the same key in two schedules")
	}
	// The key of schedule A cannot be used under schedule B (composite foreign key).
	if _, err := d.Exec(`INSERT INTO asm_endpoints(schedule_id, endpoint_key, asset_key, ip, port, transport, first_seen, last_seen) VALUES ($1, $2, $3, '192.0.2.1', 80, 'tcp', now(), now())`,
		sidB, ra.AssetKey, ra.AssetKey); err == nil {
		t.Error("an endpoint of schedule B under an asset of schedule A was accepted")
	}
}

// Fields over the byte cap, too many addresses, a field that is not allow-listed and an unknown kind are refused before
// any database access.
func TestASMInventoryInvalidObservationsRejected(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asminvbad")
	ctx := context.Background()
	long := make([]string, asmMaxAddrs)
	for i := range long {
		long[i] = fmt.Sprintf("2001:db8:1111:2222:3333:4444:5555:%x", 0x1000+i)
	}
	tooMany := make([]string, asmMaxAddrs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	cases := map[string]func(*ASMObservationInput){
		"fields over the byte cap": func(o *ASMObservationInput) { o.Kind = "dns_aaaa"; o.Fields = map[string]any{"addrs": long} },
		"too many addresses":       func(o *ASMObservationInput) { o.Fields = map[string]any{"addrs": tooMany} },
		"an address of the other family": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"addrs": []string{"2001:db8::1"}}
		},
		"an address with a zone": func(o *ASMObservationInput) {
			o.Kind = "dns_aaaa"
			o.Fields = map[string]any{"addrs": []string{"fe80::1%eth0"}}
		},
		"an unknown kind":          func(o *ASMObservationInput) { o.Kind = "whois" },
		"an empty kind":            func(o *ASMObservationInput) { o.Kind = "" },
		"a field not allow-listed": func(o *ASMObservationInput) { o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "banner": "x"} },
		"a negative omitted count": func(o *ASMObservationInput) { o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "omitted": -1} },
		"a zero omitted count":     func(o *ASMObservationInput) { o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "omitted": 0} },
		"an implausible omitted count": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "omitted": ASMObservationMaxOmittedAddrs + 1}
		},
		"a fractional omitted count": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "omitted": 1.5}
		},
		"an omitted count as text": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}, "omitted": "3"}
		},
		"an omitted count without addresses": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"omitted": 3}
		},
		"empty addresses without an omitted count": func(o *ASMObservationInput) { o.Fields = map[string]any{"addrs": []string{}} },
		"empty addresses with omitted 0": func(o *ASMObservationInput) {
			o.Fields = map[string]any{"addrs": []string{}, "omitted": 0}
		},
		"a missing required field": func(o *ASMObservationInput) { o.Fields = nil },
		"an endpoint kind on an asset": func(o *ASMObservationInput) {
			o.Kind = "port_open"
			o.Fields = nil
		},
		"a raw evidence value":   func(o *ASMObservationInput) { o.EvidenceRef = "Server: nginx/1.0" },
		"an invalid source":      func(o *ASMObservationInput) { o.Source = "DNS lookup" },
		"no observed_at":         func(o *ASMObservationInput) { o.ObservedAt = time.Time{} },
		"an unknown ownership":   func(o *ASMObservationInput) { o.Asset.Ownership = "mine" },
		"an owned third party":   func(o *ASMObservationInput) { o.Asset.ThirdParty = true },
		"an invalid host":        func(o *ASMObservationInput) { o.Asset.Host = "" },
		"an IP with a zone host": func(o *ASMObservationInput) { o.Asset.Host = "fe80::1%eth0" },
	}
	for name, mod := range cases {
		in := asmTestObservation(sid, run, "www.example.test", asmT0)
		mod(&in)
		if _, err := d.RecordASMObservation(ctx, in); !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("%s: %v, want ErrASMObservationInvalid", name, err)
		}
	}
	endpointCases := map[string]func(*ASMObservationInput){
		"an asset kind on an endpoint": func(o *ASMObservationInput) {
			o.Kind = "dns_a"
			o.Fields = map[string]any{"addrs": []string{"192.0.2.1"}}
		},
		"an HTTP status out of range": func(o *ASMObservationInput) { o.Fields = map[string]any{"status": 99} },
		"a fractional HTTP status":    func(o *ASMObservationInput) { o.Fields = map[string]any{"status": 200.5} },
		"a raw header":                func(o *ASMObservationInput) { o.Fields = map[string]any{"status": 200, "server": "nginx"} },
		"an unknown transport":        func(o *ASMObservationInput) { o.Endpoint.Transport = "sctp" },
		"port 0":                      func(o *ASMObservationInput) { o.Endpoint.Port = 0 },
		"an IP with a zone":           func(o *ASMObservationInput) { o.Endpoint.IP = netip.MustParseAddr("fe80::1%eth0") },
	}
	for name, mod := range endpointCases {
		in := asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "http", map[string]any{"status": 200}, asmT0)
		mod(&in)
		if _, err := d.RecordASMObservation(ctx, in); !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("%s: %v, want ErrASMObservationInvalid", name, err)
		}
	}
	// The negotiated suites (#386): one per accepted version, a standard suite name or its 0xXXXX form, nothing else.
	for name, ciphers := range map[string]any{
		"a suite without its version": []any{"TLS_AES_128_GCM_SHA256"},
		"an unknown version":          []any{"SSL3.0 TLS_RSA_WITH_RC4_128_SHA"},
		"two suites of one version":   []any{"TLS1.3 TLS_AES_128_GCM_SHA256", "TLS1.3 TLS_AES_256_GCM_SHA384"},
		"server text":                 []any{"TLS1.3 nginx/1.25"},
		"more suites than versions":   []any{"TLS1.0 0x0005", "TLS1.1 0x0005", "TLS1.2 0x0005", "TLS1.3 0x1301", "TLS1.3 0x1302"},
		"not a list":                  "TLS1.3 TLS_AES_128_GCM_SHA256",
	} {
		in := asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "tls", map[string]any{"fingerprint": fmt.Sprintf("%064x", 8), "ciphers": ciphers}, asmT0)
		if _, err := d.RecordASMObservation(ctx, in); !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("tls ciphers, %s: %v, want ErrASMObservationInvalid", name, err)
		}
	}
	if c := asmTestCounts(t, d); c != [3]int{} {
		t.Errorf("a refused delivery wrote rows: %v", c)
	}
	// The boundary: the full number of IPv4 addresses fits under the cap.
	in := asmTestObservation(sid, run, "www.example.test", asmT0)
	in.Fields = map[string]any{"addrs": tooMany[:asmMaxAddrs]}
	if _, err := d.RecordASMObservation(ctx, in); err != nil {
		t.Errorf("%d IPv4 addresses: %v", asmMaxAddrs, err)
	}
	// A truncated set (owner decision D3-a on #386): the stored addresses with the count the writer left out, in both
	// families, up to the bound; it reads back as stored.
	for _, c := range []struct {
		host, kind string
		addrs      []string
		omitted    int
	}{{"trunc-a.example.test", "dns_a", tooMany[:asmMaxAddrs], 7},
		{"trunc-aaaa.example.test", "dns_aaaa", []string{"2001:db8::1", "2001:db8::2"}, ASMObservationMaxOmittedAddrs},
		// D3-a.2: a family the guard cut entirely, every address omitted.
		{"trunc-empty.example.test", "dns_aaaa", []string{}, 5}} {
		in := asmTestObservation(sid, run, c.host, asmT0)
		in.Kind, in.Fields = c.kind, map[string]any{"addrs": c.addrs, "omitted": c.omitted}
		if _, err := d.RecordASMObservation(ctx, in); err != nil {
			t.Errorf("%s %s with omitted %d: %v", c.host, c.kind, c.omitted, err)
		}
	}
	obs, err := d.ListASMRunObservations(ctx, sid, run)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, o := range obs {
		if strings.HasPrefix(o.Host, "trunc-") || o.Host == "www.example.test" {
			got[o.Host] = fmt.Sprint(o.Fields["omitted"], " ", len(asmTestAddrs(o.Fields["addrs"])))
		}
	}
	if want := map[string]any{"trunc-a.example.test": "7 32", "trunc-aaaa.example.test": fmt.Sprint(ASMObservationMaxOmittedAddrs, " 2"),
		"trunc-empty.example.test": "5 0", "www.example.test": "<nil> 32"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("omitted as read back: %v, want %v (absent on a complete set)", got, want)
	}
}

// Deleting a run removes only that run's observations: assets and endpoints keep their history, the other run's
// observations, the schedule, the other runs and the API inventory are untouched.
func TestASMInventoryRunDeleteKeepsAssetsAndEndpoints(t *testing.T) {
	d, sid, run1 := asmInvTestDB(t, "asminvrundel")
	ctx := context.Background()
	run2, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	apiIn := apiTestRevision(sid, "src", "r1", "complete", "specification", 1)
	apiIn.RunID = &run1
	if _, err := d.IngestAPIRevision(ctx, apiIn); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run1, "www.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	res, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run1, "www.example.test", "192.0.2.10", "port_open", nil, asmT0.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run2.ID, "www.example.test", asmT0.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	beforeAsset := asmTestAsset(t, d, sid, res.AssetKey)
	beforeFirst, beforeLast := asmTestEndpointSeen(t, d, sid, res.EndpointKey)

	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id = $1`, run1); err != nil {
		t.Fatal(err)
	}
	if c := asmTestCounts(t, d); c != [3]int{1, 1, 1} {
		t.Errorf("after the run delete: %v, want the asset, the endpoint and the other run's observation", c)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_observations WHERE run_id = $1`, run2.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("the other run has %d observations (%v), want 1", n, err)
	}
	if a := asmTestAsset(t, d, sid, res.AssetKey); a != beforeAsset {
		t.Errorf("the asset changed: %+v -> %+v", beforeAsset, a)
	}
	if f, l := asmTestEndpointSeen(t, d, sid, res.EndpointKey); !f.Equal(beforeFirst) || !l.Equal(beforeLast) {
		t.Errorf("the endpoint history changed: %v..%v -> %v..%v", beforeFirst, beforeLast, f, l)
	}
	var revRun *int64
	if err := d.QueryRow(`SELECT run_id FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&revRun); err != nil || revRun != nil {
		t.Errorf("the API revision after the run delete: run %v (%v), want kept with its run cleared", revRun, err)
	}
	if got, err := d.GetASMRun(ctx, run2.ID); err != nil || got.ScheduleID != sid {
		t.Errorf("the other run is gone or changed: %v", err)
	}
	// The kept assets still take new observations of a new run.
	run3, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run3.ID, "www.example.test", asmT0.Add(5*time.Hour))); err != nil {
		t.Fatal(err)
	}
}

func asmTestAddrs(v any) []any {
	a, _ := v.([]any)
	return a
}

// The optional final_status of an http observation (owner decision D1 on #386): a status 100..599 is stored and read
// back beside the requested URL's status; anything else is refused, and an observation without it stays valid.
func TestASMInventoryHTTPFinalStatus(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asminvfinal")
	ctx := context.Background()
	ok := asmTestEndpointObservation(sid, run, "www.example.test", "192.0.2.10", "http",
		map[string]any{"status": 302, "redirect_count": 1, "final_status": 200}, asmT0)
	if _, err := d.RecordASMObservation(ctx, ok); err != nil {
		t.Fatalf("a valid final_status: %v", err)
	}
	old := asmTestEndpointObservation(sid, run, "old.example.test", "192.0.2.11", "http", map[string]any{"status": 301, "redirect_count": 1}, asmT0)
	if _, err := d.RecordASMObservation(ctx, old); err != nil {
		t.Fatalf("an observation without final_status: %v", err)
	}
	for name, v := range map[string]any{"below 100": 99, "above 599": 600, "text": "200", "fractional": 200.5} {
		bad := asmTestEndpointObservation(sid, run, "bad.example.test", "192.0.2.12", "http", map[string]any{"status": 200, "final_status": v}, asmT0)
		if _, err := d.RecordASMObservation(ctx, bad); !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("final_status %s: %v, want ErrASMObservationInvalid", name, err)
		}
	}
	obs, err := d.ListASMRunObservations(ctx, sid, run)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range obs {
		if o.Kind == "http" {
			got = append(got, fmt.Sprintf("%s %v %v", o.Host, o.Fields["status"], o.Fields["final_status"]))
		}
	}
	slices.Sort(got)
	if want := []string{"old.example.test 301 <nil>", "www.example.test 302 200"}; !slices.Equal(got, want) {
		t.Errorf("read back %q, want %q", got, want)
	}
}
