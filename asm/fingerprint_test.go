package asm

import (
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"testing"
)

const probeTestAssetKey = "0000000000000000000000000000000000000000000000000000000000000001"

func probeEP(ip string, port int, scheme string) EndpointIdentity {
	return EndpointIdentity{
		ScheduleID: 1,
		AssetKey:   probeTestAssetKey,
		IP:         netip.MustParseAddr(ip),
		Port:       port,
		Transport:  "tcp",
		Scheme:     scheme,
	}
}

func probeKinds(p []ProbeStep) []string {
	var out []string
	for _, s := range p {
		out = append(out, s.Kind)
	}
	return out
}

func probeArgKeys(p []ProbeStep) [][]string {
	var out [][]string
	for _, s := range p {
		var ks []string
		for k := range s.Args {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		out = append(out, ks)
	}
	return out
}

var probeTestPaths = []string{"/.git/config", "/admin", "/.env"}

func TestPlanProbesFullHTTPSPlan(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	got := PlanProbes(probeEP("192.0.2.10", 443, "https"), []int{80, 443}, lim, probeTestPaths)
	ep := "192.0.2.10:443"
	want := []ProbeStep{
		{Kind: ProbeService, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "port": "443"}},
		{Kind: ProbeTLS, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "port": "443"}},
		{Kind: ProbeHTTP, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "scheme": "https", "port": "443"}},
		{Kind: ProbePath, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "scheme": "https", "port": "443", "index": "0"}},
		{Kind: ProbePath, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "scheme": "https", "port": "443", "index": "1"}},
		{Kind: ProbePath, Endpoint: ep, Args: map[string]string{"host": "192.0.2.10", "scheme": "https", "port": "443", "index": "2"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan:\n got %+v\nwant %+v", got, want)
	}
}

func TestPlanProbesDeterministic(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	ep := probeEP("192.0.2.10", 8443, "https")
	ep.VHost = "WWW.Example.TEST."
	open := []int{8443, 22, 8443, 80}
	orig := slices.Clone(open)
	first := PlanProbes(ep, open, lim, probeTestPaths)
	for i := 0; i < 20; i++ {
		if got := PlanProbes(ep, open, lim, probeTestPaths); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", i, got, first)
		}
	}
	// The order and duplicates of the port scan result do not matter, and it is not modified.
	if got := PlanProbes(ep, []int{80, 22, 8443}, lim, probeTestPaths); !reflect.DeepEqual(got, first) {
		t.Fatalf("reordered open ports changed the plan:\n got %+v\nwant %+v", got, first)
	}
	if !reflect.DeepEqual(open, orig) {
		t.Fatalf("openPorts modified: %v, was %v", open, orig)
	}
	// The vhost is the normalized host argument.
	for _, s := range first {
		if s.Kind != ProbeBudgetExhausted && s.Args["host"] != "www.example.test" {
			t.Fatalf("step %s host %q, want www.example.test", s.Kind, s.Args["host"])
		}
	}
}

func TestPlanProbesClosedPortHasNoServiceTLSOrHTTP(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	for _, open := range [][]int{nil, {}, {80, 8443}, {0, -443, 65536}} {
		got := PlanProbes(probeEP("192.0.2.10", 443, "https"), open, lim, probeTestPaths)
		if len(got) != 0 {
			t.Fatalf("open %v: plan %+v, want empty", open, got)
		}
	}
}

func TestPlanProbesSchemeGating(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	open := []int{80, 443}
	// No scheme: never guessed from the port, so no tls, http or path even on 443 with paths configured.
	if k := probeKinds(PlanProbes(probeEP("192.0.2.10", 443, ""), open, lim, probeTestPaths)); !reflect.DeepEqual(k, []string{ProbeService}) {
		t.Fatalf("no scheme: kinds %v", k)
	}
	// Plain http: no tls step.
	want := []string{ProbeService, ProbeHTTP, ProbePath, ProbePath, ProbePath}
	if k := probeKinds(PlanProbes(probeEP("192.0.2.10", 80, "http"), open, lim, probeTestPaths)); !reflect.DeepEqual(k, want) {
		t.Fatalf("http: kinds %v, want %v", k, want)
	}
}

func TestPlanProbesPathsLimitedToSensitivePaths(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	ep := probeEP("192.0.2.10", 443, "https")
	for _, paths := range [][]string{nil, {}, {"/admin"}, probeTestPaths} {
		got := PlanProbes(ep, []int{443}, lim, paths)
		var idx []string
		for _, s := range got {
			if s.Kind == ProbePath {
				if _, ok := s.Args["path"]; ok {
					t.Fatalf("path step carries a path, want an index only: %+v", s)
				}
				idx = append(idx, s.Args["index"])
			}
		}
		var want []string
		for i := range paths {
			want = append(want, []string{"0", "1", "2"}[i])
		}
		if !reflect.DeepEqual(idx, want) {
			t.Fatalf("paths %v: path indexes %v, want %v", paths, idx, want)
		}
	}
}

func TestPlanProbesBudget(t *testing.T) {
	ep := probeEP("192.0.2.10", 443, "https")
	full := PlanProbes(ep, []int{443}, DefaultLimits("scanner@example.test"), probeTestPaths)
	n := len(full) // service, tls, http, 3 x path
	if n != 6 {
		t.Fatalf("full plan has %d steps, want 6", n)
	}
	for _, s := range full {
		if s.Kind == ProbeBudgetExhausted {
			t.Fatalf("default budget cut the plan: %+v", full)
		}
	}
	lim := DefaultLimits("scanner@example.test")

	lim.RunMaxToolCalls = n // exactly enough: no marker
	if got := PlanProbes(ep, []int{443}, lim, probeTestPaths); !reflect.DeepEqual(got, full) {
		t.Fatalf("budget %d: got %+v, want the full plan", n, got)
	}

	lim.RunMaxToolCalls = n - 1
	got := PlanProbes(ep, []int{443}, lim, probeTestPaths)
	if len(got) != n || !reflect.DeepEqual(got[:n-1], full[:n-1]) {
		t.Fatalf("budget %d: got %+v", n-1, got)
	}
	last := got[n-1]
	if last.Kind != ProbeBudgetExhausted || last.Endpoint != "192.0.2.10:443" || len(last.Args) != 0 {
		t.Fatalf("budget %d: last step %+v, want the budget_exhausted marker", n-1, last)
	}

	lim.RunMaxToolCalls = 1
	if k := probeKinds(PlanProbes(ep, []int{443}, lim, probeTestPaths)); !reflect.DeepEqual(k, []string{ProbeService, ProbeBudgetExhausted}) {
		t.Fatalf("budget 1: kinds %v", k)
	}

	// Unset budget takes the default; a budget above the hard ceiling is clamped to it.
	lim.RunMaxToolCalls = 0
	if got := PlanProbes(ep, []int{443}, lim, probeTestPaths); !reflect.DeepEqual(got, full) {
		t.Fatalf("budget 0: got %+v, want the full plan", got)
	}
	many := make([]string, MaxToolCalls+5)
	lim.RunMaxToolCalls = MaxToolCalls * 2
	got = PlanProbes(ep, []int{443}, lim, many)
	if len(got) != MaxToolCalls+1 || got[MaxToolCalls].Kind != ProbeBudgetExhausted {
		t.Fatalf("budget above ceiling: %d steps, last %q", len(got), got[len(got)-1].Kind)
	}
}

func TestPlanProbesIPv6SameShapeAsIPv4(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	v4 := PlanProbes(probeEP("192.0.2.10", 443, "https"), []int{443}, lim, probeTestPaths)
	v6 := PlanProbes(probeEP("2001:db8::10", 443, "https"), []int{443}, lim, probeTestPaths)
	if !reflect.DeepEqual(probeKinds(v4), probeKinds(v6)) {
		t.Fatalf("kinds differ: v4 %v, v6 %v", probeKinds(v4), probeKinds(v6))
	}
	if !reflect.DeepEqual(probeArgKeys(v4), probeArgKeys(v6)) {
		t.Fatalf("arg keys differ: v4 %v, v6 %v", probeArgKeys(v4), probeArgKeys(v6))
	}
	for _, s := range v6 {
		if s.Endpoint != "[2001:db8::10]:443" || s.Args["host"] != "2001:db8::10" {
			t.Fatalf("v6 step %+v", s)
		}
	}
	// An IPv4-mapped IPv6 address plans as its IPv4 form.
	mapped := PlanProbes(probeEP("::ffff:192.0.2.10", 443, "https"), []int{443}, lim, probeTestPaths)
	if !reflect.DeepEqual(mapped, v4) {
		t.Fatalf("mapped:\n got %+v\nwant %+v", mapped, v4)
	}
}

func TestPlanProbesInvalidEndpointHasEmptyPlan(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	open := []int{443}
	bad := map[string]EndpointIdentity{}
	e := probeEP("192.0.2.10", 443, "https")
	e.Transport = "udp"
	bad["udp"] = e
	e = probeEP("192.0.2.10", 443, "https")
	e.Transport = ""
	bad["no transport"] = e
	e = probeEP("192.0.2.10", 443, "https")
	e.IP = netip.Addr{}
	bad["invalid ip"] = e
	e = probeEP("192.0.2.10", 443, "https")
	e.IP = netip.MustParseAddr("fe80::1%eth0")
	bad["zoned ip"] = e
	for _, p := range []int{0, -1, 65536} {
		e = probeEP("192.0.2.10", p, "https")
		bad["port "+strconv.Itoa(p)] = e
	}
	e = probeEP("192.0.2.10", 443, "ftp")
	bad["scheme"] = e
	e = probeEP("192.0.2.10", 443, "https")
	e.VHost = "bad host!"
	bad["vhost"] = e
	for name, ep := range bad {
		if got := PlanProbes(ep, append(open, ep.Port), lim, probeTestPaths); len(got) != 0 {
			t.Errorf("%s: plan %+v, want empty", name, got)
		}
	}
}

func TestPlanProbesNeverPlansPortScan(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	for _, scheme := range []string{"", "http", "https"} {
		for _, s := range PlanProbes(probeEP("192.0.2.10", 443, scheme), []int{443}, lim, probeTestPaths) {
			if s.Kind == ProbePortScan {
				t.Fatalf("scheme %q: PlanProbes planned a port_scan: %+v", scheme, s)
			}
		}
	}
}

const probeTestAssetKey2 = "0000000000000000000000000000000000000000000000000000000000000002"

func TestPlanHostScansOnePerAsset(t *testing.T) {
	lim := DefaultLimits("scanner@example.test")
	// Five endpoints of one asset (ports, schemes, an IPv6 address and a vhost): exactly one port scan.
	var eps []EndpointIdentity
	for _, p := range []int{22, 80, 443, 8080, 8443} {
		eps = append(eps, probeEP("192.0.2.10", p, "https"))
	}
	eps[1].Scheme = "http"
	eps[3].IP = netip.MustParseAddr("2001:db8::10")
	got := PlanHostScans(eps, lim)
	want := []ProbeStep{{Kind: ProbePortScan, Endpoint: probeTestAssetKey, Args: map[string]string{"host": "192.0.2.10"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("5 endpoints, 1 asset:\n got %+v\nwant %+v", got, want)
	}

	// Two assets, input order reversed: one scan each, sorted by asset key, same result whatever the order.
	other := probeEP("2001:db8::20", 443, "https")
	other.AssetKey = probeTestAssetKey2
	other.VHost = "WWW.Example.TEST"
	in := append([]EndpointIdentity{other}, eps...)
	orig := slices.Clone(in)
	got = PlanHostScans(in, lim)
	want = append(want, ProbeStep{Kind: ProbePortScan, Endpoint: probeTestAssetKey2, Args: map[string]string{"host": "www.example.test"}})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("2 assets:\n got %+v\nwant %+v", got, want)
	}
	slices.Reverse(in)
	if got := PlanHostScans(in, lim); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed input changed the plan:\n got %+v\nwant %+v", got, want)
	}
	slices.Reverse(in)
	if !reflect.DeepEqual(in, orig) {
		t.Fatal("endpoints modified")
	}

	// Invalid endpoints and invalid asset keys are skipped; nothing valid gives an empty plan.
	udp := probeEP("192.0.2.30", 53, "")
	udp.Transport = "udp"
	badKey := probeEP("192.0.2.31", 443, "https")
	badKey.AssetKey = "not-a-key"
	if got := PlanHostScans([]EndpointIdentity{udp, badKey}, lim); len(got) != 0 {
		t.Fatalf("invalid endpoints: %+v, want empty", got)
	}
	if got := PlanHostScans(nil, lim); len(got) != 0 {
		t.Fatalf("no endpoints: %+v, want empty", got)
	}
}

func TestPlanHostScansBudget(t *testing.T) {
	a, b := probeEP("192.0.2.10", 443, "https"), probeEP("192.0.2.20", 443, "https")
	b.AssetKey = probeTestAssetKey2
	lim := DefaultLimits("scanner@example.test")
	lim.RunMaxToolCalls = 2
	if k := probeKinds(PlanHostScans([]EndpointIdentity{a, b}, lim)); !reflect.DeepEqual(k, []string{ProbePortScan, ProbePortScan}) {
		t.Fatalf("budget 2: kinds %v", k)
	}
	lim.RunMaxToolCalls = 1
	got := PlanHostScans([]EndpointIdentity{a, b}, lim)
	if k := probeKinds(got); !reflect.DeepEqual(k, []string{ProbePortScan, ProbeBudgetExhausted}) {
		t.Fatalf("budget 1: kinds %v", k)
	}
	if got[1].Endpoint != probeTestAssetKey2 || len(got[1].Args) != 0 {
		t.Fatalf("budget 1: marker %+v", got[1])
	}
}
