package asm

import (
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// Synthetic data only: example.test, 192.0.2.0/24, 2001:db8::/32, ASNs of the documentation range (RFC 5398).

// testClassifier stands in for the caller's Guard: everything under example.test, the 192.0.2.0/24 and 2001:db8::/32
// addresses and the ASNs 64496-64511 are in scope, except the names under excluded.example.test. It also records
// every target it was asked about.
type testClassifier struct{ asked []string }

func (c *testClassifier) inScope(target string) bool {
	c.asked = append(c.asked, target)
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil { // endpoint_probe: host:port
		host = h
	}
	if strings.HasPrefix(host, "AS") {
		n, err := ParseASN(host)
		return err == nil && n >= 64496 && n <= 64511
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.MustParsePrefix("192.0.2.0/24").Contains(a) || netip.MustParsePrefix("2001:db8::/32").Contains(a)
	}
	if host == "excluded.example.test" || strings.HasSuffix(host, ".excluded.example.test") {
		return false
	}
	return host == "example.test" || strings.HasSuffix(host, ".example.test")
}

func testDiscoveryScope() *Scope {
	return &Scope{
		SeedDomains: []string{"example.test", "b.example.test"},
		OwnedCIDRs:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		OwnedASNs:   []uint32{64500, 64496},
		Exclusions:  Exclusions{Domains: []string{"excluded.example.test"}},
	}
}

// testScheduleID is the schedule of testQueue and of the endpoints of testEndpoint.
const testScheduleID = 7

// testEndpoint is the endpoint identity (#382) of ip:port over TCP of the asset www.example.test of testScheduleID,
// with an optional virtual host.
func testEndpoint(t *testing.T, ip string, port int, vhost string) EndpointIdentity {
	t.Helper()
	ak, err := AssetKey(testScheduleID, "www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return EndpointIdentity{ScheduleID: testScheduleID, AssetKey: ak, IP: netip.MustParseAddr(ip), Port: port, Transport: "tcp", VHost: vhost}
}

// testProbe is an endpoint_probe item of testEndpoint(ip, port, vhost) at the given depth, without a Target (the queue
// derives it).
func testProbe(t *testing.T, ip string, port int, vhost string, depth int) WorkItem {
	t.Helper()
	return WorkItem{Kind: WorkEndpointProbe, Endpoint: testEndpoint(t, ip, port, vhost), Depth: depth}
}

func testQueue(t *testing.T, maxItems, maxDepth int) (*DiscoveryQueue, *testClassifier) {
	t.Helper()
	c := &testClassifier{}
	q, err := NewDiscoveryQueue(DiscoveryOptions{
		ScheduleID:  testScheduleID,
		Limits:      Limits{RunMaxToolCalls: maxItems},
		MaxDepth:    maxDepth,
		SeedDomains: testDiscoveryScope().SeedDomains,
		InScope:     c.inScope,
	})
	if err != nil {
		t.Fatal(err)
	}
	return q, c
}

func drain(q *DiscoveryQueue) []WorkItem {
	var out []WorkItem
	for {
		it, ok := q.Next()
		if !ok {
			return out
		}
		out = append(out, it)
	}
}

func mustPush(t *testing.T, q *DiscoveryQueue, it WorkItem) {
	t.Helper()
	if ok, reason := q.Push(it); !ok {
		t.Fatalf("push %+v refused: %s", it, reason)
	}
}

// The same scope seeds the same items in the same order, whatever the order of the scope lists.
func TestSeedDiscoveryIsDeterministic(t *testing.T) {
	a := SeedDiscovery(testDiscoveryScope())
	s := testDiscoveryScope()
	s.SeedDomains = []string{"b.example.test", "EXAMPLE.test."}
	s.OwnedASNs = []uint32{64496, 64500, 64496}
	b := SeedDiscovery(s)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("seed order depends on the scope order:\n%v\n%v", a, b)
	}
	want := []WorkItem{
		{Kind: WorkRDAPASN, Target: "AS64496"},
		{Kind: WorkRDAPASN, Target: "AS64500"},
		{Kind: WorkSeedDomain, Target: "b.example.test"},
		{Kind: WorkSeedDomain, Target: "example.test"},
		{Kind: WorkCTNames, Target: "b.example.test", Origin: "seed_domain:b.example.test", Depth: 1},
		{Kind: WorkCTNames, Target: "example.test", Origin: "seed_domain:example.test", Depth: 1},
		{Kind: WorkDNSResolve, Target: "b.example.test", Origin: "seed_domain:b.example.test", Depth: 1},
		{Kind: WorkDNSResolve, Target: "example.test", Origin: "seed_domain:example.test", Depth: 1},
	}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("SeedDiscovery = %v\nwant %v", a, want)
	}
	if got := SeedDiscovery(nil); len(got) != 0 {
		t.Errorf("SeedDiscovery(nil) = %v, want none", got)
	}
}

// Next yields items by depth, then kind, then target, independently of the push order: the same scope and the same
// discoveries give an identical sequence.
func TestDiscoveryQueueOrderIsDeterministic(t *testing.T) {
	items := append(SeedDiscovery(testDiscoveryScope()),
		WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Origin: "ct_names:example.test", Depth: 2},
		WorkItem{Kind: WorkDNSResolve, Target: "api.example.test", Origin: "ct_names:example.test", Depth: 2},
		WorkItem{Kind: WorkEndpointProbe, Target: "192.0.2.10:443", Origin: "dns_resolve:www.example.test", Depth: 3, Endpoint: testEndpoint(t, "192.0.2.10", 443, "")},
		WorkItem{Kind: WorkEndpointProbe, Target: "192.0.2.10:80", Origin: "dns_resolve:www.example.test", Depth: 3, Endpoint: testEndpoint(t, "192.0.2.10", 80, "")},
	)
	var first []WorkItem
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 20; round++ {
		shuffled := append([]WorkItem(nil), items...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		q, _ := testQueue(t, 100, 3)
		for _, it := range shuffled {
			mustPush(t, q, it)
		}
		got := drain(q)
		if round == 0 {
			first = got
			continue
		}
		if !reflect.DeepEqual(got, first) {
			t.Fatalf("round %d: order depends on the push order:\n%v\n%v", round, got, first)
		}
	}
	for i := 1; i < len(first); i++ {
		a, b := first[i-1], first[i]
		// Within a depth: kind, then target (an endpoint_probe key is a digest, so the order is not the key order).
		if a.Depth > b.Depth || a.Depth == b.Depth && !workLess(a, b) {
			t.Errorf("items %d and %d out of order: %v then %v", i-1, i, a, b)
		}
	}
	if first[len(first)-1].Target != "192.0.2.10:80" || first[len(first)-2].Target != "192.0.2.10:443" {
		t.Errorf("the deepest items are not last: %v", first)
	}
}

// A pending item of a lower depth comes before a deeper one that was pushed earlier (FIFO by depth).
func TestDiscoveryQueueShallowerFirst(t *testing.T) {
	q, _ := testQueue(t, 10, 3)
	mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: "deep.example.test", Depth: 2})
	mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: "zz.example.test", Depth: 1})
	if it, _ := q.Next(); it.Target != "zz.example.test" {
		t.Errorf("Next = %v, want the depth-1 item", it)
	}
	mustPush(t, q, WorkItem{Kind: WorkSeedDomain, Target: "example.test"})
	if it, _ := q.Next(); it.Target != "example.test" {
		t.Errorf("Next = %v, want the depth-0 item pushed last", it)
	}
	if it, _ := q.Next(); it.Target != "deep.example.test" {
		t.Errorf("Next = %v, want the depth-2 item", it)
	}
	if _, ok := q.Next(); ok {
		t.Error("Next on an empty queue returned an item")
	}
}

// A duplicate (kind, target) is ignored, also after it was taken with Next and in another spelling; the same target
// under another kind is a different item.
func TestDiscoveryQueueDuplicatesIgnored(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1})
	for _, it := range []WorkItem{
		{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1},
		{Kind: WorkDNSResolve, Target: "WWW.Example.Test.", Depth: 2, Origin: "other"},
	} {
		if ok, reason := q.Push(it); ok || reason != PushDuplicate {
			t.Errorf("push %+v: %v %q, want refused as %s", it, ok, reason, PushDuplicate)
		}
	}
	if _, ok := q.Next(); !ok {
		t.Fatal("no item")
	}
	if ok, reason := q.Push(WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}); ok || reason != PushDuplicate {
		t.Errorf("a re-push after Next: %v %q, want %s", ok, reason, PushDuplicate)
	}
	mustPush(t, q, WorkItem{Kind: WorkSeedDomain, Target: "www.example.test"})
	if ok, reason := q.Push(WorkItem{Kind: WorkEndpointProbe, Target: "[2001:db8::1]:443", Depth: 1, Endpoint: testEndpoint(t, "2001:db8::1", 443, "")}); !ok {
		t.Fatalf("endpoint refused: %s", reason)
	}
	if ok, reason := q.Push(WorkItem{Kind: WorkEndpointProbe, Target: "[2001:0db8:0:0::1]:443", Depth: 1, Endpoint: testEndpoint(t, "2001:0db8:0:0::1", 443, "")}); ok || reason != PushDuplicate {
		t.Errorf("another spelling of the same endpoint: %v %q, want %s", ok, reason, PushDuplicate)
	}
	if ok, reason := q.Push(WorkItem{Kind: WorkEndpointProbe, Target: "[::ffff:192.0.2.1]:443", Depth: 1, Endpoint: testEndpoint(t, "::ffff:192.0.2.1", 443, "")}); !ok {
		t.Fatalf("a mapped IPv4 endpoint refused: %s", reason)
	}
	if ok, reason := q.Push(WorkItem{Kind: WorkEndpointProbe, Target: "192.0.2.1:443", Depth: 1, Endpoint: testEndpoint(t, "192.0.2.1", 443, "")}); ok || reason != PushDuplicate {
		t.Errorf("the unmapped form of the same endpoint: %v %q, want %s", ok, reason, PushDuplicate)
	}
	// A duplicate never reaches the classifier again.
	n := 0
	for _, a := range c.asked {
		if a == "www.example.test" {
			n++
		}
	}
	if n != 2 { // once as dns_resolve, once as seed_domain
		t.Errorf("the classifier was asked %d times about www.example.test, want 2", n)
	}
}

// The queue never decides scope: the classifier does. An excluded domain is never enqueued, nor anything under it, and
// a refused target stays refused without asking again.
func TestDiscoveryQueueClassifierRefusesExcluded(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	for _, it := range []WorkItem{
		{Kind: WorkDNSResolve, Target: "excluded.example.test", Depth: 1},
		{Kind: WorkDNSResolve, Target: "a.excluded.example.test", Depth: 1},
		{Kind: WorkDNSResolve, Target: "www.example.org", Depth: 1},
		{Kind: WorkEndpointProbe, Target: "198.51.100.1:443", Depth: 2, Endpoint: testEndpoint(t, "198.51.100.1", 443, "")},
		{Kind: WorkRDAPASN, Target: "AS65000"},
	} {
		if ok, reason := q.Push(it); ok || reason != ReasonOutOfScope {
			t.Errorf("push %+v: %v %q, want refused as %s", it, ok, reason, ReasonOutOfScope)
		}
	}
	asked := len(c.asked)
	if ok, reason := q.Push(WorkItem{Kind: WorkDNSResolve, Target: "excluded.example.test", Depth: 1}); ok || reason != ReasonOutOfScope {
		t.Errorf("re-push of a refused target: %v %q", ok, reason)
	}
	if len(c.asked) != asked {
		t.Error("the classifier was asked again about a refused target")
	}
	if got := drain(q); len(got) != 0 {
		t.Errorf("out-of-scope items were enqueued: %v", got)
	}
	if tr, dropped := q.Truncated(); tr || dropped != 0 {
		t.Errorf("refusals counted as truncation: %v %d", tr, dropped)
	}
	// Without a classifier there is no queue.
	if _, err := NewDiscoveryQueue(DiscoveryOptions{Limits: Limits{RunMaxToolCalls: 10}}); err == nil {
		t.Error("a queue without a classifier was created")
	}
}

// cap items fit; the next one is dropped and counted, never silently: truncated, dropped=1. A re-push of the dropped
// item is not counted twice; refusals of other kinds are not truncation.
func TestDiscoveryQueueCapTruncatesExplicitly(t *testing.T) {
	const capItems = 5
	q, _ := testQueue(t, capItems, 3)
	for i := 0; i < capItems; i++ {
		mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: string(rune('a'+i)) + ".example.test", Depth: 1})
	}
	if tr, dropped := q.Truncated(); tr || dropped != 0 {
		t.Fatalf("at the cap: truncated=%v dropped=%d, want false 0", tr, dropped)
	}
	if ok, reason := q.Push(WorkItem{Kind: WorkDNSResolve, Target: "over.example.test", Depth: 1}); ok || reason != PushTruncated {
		t.Errorf("cap+1: %v %q, want refused as %s", ok, reason, PushTruncated)
	}
	if tr, dropped := q.Truncated(); !tr || dropped != 1 {
		t.Errorf("cap+1: truncated=%v dropped=%d, want true 1", tr, dropped)
	}
	q.Push(WorkItem{Kind: WorkDNSResolve, Target: "over.example.test", Depth: 1})
	q.Push(WorkItem{Kind: WorkDNSResolve, Target: "a.example.test", Depth: 1})    // duplicate
	q.Push(WorkItem{Kind: WorkDNSResolve, Target: "x.example.org", Depth: 1})     // out of scope
	q.Push(WorkItem{Kind: WorkDNSResolve, Target: "deep.example.test", Depth: 9}) // depth
	if _, dropped := q.Truncated(); dropped != 1 {
		t.Errorf("dropped=%d after a re-push and other refusals, want 1", dropped)
	}
	// Taking items does not free capacity: the bound is on the work of the run.
	drain(q)
	if ok, reason := q.Push(WorkItem{Kind: WorkDNSResolve, Target: "later.example.test", Depth: 1}); ok || reason != PushTruncated {
		t.Errorf("after draining: %v %q, want %s", ok, reason, PushTruncated)
	}
	if _, dropped := q.Truncated(); dropped != 2 {
		t.Errorf("dropped=%d, want 2", dropped)
	}
	if q.Len() != 0 {
		t.Errorf("Len = %d, want 0", q.Len())
	}
}

// The cap comes from Limits: RunMaxToolCalls (each item is at least one tool call), the default when unset, and never
// more than the hard ceiling MaxToolCalls.
func TestDiscoveryQueueCapFromLimits(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{0, DefaultLimits("").RunMaxToolCalls}, {7, 7}, {MaxToolCalls + 1, MaxToolCalls}, {-1, DefaultLimits("").RunMaxToolCalls}} {
		q, err := NewDiscoveryQueue(DiscoveryOptions{Limits: Limits{RunMaxToolCalls: tc.in}, InScope: func(string) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		if q.Cap() != tc.want {
			t.Errorf("RunMaxToolCalls=%d: cap %d, want %d", tc.in, q.Cap(), tc.want)
		}
	}
}

// CT items exist only for the seed domains, exactly as asm_ct_lookup accepts them (a seed, not a name under one, never
// an IP), even when the classifier would accept the target.
func TestDiscoveryQueueCTOnlyForSeedDomains(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	mustPush(t, q, WorkItem{Kind: WorkCTNames, Target: "Example.Test.", Depth: 1})
	mustPush(t, q, WorkItem{Kind: WorkCTNames, Target: "b.example.test", Depth: 1})
	asked := len(c.asked)
	for _, target := range []string{"www.example.test", "c.b.example.test", "example.org"} {
		if ok, reason := q.Push(WorkItem{Kind: WorkCTNames, Target: target, Depth: 1}); ok || reason != PushCTNotSeed {
			t.Errorf("ct_names %s: %v %q, want refused as %s", target, ok, reason, PushCTNotSeed)
		}
	}
	// An IP is never a CT target: it is not even in the form of the kind.
	if ok, reason := q.Push(WorkItem{Kind: WorkCTNames, Target: "192.0.2.1", Depth: 1}); ok || reason != ReasonInvalidTarget {
		t.Errorf("ct_names 192.0.2.1: %v %q, want refused as %s", ok, reason, ReasonInvalidTarget)
	}
	if len(c.asked) != asked {
		t.Error("the classifier was asked about a CT target that is not a seed")
	}
	got := drain(q)
	if len(got) != 2 || got[0].Target != "b.example.test" || got[1].Target != "example.test" {
		t.Errorf("CT items %v, want the two seeds", got)
	}
	// A queue without seed domains has no CT items at all.
	q2, err := NewDiscoveryQueue(DiscoveryOptions{Limits: Limits{RunMaxToolCalls: 10}, InScope: func(string) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := q2.Push(WorkItem{Kind: WorkCTNames, Target: "example.test", Depth: 1}); ok || reason != PushCTNotSeed {
		t.Errorf("ct_names without seeds: %v %q", ok, reason)
	}
}

// Items deeper than the depth limit are refused (not counted as truncation, not remembered: the same target at an
// allowed depth is accepted later); the limit never exceeds MaxDiscoveryDepth.
func TestDiscoveryQueueDepthLimit(t *testing.T) {
	q, _ := testQueue(t, 10, 2)
	mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: "two.example.test", Depth: 2})
	for _, d := range []int{3, -1} {
		if ok, reason := q.Push(WorkItem{Kind: WorkDNSResolve, Target: "x.example.test", Depth: d}); ok || reason != PushDepthLimit {
			t.Errorf("depth %d: %v %q, want refused as %s", d, ok, reason, PushDepthLimit)
		}
	}
	mustPush(t, q, WorkItem{Kind: WorkDNSResolve, Target: "x.example.test", Depth: 1})
	if tr, dropped := q.Truncated(); tr || dropped != 0 {
		t.Errorf("depth refusals counted as truncation: %v %d", tr, dropped)
	}
	for _, tc := range []struct{ in, want int }{{0, DefaultDiscoveryDepth}, {2, 2}, {MaxDiscoveryDepth + 5, MaxDiscoveryDepth}, {-3, DefaultDiscoveryDepth}} {
		q, err := NewDiscoveryQueue(DiscoveryOptions{MaxDepth: tc.in, InScope: func(string) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		if q.MaxDepth() != tc.want {
			t.Errorf("MaxDepth %d: %d, want %d", tc.in, q.MaxDepth(), tc.want)
		}
	}
}

// Unknown kinds and malformed targets are refused before the classifier sees them.
func TestDiscoveryQueueRejectsMalformedItems(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	for _, it := range []WorkItem{
		{Kind: "port_scan", Target: "example.test"},
		{Kind: WorkDNSResolve, Target: ""},
		{Kind: WorkSeedDomain, Target: "192.0.2.1"}, // only a dns_resolve item may name an address, never a range or a port
		{Kind: WorkCTNames, Target: "192.0.2.1"},
		{Kind: WorkDNSResolve, Target: "192.0.2.0/24"},
		{Kind: WorkDNSResolve, Target: "192.0.2.1:80"},
		{Kind: WorkSeedDomain, Target: "*.example.test"},
		{Kind: WorkRDAPASN, Target: "example.test"},
		{Kind: WorkRDAPASN, Target: "AS0"},
		{Kind: WorkEndpointProbe, Target: "192.0.2.1"},
		{Kind: WorkEndpointProbe, Target: "192.0.2.1:0"},
		{Kind: WorkEndpointProbe, Target: "192.0.2.1:65536"},
		{Kind: WorkEndpointProbe, Target: "[fe80::1%eth0]:443"},
		{Kind: WorkEndpointProbe, Target: "bad host:443"},
		// An endpoint_probe item is named by its endpoint identity (#382, #388); the target only restates its ip:port.
		{Kind: WorkEndpointProbe, Target: "192.0.2.1:443"}, // no endpoint identity
		{Kind: WorkEndpointProbe, Target: "192.0.2.1:80", Endpoint: testEndpoint(t, "192.0.2.1", 443, "")},
		{Kind: WorkEndpointProbe, Target: "WWW.Example.Test.:8443", Endpoint: testEndpoint(t, "192.0.2.1", 8443, "")}, // a name is not the target
		{Kind: WorkEndpointProbe, Endpoint: testEndpoint(t, "fe80::1%eth0", 443, "")},
		{Kind: WorkEndpointProbe, Endpoint: func() EndpointIdentity { e := testEndpoint(t, "192.0.2.1", 443, ""); e.Transport = "sctp"; return e }()},
		{Kind: WorkEndpointProbe, Endpoint: func() EndpointIdentity { e := testEndpoint(t, "192.0.2.1", 443, ""); e.AssetKey = "x"; return e }()},
		{Kind: WorkEndpointProbe, Endpoint: testEndpoint(t, "192.0.2.1", 443, "bad host")},
		{Kind: WorkDNSResolve, Target: "www.example.test", Endpoint: testEndpoint(t, "192.0.2.1", 443, "")}, // only endpoint_probe has one
	} {
		if ok, reason := q.Push(it); ok || (reason != ReasonInvalidTarget && reason != PushUnknownKind) {
			t.Errorf("push %+v: %v %q, want refused as invalid", it, ok, reason)
		}
	}
	if len(c.asked) != 0 {
		t.Errorf("the classifier saw malformed targets: %v", c.asked)
	}
	// Accepted forms are stored canonical: an endpoint's target is the ip:port of its (unmapped) IP and its virtual
	// host is normalized.
	mustPush(t, q, WorkItem{Kind: WorkRDAPASN, Target: "as64496"})
	mustPush(t, q, testProbe(t, "::ffff:192.0.2.1", 8443, "WWW.Example.Test.", 1))
	got := drain(q)
	if got[0].Target != "AS64496" || got[1].Target != "192.0.2.1:8443" || got[1].Endpoint.VHost != "www.example.test" ||
		got[1].Endpoint.IP != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("canonical targets %v", got)
	}
}

// An endpoint identity of another schedule is refused before the classifier sees it.
func TestDiscoveryQueueRefusesCrossScheduleEndpoint(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	e := testEndpoint(t, "192.0.2.1", 443, "")
	e.ScheduleID = testScheduleID + 1
	if ok, reason := q.Push(WorkItem{Kind: WorkEndpointProbe, Endpoint: e, Depth: 1}); ok || reason != PushCrossSchedule {
		t.Errorf("an endpoint of another schedule: %v %q, want refused as %s", ok, reason, PushCrossSchedule)
	}
	if len(c.asked) != 0 {
		t.Errorf("the classifier saw a cross-schedule endpoint: %v", c.asked)
	}
}

// Two virtual hosts on one ip:port are two items (the identity is the EndpointKey, #382), not one host:port item: both
// are accepted and both reach Next. The classifier is asked about the ip:port, the target the gate checks; an
// out-of-scope ip:port refuses every virtual host on it.
func TestDiscoveryQueueVHostsOnOneIPPortAreTwoItems(t *testing.T) {
	q, c := testQueue(t, 10, 3)
	mustPush(t, q, testProbe(t, "192.0.2.10", 443, "a.example.test", 2))
	mustPush(t, q, testProbe(t, "192.0.2.10", 443, "b.example.test", 2))
	mustPush(t, q, testProbe(t, "192.0.2.10", 443, "", 2))
	if ok, reason := q.Push(testProbe(t, "192.0.2.10", 443, "A.Example.Test.", 2)); ok || reason != PushDuplicate {
		t.Errorf("another spelling of a virtual host: %v %q, want %s", ok, reason, PushDuplicate)
	}
	if ok, reason := q.Push(testProbe(t, "198.51.100.1", 443, "a.example.test", 2)); ok || reason != ReasonOutOfScope {
		t.Errorf("a virtual host on an out-of-scope ip:port: %v %q, want %s", ok, reason, ReasonOutOfScope)
	}
	got := drain(q)
	if len(got) != 3 {
		t.Fatalf("items %v, want 3", got)
	}
	keys := map[string]bool{}
	for _, it := range got {
		if it.Target != "192.0.2.10:443" {
			t.Errorf("target %q, want the ip:port", it.Target)
		}
		keys[it.Key()] = true
	}
	if len(keys) != 3 {
		t.Errorf("%d distinct keys, want 3", len(keys))
	}
	// Deterministic order on one ip:port: the item without a virtual host first, then by virtual host.
	if got[0].Endpoint.VHost != "" || got[1].Endpoint.VHost != "a.example.test" || got[2].Endpoint.VHost != "b.example.test" {
		t.Errorf("order %v", got)
	}
	for _, a := range c.asked {
		if a != "192.0.2.10:443" && a != "198.51.100.1:443" {
			t.Errorf("the classifier was asked about %q, want only ip:port targets", a)
		}
	}
}
