package asm

import (
	"encoding/json"
	"reflect"
	"testing"
)

type corrFixture struct {
	t       *testing.T
	sid     int64
	origins map[string]APIOrigin
	ops     []APIProjectionOperation
}

func newCorrFixture(t *testing.T, sid int64) *corrFixture {
	return &corrFixture{t: t, sid: sid, origins: map[string]APIOrigin{}}
}

func (f *corrFixture) origin(base, vhost string, port int) APIOrigin {
	f.t.Helper()
	o, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: f.sid, Scheme: "https", Host: "api.corr.example", Port: port, BasePath: base, VHost: vhost})
	if err != nil {
		f.t.Fatal(err)
	}
	f.origins[o.ID] = o
	return o
}

// observe adds a scan-shaped operation: the root origin's service, the absolute request path.
func (f *corrFixture) observe(o APIOrigin, method, path string) string {
	return f.add(APIOperationIdentity{ScheduleID: f.sid, ServiceID: o.ID, Method: method, Kind: APIObservedSafePath, SafePath: path}, o.ID)
}

// declare adds an import-shaped operation: the base-path origin's service, the path relative to the base.
func (f *corrFixture) declare(o APIOrigin, method, path string) string {
	return f.add(APIOperationIdentity{ScheduleID: f.sid, ServiceID: o.ID, Method: method, Kind: APIDeclaredTemplate, SafePath: path}, o.ID)
}

func (f *corrFixture) add(ident APIOperationIdentity, origin string) string {
	f.t.Helper()
	id, err := APIOperationKey(ident)
	if err != nil {
		f.t.Fatal(err)
	}
	f.ops = append(f.ops, APIProjectionOperation{Identity: ident, OriginID: origin, SourceID: "src", EvidenceID: "ev"})
	return id
}

func (f *corrFixture) originList() []APIOrigin {
	var out []APIOrigin
	for _, o := range f.origins {
		out = append(out, o)
	}
	return out
}

func (f *corrFixture) correlate() APICorrelationSet {
	f.t.Helper()
	set, err := CorrelateAPIOperations(f.sid, f.originList(), f.ops)
	if err != nil {
		f.t.Fatal(err)
	}
	return set
}

func TestCorrelateScanAndImportOfOneBasePathOperation(t *testing.T) {
	f := newCorrFixture(t, 7)
	root, base := f.origin("/", "", 0), f.origin("/api/v2", "", 0)
	scan := f.observe(root, "GET", "/api/v2/orders/123")
	list := f.observe(root, "GET", "/api/v2/orders")
	tmpl := f.declare(base, "GET", "/orders/{id}")
	lit := f.declare(base, "GET", "/orders")
	set := f.correlate()
	want := []APIOperationCorrelation{{Observed: scan, Declared: tmpl, Basis: APICorrelationTemplate}, {Observed: list, Declared: lit, Basis: APICorrelationLiteral}}
	if want[0].Observed > want[1].Observed {
		want[0], want[1] = want[1], want[0]
	}
	if !reflect.DeepEqual(set.Links, want) || len(set.Omissions) != 0 {
		t.Fatalf("links %+v omissions %+v, want %+v", set.Links, set.Omissions, want)
	}
	// The graph keeps four operation nodes (no merge, no duplicate) and adds one observed_as edge per link.
	in := APIProjectionInput{ScheduleID: f.sid, Origins: f.originList(), Operations: f.ops, Correlations: set.Links}
	g, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		t.Fatal(err)
	}
	nodes, edges := 0, map[[2]string]int{}
	for _, n := range g.Nodes {
		if n.Kind == "operation" {
			nodes++
		}
	}
	for _, e := range g.Edges {
		if e.Kind == "observed_as" {
			edges[[2]string{e.From, e.To}]++
		}
	}
	if nodes != 4 || len(edges) != 2 || edges[[2]string{tmpl, scan}] != 1 || edges[[2]string{lit, list}] != 1 {
		t.Fatalf("operation nodes %d, observed_as edges %v", nodes, edges)
	}
	// A selected operation never brings a correlation edge (its counterpart is not in the projection).
	one, err := BuildAPIInventoryGraph(in, scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range one.Edges {
		if e.Kind == "observed_as" {
			t.Fatalf("selected operation has %v", e)
		}
	}
	// A caller cannot inject a link the identities do not support.
	bad := in
	bad.Correlations = []APIOperationCorrelation{{Observed: scan, Declared: lit, Basis: APICorrelationLiteral}}
	if _, err := BuildAPIInventoryGraph(bad, ""); err == nil {
		t.Fatal("unsupported correlation accepted")
	}
	bad.Correlations = []APIOperationCorrelation{{Observed: scan, Declared: tmpl, Basis: APICorrelationLiteral}}
	if _, err := BuildAPIInventoryGraph(bad, ""); err == nil {
		t.Fatal("wrong basis accepted")
	}
	bad.Correlations = []APIOperationCorrelation{want[0], want[0]}
	if _, err := BuildAPIInventoryGraph(bad, ""); err == nil {
		t.Fatal("duplicate correlation accepted")
	}
}

func TestCorrelateRequiresTheSameMethodAndAuthority(t *testing.T) {
	f := newCorrFixture(t, 7)
	root, base := f.origin("/", "", 0), f.origin("/api/v2", "", 0)
	otherPort, otherVHost := f.origin("/", "", 8443), f.origin("/", "www.corr.example", 0)
	f.declare(base, "GET", "/orders/{id}")
	f.declare(base, APIUnknownMethod, "/things/{id}")
	f.observe(root, "POST", "/api/v2/orders/1")
	f.observe(otherPort, "GET", "/api/v2/orders/2")
	f.observe(otherVHost, "GET", "/api/v2/orders/3")
	f.observe(root, APIUnknownMethod, "/api/v2/things/4")
	if set := f.correlate(); len(set.Links) != 0 || len(set.Omissions) != 0 {
		t.Fatalf("links %+v omissions %+v", set.Links, set.Omissions)
	}
}

func TestCorrelateTemplateAndLiteralSegments(t *testing.T) {
	f := newCorrFixture(t, 7)
	root, base := f.origin("/", "", 0), f.origin("/api/v2", "", 0)
	tmpl := f.declare(base, "GET", "/orders/{id}")
	lit := f.declare(base, "GET", "/Status")
	f.declare(base, "GET", "/files/a{name}") // a variable that is not a whole segment never matches
	f.declare(base, "GET", "/pair/{a}{b}")
	match := map[string]string{
		f.observe(root, "GET", "/api/v2/orders/abc"): tmpl,
		f.observe(root, "GET", "/api/v2/Status"):     lit,
	}
	for _, p := range []string{
		"/api/v2/orders/",      // an empty segment is not a value
		"/api/v2/orders/1/x",   // one variable is one segment
		"/api/v2/orders",       // missing segment
		"/api/v2/status",       // literals are case-sensitive
		"/api/v2/Status/",      // no trailing slash normalization
		"/api/v2/%53tatus",     // no percent-decoding
		"/api/v2x/orders/1",    // not a path-segment prefix
		"/api/v2",              // the exact base path
		"/orders/1",            // not under the base path
		"/api/v2/files/aname",  // partial-segment variable
		"/api/v2/pair/xy",      // two variables in one segment
		"/api/v2//orders/1",    // an extra empty segment
		"/API/v2/orders/1",     // the base path is case-sensitive
		"/api/v2/orders/1?x=1", // never a safe path, but must not match either
	} {
		if !apiSafePath(p) {
			continue
		}
		f.observe(root, "GET", p)
	}
	set := f.correlate()
	if len(set.Links) != 2 || len(set.Omissions) != 0 {
		t.Fatalf("links %+v omissions %+v", set.Links, set.Omissions)
	}
	for _, l := range set.Links {
		if match[l.Observed] != l.Declared {
			t.Errorf("unexpected link %+v", l)
		}
		wantBasis := APICorrelationLiteral
		if l.Declared == tmpl {
			wantBasis = APICorrelationTemplate
		}
		if l.Basis != wantBasis {
			t.Errorf("basis %+v", l)
		}
	}
}

func TestCorrelateAmbiguityLinksNothing(t *testing.T) {
	f := newCorrFixture(t, 7)
	root, v2, api := f.origin("/", "", 0), f.origin("/api/v2", "", 0), f.origin("/api", "", 0)
	a := f.declare(v2, "GET", "/orders/{id}")
	b := f.declare(v2, "GET", "/orders/latest") // no specificity rule: two matches are ambiguous
	latest := f.observe(root, "GET", "/api/v2/orders/latest")
	c := f.declare(api, "GET", "/v2/users/{id}")
	d := f.declare(v2, "GET", "/users/{id}")
	user := f.observe(root, "GET", "/api/v2/users/9")
	set := f.correlate()
	if len(set.Links) != 0 {
		t.Fatalf("ambiguous links %+v", set.Links)
	}
	sorted := func(x, y string) []string {
		if x > y {
			return []string{y, x}
		}
		return []string{x, y}
	}
	want := map[string]APICorrelationOmission{
		latest: {ID: latest, Reason: APICorrelationAmbiguousTemplate, Candidates: sorted(a, b)},
		user:   {ID: user, Reason: APICorrelationConflictingBasePath, Candidates: sorted(c, d)},
	}
	if len(set.Omissions) != 2 {
		t.Fatalf("omissions %+v", set.Omissions)
	}
	for _, o := range set.Omissions {
		if !reflect.DeepEqual(o, want[o.ID]) {
			t.Errorf("omission %+v, want %+v", o, want[o.ID])
		}
	}
}

// A root base path never correlates: a root template already shares the observed frame, and the outputs of a schedule
// without a base-path origin are byte for byte those of the projection without correlation.
func TestCorrelateRootBasePathIsUnchanged(t *testing.T) {
	f := newCorrFixture(t, 7)
	root := f.origin("/", "", 0)
	f.declare(root, "GET", "/api/v2/orders/{id}")
	f.observe(root, "GET", "/api/v2/orders/1")
	// A declared template whose service is not keyed by its origin is absolute, not relative: never a candidate.
	base := f.origin("/api/v2", "", 0)
	f.add(APIOperationIdentity{ScheduleID: f.sid, ServiceID: "svc-other", Method: "GET", Kind: APIDeclaredTemplate, SafePath: "/orders/{id}"}, base.ID)
	set := f.correlate()
	if len(set.Links) != 0 || len(set.Omissions) != 0 {
		t.Fatalf("links %+v omissions %+v", set.Links, set.Omissions)
	}
	in := APIProjectionInput{ScheduleID: f.sid, Origins: f.originList(), Operations: f.ops}
	plain, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		t.Fatal(err)
	}
	in.Correlations = set.Links
	with, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(plain)
	b, _ := json.Marshal(with)
	if string(a) != string(b) {
		t.Fatal("root graph changed")
	}
	for _, o := range []string{root.ID, base.ID} {
		p1, err1 := BuildAPIOpenAPI31(APIProjectionInput{ScheduleID: f.sid, Origins: f.originList(), Operations: f.ops}, o)
		p2, err2 := BuildAPIOpenAPI31(in, o)
		if err1 != nil || err2 != nil || string(p1.Document) != string(p2.Document) {
			t.Fatalf("openapi of %s changed: %v %v", o[:8], err1, err2)
		}
	}
}

func TestCorrelateNeverCrossesSchedules(t *testing.T) {
	f := newCorrFixture(t, 7)
	base := f.origin("/api/v2", "", 0)
	decl := APIOperationIdentity{ScheduleID: 7, ServiceID: base.ID, Method: "GET", Kind: APIDeclaredTemplate, SafePath: "/orders/{id}"}
	g := newCorrFixture(t, 8)
	root8 := g.origin("/", "", 0)
	obs := APIOperationIdentity{ScheduleID: 8, ServiceID: root8.ID, Method: "GET", Kind: APIObservedSafePath, SafePath: "/api/v2/orders/1"}
	if basis, ok := CorrelateAPIOperation(root8, obs, base, decl); ok {
		t.Fatalf("cross-schedule pair correlated (%s)", basis)
	}
	f.declare(base, "GET", "/orders/{id}")
	// An origin or an operation of another schedule is refused, not silently correlated.
	if _, err := CorrelateAPIOperations(7, append(f.originList(), root8), f.ops); err == nil {
		t.Fatal("origin of another schedule accepted")
	}
	ops := append(append([]APIProjectionOperation{}, f.ops...), APIProjectionOperation{Identity: obs, OriginID: root8.ID})
	f.origins[root8.ID] = root8
	if _, err := CorrelateAPIOperations(7, f.originList(), ops); err == nil {
		t.Fatal("operation of another schedule accepted")
	}
}
