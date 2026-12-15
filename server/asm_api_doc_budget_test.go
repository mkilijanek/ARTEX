package server

// The declared-metadata request caps are cumulative across the passes of one run (Q04 of #464). asmRunAPIDocs runs at
// the end of every work loop of a run (discovery, then fingerprint) and again in a resumed run; each pass starts from
// what the database holds, so these tests run two passes on one run and count the HTTP requests the local fixture got,
// redirect hops and attempts that ended in a failure (a redirect the guard refused, a stop) included. One coverage
// attempt is never one request. Synthetic data only.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// docRequests is the number of requests of approved declared-metadata paths the fixture got (the fingerprint's own
// requests, such as "GET /" and "GET /robots.txt", are not).
func (x *asmDocFix) docRequests() int {
	n := 0
	for _, r := range x.doc.requests() {
		if slices.Contains(asm.DefaultAPIDocPaths(), strings.TrimPrefix(r, "GET ")) {
			n++
		}
	}
	return n
}

// The run cap: a first pass spends it on one origin with a redirect chain and a redirect the guard refuses (requests
// whose coverage attempt is one partial and one out_of_scope); a second pass for a newly observed origin makes no
// request and records its pairs budget_exhausted.
func TestASMAPIDocRunCapIsCumulativeAcrossPasses(t *testing.T) {
	x := newASMDocFix(t)
	b := asm.DefaultAPIDocBudget()
	b.FetchesPerRun = 3
	x.s.asmRT().apiDoc = &b
	x.doc.set("/openapi.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "http://cdn.asm-t.example/openapi.json", http.StatusFound) // refused by the guard
	})
	x.doc.set("/swagger.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/v3/api-docs", http.StatusFound) // followed: /v3/api-docs answers 404
	})
	x.observe(x.ctx)
	x.discover(x.run)
	if got := x.docRequests(); got != 3 {
		t.Fatalf("first pass: %d requests, want 3: %v", got, x.doc.requests())
	}

	// A second origin observed after the first pass.
	srv := httptest.NewServer(x.doc)
	t.Cleanup(srv.Close)
	x.res.mu.Lock()
	x.res.names["api2.asm-t.example"] = []string{"203.0.113.31"}
	x.res.mu.Unlock()
	x.nf.route("203.0.113.31:80", srv)
	x.mustOK(x.ctx, "asm_record_asset", `{"host":"api2.asm-t.example"}`)
	x.mustOK(x.ctx, "asm_http_fingerprint", `{"host":"api2.asm-t.example","scheme":"http"}`)

	sum := x.discover(x.run)
	if got := x.docRequests(); got != 3 {
		t.Fatalf("the second pass exceeded the run's cap of 3: %d requests (%+v): %v", got, sum, x.doc.requests())
	}
	if sum.Attempted != 0 {
		t.Fatalf("second pass %+v", sum)
	}
	other := 0
	for _, e := range x.coverage(x.run).Entries {
		if strings.HasPrefix(e.Check, asmAPIDocCheck+".") && e.Target != x.endpoint() {
			other++
			if e.Outcome != asm.CoverageBudgetExhausted || e.Detail != asmDocBudget {
				t.Fatalf("second origin %s: %+v", e.Check, e)
			}
		}
	}
	if other != len(asm.DefaultAPIDocPaths()) {
		t.Fatalf("second origin: %d pairs recorded", other)
	}
	if c := x.counters(); c["api_doc_fetches"] != 3 {
		t.Fatalf("api_doc_fetches %d, want every request counted once: %v", c["api_doc_fetches"], c)
	}
}

// Two passes of one run started together (two executors of the run) never overlap: the second waits for the first's
// pass lock, then finds the origin spent, so the origin's cap holds and no approved path is requested twice. The first
// pass is held inside its first request until the second is seen waiting (or, without the lock, inside a request too).
func TestASMAPIDocConcurrentPassesKeepTheOriginCap(t *testing.T) {
	x := newASMDocFix(t)
	entered, waiting, release := make(chan struct{}, 8), make(chan struct{}, 1), make(chan struct{})
	x.doc.set("/openapi.json", func(rw http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		http.NotFound(rw, r)
	})
	x.s.asmRT().apiDocWaiting = func() { waiting <- struct{}{} }
	x.observe(x.ctx)
	errs := make(chan error, 2)
	pass := func() {
		_, err := x.s.asmRunAPIDocDiscovery(context.Background(), x.session(x.run))
		errs <- err
	}
	go pass()
	<-entered // the first pass is inside its first request
	go pass()
	select {
	case <-waiting: // the second pass waits for the first's lock
	case <-entered: // the second pass is fetching too (no lock): the assertions below then fail
	}
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	reqs := x.doc.requests()
	per := map[string]int{}
	for _, r := range reqs {
		per[strings.TrimPrefix(r, "GET ")]++
	}
	for _, p := range asm.DefaultAPIDocPaths() {
		if per[p] != 1 {
			t.Fatalf("%s requested %d times: %v", p, per[p], reqs)
		}
	}
	if got := x.docRequests(); got > asm.DefaultAPIDocBudget().FetchesPerOrigin {
		t.Fatalf("%d requests over the origin cap: %v", got, reqs)
	}
	if c := x.counters(); c["api_doc_fetches"] != 4 || c["api_doc_fetches_recorded"] != 4 {
		t.Fatalf("counters %v", c)
	}
}

// A request charged whose pair was never stored (the process died between the request and its coverage write) leaves
// its origin unknown: the next pass takes every origin as spent and makes no request.
func TestASMAPIDocUnrecordedChargeSpendsEveryOrigin(t *testing.T) {
	x := newASMDocFix(t)
	x.observe(x.ctx)
	if err := x.s.asmChargeAPIDocFetch(context.Background(), x.run, asm.DefaultAPIDocBudget().FetchesPerRun); err != nil {
		t.Fatal(err)
	}
	sum := x.discover(x.run)
	if got := x.docRequests(); got != 0 || sum.Attempted != 0 {
		t.Fatalf("requests after an unrecorded charge: %v (%+v)", x.doc.requests(), sum)
	}
	cov := x.docCov(x.run)
	if len(cov) != len(asm.DefaultAPIDocPaths()) {
		t.Fatalf("coverage %v", cov)
	}
	for _, c := range cov {
		if !strings.HasSuffix(c, "budget_exhausted/"+asmDocBudget) {
			t.Fatalf("coverage %v", cov)
		}
	}
}

// The origin cap: a pass stopped inside an origin after a redirect chain (its other pairs not recorded, resumable) is
// resumed by a second pass, which makes no further request to that origin: the requests of the stopped pass are not
// known from its coverage, so the origin is taken as spent (fail closed) and its pairs are recorded budget_exhausted.
func TestASMAPIDocOriginCapIsCumulativeAcrossPasses(t *testing.T) {
	x := newASMDocFix(t)
	b := asm.DefaultAPIDocBudget()
	b.FetchesPerOrigin = 4
	x.s.asmRT().apiDoc = &b
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	x.doc.set("/openapi.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/swagger.json", http.StatusFound)
	})
	x.doc.set("/swagger.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/v3/api-docs", http.StatusFound)
	})
	x.doc.set("/v3/api-docs", func(rw http.ResponseWriter, r *http.Request) {
		stop() // the run is stopped while the chain's last hop is answered
		http.NotFound(rw, r)
	})
	x.observe(x.ctx)
	if _, err := x.s.asmRunAPIDocDiscovery(ctx, x.session(x.run)); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped pass: %v", err)
	}
	if got := x.docRequests(); got != 3 {
		t.Fatalf("stopped pass: %d requests, want 3: %v", got, x.doc.requests())
	}
	if n := len(x.docCov(x.run)); n != 1 {
		t.Fatalf("stopped pass recorded %v", x.docCov(x.run))
	}

	x.discover(x.run)
	if got := x.docRequests(); got > b.FetchesPerOrigin {
		t.Fatalf("the resumed pass exceeded the origin's cap of %d: %d requests: %v", b.FetchesPerOrigin, got, x.doc.requests())
	}
	if got := x.docRequests(); got != 3 {
		t.Fatalf("the resumed pass made requests to a spent origin: %v", x.doc.requests())
	}
	cov := x.docCov(x.run)
	want := []string{"api_doc.1 budget_exhausted/" + asmDocBudget, "api_doc.2 budget_exhausted/" + asmDocBudget, "api_doc.3 budget_exhausted/" + asmDocBudget}
	if len(cov) != 4 || !slices.Equal(cov[1:], want) {
		t.Fatalf("coverage %v", cov)
	}
	if c := x.counters(); c["api_doc_fetches"] != 3 {
		t.Fatalf("api_doc_fetches %d: %v", c["api_doc_fetches"], c)
	}
}
