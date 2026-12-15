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
