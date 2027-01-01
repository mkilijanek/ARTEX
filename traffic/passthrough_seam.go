package traffic

import "testing"

// PassthroughHostForTest marks host (a bare hostname) for explicit passthrough, as an entry of
// Traffic.pass does.
//
// TEST-ONLY: it exists so tests in other packages can reach the passthrough path without relying
// on an interception failure, whose classification (passReason) is the recorder's own business.
// A passthrough set here is permanent, hostname-wide and outside the arm limits, so it panics in
// any program that is not a test binary.
func (t *Traffic) PassthroughHostForTest(host string) {
	if !testing.Testing() {
		panic("traffic: PassthroughHostForTest is test-only")
	}
	t.pass.Store(host, struct{}{})
}
