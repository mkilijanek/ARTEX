package traffic

import "flag"

// PassthroughHostForTest marks host (a bare hostname) for explicit passthrough, as an entry of
// Traffic.pass does.
//
// TEST-ONLY: it exists so tests in other packages can reach the passthrough path without relying
// on an interception failure, whose classification (passReason) is the recorder's own business.
// A passthrough set here is permanent, hostname-wide and outside the arm limits, so it panics in
// any program that is not a test binary. The test binary is recognised by the flags the testing
// package registers: the shipped binary must not depend on that package, so testing.Testing()
// cannot be used here (TestShippedBinaryDependsOnNoTestPackage).
func (t *Traffic) PassthroughHostForTest(host string) {
	if flag.Lookup("test.v") == nil {
		panic("traffic: PassthroughHostForTest is test-only")
	}
	t.pass.Store(host, struct{}{})
}
