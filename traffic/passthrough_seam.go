package traffic

// PassthroughHostForTest marks host (a bare hostname) for explicit passthrough, as an entry of
// Traffic.pass does.
//
// TEST-ONLY: it exists so tests in other packages can reach the passthrough path without relying
// on an interception failure, whose classification (passReason) is the recorder's own business.
// It is not called from any request, API or startup path, and must not be.
func (t *Traffic) PassthroughHostForTest(host string) { t.pass.Store(host, struct{}{}) }
