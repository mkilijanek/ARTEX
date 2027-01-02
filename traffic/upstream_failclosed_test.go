package traffic

import (
	"net/http"
	"testing"
)

// An invalid or ambiguous global proxy set on the recorder (a stored value at start-up) refuses
// every path out; it never keeps dialling the targets directly.
func TestRecorderRefusesAnUnusableUpstream(t *testing.T) {
	targets := newRecorderTargets(t)
	tr, addr := startRecordingProxy(t)
	for _, raw := range []string{"proxy.internal:3128", "ftp://proxy.example", "http://synthuser:1234/x@proxy.example"} {
		if err := tr.SetUpstreamProxy(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
		for _, kind := range recorderKinds {
			if code, body, err := targets.do(t, tr, addr, kind); err == nil && code == http.StatusOK {
				t.Errorf("%q %s: request succeeded: %q", raw, kind, body)
			}
		}
	}
	if n := targets.hits(); n != 0 {
		t.Errorf("targets received %d request(s), want 0", n)
	}
	// Allowed use: an explicit clear restores direct dialling.
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if code, _, err := targets.do(t, tr, addr, "plain"); err != nil || code != http.StatusOK {
		t.Errorf("after a clear: %d %v", code, err)
	}
}
