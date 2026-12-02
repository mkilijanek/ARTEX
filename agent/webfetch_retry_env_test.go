package agent

import "testing"

func TestDirectRetryOffEnv(t *testing.T) {
	for v, want := range map[string]bool{"": false, "1": false, "on": false, "0": true, "false": true, " OFF ": true, "No": true} {
		t.Setenv("ARTEX_WEBFETCH_DIRECT_RETRY", v)
		if got := directRetryOff(); got != want {
			t.Errorf("%q: got %v, want %v", v, got, want)
		}
	}
}
