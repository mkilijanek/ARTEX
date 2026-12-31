package agent

import (
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: an LLM proxy that cannot be used is reported without its URL.
func TestLLMProxyErrorsDoNotQuoteTheURL(t *testing.T) {
	for _, raw := range []string{
		"http://sweepuser:sweeppw@[::1",
		"http://sweepuser:sweeppw@proxy.example:%zz",
		"sweepuser:sweeppw@proxy.example:3128",
		"ftp://sweepuser:sweeppw@proxy.example",
	} {
		_, err := quotaAwareHTTPClient(raw, "", "")
		if err == nil {
			t.Errorf("%q accepted", raw)
		} else if strings.Contains(err.Error(), "sweep") {
			t.Errorf("%q: error quotes the URL: %v", raw, err)
		}
	}
}
