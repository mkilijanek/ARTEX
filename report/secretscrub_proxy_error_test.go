package report

import (
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: an environment LLM proxy that cannot be parsed fails the build without
// quoting the URL.
func TestScrubberProxyParseErrorDoesNotQuoteTheURL(t *testing.T) {
	_, err := NewScrubberBuilder(SecretSources{EnvProxy: "http://sweepuser:sweeppw@[::1"}).Build()
	if err == nil {
		t.Fatal("an unparsable proxy was accepted")
	}
	if strings.Contains(err.Error(), "sweep") {
		t.Fatalf("error quotes the URL: %v", err)
	}
}
