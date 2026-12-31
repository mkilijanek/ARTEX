package server

import (
	"fmt"
	"strings"

	"github.com/mkilijanek/artex/traffic"
)

// webSearchTestRoute validates the proxy the web-search Test button supplies and
// reports whether it is the saved web-search route (GHSA-rp7j). A non-empty proxy
// must pass the same check as the global proxy (http/https/socks5 with a host);
// it is refused before any connection otherwise. savedRoute is an exact match of
// the trimmed values: stored secrets (Brave/Tavily keys, the active LLM profile
// key of the deepseek backend) are only sent on the route they were saved for,
// the same rule the LLM test and model-list endpoints apply to their keys.
func webSearchTestRoute(reqProxy, storedProxy string) (proxy string, savedRoute bool, err error) {
	proxy = strings.TrimSpace(reqProxy)
	if proxy != "" {
		if _, err := traffic.ValidateProxyURL(proxy); err != nil {
			return "", false, fmt.Errorf("invalid web search proxy: %w", err)
		}
	}
	return proxy, proxy == strings.TrimSpace(storedProxy), nil
}

// webSearchKeyWithheld returns the refusal for a backend whose saved key (or, for
// deepseek, the active LLM profile key) would be needed off the saved route, or ""
// when the test may run.
func webSearchKeyWithheld(backend string, savedRoute bool, braveKey, tavilyKey, storedBraveKey, storedTavilyKey string) string {
	if savedRoute {
		return ""
	}
	const msg = "the saved key is only sent through the web search proxy it was saved with; enter the key to test a different proxy"
	switch strings.TrimSpace(backend) {
	case deepSeekWebSearchBackend:
		return "the deepseek backend uses the active LLM profile key, which is only sent through the saved web search proxy; save the proxy first, then test"
	case "brave-free":
		if strings.TrimSpace(braveKey) == "" && strings.TrimSpace(storedBraveKey) != "" {
			return msg
		}
	case "tavily":
		if strings.TrimSpace(tavilyKey) == "" && strings.TrimSpace(storedTavilyKey) != "" {
			return msg
		}
	}
	return ""
}
