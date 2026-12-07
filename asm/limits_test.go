package asm

import (
	"strings"
	"testing"
)

func TestParseLimitsDefaultsAndAdrExample(t *testing.T) {
	// The example block from ADR 0018 section 4.5.
	l, err := ParseLimits([]byte(`{ "rps_per_host": 2, "rps_global": 20, "max_conns_per_host": 2,
	  "user_agent": "ASM-agent/1.0 (+contact@example.com)", "wordlist_max": 200, "top_ports": 1000,
	  "run_max_tool_calls": 3000, "run_max_tokens": 2000000,
	  "stop": { "consecutive_5xx": 3, "latency_factor": 5, "waf_block_statuses": [403, 429], "waf_block_count": 3 } }`))
	if err != nil {
		t.Fatal(err)
	}
	if l.RPSPerHost != 2 || l.Stop.WAFBlockCount != 3 {
		t.Errorf("%+v", l)
	}
	// Only the user agent: the rest defaults.
	l, err = ParseLimits([]byte(`{"user_agent":"x (+https://example.com/asm)"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultLimits("x (+https://example.com/asm)")
	if l.RPSGlobal != d.RPSGlobal || l.Stop.LatencyFactor != d.Stop.LatencyFactor || len(l.Stop.WAFBlockStatuses) != 2 {
		t.Errorf("defaults not applied: %+v", l)
	}
}

func TestParseLimitsErrors(t *testing.T) {
	ua := `"user_agent":"a (+b@example.com)"`
	tests := []struct{ name, json, want string }{
		{"missing ua", `{}`, "user_agent is required"},
		{"ua without contact", `{"user_agent":"ASM-agent/1.0"}`, "must contain a contact"},
		{"ua crlf", `{"user_agent":"a@b.c\r\nX: 1"}`, "printable ASCII"},
		{"ua too long", `{"user_agent":"` + strings.Repeat("a", 300) + `@b.c"}`, "longer than"},
		{"rps host over ceiling", `{` + ua + `,"rps_per_host":11}`, "rps_per_host"},
		{"rps host negative", `{` + ua + `,"rps_per_host":-1}`, "rps_per_host"},
		{"rps global over ceiling", `{` + ua + `,"rps_global":101}`, "rps_global"},
		{"host above global", `{` + ua + `,"rps_per_host":8,"rps_global":5}`, "exceeds rps_global"},
		{"conns", `{` + ua + `,"max_conns_per_host":5}`, "max_conns_per_host"},
		{"wordlist", `{` + ua + `,"wordlist_max":1001}`, "wordlist_max"},
		{"top ports", `{` + ua + `,"top_ports":65535}`, "top_ports"},
		{"calls", `{` + ua + `,"run_max_tool_calls":20001}`, "run_max_tool_calls"},
		{"tokens", `{` + ua + `,"run_max_tokens":10000001}`, "run_max_tokens"},
		{"5xx", `{` + ua + `,"stop":{"consecutive_5xx":11}}`, "consecutive_5xx"},
		{"latency low", `{` + ua + `,"stop":{"latency_factor":1.5}}`, "latency_factor"},
		{"latency high", `{` + ua + `,"stop":{"latency_factor":21}}`, "latency_factor"},
		{"waf count", `{` + ua + `,"stop":{"waf_block_count":11}}`, "waf_block_count"},
		{"waf status", `{` + ua + `,"stop":{"waf_block_statuses":[99]}}`, "not an HTTP status"},
		{"unknown field", `{` + ua + `,"rps":1}`, "unknown field"},
		{"trailing", `{` + ua + `} {}`, "trailing"},
		{"not json", `rps`, "limits:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseLimits([]byte(tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestLimitsAtCeilingAccepted(t *testing.T) {
	l := DefaultLimits(testUA)
	l.RPSPerHost, l.RPSGlobal = MaxRPSPerHost, MaxRPSGlobal
	l.MaxConnsPerHost, l.WordlistMax, l.TopPorts = MaxConnsPerHost, MaxWordlist, MaxTopPorts
	l.RunMaxToolCalls, l.RunMaxTokens = MaxToolCalls, MaxTokens
	l.Stop.Consecutive5xx, l.Stop.LatencyFactor, l.Stop.WAFBlockCount = MaxConsecutive5xx, MaxLatencyFactor, MaxWAFBlockCount
	if err := l.Validate(); err != nil {
		t.Fatalf("limits at the ceiling rejected: %v", err)
	}
	if err := (Limits{}).Validate(); err == nil {
		t.Error("zero Limits must not validate")
	}
}

func TestValidateUserAgent(t *testing.T) {
	good := []string{"ASM-agent/1.0 (+sec@example.com)", "scanner (+https://example.com/about)", "a http://x.y"}
	for _, ua := range good {
		if err := ValidateUserAgent(ua); err != nil {
			t.Errorf("%q: %v", ua, err)
		}
	}
	for _, ua := range []string{"", "   ", "ASM-agent/1.0", "ünï@example.com"} {
		if err := ValidateUserAgent(ua); err == nil {
			t.Errorf("%q accepted", ua)
		}
	}
}
