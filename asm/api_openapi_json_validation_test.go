package asm

import "testing"

func TestDecodeOfflineAPIJSON(t *testing.T) {
	limits := OfflineAPIJSONLimits{MaxBytes: 1024, MaxDepth: 4, MaxNodes: 10}
	for _, tc := range []struct {
		name string
		data string
		ok   bool
	}{
		{"valid", `{"openapi":"3.1.0","paths":{}}`, true},
		{"null", `{"x":null}`, true},
		{"duplicate", `{"x":1,"x":2}`, false},
		{"escaped duplicate", `{"x":1,"\u0078":2}`, false},
		{"nested duplicate", `{"x":{"a":1,"a":2}}`, false},
		{"trailing", `{} {}`, false},
		{"array root", `[]`, false},
		{"truncated", `{"x":[1`, false},
		{"depth", `{"x":[[[0]]]}`, false},
		{"nodes", `{"x":[0,1,2,3,4,5,6,7,8]}`, false},
		{"invalid utf8", "{\"x\":\"\xff\"}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeOfflineAPIJSON([]byte(tc.data), limits)
			if (err == nil) != tc.ok || (got != nil) != tc.ok {
				t.Fatalf("unexpected result: accepted=%v, error=%v", got != nil, err)
			}
		})
	}
	if _, err := decodeOfflineAPIJSON([]byte("{}"), OfflineAPIJSONLimits{MaxBytes: 1, MaxDepth: 2, MaxNodes: 2}); err == nil {
		t.Fatal("accepted oversized input")
	}
	if _, err := decodeOfflineAPIJSON([]byte("{}"), OfflineAPIJSONLimits{}); err == nil {
		t.Fatal("accepted invalid limits")
	}
}
