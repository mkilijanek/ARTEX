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

// Boundary: every structural ceiling accepts exactly the cap and rejects cap+1.
func TestDecodeOfflineAPIJSONBoundaries(t *testing.T) {
	nest := func(depth int) string { // object nesting of exactly depth levels
		s := ""
		for i := 1; i < depth; i++ {
			s += `{"a":`
		}
		s += `{}`
		for i := 1; i < depth; i++ {
			s += `}`
		}
		return s
	}
	doc := `{"a":1}`
	for name, tc := range map[string]struct {
		data string
		lim  OfflineAPIJSONLimits
		ok   bool
	}{
		"bytes cap":      {doc, OfflineAPIJSONLimits{MaxBytes: len(doc), MaxDepth: 4, MaxNodes: 10}, true},
		"bytes cap+1":    {doc, OfflineAPIJSONLimits{MaxBytes: len(doc) - 1, MaxDepth: 4, MaxNodes: 10}, false},
		"depth cap":      {nest(64), OfflineAPIJSONLimits{MaxBytes: 1 << 20, MaxDepth: 64, MaxNodes: 1000}, true},
		"depth cap+1":    {nest(65), OfflineAPIJSONLimits{MaxBytes: 1 << 20, MaxDepth: 64, MaxNodes: 1000}, false},
		"nodes cap":      {doc, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 2}, true},
		"nodes cap+1":    {doc, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 1}, false},
		"hard bytes":     {doc, OfflineAPIJSONLimits{MaxBytes: 16<<20 + 1, MaxDepth: 4, MaxNodes: 10}, false},
		"hard depth":     {doc, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 129, MaxNodes: 10}, false},
		"hard nodes":     {doc, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 1000001}, false},
		"negative":       {doc, OfflineAPIJSONLimits{MaxBytes: -1, MaxDepth: 4, MaxNodes: 10}, false},
		"lone surrogate": {`{"a":"\ud800"}`, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 10}, true},
		"bom":            {"\xef\xbb\xbf" + doc, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 10}, false},
		"nan literal":    {`{"a":NaN}`, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 10}, false},
		"comment":        {`{"a":1}//x`, OfflineAPIJSONLimits{MaxBytes: 64, MaxDepth: 4, MaxNodes: 10}, false},
	} {
		got, err := decodeOfflineAPIJSON([]byte(tc.data), tc.lim)
		if (err == nil) != tc.ok || (got != nil) != tc.ok {
			t.Errorf("%s: accepted=%v err=%v", name, got != nil, err)
		}
	}
}
