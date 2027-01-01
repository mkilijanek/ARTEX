package server

import (
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// Reintroduction guard (#966): the platform, orchestration, detection, retest, ASM and
// traffic tools read or write ARTEX's own state. Only those listed here look at a target or
// an outside system and may be quoted as goal evidence. A new tool fails this test until it
// is classified.
func TestServerToolsThatCountAsEvidence(t *testing.T) {
	outside := map[string]bool{"asm_ct_lookup": true, "asm_dns_query": true, "asm_http_fingerprint": true, "asm_path_check": true,
		"asm_port_scan": true, "asm_service_probe": true, "asm_tls_inspect": true, "asm_whois_asn": true, "run_detection_query": true}
	s := &Server{m: &Manager{}}
	var tools []actool.CoreTool
	for _, group := range [][]actool.CoreTool{s.platformTools(), s.orchestrationTools(), s.detectorTools(), s.findingRetestTools(), s.asmTools(), traffic.SeedToolMetas()} {
		if len(group) == 0 {
			t.Fatal("a tool group is empty; the enumeration is broken")
		}
		tools = append(tools, group...)
	}
	for _, tool := range tools {
		if got := db.CountsAsEvidence(tool.Name()); got != outside[tool.Name()] {
			t.Errorf("%s: counts as evidence = %v, want %v", tool.Name(), got, outside[tool.Name()])
		}
	}
}
