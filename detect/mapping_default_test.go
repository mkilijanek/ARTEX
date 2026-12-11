package detect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The shipped default mapping of the Sigma compiler script (scripts/detect/mapping.default.json) is only useful if a
// rule the engine accepts can reach it: CheckSigma requires the rule's logsource to equal LogSource(data source) and
// field names of a fixed pattern. This test needs no Python. A field name the check refuses, or an entry no routed
// data source can produce, would make every rule for that log source fail before (or at) the compiler.
func TestDefaultSigmaMappingIsReachableByRulesTheCheckAccepts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "scripts", "detect", "mapping.default.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Logsources []struct {
			Match  map[string]string `json:"match"`
			Table  string            `json:"table"`
			Fields map[string]string `json:"fields"`
		} `json:"logsources"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || len(m.Logsources) == 0 {
		t.Fatalf("mapping: %v (%d entries)", err, len(m.Logsources))
	}
	sources := []string{"http_access", "waf", "auth", "network", "db_audit", "windows_security", "linux_audit"}
	for _, e := range m.Logsources {
		produced := false
		for _, ds := range sources {
			ls := LogSource(ds)
			if len(ls) != len(e.Match) {
				continue
			}
			same := true
			for k, v := range e.Match {
				if ls[k] != v {
					same = false
				}
			}
			produced = produced || same
		}
		if !produced {
			t.Errorf("entry %v matches the logsource of no routed data source", e.Match)
		}
		if len(e.Fields) == 0 || e.Table == "" {
			t.Errorf("entry %v has no table or no fields", e.Match)
		}
		for field := range e.Fields {
			rule := "title: t\nlogsource:\n"
			for k, v := range e.Match {
				rule += "  " + k + ": " + v + "\n"
			}
			rule += "detection:\n  sel:\n    " + field + "|contains: x\n  condition: sel\n"
			if err := CheckSigma(rule, e.Match); err != nil {
				t.Errorf("a one-field rule for %q of %v is refused by CheckSigma: %v", field, e.Match, err)
			}
		}
	}
}
