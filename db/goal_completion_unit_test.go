package db

import (
	"encoding/json"
	"testing"
)

func TestEvidenceEligibility(t *testing.T) {
	fact := func(src, conf string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"source": src, "confidence": conf})
		return b
	}
	cases := []struct {
		name       string
		kind       string
		state, org string
		payload    json.RawMessage
		fstatus    string
		hasRow     bool
		ok         bool
	}{
		{"observed target response", KindFact, "confirmed", "worker-3", fact("target_response", "observed"), "", false, true},
		{"source is case and space tolerant", KindFact, "confirmed", "worker-3", fact(" Tool_Output ", "Observed"), "", false, true},
		{"inference", KindFact, "confirmed", "worker-3", fact("inference", "observed"), "", false, false},
		{"empty source", KindFact, "confirmed", "worker-3", fact("", "observed"), "", false, false},
		{"legacy fact without payload keys", KindFact, "confirmed", "worker-3", json.RawMessage(`{"summary":"x"}`), "", false, false},
		{"garbage payload", KindFact, "confirmed", "worker-3", json.RawMessage(`not json`), "", false, false},
		{"inferred confidence", KindFact, "confirmed", "worker-3", fact("tool_output", "inferred"), "", false, false},
		{"planner origin", KindFact, "confirmed", "planner", fact("tool_output", "observed"), "", false, false},
		{"human origin", KindFact, "confirmed", "human", fact("tool_output", "observed"), "", false, false},
		{"task root", KindFact, StateOrigin, "worker-3", fact("tool_output", "observed"), "", false, false},
		{"stored finding", KindFinding, "confirmed", "worker-3", nil, FindingConfirmed, true, true},
		{"pending finding", KindFinding, "confirmed", "worker-3", nil, FindingPending, true, true},
		{"finding without row", KindFinding, "confirmed", "worker-3", nil, "", false, false},
		{"false positive", KindFinding, "confirmed", "worker-3", nil, FindingFalsePositive, true, false},
		{"duplicate", KindFinding, "confirmed", "worker-3", nil, FindingDuplicate, true, false},
		{"ignored", KindFinding, "confirmed", "worker-3", nil, FindingIgnored, true, false},
		{"goal", KindGoal, "open", "worker-3", nil, "", false, false},
		{"intent", KindIntent, "open", "worker-3", nil, "", false, false},
	}
	for _, c := range cases {
		got := EvidenceEligibility(c.kind, c.state, c.org, c.payload, c.fstatus, c.hasRow)
		if (got == "") != c.ok {
			t.Errorf("%s: reason %q, eligible want %v", c.name, got, c.ok)
		}
	}
}
