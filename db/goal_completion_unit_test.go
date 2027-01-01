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
		// target_response never proves a goal (#842): the target could have planted it.
		{"observed target response", KindFact, "confirmed", "work#3", fact("target_response", "observed"), "", false, false},
		{"target response, any case", KindFact, "confirmed", "work#3", fact(" Target_Response ", "observed"), "", false, false},
		{"observed tool output", KindFact, "confirmed", "work#3", fact("tool_output", "observed"), "", false, true},
		{"observed third-party intel", KindFact, "confirmed", "work#3", fact("third_party_intel", "observed"), "", false, true},
		{"source is case and space tolerant", KindFact, "confirmed", "work#3", fact(" Tool_Output ", "Observed"), "", false, true},
		{"inference", KindFact, "confirmed", "work#3", fact("inference", "observed"), "", false, false},
		{"empty source", KindFact, "confirmed", "work#3", fact("", "observed"), "", false, false},
		{"legacy fact without payload keys", KindFact, "confirmed", "worker-3", json.RawMessage(`{"summary":"x"}`), "", false, false},
		{"garbage payload", KindFact, "confirmed", "worker-3", json.RawMessage(`not json`), "", false, false},
		{"inferred confidence", KindFact, "confirmed", "work#3", fact("tool_output", "inferred"), "", false, false},
		{"planner origin", KindFact, "confirmed", "planner", fact("tool_output", "observed"), "", false, false},
		{"human origin", KindFact, "confirmed", "human", fact("tool_output", "observed"), "", false, false},
		{"orchestrator origin", KindFact, "confirmed", "orchestrator", fact("tool_output", "observed"), "", false, false},
		{"system origin", KindFact, "confirmed", "system", fact("tool_output", "observed"), "", false, false},
		{"operator origin", KindFact, "confirmed", OriginOperator, fact("tool_output", "observed"), "", false, false},
		{"main_agent origin", KindFact, "confirmed", OriginMainAgent, fact("tool_output", "observed"), "", false, false},
		{"empty origin", KindFact, "confirmed", "", fact("tool_output", "observed"), "", false, false},
		{"planner finding", KindFinding, "confirmed", "planner", nil, FindingConfirmed, true, false},
		{"task root", KindFact, StateOrigin, "work#3", fact("tool_output", "observed"), "", false, false},
		{"stored finding", KindFinding, "confirmed", "work#3", nil, FindingConfirmed, true, true},
		{"pending finding", KindFinding, "confirmed", "work#3", nil, FindingPending, true, true},
		{"finding without row", KindFinding, "confirmed", "work#3", nil, "", false, false},
		{"false positive", KindFinding, "confirmed", "work#3", nil, FindingFalsePositive, true, false},
		{"duplicate", KindFinding, "confirmed", "work#3", nil, FindingDuplicate, true, false},
		{"ignored", KindFinding, "confirmed", "work#3", nil, FindingIgnored, true, false},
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

// ARTEX state, subagent answers and local file reads are not evidence (#966).
func TestCountsAsEvidence(t *testing.T) {
	for _, tool := range []string{"", " ", "list_goals", "graph_overview", "node_detail", "get_worker_output", "list_facts", "record_fact",
		"get_task_node_detail", "traffic_search", "Read", "grep", "Glob", "LS", "Write", "Edit", "Agent"} {
		if CountsAsEvidence(tool) {
			t.Errorf("CountsAsEvidence(%q) = true", tool)
		}
	}
	for _, tool := range []string{"Bash", "bash", "WebFetch", "web_search", "TaskOutput", "mcp__srv__scan", "asm_port_scan", "my_custom_http_tool"} {
		if !CountsAsEvidence(tool) {
			t.Errorf("CountsAsEvidence(%q) = false", tool)
		}
	}
}
