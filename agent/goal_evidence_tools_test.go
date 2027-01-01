package agent

import (
	"slices"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// Reintroduction guard (#966): no tool ARTEX defines reports an observation of a target, so
// none of them may count as goal evidence. A new tool fails this test until it is added to
// db's exclusion list.
func TestNoARTEXToolCountsAsEvidence(t *testing.T) {
	ts := NewToolSet(nil, "")
	tools := append(append(append(ts.MainAgentTools(), ts.PlannerTools()...), ts.WorkerTools()...), ts.setGoals(), ts.setConstraints())
	for _, group := range builtinToolsByAgent() {
		tools = append(tools, group...)
	}
	if len(tools) < 30 {
		t.Fatalf("only %d tools enumerated", len(tools))
	}
	for _, tool := range tools {
		if db.CountsAsEvidence(tool.Name()) {
			t.Errorf("%s counts as goal evidence", tool.Name())
		}
	}
}

// Of the general tools, only those that run something or fetch from outside count; the file
// tools read and write what the agent itself may have written.
func TestGeneralToolsThatCountAsEvidence(t *testing.T) {
	var counted []string
	for _, tool := range defaultTools() {
		if db.CountsAsEvidence(tool.Name()) {
			counted = append(counted, tool.Name())
		}
	}
	slices.Sort(counted)
	for _, name := range counted {
		if isFileTool(name) {
			t.Errorf("file tool %s counts as goal evidence", name)
		}
	}
	t.Logf("general tools that count: %v", counted)
	if !slices.Contains(counted, "Bash") {
		t.Errorf("Bash must count: %v", counted)
	}
}
