package server

import (
	"sort"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/traffic"
)

// KATA-03 (issue 119): the class of a tool is code (agent/capability.go), and the server's orchestration and platform
// tool sets are the tools those classes name. A tool added to either set without a class would be ClassOther, which
// every role may hold, so this test fails the build for it.
func TestCapabilityClassesMatchTheServersToolSets(t *testing.T) {
	s := &Server{}
	known := agent.KnownToolClasses()
	want := map[string]agent.ToolClass{}
	for _, tl := range s.orchestrationTools() {
		want[tl.Name()] = agent.ClassOrchestration
	}
	// the two finding-evidence tools are in orchestrationTools but take a finding id that the tool checks against the
	// run's task; the default bindings give get_finding_traffic to worker and planner
	for _, n := range []string{"get_finding_traffic", "bind_finding_traffic"} {
		if _, ok := want[n]; !ok {
			t.Fatalf("%s is no longer an orchestration tool; update this test", n)
		}
		want[n] = agent.ClassFindingRead
	}
	for _, tl := range s.platformTools() {
		want[tl.Name()] = agent.ClassOperatorIO
	}
	for _, k := range platformToolKeys {
		want[k] = agent.ClassPlatform
	}
	for name, class := range want {
		if got := agent.ToolClassOf(name); got != class {
			t.Errorf("tool %s is %s in agent/capability.go, the server builds it as a %s tool", name, got, class)
		}
	}
	// and the other way: every explicitly classified server-side name still exists in the server
	var stale []string
	for name, class := range known {
		switch class {
		case agent.ClassOrchestration, agent.ClassPlatform, agent.ClassOperatorIO, agent.ClassFindingRead:
			if _, ok := want[name]; !ok {
				stale = append(stale, name)
			}
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("agent/capability.go classifies tools the server no longer builds: %v", stale)
	}
}

// The detector, the ASM agent and the retester keep tools of their own that no other role may be bound to; their tools
// stay out of the class names that grant cross-task or platform reach.
func TestCapabilityClassesDoNotCoverTheRestrictedAgentsTools(t *testing.T) {
	s := &Server{}
	var all []actool.CoreTool
	all = append(all, s.findingRetestTools()...)
	for _, tl := range all {
		if c := agent.ToolClassOf(tl.Name()); c == agent.ClassOrchestration || c == agent.ClassPlatform {
			t.Errorf("finding retest tool %s is classified %s", tl.Name(), c)
		}
	}
}

// The classification is by bare name, so a per-task, built-in, traffic or retest tool that shared a name with an
// orchestration or platform tool would be stripped from the roles that rely on it, without an error. None may.
func TestCapabilityClassesDoNotCaptureBuiltInToolNames(t *testing.T) {
	names := map[string]string{}
	for _, sd := range agent.BuiltinToolSeeds() {
		names[sd.Key] = "agent.BuiltinToolSeeds"
	}
	ts := agent.NewToolSet(nil, "")
	for _, tl := range ts.AllDomainTools() {
		names[tl.Name()] = "ToolSet.AllDomainTools"
	}
	for _, tl := range ts.PlannerTools() {
		names[tl.Name()] = "ToolSet.PlannerTools"
	}
	for _, tl := range ts.MainAgentTools() {
		names[tl.Name()] = "ToolSet.MainAgentTools"
	}
	for _, tl := range ts.WorkerTools() {
		names[tl.Name()] = "ToolSet.WorkerTools"
	}
	for _, tl := range traffic.SeedToolMetas() {
		names[tl.Name()] = "traffic.SeedToolMetas"
	}
	for _, tl := range (&Server{}).findingRetestTools() {
		names[tl.Name()] = "findingRetestTools"
	}
	if len(names) < 30 {
		t.Fatalf("expected many built-in tool names, found %d", len(names))
	}
	for name, from := range names {
		switch c := agent.ToolClassOf(name); c {
		case agent.ClassOrchestration, agent.ClassPlatform:
			t.Errorf("%s (from %s) is classified %s and would be removed from task-bound roles", name, from, c)
		}
	}
}
