package server

import (
	"sort"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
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
		case agent.ClassOrchestration, agent.ClassPlatform, agent.ClassOperatorIO:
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
