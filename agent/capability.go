package agent

import (
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/mkilijanek/artex/db"

	actool "github.com/mkilijanek/Norma/tool"
)

// Capability profiles (issue 119, KATA-03).
//
// What a session may hold is decided here, in code, from the session's kind and its code-known role. It is not read
// from an agent row, a tools-table binding, an MCP server, a custom tool, a skill or anything the model writes. Those
// sources decide which of the permitted tools a role gets; none of them can add a class of tool the role's profile
// does not permit.
//
// Two layers apply the profile, both in the session guard (session_guard.go), the one place every session is built:
//
//   - newSession filters the final tool list and the deferred-tool names, after AugmentTools, ToolResolve and every
//     SDK option rewrite have run, so a binding made anywhere upstream cannot widen the session;
//   - guardHooks.PreToolUse checks the name of every call again. A deferred tool is invoked through ExecuteExtraTool and
//     the harness runs the hooks for the target under its own name too (deferred_dispatch_test.go), so a denied tool is
//     refused by the name of the tool that would run, not only by the name of the dispatcher.
//
// Detector and ASM sessions are not handled here: they run under an exact allow list (RestrictedProfile), which is
// stricter than any class rule. Operator RBAC (issue 77, who may use the console) is a separate layer and is not
// consulted: this is what an agent may do, not who started it. See docs/adr/0016-isolated-execution-threat-model.md
// (FC4, FC5, ISO-04, ISO-05).

// Role is the code-known kind of agent behind a session.
type Role string

const (
	RoleWorker       Role = "worker"       // executes one intent of one task
	RolePlanner      Role = "planner"      // plans one task (also the goal decomposer and other task runs)
	RoleMain         Role = "main"         // the per-task main agent
	RoleChat         Role = "chat"         // an operator conversation with an ordinary agent (auto, pentest, custom agents)
	RoleRetest       Role = "retest"       // the finding retest conversation
	RoleUnclassified Role = "unclassified" // a session kind the guard does not know: no tools at all
)

// ToolClass groups tools by what they can reach.
type ToolClass string

const (
	ClassShell         ToolClass = "shell"            // Bash
	ClassBackground    ToolClass = "background"       // Monitor, TaskOutput, TaskStop, TaskList: dropped separately when the sandbox is required
	ClassFile          ToolClass = "file"             // Read, Write, Edit, MultiEdit, LS, Glob, Grep
	ClassInteractive   ToolClass = "interactive"      // shell_open and the other PTY tools
	ClassWeb           ToolClass = "web"              // WebFetch, WebSearch
	ClassOrchestration ToolClass = "orchestration"    // cross-task tools that take a task id from the model (server/orchestration.go)
	ClassPlatform      ToolClass = "platform"         // tools that change the platform: skills, custom tools, MCP servers, the asset library
	ClassFindingRead   ToolClass = "finding-evidence" // finding traffic evidence; the tool authorizes the finding against the run's task itself
	ClassOperatorIO    ToolClass = "operator-io"      // platform read/ask tools an executor may use: mcp_status, ask_operator
	ClassOther         ToolClass = "other"            // domain, MCP, skill and custom tools: everything not named above
)

// toolClassByName is the code-owned classification. The server test TestCapabilityClassesMatchTheServersToolSets keeps
// the orchestration and platform lists equal to the tools the server really builds, so a new such tool cannot
// stay ClassOther by being forgotten.
var toolClassByName = map[string]ToolClass{
	"Bash": ClassShell,

	"Monitor": ClassBackground, "TaskOutput": ClassBackground, "TaskStop": ClassBackground, "TaskList": ClassBackground,

	"Read": ClassFile, "Write": ClassFile, "Edit": ClassFile, "MultiEdit": ClassFile, "LS": ClassFile, "Glob": ClassFile, "Grep": ClassFile,

	"WebFetch": ClassWeb, "WebSearch": ClassWeb, "web_search": ClassWeb, // web_search is the SDK's tool name (EnableWebSearch)

	// server/orchestration.go: orchestrationTools
	"list_tasks": ClassOrchestration, "list_llm_profiles": ClassOrchestration, "spawn_task": ClassOrchestration,
	"pause_task": ClassOrchestration, "get_task_graph": ClassOrchestration, "list_task_findings": ClassOrchestration,
	"add_task_hint": ClassOrchestration, "get_task_worker_trace": ClassOrchestration,
	"list_task_worker_traces": ClassOrchestration, "search_task_worker_traces": ClassOrchestration,
	"get_task_node_detail": ClassOrchestration, "update_finding_report": ClassOrchestration,
	// Also in orchestrationTools, but not cross-task by a model-supplied task id: they take a finding id and check it
	// against the run's own task on the server (server/finding_workflow.go agentFindingTrafficAccess). get_finding_traffic
	// is bound to worker and planner by default, so it must stay available to them.
	"get_finding_traffic": ClassFindingRead, "bind_finding_traffic": ClassFindingRead,

	// server/platform_tools.go: platformTools (platformToolKeys), the ones that change the platform
	"create_skill": ClassPlatform, "update_skill_file": ClassPlatform, "create_custom_tool": ClassPlatform,
	"update_custom_tool": ClassPlatform, "create_mcp": ClassPlatform, "update_mcp": ClassPlatform,
	"delete_assets_by_host": ClassPlatform,
	// the rest of platformTools: read-only status and a question to the operator
	"mcp_status": ClassOperatorIO, "ask_operator": ClassOperatorIO,
}

// ToolClassOf returns the class of a tool name. Every name not listed is ClassOther; the prefix rule keeps the
// SDK's interactive-shell tools (shell_open and the rest) together without listing them.
func ToolClassOf(name string) ToolClass {
	if c, ok := toolClassByName[name]; ok {
		return c
	}
	if strings.HasPrefix(name, "shell_") {
		return ClassInteractive
	}
	return ClassOther
}

// KnownToolClasses returns a copy of the explicit classification (name to class), for tests and tooling.
func KnownToolClasses() map[string]ToolClass {
	out := make(map[string]ToolClass, len(toolClassByName))
	for k, v := range toolClassByName {
		out[k] = v
	}
	return out
}

// serverNativeTools is the registry of reviewed server-native operations (#673, owner decision Q1 of 2026-12-26). These
// are code-owned tools of the restricted profiles (restricted_chat.go) that run inside the server process: each one
// starts no external process, has no arbitrary filesystem access or command execution, keeps every authorization,
// network, scope and exclusion policy, and cannot gain tools at run time. They are not agent tool execution, so a
// restricted session that holds only these names is not subject to the isolation matrix (executionCapable).
//
// The registry is the fail-closed list: a restricted session with any other name is execution-capable and goes
// through sandbox.Authorize like every other session. Adding a name here is a security review, not a refactor: the
// server test TestServerNativeRegistryIsThePinnedProfiles pins it to the detector's and the ASM agent's allow lists,
// and TestServerNativeToolFilesStartNoProcess checks their source files.
//
// Not server-native: the detector's Sigma compiler validation (run_detection_query and record_detection_rule call
// detectvalidate.ExecCompiler, which starts the operator's compiler as the server user with model-written input). That
// execution path is gated separately (#677: refused unless isolation is enforced); it is a merge prerequisite of #674.
var serverNativeTools = map[string]string{
	// the finding detector (server/detection_agent.go detectorToolNames)
	"get_finding_detection_context": "detector", "get_detection_traffic": "detector", "get_detection_trace": "detector",
	"run_detection_query": "detector", "record_detection_rule": "detector", "record_detection_result": "detector",
	// the ASM agent (server/asm_agent.go asmToolNames)
	"asm_get_context": "asm", "asm_get_baseline": "asm", "asm_ct_lookup": "asm", "asm_dns_query": "asm",
	"asm_whois_asn": "asm", "asm_port_scan": "asm", "asm_service_probe": "asm", "asm_tls_inspect": "asm",
	"asm_http_fingerprint": "asm", "asm_path_check": "asm", "asm_record_asset": "asm", "asm_record_finding": "asm",
	"asm_finish_run": "asm",
}

// IsServerNativeTool reports whether name is a reviewed server-native operation.
func IsServerNativeTool(name string) bool {
	_, ok := serverNativeTools[name]
	return ok
}

// ServerNativeToolNames returns the registry's names of one subsystem ("detector", "asm"), or of all with "", sorted.
func ServerNativeToolNames(subsystem string) []string {
	var out []string
	for n, sub := range serverNativeTools {
		if subsystem == "" || sub == subsystem {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// capabilityProfile is what one role may hold.
type capabilityProfile struct {
	role      Role
	permitted map[ToolClass]bool
}

func (p capabilityProfile) permits(c ToolClass) bool { return p.permitted[c] }

func (p capabilityProfile) permitsName(name string) bool { return p.permits(ToolClassOf(name)) }

// profileForRole is the profile table. Widening a role is an edit here (and in TestCapabilityProfileTable), not a
// configuration change.
//
// Today every role may hold the shell, file, web, background and ordinary classes: removing the shell and the file
// tools from the planner and the main agent, or the file tools from chat and retest, changes what those agents can do
// and is a decision for the owner (ADR 0016 Q7, Q8); in `required` mode the shell already runs in the task's guest and
// the background tools are dropped by the guard. What a profile does close is the part no role needs by configuration:
// cross-task and platform-changing tools are an operator-conversation capability only.
//
// A role the code does not define (RoleUnclassified, or any other explicit Role value) fails closed: it permits no
// class, so such a session holds no tool and every call is refused.
func profileForRole(r Role) capabilityProfile {
	switch r {
	case RoleWorker, RolePlanner, RoleMain, RoleRetest, RoleChat:
	default:
		return capabilityProfile{role: r, permitted: map[ToolClass]bool{}}
	}
	permitted := map[ToolClass]bool{
		ClassShell: true, ClassBackground: true, ClassFile: true, ClassInteractive: true, ClassWeb: true,
		ClassOperatorIO: true, ClassFindingRead: true, ClassOther: true,
	}
	if r == RoleChat {
		permitted[ClassOrchestration] = true
		permitted[ClassPlatform] = true
	}
	return capabilityProfile{role: r, permitted: permitted}
}

// resolveRole returns the role of a session. An explicit Role set by the code that builds the session wins; otherwise
// the role follows the kind. An unknown kind is RoleUnclassified, which, like an unknown explicit Role, holds no tool.
func resolveRole(info SessionInfo) Role {
	if info.Role != "" {
		return info.Role
	}
	switch info.Kind {
	case "worker":
		return RoleWorker
	case "main":
		return RoleMain
	case "chat":
		return RoleChat
	case "run", "planner":
		return RolePlanner
	}
	return RoleUnclassified
}

// applyCapabilityProfile returns the tools and deferred names the role may hold, and the names it dropped. The result
// is never nil, so an empty session stays "no tools" and never becomes the SDK's defaults.
func applyCapabilityProfile(p capabilityProfile, tools []actool.CoreTool, deferred []string) (kept []actool.CoreTool, keptDeferred, dropped []string) {
	kept = make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if p.permitsName(t.Name()) {
			kept = append(kept, t)
			continue
		}
		dropped = append(dropped, t.Name())
	}
	for _, n := range deferred {
		if p.permitsName(n) {
			keptDeferred = append(keptDeferred, n)
		}
	}
	return kept, keptDeferred, dropped
}

// capabilityDenied is the per-call check: the reason a call by this name is refused for the role, or "".
func capabilityDenied(p capabilityProfile, name string) string {
	if p.permitsName(name) {
		return ""
	}
	return fmt.Sprintf("tool %s (%s) is not permitted for a %s session; it is not part of this role's code-owned capability profile", name, ToolClassOf(name), p.role)
}

// reportDroppedTools makes the narrowing visible: a binding asked for a tool the role may not hold.
func reportDroppedTools(info SessionInfo, role Role, dropped []string) {
	if len(dropped) == 0 {
		return
	}
	msg := fmt.Sprintf("capability profile of a %s session: %d tool(s) were bound to it but are not permitted and were removed: %s", role, len(dropped), strings.Join(dropped, ", "))
	log.Printf("[capability] %s/%s: %s", info.Kind, info.ID, msg)
	if info.Emit != nil {
		info.Emit(db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: msg, Detail: msg})
	}
}
