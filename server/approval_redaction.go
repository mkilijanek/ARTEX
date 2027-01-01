package server

import (
	"encoding/json"
	"net/http"

	"github.com/mkilijanek/artex/db"
)

// Approval authority for the six platform tools (docs/design-analyst-accounts.md section 3.6).
//
// create_skill, update_skill_file, create_custom_tool, update_custom_tool, create_mcp and update_mcp change skills,
// custom tools and MCP servers, that is code the agents run and credentials they use. They are gated only by a human
// approval (requirePlatformApproval), and a session has no owner: any account can post into any conversation. The
// control is therefore on the approver and on what is shown, not on who started the session:
//   - deciding a pending item of one of these tools needs the administrator role, checked here by the tool name stored
//     on the pending row (interceptDecide);
//   - an analyst reading such an item (pending list, one item, task list, history detail, execution) gets it with
//     redacted:true and the tool input, the audit record and the execution output removed. The tool input of these
//     tools is the whole definition including environment values.
// Every other approval (a Bash command awaiting a human, for example) is part of running a task and stays with analysts.

var platformApprovalTools = map[string]bool{
	"create_skill": true, "update_skill_file": true,
	"create_custom_tool": true, "update_custom_tool": true,
	"create_mcp": true, "update_mcp": true,
	// A run of the tool editor's test endpoint (an administrator's route): its record holds the command, the
	// script or the request with its body, so it is shown and decided by administrators only (#889).
	testToolAuditName: true,
}

func isPlatformApprovalTool(name string) bool { return platformApprovalTools[name] }

// seesPlatformApprovals reports whether the caller may see the content of platform-tool approvals: the administrator.
// A request without a principal is treated as not admin.
func seesPlatformApprovals(r *http.Request) bool { return principalOf(r).IsAdmin() }

// redactPending hides the content of a platform-tool approval from a non-admin caller.
func redactPending(r *http.Request, p *db.InterceptPending) bool {
	if !isPlatformApprovalTool(p.ToolName) || seesPlatformApprovals(r) {
		return false
	}
	p.ToolInput = json.RawMessage(`{}`)
	p.Redacted = true
	return true
}

func redactPendingList(r *http.Request, in []db.InterceptPending) {
	for i := range in {
		redactPending(r, &in[i])
	}
}

func redactApprovalRows(r *http.Request, in []db.InterceptApprovalRow) {
	for i := range in {
		redactPending(r, &in[i].InterceptPending)
	}
}

// redactDetail also drops the audit record: it holds the user message, the recent session context and the output.
func redactDetail(r *http.Request, d *db.InterceptDetail) {
	if redactPending(r, &d.InterceptPending) {
		d.Audit = nil
	}
}
