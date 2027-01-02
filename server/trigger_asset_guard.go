package server

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/intercept"
)

// Global asset library writes by runs that act for a task (#842, GHSA-g669 follow-up).
//
// insert_assets and add_company_scope reach chat agents (auto, pentest, a triggered reporter or any custom agent) as
// the server's shared instance, which is bound to no task; delete_assets_by_host is a platform tool. All three write
// the global, cross-task asset and company stores: the inserted assets carry no task, company scopes claim matching
// assets for every task that includes the company, and a delete removes a host's assets from every task. A run that
// acts for a task (a conversation started by a trigger, a retest, a task-bound run; delegateCallerTasks) holds no
// authority over those stores, and what it reads can steer it. Such a call therefore needs a human approval of
// exactly the call, like the platform tools that change skills, custom tools or MCP servers. Operator conversations
// are unchanged. A task's own runs (worker, planner, main agent) insert and scope through their own task-bound tool
// set, which this does not wrap.

// globalAssetWriteTools are the tools that write the global asset or company store with no task of their own.
var globalAssetWriteTools = map[string]bool{
	"insert_assets":         true,
	"add_company_scope":     true,
	"delete_assets_by_host": true,
}

// globalAssetApprovalMessage is the reason shown on the approval record.
const globalAssetApprovalMessage = "A run acting for a task (started by a trigger, a retest or a task run) asks to change the global asset library, shared by every task. A human must approve exactly the content shown."

// scopedAssetWriteTool requires the approval of a human before a call from a run acting for a task.
type scopedAssetWriteTool struct {
	actool.CoreTool
	s *Server
}

// guardGlobalAssetWrite wraps t when it is one of globalAssetWriteTools; any other tool is returned unchanged.
func (s *Server) guardGlobalAssetWrite(t actool.CoreTool) actool.CoreTool {
	if t == nil || !globalAssetWriteTools[t.Name()] {
		return t
	}
	return &scopedAssetWriteTool{CoreTool: t, s: s}
}

// guardGlobalAssetWrites wraps the global asset write tools of a tool registry (the server's shared domain tools).
func (s *Server) guardGlobalAssetWrites(reg map[string]actool.CoreTool) map[string]actool.CoreTool {
	for k, t := range reg {
		reg[k] = s.guardGlobalAssetWrite(t)
	}
	return reg
}

func (g *scopedAssetWriteTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if tasks, scoped := delegateCallerTasks(ctx); scoped {
		record := map[string]any{
			"tool":             g.Name(),
			"acting_for_tasks": append([]int64{}, tasks...),
		}
		if json.Valid(in) {
			record["input"] = json.RawMessage(in)
		} else {
			record["input"] = string(in)
		}
		if res, ok := g.s.requireGlobalAssetApproval(ctx, g.Name(), record); !ok {
			return res, nil
		}
	}
	return g.CoreTool.Call(ctx, in, tc)
}

// AcceptsRawInput preserves the SDK repair contract through the wrapper.
func (g *scopedAssetWriteTool) AcceptsRawInput() bool {
	t, ok := g.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && t.AcceptsRawInput()
}

// requireGlobalAssetApproval blocks until a human approves the call, as requirePlatformApproval: a code-built "ask"
// decision (no rule, no AI judge), the whole record stored as the approval's tool input, and a refusal when the call
// is rejected, times out, is cancelled or cannot be recorded. The tool is then not run.
func (s *Server) requireGlobalAssetApproval(ctx context.Context, tool string, record map[string]any) (actool.Result, bool) {
	refused := actool.Errorf(fmt.Sprintf("%s was not approved by the operator (rejected, timed out, cancelled or not recorded); nothing was changed. A run acting for a task needs an operator's approval to change the global asset library.", tool))
	if s == nil || s.m == nil || s.m.interceptor == nil {
		return refused, false
	}
	rendered, err := json.Marshal(record)
	if err != nil {
		return refused, false
	}
	dec := intercept.Decision{
		Action:         "ask",
		Message:        globalAssetApprovalMessage,
		TimeoutEnabled: true,
		TimeoutSeconds: platformApprovalTimeoutSeconds,
		TimeoutAction:  "deny",
	}
	if !s.m.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, tool, rendered) {
		return refused, false
	}
	return actool.Result{}, true
}
