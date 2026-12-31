package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// Caller task scope of the task_id-taking orchestration tools (GHSA-g669-c7wm-fgx7).
//
// delegateToTask lets a model pick any task by id. That is the orchestrator's job when an operator
// drives it, but a run that acts for a task must stay inside it:
//
//   - a task-bound run (planner, worker, main agent: RunInfo.TaskID; a retest: WithRulesTaskID) may
//     open only its own task;
//   - a conversation started by a trigger (e.g. the built-in reporter on report_finding) may open only
//     the task(s) whose events fired it. That list is server-owned: it is written when the trigger
//     creates the conversation and loaded on every turn of it, follow-ups included, so neither the
//     model nor content it read can widen it. A trigger that fired for no task (interval) gets an
//     empty list and opens nothing (fail closed);
//   - a source task a caller task inherits (SourceTaskIDs, as findingProvenanceInTask) may be read,
//     never written;
//   - any other run is an operator conversation (the orchestrator "auto" included) and keeps
//     cross-task access.

type triggerTaskScopeKey struct{}

// withTriggerTaskScope marks ctx as a triggered conversation acting for ids (nil = no task).
func withTriggerTaskScope(ctx context.Context, ids []int64) context.Context {
	return context.WithValue(ctx, triggerTaskScopeKey{}, append([]int64{}, ids...))
}

// delegateCallerTasks returns the tasks the run of ctx acts for and whether it is scoped at all.
func delegateCallerTasks(ctx context.Context) ([]int64, bool) {
	if ids, ok := ctx.Value(triggerTaskScopeKey{}).([]int64); ok {
		return ids, true
	}
	if id := agent.ScopeTaskID(ctx); id > 0 {
		return []int64{id}, true
	}
	return nil, false
}

func triggerScopeStateKey(convID int64) string {
	return "trigger_conv_scope:" + strconv.FormatInt(convID, 10)
}

// bindTriggeredConversation records the tasks a triggered conversation acts for. It must succeed
// before anything is written into the conversation.
func (s *Server) bindTriggeredConversation(convID int64, ids []int64) error {
	b, err := json.Marshal(append([]int64{}, ids...)) // never "null": an empty list still marks the conversation
	if err != nil {
		return err
	}
	return s.m.pg.SetSchedState(triggerScopeStateKey(convID), string(b))
}

// triggerTitleRE matches the titles the scheduler gives the conversations it creates (scheduler.go, and the merged
// runs of conversations.go), as stored (cut to 60 runes).
var triggerTitleRE = regexp.MustCompile(`^(?:(?:Scheduled|Finding|Goal|Timeout|Task-create|Tool) trigger · |Merged triggers · )`)

// withConversationTaskScope attaches the recorded trigger scope of a conversation to ctx. A conversation without a
// record is an operator conversation, unless its title says a trigger created it: then it is scoped to no task (fail
// closed). A record that cannot be read scopes the turn to no task.
func (s *Server) withConversationTaskScope(ctx context.Context, c *db.Conversation) context.Context {
	if s.m == nil || s.m.pg == nil || c == nil {
		return ctx
	}
	raw, err := s.m.pg.GetSchedState(triggerScopeStateKey(c.ID))
	if err != nil {
		log.Printf("[conv %d] read trigger task scope: %v; task tools denied for this turn", c.ID, err)
		return withTriggerTaskScope(ctx, nil)
	}
	if raw == "" {
		if triggerTitleRE.MatchString(c.Title) {
			log.Printf("[conv %d] trigger conversation without a recorded task scope; task tools denied", c.ID)
			return withTriggerTaskScope(ctx, nil)
		}
		return ctx
	}
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		log.Printf("[conv %d] decode trigger task scope: %v; task tools denied for this turn", c.ID, err)
		return withTriggerTaskScope(ctx, nil)
	}
	return withTriggerTaskScope(ctx, ids)
}

// unionTaskIDs merges the fire tasks of queued trigger runs, first appearance first.
func unionTaskIDs(items []triggeredRun) []int64 {
	var out []int64
	seen := map[int64]bool{}
	for _, it := range items {
		for _, id := range it.taskIDs {
			if id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// delegateTaskAccess reports why the run of ctx may not open task target (nil = it may). rawID is
// the id the model passed, echoed in the refusal; target is nil when no such task exists, which a
// scoped run is told in the same words as a refusal.
func (s *Server) delegateTaskAccess(ctx context.Context, rawID string, target *Task, write bool) error {
	callers, scoped := delegateCallerTasks(ctx)
	if !scoped {
		return nil
	}
	denied := fmt.Errorf("the current run cannot access task %s: it acts only for its own task", rawID)
	if target == nil {
		return denied
	}
	targetID, err := strconv.ParseInt(target.ID, 10, 64)
	if err != nil {
		return denied
	}
	inherited := false
	for _, id := range callers {
		caller, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok {
			continue
		}
		_, inh, allowed := findingProvenanceInTask(caller, &targetID)
		if allowed && !inh {
			return nil
		}
		inherited = inherited || allowed
	}
	if inherited && !write {
		return nil
	}
	if inherited {
		return fmt.Errorf("task %s is a read-only source task of the current task; it cannot be modified from here", rawID)
	}
	return denied
}

// callerFindingAccess reports whether the run of ctx may read and write a finding of task
// findingTaskID (nil: the finding belongs to no task). Unscoped runs may do both; a scoped run reads
// findings of its tasks and their source tasks and writes only those of its own tasks (GHSA-g669).
func (s *Server) callerFindingAccess(ctx context.Context, findingTaskID *int64) (readable, writable bool) {
	callers, scoped := delegateCallerTasks(ctx)
	if !scoped {
		return true, true
	}
	for _, id := range callers {
		caller, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok {
			continue
		}
		_, inherited, allowed := findingProvenanceInTask(caller, findingTaskID)
		readable = readable || allowed
		writable = writable || (allowed && !inherited)
	}
	return readable, writable
}

// triggerScopeBackfillFlag marks the one-time scope backfill of conversations created by triggers
// before the scope was recorded.
const triggerScopeBackfillFlag = "trigger_conv_scope_backfill_v1"

// backfillTriggerConversationScopes records a scope for trigger conversations created by an older
// version, so an operator follow-up in one is bound like a new one. Those carry no record; their
// scheduler-made title is the only trace of their origin. A title naming one task, untruncated, is
// bound to that task; any other trigger title (interval, merged across tasks, truncated) to none.
// Existing records are kept. The flag is set only after success, so a failure is retried at the
// next start.
func (s *Server) backfillTriggerConversationScopes() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(triggerScopeBackfillFlag); v == "true" {
		return
	}
	n, err := backfillTriggerScopes(s.m.pg)
	if err != nil {
		log.Printf("[trigger] scope backfill of older trigger conversations failed: %v", err)
		return
	}
	log.Printf("[trigger] scope recorded for %d older trigger conversations", n)
	_ = s.m.pg.SetSetting(triggerScopeBackfillFlag, "true")
}

func backfillTriggerScopes(pg interface {
	Exec(string, ...any) (sql.Result, error)
}) (int64, error) {
	res, err := pg.Exec(`
INSERT INTO scheduler_state(key, value)
SELECT 'trigger_conv_scope:' || id,
       COALESCE('[' || substring(title from '^(?:Finding|Goal|Timeout|Task-create|Tool) trigger · (?:[^·]* · )?task#([0-9]+)$') || ']',
                '[' || substring(title from '^Merged triggers · task#([0-9]+) · [0-9]+ items$') || ']',
                '[]')
FROM conversations
WHERE title ~ '^(Scheduled|Finding|Goal|Timeout|Task-create|Tool) trigger · ' OR title ~ '^Merged triggers · '
ON CONFLICT (key) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
