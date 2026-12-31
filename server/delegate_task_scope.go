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
// runs of conversations.go), as stored (cut to 60 runes), including the titles of versions before the English
// translation (e233c023).
var triggerTitleRE = regexp.MustCompile(`^(?:(?:Scheduled|Finding|Goal|Timeout|Task-create|Tool) trigger · |Merged triggers · |(?:定时|finding |目标|超时|任务创建|工具|合并)触发 · )`)

// withConversationTaskScope attaches the recorded trigger scope of a conversation to ctx. A conversation without a
// record is first checked for trigger evidence (bindUnrecordedTriggerConversation): one created by a trigger of an
// older version, renamed or not, gets its record then. One without a record and without trigger evidence is an
// operator conversation; one whose title says a trigger created it is scoped to no task (fail closed). A record that
// cannot be read or written scopes the turn to no task.
func (s *Server) withConversationTaskScope(ctx context.Context, c *db.Conversation) context.Context {
	if s.m == nil || s.m.pg == nil || c == nil {
		return ctx
	}
	key := triggerScopeStateKey(c.ID)
	raw, err := s.m.pg.GetSchedState(key)
	if err != nil {
		log.Printf("[conv %d] read trigger task scope: %v; task tools denied for this turn", c.ID, err)
		return withTriggerTaskScope(ctx, nil)
	}
	if raw == "" {
		// Re-run on every turn of a conversation without a record, so a conversation created by an older version
		// after this check last ran (a rollback and a re-upgrade) is bound like the others.
		if _, err := bindUnrecordedTriggerConversation(s.m.pg, c.ID); err != nil {
			log.Printf("[conv %d] check for trigger evidence: %v; task tools denied for this turn", c.ID, err)
			return withTriggerTaskScope(ctx, nil)
		}
		if raw, err = s.m.pg.GetSchedState(key); err != nil {
			log.Printf("[conv %d] read trigger task scope: %v; task tools denied for this turn", c.ID, err)
			return withTriggerTaskScope(ctx, nil)
		}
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

// bindUnrecordedTriggerConversation records a scope for conversation convID when it has none and shows that a
// trigger created it: a conversation of a version before the scope record. Renaming changes the title, so the
// evidence is the title or the first activity of the conversation: the message the scheduler wrote when it created
// it, which carries a marker of the scheduler's own ("[This run was triggered by ...", "[This conversation merges
// ...", and the texts of versions before the English translation). The chat endpoint keeps an operator's text in
// the summary (the detail holds only an attachment list), and the model cannot write a user activity. Retest and
// detection conversations, which open with a message of their own, are never bound here.
//
// The task is read only from text the server wrote ahead of any other content: the task header that opens the first
// message ("[Task #N ", "[This conversation merges task #N's ") or an untruncated single-task trigger title. The rest
// of that message (the operator's trigger text, finding summaries, tool input and output) is never parsed for a
// task. Every other conversation with trigger evidence is bound to no task (fail closed). An operator turn with an
// attachment whose text quotes a scheduler marker is bound to no task too: that errs on the closed side.
//
// An existing record is kept. It reports whether a record was written.
func bindUnrecordedTriggerConversation(pg interface {
	Exec(string, ...any) (sql.Result, error)
}, convID int64) (bool, error) {
	res, err := pg.Exec(`
WITH c AS (
  SELECT cv.id, cv.title, fa.kind AS first_kind, COALESCE(fa.detail, '') AS first_detail
  FROM conversations cv
  LEFT JOIN LATERAL (SELECT a.kind, a.detail FROM conversation_activities a
                     WHERE a.conversation_id = cv.id ORDER BY a.id LIMIT 1) fa ON true
  WHERE cv.id = $1
    -- Retest and detection conversations open with a message of their own; a retest acts for its finding's task.
    AND NOT EXISTS (SELECT 1 FROM finding_retests r WHERE r.conversation_id = cv.id)
    AND NOT EXISTS (SELECT 1 FROM finding_detections d WHERE d.conversation_id = cv.id)
), e AS (
  SELECT id,
         COALESCE(
           CASE WHEN first_kind = 'user' THEN COALESCE(
             substring(first_detail from '^\[Task #([0-9]+) '),
             substring(first_detail from '^\[This conversation merges task #([0-9]+)''s '),
             substring(first_detail from '^【任务 #([0-9]+) '),
             substring(first_detail from '^【本会话合并了任务 #([0-9]+) 的')) END,
           substring(title from '^(?:Finding|Goal|Timeout|Task-create|Tool) trigger · (?:[^·]* · )?task#([0-9]+)$'),
           substring(title from '^Merged triggers · task#([0-9]+) · [0-9]+ items$'),
           substring(title from '^(?:finding |目标|超时|任务创建|工具)触发 · (?:[^·]* · )?task#([0-9]+)$'),
           substring(title from '^合并触发 · task#([0-9]+) · [0-9]+ 条$')) AS task
  FROM c
  WHERE title ~ '^(?:(?:Scheduled|Finding|Goal|Timeout|Task-create|Tool) trigger|Merged triggers) · '
     OR title ~ '^(?:定时|finding |目标|超时|任务创建|工具|合并)触发 · '
     OR (first_kind = 'user' AND (strpos(first_detail, '[This run was triggered by ') > 0
                                  OR first_detail LIKE '[This conversation merges %'
                                  OR strpos(first_detail, '【本次为定时触发】') > 0
                                  OR strpos(first_detail, '【本次由') > 0
                                  OR first_detail LIKE '【本会话合并了%'))
)
INSERT INTO scheduler_state(key, value)
SELECT 'trigger_conv_scope:' || id, '[' || COALESCE(task, '') || ']' FROM e
ON CONFLICT (key) DO NOTHING`, convID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
