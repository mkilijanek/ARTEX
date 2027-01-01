# ADR 0020: Evidence-backed and atomic goal completion

- **Status:** Implemented on `feat/issue-249-goal-evidence` (issue 249, Phase D follow-up). It is structural enforcement.
  It makes no claim about how a live model behaves when it is talked into completing a task; that needs the replay
  harness (ADR 0014) and a live run, and neither was done.
- **Related:** issue 7 (adversarial audit, C4 and C6 in `docs/agentic-attack-audit.md`), decisions Q6 to Q8 in
  `docs/phase-d1-plan.md`, and the operator/model provenance work (issue 248, origins `operator`, `main_agent`,
  `orchestrator`, legacy `human`), whose origin names this change uses.

## 1. Completion paths (inventory)

| Path | Actor | Before | Now |
|---|---|---|---|
| `prove_goal` | planner or any agent it is bound to | Ignored the errors of `Link` and `SetNodeState`; accepted any fact or finding of this or a directly related task; judged the task complete from `ListByKind(goal, 1000)` | One transaction in `ExplorationStore.ProveGoal`: lock the goal row, validate goal and evidence, insert the `proves` edge, set the goal `met`. Any failure rolls back both and returns a code. The completion check reads the whole goal set. |
| `goal_met` | planner (bound only on request: `defaultUnbound`; `unbindGoalMetDefault` removed the old default binding once) | Set `GoalMet` from the free-text reason | Reads `GoalCompletion`; refused with `goals_open`, `no_goals`, `unavailable` or `store_error` unless every goal is met. The reason is a note. |
| Planner round end (`server/engine.go`) | server | Persisted `done` whenever the tool had set `GoalMet`, also if the task was paused or deleted meanwhile | `completionHolds` re-reads `GoalCompletion` and refuses for a paused or deleting task; `persistDone` re-reads it after the write. |
| Human goal CRUD (`/api/tasks/{id}/goals`) | operator | Add, edit, delete; none sets a goal `met` | Unchanged. |
| Operator task control (`/api/tasks/{id}/control`) | operator | pause, resume, stop | Unchanged. There is no operator "complete this task" endpoint and none was added. |

`GoalMet` lives only in the in-memory `ToolSet` of one planner round. A restart loses it and the next round derives it from
the stored goals.

## 2. Evidence eligibility (`db.EvidenceEligibility`)

Only server-held metadata is used. The model's `reason` is never an input.

- The goal must be a `goal` node of this task. A related task's goals stay read-only.
- The evidence must be a `fact` or `finding` of this task or of a directly related task. Otherwise `evidence_not_found`,
  `evidence_not_visible` or `evidence_kind`. An unrelated task's node answers like a missing one.
- A **finding** needs a worker origin and a `findings` row (written by `report_finding`) whose triage state is not
  `false_positive`, `ignored` or `duplicate`.
- A **fact** needs: not the task root (`state=origin`); a server-set `origin` that is a worker; a declared `source` of
  `target_response`, `tool_output` or `third_party_intel`; and `confidence=observed` (Q7).
- Worker origin is a denylist, because the engine names workers `work#N`: `planner`, `operator`, `main_agent`,
  `orchestrator`, legacy `human`, `system`, `goals`, `seed`, `main` and empty are not workers.
- A declared source alone is not proof; it is checked with the origin and the confidence, and a worker can still lie in all
  three. This narrows what can complete a goal; it does not verify the claim (Q6 is open).
- Failure is `evidence_ineligible` with a short reason: review required, nothing changes.

## 3. Completion predicate (`ExplorationStore.GoalCompletion`)

One statement (one snapshot, no page limit) counts goals, not-met goals, and met goals with no `proves` edge. Complete means
at least one goal and none open.

- **No goals is not success** (`no_goals`). `goal_met` cannot complete a task with no goals; the operator ends it with the
  task controls. This is the explicit contract for that case.
- Historical goals that are `met` with no `proves` edge are reported as `met_without_proof`, never reopened and never
  blocking: whether they were legitimate cannot be decided from the data.
- A goal added after the verdict is not seen by it. The engine re-checks before persisting `done` (`completionHolds`) and
  again after the write (`persistDone`); if a goal appeared meanwhile it restores the previous status, wakes the planner and
  does not cancel the workers. The add-goal handler commits first and then revives a terminal task, so either the revive or
  the second check sees the late goal. There is no lock between the handler and the engine.

## 4. Decisions still open and not done

- Changed by #966 (2027-01): every proof, finding or fact, needs a person's approval; see `docs/upgrade-v0.9.0m.md`.
- Q6 (retest-verified proof or operator confirmation) is answered by that approval. Q7 and Q8 are done as the combined check above.
- No operator completion endpoint with an actor, reason and audit row; it needs its own design.
- Changed by #966 (2027-01): editing the text of a met goal reopens it and keeps the old proof as history.
- The one-time catalog refresh of tool descriptions (`server/orchestration.go`) does not cover `prove_goal`; existing
  databases keep the old description. Enforcement is server-side regardless.
- Facts are rarely eligible: `record_fact` defaults an omitted source to `inference` and historical facts have no source.
  Findings are unaffected.
- `list_goals` still returns 100 goals to the model; it is a view, not the predicate.
- No migration: existing node and edge columns carry everything.

## 5. Tests

`agent/goal_completion_test.go`, `agent/fact_provenance_test.go` (`TestProveGoalUsesFactSource`),
`db/goal_completion_unit_test.go`, `server/goal_completion_test.go`: eligibility table, forced failure of the second write
(state update and link insert) with no partial state, idempotent and concurrent proofs, 1001 goals with the oldest open,
empty-goal policy, free-text and injection attempts, unrelated and related-task evidence, restart (new handles),
pause, delete and cancelled context, a goal added while `done` is written. They check structure; none runs a model.
