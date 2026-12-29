package agent

import "context"

// A run that is not a task's own run can still act for a task: a finding retest is a
// conversation turn (RunInfo.TaskID is 0) that retests what a task found, under that
// task's authorisation (#794). The egress target policy (TargetGuard) must then apply the
// task's block and allow rules, not only the global ones, in every sandbox mode.
//
// The task is carried separately from RunInfo.TaskID on purpose: RunInfo.TaskID attributes
// metering, side questions and finding workflows to a task's own run, and a retest is not
// one. In ARTEX_SANDBOX=required mode the retest's sandbox context may name the same task;
// this value works without a sandbox.

type rulesTaskKey struct{}

// WithRulesTaskID makes the target rules of task taskID apply to the egress checks of
// ctx when the run itself has no task id. taskID <= 0 leaves ctx unchanged.
func WithRulesTaskID(ctx context.Context, taskID int64) context.Context {
	if taskID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, rulesTaskKey{}, taskID)
}

// RulesTaskIDFrom returns the task set by WithRulesTaskID, or 0.
func RulesTaskIDFrom(ctx context.Context) int64 {
	if v, ok := ctx.Value(rulesTaskKey{}).(int64); ok {
		return v
	}
	return 0
}
