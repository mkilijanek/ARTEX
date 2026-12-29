package agent

import (
	"context"
	"net/url"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #794: a run without a task id of its own that acts for a task (a finding retest) gets that task's allow rules, so a
// templated http tool's host check (TaskAllowMatches) matches as it does in the task's own runs; without the rules
// task a conversation has no task allow rules.
func TestTaskAllowMatchesUnderRulesTask(t *testing.T) {
	allow := []db.AssetInterceptRule{rule("exact_ip", "192.0.2.10")}
	setTestTargetPolicy(t, staticRules(nil, allow), testControlPlane("1", nil), false)
	g := NewTargetGuard("", false)
	u, _ := url.Parse("http://192.0.2.10/x")
	conv := WithRunInfo(context.Background(), RunInfo{SessionID: "conv-1"})
	ctx, err := g.Check(WithRulesTaskID(conv, 7), u)
	if err != nil {
		t.Fatal(err)
	}
	if !g.TaskAllowMatches(ctx, u) {
		t.Fatal("a retest does not match its task's allow rule")
	}
	ctx, err = g.Check(conv, u)
	if err != nil {
		t.Fatal(err)
	}
	if g.TaskAllowMatches(ctx, u) {
		t.Fatal("a conversation bound to no task matched a task allow rule")
	}
}
