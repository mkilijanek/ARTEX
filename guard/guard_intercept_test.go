package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mkilijanek/Norma/hook"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// A fail-closed deny blocks the call in the guard, although an allow and an ask rule below it
// match the raw text, and asks nobody. PostgreSQL; without one this is a SKIP.
func TestGuardFailClosedDenyStaysADeny(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	for _, r := range []struct {
		action, pattern string
		priority        int
	}{{"deny", `ZZ_NEVER_ZZ`, 1000002}, {"allow", `ctgguard`, 1000001}, {"ask", `ctgguard`, 1000000}} {
		rule, err := pg.CreateInterceptRule("ctg-guard-"+r.action, "tool_input", "regex", r.pattern, r.action, "", r.priority, true, true, 1, "allow")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteInterceptRule(rule.ID) })
	}
	before, err := pg.ListPendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	g := NewWithInterceptor(intercept.New(pg))
	in, _ := json.Marshal(map[string]string{"command": `$TOOL ctgguard`})
	res := g.preToolUse(context.Background(), hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: in})
	if res.Decision != "block" {
		t.Fatalf("a fail-closed deny did not block: %+v", res)
	}
	if after, err := pg.ListPendingIntercepts(); err != nil || len(after) != len(before) {
		t.Fatalf("an approval was asked for (%v)", err)
	}
}
