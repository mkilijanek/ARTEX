package intercept

import (
	"encoding/json"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-3gwj tests. They use only the package's public surface and the database, so
// they also run on the unfixed code (pre-fix evidence).

// withScopeSetting runs f with intercept_enabled_tools set to val (unset when
// val is nil) and restores the previous value afterwards.
func withScopeSetting(t *testing.T, pg *db.DB, val *string) {
	t.Helper()
	prev, had, err := pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting("intercept_enabled_tools", prev)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key = 'intercept_enabled_tools'`)
		}
	})
	if val == nil {
		_, err = pg.Exec(`DELETE FROM settings WHERE key = 'intercept_enabled_tools'`)
	} else {
		err = pg.SetSetting("intercept_enabled_tools", *val)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func withCustomTool(t *testing.T, pg *db.DB, key string) {
	t.Helper()
	if err := pg.CreateCustomTool(&db.Tool{Key: key, Kind: "command", Description: "synthetic", Schema: json.RawMessage(`{}`), Exec: json.RawMessage(`{"command":"true"}`), Enabled: true}); err != nil {
		t.Fatalf("create custom tool: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
}

// GHSA-3gwj: a rule set that cannot be loaded refuses the call instead of letting
// it run with no rule evaluated, and the tool is gated while the scope is unknown.
func TestUnreadableRulesFailClosed(t *testing.T) {
	pg := openAskDB(t)
	pg.Close() // every statement now fails
	i := New(pg)
	if !i.IsToolEnabled("Read") {
		t.Fatal("tool scope unreadable: the call must be gated")
	}
	dec, ok := i.Match("Bash", []byte(`{"command":"ls"}`))
	if !ok || dec.Action != "deny" {
		t.Fatalf("rules unreadable: want deny, got matched=%v %+v", ok, dec)
	}
}

// GHSA-3gwj: a malformed intercept_enabled_tools setting gates every tool instead of
// none, and a later valid save restores the configured scope.
func TestMalformedEnabledToolsGatesEveryTool(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	bad := "{not json"
	withScopeSetting(t, pg, &bad)
	i := New(pg)
	for _, name := range []string{"Bash", "Read", "some_custom_tool", "mcp__srv__x"} {
		if !i.IsToolEnabled(name) {
			t.Errorf("malformed scope: %s must be gated", name)
		}
	}
	if _, err := i.GetEnabledTools(); err == nil {
		t.Error("GetEnabledTools must report the malformed setting")
	}
	if err := i.SetEnabledTools([]string{"Bash"}); err != nil {
		t.Fatal(err)
	}
	if !i.IsToolEnabled("Bash") || i.IsToolEnabled("Read") {
		t.Error("a valid saved scope must apply again")
	}
}

// GHSA-3gwj: under the default scope MCP tools, custom tools, Monitor and the
// deferred-tool dispatcher are gated; read-only built-ins stay out of scope.
func TestDefaultScopeCoversExecTools(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	withScopeSetting(t, pg, nil)
	key := "cmdpolicy_scope_probe_tool"
	withCustomTool(t, pg, key)
	i := New(pg)
	for _, name := range []string{"Bash", "Monitor", "ExecuteExtraTool", "mcp__srv__tool", key} {
		if !i.IsToolEnabled(name) {
			t.Errorf("default scope: %s must be gated", name)
		}
	}
	if i.IsToolEnabled("Read") {
		t.Error("default scope: Read must stay out of scope")
	}
}

// GHSA-3gwj: saving the scope from the tool-config page (GET, then PUT of the same
// list) must not drop MCP and custom tools from it, and a list saved before the
// upgrade gates them too.
func TestSavedScopeKeepsExecTools(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	withScopeSetting(t, pg, nil)
	key := "cmdpolicy_scope_probe_tool2"
	withCustomTool(t, pg, key)
	i := New(pg)
	list, err := i.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	if err := i.SetEnabledTools(list); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Bash", "mcp__srv__tool", key} {
		if !i.IsToolEnabled(name) {
			t.Errorf("after a save round-trip: %s must stay gated", name)
		}
	}
	old := `["Bash","Write"]` // a list saved by an earlier release
	withScopeSetting(t, pg, &old)
	i.Invalidate()
	for _, name := range []string{"Bash", "mcp__srv__tool", key} {
		if !i.IsToolEnabled(name) {
			t.Errorf("pre-upgrade saved list: %s must be gated", name)
		}
	}
	if i.IsToolEnabled("WebFetch") {
		t.Error("a saved list still excludes the built-ins it does not name")
	}
}
