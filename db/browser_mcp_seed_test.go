package db

import (
	"encoding/json"
	"testing"

	"github.com/mkilijanek/artex/db/dbtest"
)

// #842: the seeded browser MCP runs the image's pinned binary, never a package runner that
// resolves @playwright/mcp against the registry at start. Needs PostgreSQL (ARTEX_PG_DSN).

func browserRow(t *testing.T, d *DB) (command string, args []string, enabled bool) {
	t.Helper()
	var raw []byte
	if err := d.QueryRow(`SELECT command, args, enabled FROM mcp_servers WHERE name = 'browser'`).Scan(&command, &raw, &enabled); err != nil {
		t.Fatalf("browser row: %v", err)
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatalf("browser args: %v", err)
	}
	return command, args, enabled
}

func TestBrowserMCPSeedRunsThePinnedBinary(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "browserseed")
	d := startup(t, tmp.DSN)
	command, args, enabled := browserRow(t, d)
	if command != "/usr/bin/playwright-mcp" || len(args) != 1 || args[0] != "--headless" {
		t.Fatalf("seeded browser MCP: %q %q", command, args)
	}
	if enabled {
		t.Error("the browser MCP is seeded enabled")
	}
	for _, runner := range []string{"npx", "npm", "pnpm", "pnpx", "yarn", "bunx", "bun"} {
		if command == runner {
			t.Fatalf("the seed names the package runner %s", runner)
		}
	}
}

// The seed never overwrites a row: an operator's edit survives a restart, and a database that
// already has the row (for example the npx row of an older release) keeps it unchanged. Updating
// that row is a separate, owner-decided step (see the PR of #842).
func TestBrowserMCPSeedKeepsAnExistingRow(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "browserseedkeep")
	d := startup(t, tmp.DSN)
	for _, row := range []struct{ command, args string }{
		{"npx", `["@playwright/mcp","--headless"]`},
		{"/opt/custom/playwright-mcp", `["--headless","--browser","chromium"]`},
	} {
		if _, err := d.Exec(`UPDATE mcp_servers SET command = $1, args = $2 WHERE name = 'browser'`, row.command, row.args); err != nil {
			t.Fatal(err)
		}
		d2 := startup(t, tmp.DSN)
		command, args, _ := browserRow(t, d2)
		raw, _ := json.Marshal(args)
		if command != row.command || string(raw) != row.args {
			t.Errorf("restart changed the row: %q %s, want %q %s", command, raw, row.command, row.args)
		}
	}
}
