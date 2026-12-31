//go:build unix

package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #842: a stdio MCP row that names a package runner must never fetch a package from the registry
// at start. These tests use connectMCP only, so they also run against the code before the fix.

func adminSpawn(t *testing.T, command string, env map[string]string, args ...string) (error, []spawnCall) {
	t.Helper()
	calls, _ := fakeStdio(t)
	_, err := connectMCP(sandbox.WithInitiator(t.Context(), sandbox.InitiatorAdmin), stdioRow("runner", command, env, args...))
	return err, *calls
}

// A runner row starts with npm held offline, and the failure of such a start says what to do.
func TestMCPStdioNpxStartsOffline(t *testing.T) {
	activateWith(t, labPlatform{})
	for _, c := range []struct {
		command string
		args    []string
	}{
		{"npx", []string{"@playwright/mcp", "--headless", "--browser", "chromium"}},
		{"/usr/bin/npx", []string{"-y", "@playwright/mcp"}},
		{"npm", []string{"exec", "--", "@playwright/mcp", "--headless"}},
		{"npm", []string{"x", "-y", "@playwright/mcp"}},
	} {
		err, calls := adminSpawn(t, c.command, map[string]string{"FOO": "1"}, c.args...)
		if !errors.Is(err, errFakeSpawn) || len(calls) != 1 {
			t.Fatalf("%s %v: err %v calls %d", c.command, c.args, err, len(calls))
		}
		env := calls[0].env
		for _, k := range []string{"npm_config_offline", "NPM_CONFIG_OFFLINE"} {
			if env[k] != "true" {
				t.Errorf("%s %v: %s=%q, want true", c.command, c.args, k, env[k])
			}
		}
		if env["FOO"] != "1" {
			t.Errorf("%s %v: the row's own variable was lost: %v", c.command, c.args, env)
		}
		if !strings.Contains(err.Error(), "npm runs offline") || !strings.Contains(err.Error(), "/usr/bin/playwright-mcp") {
			t.Errorf("%s %v: the error does not explain the offline start: %v", c.command, c.args, err)
		}
	}
}

// Everything that could put npm back online, or a runner that cannot be held offline, is refused
// before a process starts: the flags npm parses itself (abbreviations included), the row's
// npm_config_* variables in any letter case, and pnpm/yarn/bun's download commands.
func TestMCPStdioRunnerOverridesAreRefused(t *testing.T) {
	activateWith(t, labPlatform{})
	cases := []struct {
		name    string
		command string
		env     map[string]string
		args    []string
	}{
		{"offline=false", "npx", nil, []string{"--offline=false", "@playwright/mcp"}},
		{"offline false", "npx", nil, []string{"--offline", "false", "@playwright/mcp"}},
		{"no-offline", "npx", nil, []string{"--no-offline", "@playwright/mcp"}},
		{"abbreviated", "npx", nil, []string{"--offl=false", "@playwright/mcp"}},
		{"prefer-online", "npx", nil, []string{"--prefer-online", "@playwright/mcp"}},
		{"registry", "npx", nil, []string{"--registry=http://127.0.0.1:1/", "@playwright/mcp"}},
		{"scoped registry", "npx", nil, []string{"--@playwright:registry=http://127.0.0.1:1/", "@playwright/mcp"}},
		{"userconfig", "npx", nil, []string{"--userconfig", "/tmp/x", "@playwright/mcp"}},
		{"cache", "npx", nil, []string{"--cache=/tmp/x", "@playwright/mcp"}},
		{"call", "npx", nil, []string{"-c", "npx --offline=false x"}},
		{"after the -y", "npx", nil, []string{"-y", "--offline=false", "@playwright/mcp"}},
		{"after the package value", "npx", nil, []string{"-p", "@playwright/mcp", "--offline=false", "playwright-mcp"}},
		{"absolute path", "/usr/local/bin/npx", nil, []string{"--offline=false", "@playwright/mcp"}},
		{"npm exec flag", "npm", nil, []string{"exec", "--offline=false", "--", "@playwright/mcp"}},
		{"npm exec flag after package", "npm", nil, []string{"exec", "@playwright/mcp", "--offline=false"}},
		{"env lower", "npx", map[string]string{"npm_config_offline": "false"}, []string{"@playwright/mcp"}},
		{"env upper", "npx", map[string]string{"NPM_CONFIG_OFFLINE": "false"}, []string{"@playwright/mcp"}},
		{"env mixed", "npx", map[string]string{"Npm_Config_Registry": "http://127.0.0.1:1/"}, []string{"@playwright/mcp"}},
		{"env prefer-online", "npm", map[string]string{"npm_config_prefer_online": "true"}, []string{"exec", "--", "@playwright/mcp"}},
		{"pnpx", "pnpx", nil, []string{"@playwright/mcp"}},
		{"pnpm dlx", "pnpm", nil, []string{"dlx", "@playwright/mcp"}},
		{"pnpm flag dlx", "/usr/local/bin/pnpm", nil, []string{"--silent", "dlx", "@playwright/mcp"}},
		{"yarn dlx", "yarn", nil, []string{"dlx", "@playwright/mcp"}},
		{"bunx", "bunx", nil, []string{"@playwright/mcp"}},
		{"bun x", "bun", nil, []string{"x", "@playwright/mcp"}},
		{"pnpm create", "pnpm", nil, []string{"create", "x"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err, calls := adminSpawn(t, c.command, c.env, c.args...)
			if err == nil || errors.Is(err, errFakeSpawn) || len(calls) != 0 {
				t.Fatalf("%s %v env %v: started (err %v, calls %d)", c.command, c.args, c.env, err, len(calls))
			}
			for _, v := range c.env {
				if strings.Contains(err.Error(), v) {
					t.Errorf("a variable value reached the error: %v", err)
				}
			}
		})
	}
}

// Legitimate rows keep working: the pinned binary and other programs start unchanged, and the
// allowed npx flags and the package's own flags (after the package) are not touched.
func TestMCPStdioLegitimateCommandsStart(t *testing.T) {
	activateWith(t, labPlatform{})
	cases := []struct {
		command string
		args    []string
		npm     bool
	}{
		{"/usr/bin/playwright-mcp", []string{"--headless"}, false},
		{"playwright-mcp", []string{"--headless", "--proxy-server=http://127.0.0.1:8080"}, false},
		{"node", []string{"/opt/mcp/server.js", "--offline=false"}, false},
		{"pnpm", []string{"exec", "server"}, false},
		{"npx", []string{"-y", "@x/y"}, true},
		{"npx", []string{"--yes", "-q", "--package=@playwright/mcp", "playwright-mcp", "--headless"}, true},
		{"npx", []string{"-p", "@playwright/mcp", "playwright-mcp"}, true},
		{"npx", []string{"@playwright/mcp", "--headless", "--offline=false"}, true}, // the package's flags
		{"npm", []string{"exec", "--", "@playwright/mcp", "--registry=x"}, true},    // after "--": the package's
	}
	for _, c := range cases {
		err, calls := adminSpawn(t, c.command, map[string]string{"FOO": "1"}, c.args...)
		if !errors.Is(err, errFakeSpawn) || len(calls) != 1 {
			t.Fatalf("%s %v: err %v calls %d", c.command, c.args, err, len(calls))
		}
		got := calls[0]
		if got.command != c.command || strings.Join(got.args, " ") != strings.Join(c.args, " ") {
			t.Errorf("%s %v: started as %s %v", c.command, c.args, got.command, got.args)
		}
		if _, set := got.env["npm_config_offline"]; set != c.npm {
			t.Errorf("%s %v: offline variable set=%v, want %v", c.command, c.args, set, c.npm)
		}
		if !c.npm && (len(got.env) != 1 || got.env["FOO"] != "1") {
			t.Errorf("%s %v: environment changed: %v", c.command, c.args, got.env)
		}
	}
}

// Owner decision on #988 (option B): the exact row older releases seeded (npx @playwright/mcp
// --headless, as stored in the frozen upgrade fixtures) starts as the image's pinned binary, also with
// the proxy flags and CA variable syncBrowserMCPProxy adds; the row itself is not changed.
func TestMCPStdioLegacyBrowserRowStartsThePinnedBinary(t *testing.T) {
	activateWith(t, labPlatform{})
	logs := captureServerLog(t)
	for _, c := range []struct {
		env  map[string]string
		args []string
		want []string
	}{
		{nil, []string{"@playwright/mcp", "--headless"}, []string{"--headless"}},
		{map[string]string{"NODE_EXTRA_CA_CERTS": "/app/data/ca.pem"},
			[]string{"@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8081"},
			[]string{"--headless", "--proxy-server", "http://127.0.0.1:8081"}},
	} {
		err, calls := adminSpawn(t, "npx", c.env, c.args...)
		if !errors.Is(err, errFakeSpawn) || len(calls) != 1 {
			t.Fatalf("%v: err %v calls %d", c.args, err, len(calls))
		}
		got := calls[0]
		if got.command != "/usr/bin/playwright-mcp" || strings.Join(got.args, " ") != strings.Join(c.want, " ") {
			t.Errorf("%v: started as %s %v, want /usr/bin/playwright-mcp %v", c.args, got.command, got.args, c.want)
		}
		if _, set := got.env["npm_config_offline"]; set {
			t.Errorf("%v: the pinned binary got npm variables: %v", c.args, got.env)
		}
		if strings.Contains(err.Error(), "npm runs offline") {
			t.Errorf("%v: the npm hint on a binary start: %v", c.args, err)
		}
	}
	if n := strings.Count(logs.String(), "the old seeded command npx @playwright/mcp starts as /usr/bin/playwright-mcp"); n != 2 {
		t.Errorf("substitution logged %d times for 2 launches:\n%s", n, logs.String())
	}
}

// Anything that is not exactly the old seed is not mapped: it starts through npx under the guard
// (offline), or the guard refuses it.
func TestMCPStdioLegacyBrowserNearMissesStayUnderTheGuard(t *testing.T) {
	activateWith(t, labPlatform{})
	started := []struct {
		command string
		args    []string
	}{
		{"npx", []string{"@playwright/mcp", "--headless", "--browser", "chromium"}}, // extra argument
		{"npx", []string{"@playwright/mcp@latest", "--headless"}},                   // version suffix
		{"npx", []string{"@playwright/mcp@0.0.86", "--headless"}},
		{"npx", []string{"@playwright/mcpx", "--headless"}}, // another package
		{"npx", []string{"@playwright/mcp"}},                // fewer arguments
		{"npx", []string{"-y", "@playwright/mcp", "--headless"}},
		{"/usr/bin/npx", []string{"@playwright/mcp", "--headless"}},
		{"npx", []string{"@playwright/mcp", "--headless", "--offline=false"}}, // the package's flag, npm offline still
	}
	for _, c := range started {
		err, calls := adminSpawn(t, c.command, nil, c.args...)
		if !errors.Is(err, errFakeSpawn) || len(calls) != 1 {
			t.Fatalf("%s %v: err %v calls %d", c.command, c.args, err, len(calls))
		}
		got := calls[0]
		if got.command != c.command || got.env["npm_config_offline"] != "true" {
			t.Errorf("%s %v: mapped or not offline: %s %v %v", c.command, c.args, got.command, got.args, got.env)
		}
	}
	refused := []struct {
		env  map[string]string
		args []string
	}{
		{map[string]string{"npm_config_registry": "http://127.0.0.1:1/"}, []string{"@playwright/mcp", "--headless"}},
		{map[string]string{"NPM_CONFIG_OFFLINE": "false"}, []string{"@playwright/mcp", "--headless"}},
		{nil, []string{"--headless", "@playwright/mcp"}}, // order: --headless is an npm flag there
		{nil, []string{"--offline=false", "@playwright/mcp", "--headless"}},
		{nil, []string{"--no-offline", "@playwright/mcp", "--headless"}},
		{nil, []string{"--prefer-online", "@playwright/mcp", "--headless"}},
	}
	for _, c := range refused {
		err, calls := adminSpawn(t, "npx", c.env, c.args...)
		if err == nil || errors.Is(err, errFakeSpawn) || len(calls) != 0 {
			t.Errorf("%v env %v: started (err %v, calls %d)", c.args, c.env, err, len(calls))
		}
	}
}
