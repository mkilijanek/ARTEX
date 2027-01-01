package server

import (
	"fmt"
	"sync"
	"testing"
)

// The guard is called from concurrent MCP starts (start-up discovery, discover requests, agent
// sessions). It shares only read-only tables and must never write the row's map: the result is a
// copy, the input stays as it was. Run with -race.
func TestGuardPackageRunnerConcurrentAndCopies(t *testing.T) {
	in := map[string]string{"FOO": "1"}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := guardPackageRunner("npx", []string{"-y", "@playwright/mcp", "--headless"}, in)
			if err != nil {
				t.Error(err)
				return
			}
			if out["npm_config_offline"] != "true" || out["FOO"] != "1" {
				t.Errorf("out %v", out)
			}
			out["FOO"] = "changed" // must not reach the shared input
			if _, err := guardPackageRunner("bunx", nil, in); err == nil {
				t.Error("bunx accepted")
			}
		}()
	}
	wg.Wait()
	if len(in) != 1 || in["FOO"] != "1" {
		t.Fatalf("the input map was written: %v", in)
	}
	if npmOfflineEnv["npm_config_offline"] != "true" || len(npmOfflineEnv) != 4 {
		t.Fatalf("the offline table was written: %v", npmOfflineEnv)
	}
}

// A command that is not a runner gets its own map back, untouched.
func TestGuardPackageRunnerLeavesOtherCommands(t *testing.T) {
	for _, cmd := range []string{browserMCPCommand, "node", "python3", "/opt/npx-like/server", "npxx", "pnpm"} {
		in := map[string]string{"npm_config_registry": "x"} // only a runner's npm configuration is refused
		out, err := guardPackageRunner(cmd, []string{"exec", "s"}, in)
		if err != nil || len(out) != 1 || out["npm_config_registry"] != "x" {
			t.Errorf("%s: %v %v", cmd, out, err)
		}
	}
}

// The mapping never writes the caller's slice (rows are shared between concurrent starts).
func TestMapLegacyBrowserMCPCopies(t *testing.T) {
	in := []string{"@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8081"}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd, out, ok := mapLegacyBrowserMCP("npx", in, nil)
			if !ok || cmd != browserMCPCommand || len(out) != 3 {
				t.Errorf("%v %s %v", ok, cmd, out)
				return
			}
			out[0] = "changed"
		}()
	}
	wg.Wait()
	if in[0] != "@playwright/mcp" || in[1] != "--headless" {
		t.Fatalf("input written: %v", in)
	}
}

// The result map is sized by what it receives, not by a capacity computed from the input: an empty
// row, a row with many variables and a row whose keys equal the offline table all come back whole.
func TestGuardPackageRunnerResultSizeBoundaries(t *testing.T) {
	args := []string{"-y", "@playwright/mcp"}
	out, err := guardPackageRunner("npx", args, nil)
	if err != nil || len(out) != len(npmOfflineEnv) {
		t.Fatalf("nil env: %v %v", out, err)
	}
	big := make(map[string]string, 5000)
	for i := 0; i < 5000; i++ {
		big[fmt.Sprintf("VAR_%d", i)] = "v"
	}
	out, err = guardPackageRunner("npx", args, big)
	if err != nil || len(out) != len(big)+len(npmOfflineEnv) {
		t.Fatalf("big env: len %d err %v", len(out), err)
	}
	if len(big) != 5000 {
		t.Fatal("the input map was written")
	}
	out, err = guardPackageRunner("npx", args, map[string]string{"npm_config_offline": "x"})
	if err == nil {
		t.Fatalf("npm_config_ override accepted: %v", out)
	}
}
