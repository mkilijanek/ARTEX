//go:build unix

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// TestMCPStdioHelperProcess is not a test: the tests below re-run the test binary with
// ARTEX_TEST_MCP_HELPER=1 so it acts as a minimal MCP stdio server (initialize, tools/list).
func TestMCPStdioHelperProcess(t *testing.T) {
	if os.Getenv("ARTEX_TEST_MCP_HELPER") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var req map[string]any
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		id, hasID := req["id"]
		if !hasID {
			continue
		}
		var result any
		switch req["method"] {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echoes", "inputSchema": map[string]any{"type": "object"}}}}
		default:
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "method not found"}})
			continue
		}
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	os.Exit(0)
}

// TestConnectStdioMCPAgainstTheRealSDKClient runs ARTEX's spawn function against the real SDK stdio
// client (isolation off, no sandbox): the handshake and tools/list work, the tool carries the SDK's
// mcp__<server>__<tool> name, and Close returns nil. Norma v0.23.0 made Close of a backend-started
// server return an error when termination is unconfirmed; ARTEX starts no backend, so a local
// process must keep closing cleanly (discoverAndCacheMCP and the session assembly rely on that).
func TestConnectStdioMCPAgainstTheRealSDKClient(t *testing.T) {
	t.Setenv("ARTEX_TEST_MCP_HELPER", "1")
	args, _ := json.Marshal([]string{"-test.run=^TestMCPStdioHelperProcess$"})
	m := &db.MCPServer{Name: "real", Transport: "stdio", Command: os.Args[0], Args: args, Env: json.RawMessage(`{}`)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := connectMCP(ctx, m)
	if err != nil {
		t.Fatalf("connectMCP: %v", err)
	}
	ts, err := cl.Tools(ctx)
	if err != nil || len(ts) != 1 || ts[0].Name() != "mcp__real__echo" {
		t.Fatalf("tools = %v, err = %v", ts, err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close of a local stdio server must return nil, got %v", err)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("second Close (idempotent) = %v", err)
	}
}
