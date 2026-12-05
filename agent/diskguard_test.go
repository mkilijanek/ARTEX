package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/diskguard"
)

type stubBash struct {
	actool.CoreTool
	called bool
}

func (s *stubBash) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	s.called = true
	return actool.Result{}, nil
}

func TestHeavyToolRefusalOffMode(t *testing.T) {
	orig := diskGate
	defer func() { diskGate = orig }()
	asked := 0
	diskGate = func(what string) string { asked++; return "Error: refusing to start " + what }

	for _, c := range []struct {
		cmd   string
		heavy bool
	}{
		{"bbot -t example.com -p subdomain-enum", true},
		{"cd /x && playwright install chromium", true},
		{"wget https://x/y.iso", true},
		{"curl -O https://x/y", true},
		{"curl -sL https://x/y -o out.bin", true},
		{"git clone https://x/y", true},
		{"/usr/local/bin/bbot -t a.com", true},
		{"(bbot -t a.com); echo x", true},
		{"\"$HOME/.local/bin/bbot\" -t a.com", true},
		{"bbot -s example.com -m wayback -n x --no-deps", true},
		{"ls -la", false},
		{"curl -s https://x/api", false},
		{"echo bbotless", false},
	} {
		msg := heavyToolRefusal(json.RawMessage(`{"command":` + mustJSON(c.cmd) + `}`))
		if c.heavy && !strings.Contains(msg, "refusing") {
			t.Errorf("%q should be gated", c.cmd)
		}
		if !c.heavy && msg != "" {
			t.Errorf("%q should not be gated", c.cmd)
		}
	}
	if asked != 10 {
		t.Fatalf("probe ran %d times, want only for heavy commands (10)", asked)
	}

	stub := &stubBash{}
	tool := &sandboxBashTool{CoreTool: stub}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"command":"bbot -t a.com"}`), nil)
	if err != nil || stub.called || !res.IsError {
		t.Fatalf("heavy tool under pressure must be refused without running: err=%v called=%v res=%+v", err, stub.called, res)
	}
	diskGate = func(string) string { return "" }
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"command":"bbot -t a.com"}`), nil); err != nil || !stub.called {
		t.Fatalf("heavy tool with space must run: %v", err)
	}
}

func TestDiskGateFailsOpenOnStatError(t *testing.T) {
	if msg := diskguard.Gate(func(string) (uint64, uint64, error) { return 0, 0, context.Canceled }, []string{"/"}, diskguard.DefaultThresholds(), "bbot"); msg != "" {
		t.Fatal(msg)
	}
}

func mustJSON(s string) string { b, _ := json.Marshal(s); return string(b) }
