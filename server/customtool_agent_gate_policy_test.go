package server

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
)

// The decisions of the agent path's gate, with a scripted policy (no database).

func stubGateServer(t *testing.T, p *stubPolicy) *Server {
	t.Helper()
	stubTestToolPolicy(t, p)
	return dbLessServer(t)
}

func TestAgentCustomCallGateDecisions(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	exec := func() map[string]any {
		return map[string]any{"method": "POST", "url": "http://svc:" + boundaryMarker + "@" + lab.Host() + "/echo", "headers": map[string]string{"Authorization": "Bearer " + boundaryMarker}, "body": "stored-" + boundaryMarker + "-{v}"}
	}
	call := func(s *Server) toolOut {
		return customToolCall(t, s, ctx, "gate_tool", "http", exec(), gateSchema("v"), map[string]any{"v": "p"})
	}
	t.Run("deny: refused, nothing sent, recorded masked, whatever the list says", func(t *testing.T) {
		for _, enabled := range []bool{false, true} {
			lab.Reset()
			p := &stubPolicy{rules: map[string]string{"stored-": "deny"}, enabled: enabled}
			requireIntercepted(t, call(stubGateServer(t, p)))
			requireNoHits(t, "the lab", lab)
			if len(p.logged) != 1 || !strings.HasPrefix(p.logged[0], "denied gate_tool ") {
				t.Fatalf("enabled=%v: logged %q", enabled, p.logged)
			}
			if strings.Contains(p.logged[0], boundaryMarker) {
				t.Fatalf("the audit form carries a stored credential: %q", p.logged[0])
			}
			if len(p.judged) != 0 {
				t.Fatalf("the AI judge ran for the gate: %q", p.judged)
			}
		}
	})
	t.Run("the rules see the JSON and the decoded text of the operation, under the key and the built-in name", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{rules: map[string]string{"zzz-no-match": "deny"}}
		requireRan(t, call(stubGateServer(t, p)))
		if len(p.matched) != 1 || !strings.HasPrefix(p.matched[0], "gate_tool ") {
			t.Fatalf("matched %q", p.matched)
		}
		var sawJSON, sawText bool
		for _, in := range p.seenInputs {
			sawJSON = sawJSON || strings.HasPrefix(in, `{"body":`)
			sawText = sawText || strings.HasPrefix(in, "method: \"POST\"\nurl: http://svc:")
		}
		if !sawJSON || !sawText {
			t.Fatalf("renderings seen: %q", p.seenInputs)
		}
	})
	t.Run("ask: rejected is refused, approved runs; the approval shows no stored credential", func(t *testing.T) {
		for _, approve := range []bool{false, true} {
			lab.Reset()
			p := &stubPolicy{rules: map[string]string{"stored-": "ask"}, askOK: approve}
			got := call(stubGateServer(t, p))
			if len(p.asked) != 1 || strings.Contains(p.asked[0], boundaryMarker) || !strings.HasPrefix(p.asked[0], "gate_tool ") {
				t.Fatalf("approval record %q", p.asked)
			}
			if approve {
				requireRan(t, got)
				if len(lab.Hits()) != 1 {
					t.Fatalf("approved call sent %d request(s)", len(lab.Hits()))
				}
			} else {
				requireIntercepted(t, got)
				requireNoHits(t, "the lab", lab)
			}
		}
	})
	t.Run("allow keeps its meaning: the call runs, and a tool off the list is not recorded", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{rules: map[string]string{"stored-": "allow"}}
		requireRan(t, call(stubGateServer(t, p)))
		if len(p.logged) != 0 || len(p.asked) != 0 {
			t.Fatalf("logged=%q asked=%q", p.logged, p.asked)
		}
	})
	t.Run("an enabled key: the rule the guard already enforced on the parameters is not applied again", func(t *testing.T) {
		lab.Reset()
		// The parameter value and the rendered body both hold the text: one rule matches the call's own input (the
		// guard's view) and the rendered operation (the gate's view). The guard asked and was approved before Call.
		p := &stubPolicy{rules: map[string]string{"param-ask-me": "ask"}, enabled: true}
		s := stubGateServer(t, p)
		got := customToolCall(t, s, ctx, "gate_tool", "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "{v}"}, gateSchema("v"), map[string]any{"v": "param-ask-me"})
		requireRan(t, got)
		if len(p.asked) != 0 {
			t.Fatalf("the gate asked again for a rule the guard already enforced: %q", p.asked)
		}
	})
	t.Run("an enabled key: a different rule that only the rendered operation hits still applies", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{rules: map[string]string{"stored-": "deny"}, enabled: true}
		requireIntercepted(t, call(stubGateServer(t, p)))
		requireNoHits(t, "the lab", lab)
	})
	t.Run("rules that cannot be read: refused, nothing sent (fail closed)", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{readyErr: errors.New("db down")}
		got := call(stubGateServer(t, p))
		requireIntercepted(t, got)
		if !strings.Contains(got.Text, "unavailable") {
			t.Fatalf("text %q", got.Text)
		}
		requireNoHits(t, "the lab", lab)
	})
	t.Run("a server with no interceptor has no rules to apply (as for every tool)", func(t *testing.T) {
		lab.Reset()
		stubTestToolPolicy(t, nil)
		requireRan(t, call(dbLessServer(t)))
	})
	t.Run("no rule matches: runs", func(t *testing.T) {
		lab.Reset()
		requireRan(t, call(stubGateServer(t, &stubPolicy{})))
		if len(lab.Hits()) != 1 {
			t.Fatalf("lab got %d request(s)", len(lab.Hits()))
		}
	})
	t.Run("the undeclared-parameter refusal still comes first", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"stored-": "deny"}}
		got := customToolCall(t, stubGateServer(t, p), ctx, "gate_tool", "http", exec(), gateSchema("v"), map[string]any{"v": "p", "extra": "x"})
		if !got.IsError || !strings.Contains(got.Text, "does not declare") || len(p.matched) != 0 {
			t.Fatalf("text %q matched %q", got.Text, p.matched)
		}
	})
	t.Run("concurrent calls (-race)", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{rules: map[string]string{"deny-me": "deny"}}
		s := stubGateServer(t, p)
		var wg sync.WaitGroup
		for i := range 24 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v := "fine"
				if i%2 == 0 {
					v = "deny-me"
				}
				got := customToolCall(t, s, ctx, "gate_tool", "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "{v}"}, gateSchema("v"), map[string]any{"v": v})
				if (v == "deny-me") != got.IsError {
					t.Errorf("v=%s is_error=%v text=%q", v, got.IsError, credTrunc(got.Text))
				}
			}()
		}
		wg.Wait()
		if n := len(lab.Hits()); n != 12 {
			t.Fatalf("lab got %d request(s), want 12", n)
		}
	})
}

// The agent-path audit form for a command or a script holds the call's parameters, not the rendered template.
func TestAgentCustomCallAuditForCommandIsTheParameters(t *testing.T) {
	op := buildCustomOp("command", []byte(`{"command":"run --token `+boundaryMarker+` {x}"}`), map[string]any{"x": "val"})
	if strings.Contains(string(op.agentAudit), boundaryMarker) || !strings.Contains(string(op.agentAudit), "val") {
		t.Fatalf("agent audit %q", op.agentAudit)
	}
	if !strings.Contains(string(op.match), boundaryMarker) {
		t.Fatalf("the rules must see the rendered command: %q", op.match)
	}
}
