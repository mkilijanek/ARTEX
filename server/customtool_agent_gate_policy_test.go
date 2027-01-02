package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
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
	t.Run("an enabled key: an approval of the parameters does not stand for the rendered operation", func(t *testing.T) {
		lab.Reset()
		// The parameter value and the rendered body both hold the text: one rule matches the call's own input (the
		// guard's view) and the rendered operation (the gate's view). The guard asked and was approved before Call.
		p := &stubPolicy{rules: map[string]string{"param-ask-me": "ask"}, enabled: true, askOK: true}
		s := stubGateServer(t, p)
		got := customToolCall(t, s, ctx, "gate_tool", "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "{v}"}, gateSchema("v"), map[string]any{"v": "param-ask-me"})
		requireRan(t, got)
		if len(p.asked) != 1 || !strings.HasPrefix(p.asked[0], "gate_tool ") {
			t.Fatalf("the rendered operation was not asked about: %q", p.asked)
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
	t.Run("no interceptor: refused, nothing sent (fail closed)", func(t *testing.T) {
		lab.Reset()
		stubTestToolPolicy(t, nil)
		requireIntercepted(t, call(dbLessServer(t)))
		requireNoHits(t, "the lab", lab)
	})
	t.Run("a reload that fails after Ready is a refusal, not no match", func(t *testing.T) {
		lab.Reset()
		p := &stubPolicy{matchErr: errors.New("reload failed")}
		got := call(stubGateServer(t, p))
		requireIntercepted(t, got)
		if !strings.Contains(got.Text, "unavailable") {
			t.Fatalf("text %q", got.Text)
		}
		requireNoHits(t, "the lab", lab)
		// The same through the guard-dedupe match of an enabled key.
		q := &stubPolicy{rules: map[string]string{"stored-": "deny"}, enabled: true}
		q.matchErrAfter = 1
		q.matchErr = errors.New("reload failed")
		requireIntercepted(t, call(stubGateServer(t, q)))
	})
	t.Run("the approval shows the matched rule and a masked operation", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"stored-": "ask"}, askOK: false}
		call(stubGateServer(t, p))
		if len(p.asked) != 1 || !strings.Contains(p.asked[0], `"matched_rule":"stub:stored-"`) {
			t.Fatalf("approval record %q", p.asked)
		}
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

// The agent-path record of a command or a script shows the parameters, the matched rule and that the rendered text is
// hidden; the rules still see the rendered command.
func TestAgentCustomCallAuditForCommandIsTheParameters(t *testing.T) {
	op := buildCustomOp("command", []byte(`{"command":"run --token `+boundaryMarker+` {x}"}`), map[string]any{"x": "val"})
	rec := string(op.agentAuditFor("my rule"))
	if strings.Contains(rec, boundaryMarker) || !strings.Contains(rec, `"x":"val"`) || !strings.Contains(rec, `"matched_rule":"my rule"`) || !strings.Contains(rec, "rendered") || !strings.Contains(rec, "hidden") {
		t.Fatalf("agent audit %q", rec)
	}
	if !strings.Contains(string(op.match), boundaryMarker) {
		t.Fatalf("the rules must see the rendered command: %q", op.match)
	}
}

// The record of a stored url is masked by default: every stored path segment, query value and host label that is not a
// short plain word, a version or a short number, and the fragment. Parameter-supplied parts stay visible.
func TestAgentCustomCallAuditMasksStoredURLDefaultDeny(t *testing.T) {
	audit := func(tmpl string, params map[string]any) string {
		op := buildCustomOp("http", []byte(`{"method":"GET","url":"`+tmpl+`"}`), params)
		var m map[string]any
		if err := json.Unmarshal(op.agentAuditFor("r"), &m); err != nil {
			t.Fatal(err)
		}
		return m["url"].(string)
	}
	hidden := []struct{ name, tmpl, secret string }{
		{"the token of a bot url", "https://api.test/bot123456:AAH-SECRETtokenvalue_xyz/x", "AAH"},
		{"a 7 to 10 digit segment", "https://api.test/pin/1234567890/x", "1234567890"},
		{"a 32 character single-case token", "https://api.test/k/abcdefghijklmnopqrstuvwxyzabcdef/x", "abcdefghijklmnopqrstuvwxyzabcdef"},
		{"an upper-case single-case token", "https://api.test/k/ABCDEFGHIJKLMNOPQRST/x", "ABCDEFGHIJKLMNOPQRST"},
		{"a mixed-case token under 12 characters", "https://api.test/k/Abcdefghijk/x", "Abcdefghijk"},
		{"a passphrase of words", "https://api.test/correct-horse-battery-staple/x", "correct-horse"},
		{"a query value under an ordinary name", "https://api.test/x?k=SECRET2", "SECRET2"},
		{"a query value under a secret name", "https://api.test/x?token=SECRET3", "SECRET3"},
		{"a 12 letter path word", "https://api.test/abcdefghijkl/x", "abcdefghijkl"},
		{"a 16 letter path word", "https://api.test/abcdefghijklmnop/x", "abcdefghijklmnop"},
		{"a long query key", "https://api.test/x?abcdefghijklmnopqrst=1", "abcdefghijklmnopqrst"},
		{"an overlong version", "https://api.test/v123456789012345/x", "v123456789012345"},
		{"a fragment", "https://api.test/x#frag-SECRET4", "SECRET4"},
		{"a host label", "https://SECRETSUB.api.test/x", "SECRETSUB"},
		{"a digit host label", "https://k8f3a9.api.test/x", "k8f3a9"},
		{"userinfo", "https://svc:SECRET5@api.test/x", "SECRET5"},
	}
	for _, c := range hidden {
		t.Run("masked: "+c.name, func(t *testing.T) {
			got := audit(c.tmpl, nil)
			if strings.Contains(got, c.secret) || (c.name != "a fragment" && !strings.Contains(got, "********")) {
				t.Fatalf("a stored secret stayed visible: %q", got)
			}
		})
	}
	t.Run("shown: short words, versions, short numbers, the registered domain, keys", func(t *testing.T) {
		got := audit("https://www.api.test:8443/v1/users/42/notifications/repositories/v2.3?page=7&sort=asc", nil)
		if got != "https://www.api.test:8443/v1/users/42/notifications/repositories/v2.3?page=7&sort=asc" {
			t.Fatalf("plain url changed: %q", got)
		}
	})
	t.Run("shown: parameter-supplied parts of the path, query and host", func(t *testing.T) {
		got := audit("https://{sub}.api.test/v1/{id}/x?k={val}", map[string]any{"sub": "CALLSUB", "id": "bot9:SUPPLIED", "val": "SupplyVal"})
		for _, want := range []string{"CALLSUB.api.test", "/bot9:SUPPLIED/", "k=SupplyVal"} {
			if !strings.Contains(got, want) {
				t.Fatalf("parameter part masked: %q", got)
			}
		}
	})
	t.Run("the rules still see the real url", func(t *testing.T) {
		op := buildCustomOp("http", []byte(`{"method":"GET","url":"https://api.test/k/Abcdefghijk/x?k=SECRET2#f"}`), nil)
		if !strings.Contains(string(op.match), "Abcdefghijk") || !strings.Contains(string(op.text), "SECRET2") {
			t.Fatalf("match %q text %q", op.match, op.text)
		}
	})
}

// A stored tool proxy is a credential carrier in every spelling: nothing of its userinfo, path, query or fragment may
// reach the record (either one) or the log.
func TestCustomCallRecordMasksStoredProxy(t *testing.T) {
	const sentinel = "SENTINELpw0rd"
	proxies := []string{
		"http://user:" + sentinel + "@proxy.test:8080", "//user:" + sentinel + "@proxy.test:8080",
		"user:" + sentinel + "@proxy.test:8080", sentinel + "@proxy.test:8080", "socks5://" + sentinel + ":x@10.0.0.1:1080",
		"//a@b:" + sentinel + "@proxy.test", "http://user:12/" + sentinel + "@proxy.test", "http://u#" + sentinel + "@proxy.test",
		"http://u?" + sentinel + "@proxy.test", "http://u:" + sentinel + "%zz@proxy.test", "http:user:" + sentinel + "@proxy.test",
		"user:" + sentinel, "http://proxy.test:8080/" + sentinel + "?key=" + sentinel + "#" + sentinel,
		"http://" + sentinel + ".proxy.test:8080", " //user:" + sentinel + "@proxy.test ",
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	stubTestToolPolicy(t, &stubPolicy{rules: map[string]string{"api.test": "deny"}})
	for _, pr := range proxies {
		spec, _ := json.Marshal(map[string]any{"method": "GET", "url": "http://api.test/x", "proxy": pr})
		op := buildCustomOp("http", spec, nil)
		for name, rec := range map[string]string{"agent": string(op.agentAuditFor("r")), "test endpoint": string(op.audit)} {
			if strings.Contains(rec, sentinel) {
				t.Errorf("%q: the %s record holds the secret: %s", pr, name, rec)
			}
		}
		(&Server{}).gateCustomCall(t.Context(), "probe", "http", nil, spec, nil)
	}
	if strings.Contains(logs.String(), sentinel) {
		t.Fatalf("the log holds the secret: %s", logs.String())
	}
	if got := maskStoredProxy("//user:" + sentinel + "@proxy.test:8080/p"); got != "//********@proxy.test:8080" {
		t.Fatalf("masked form %q", got)
	}
}
