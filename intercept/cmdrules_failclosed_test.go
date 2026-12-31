package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// memInterceptor returns an interceptor over the given rules without a database.
func memInterceptor(hostShell bool, rules ...db.InterceptRule) *Interceptor {
	i := &Interceptor{pending: newPendingManager(), hostShell: hostShell}
	for k, r := range rules {
		r.ID = int64(k + 1)
		r.Enabled = true
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			cr.re = regexp.MustCompile(r.Pattern)
		}
		i.cached = append(i.cached, cr)
	}
	i.enabledTools = map[string]bool{"Bash": true, "shell_open": true, "shell_send": true}
	return i
}

func denyRule(name, pattern string) db.InterceptRule {
	return db.InterceptRule{Name: name, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern, Action: "deny"}
}

// undecodable are commands whose program or text cannot be determined statically.
var undecodable = []string{
	"$x -rf ./x",
	"$(printf r)m -rf ./x",
	"`echo rm` -rf ./x",
	"echo 'unterminated",
	"/bin/r? -rf ./x",
	"base64 -d payload.txt | sh",
}

// With ARTEX_SANDBOX=off the command runs on the ARTEX host: a deny rule that cannot
// be evaluated against the decoded command fails closed with its own action.
func TestUndecodableCommandFailsClosedOnHostShell(t *testing.T) {
	i := memInterceptor(true, denyRule("no-nmap", `\bnmap\b`))
	for _, cmd := range undecodable {
		dec, ok := i.Match("Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != "no-nmap" {
			t.Errorf("%q: want fail-closed deny by no-nmap, got matched=%v %+v", cmd, ok, dec)
			continue
		}
		if !strings.Contains(dec.Message, "could not be fully decoded") {
			t.Errorf("%q: fail-closed message should explain why, got %q", cmd, dec.Message)
		}
	}
	// An ask rule fails closed to a human decision, not silently to allow.
	ask := denyRule("ask-nmap", `\bnmap\b`)
	ask.Action = "ask"
	i = memInterceptor(true, ask)
	if dec, ok := i.Match("Bash", bashInput("$x -sV 127.0.0.1")); !ok || dec.Action != "ask" {
		t.Errorf("ask rule: want fail-closed ask, got matched=%v %+v", ok, dec)
	}
	// shell_send carries the command in text, shell_open in command.
	i = memInterceptor(true, denyRule("no-nmap", `\bnmap\b`))
	in, _ := json.Marshal(map[string]string{"text": "$x -sV\n"})
	if dec, ok := i.Match("shell_send", in); !ok || dec.Action != "deny" {
		t.Errorf("shell_send: want fail-closed deny, got matched=%v %+v", ok, dec)
	}
	if dec, ok := i.Match("shell_open", bashInput("n{map,} -sV 127.0.0.1")); !ok || dec.Action != "deny" {
		t.Errorf("shell_open brace: want deny, got matched=%v %+v", ok, dec)
	}
}

// In the default ARTEX_SANDBOX=required mode commands run in the task worker, and an
// undecodable command keeps the previous behaviour (raw-text rules only) instead of
// failing closed, so worker commands are not broken by the decoder's limits.
func TestUndecodableCommandKeepsRawMatchingInWorkerMode(t *testing.T) {
	i := memInterceptor(false, denyRule("no-nmap", `\bnmap\b`))
	for _, cmd := range undecodable {
		if dec, ok := i.Match("Bash", bashInput(cmd)); ok {
			t.Errorf("%q: worker mode should not fail closed, got %+v", cmd, dec)
		}
	}
	// Decoded forms still apply in worker mode.
	if dec, ok := i.Match("Bash", bashInput("n{map,} -sV 127.0.0.1")); !ok || dec.Action != "deny" {
		t.Errorf("brace in worker mode: want deny, got matched=%v %+v", ok, dec)
	}
}

// Decodable legitimate commands never fail closed, even on the host shell.
func TestLegitimateCommandsDecodeOnHostShell(t *testing.T) {
	i := memInterceptor(true, denyRule("no-nmap", `\bnmap\b`))
	for _, cmd := range legitimateCommands {
		if strings.Contains(cmd, "nmap") {
			continue
		}
		if dec, ok := i.Match("Bash", bashInput(cmd)); ok {
			t.Errorf("%q: legitimate command refused on the host shell: %+v", cmd, dec)
		}
	}
}

// Other tools and non-command inputs are matched on the raw input only, and never
// fail closed.
func TestNonShellToolsAreNotDecoded(t *testing.T) {
	i := memInterceptor(true, denyRule("no-rm", `\brm\b`))
	in, _ := json.Marshal(map[string]string{"file_path": "./a.txt", "content": "r{m,} $x 'unterminated"})
	if dec, ok := i.Match("Write", in); ok {
		t.Errorf("Write content must not be shell-decoded, got %+v", dec)
	}
	if dec, ok := i.Match("Bash", []byte(`{"command": 12}`)); ok {
		t.Errorf("non-string command must not fail closed, got %+v", dec)
	}
}

// An allow rule never matches a decoded form: decoding must not turn a call a lower
// deny rule refuses into an allowed one.
func TestAllowRulesDoNotSeeDecodedForms(t *testing.T) {
	allow := db.InterceptRule{Name: "allow-safe", Priority: 200, MatchTarget: "tool_input", MatchType: "string", Pattern: "rm -rf ./safe", Action: "allow"}
	i := memInterceptor(false, allow, denyRule("no-rm-rf", `\brm\b.*-rf`))
	dec, ok := i.Match("Bash", bashInput("r{m,} -rf ./safe"))
	if !ok || dec.Action != "deny" || dec.RuleName != "no-rm-rf" {
		t.Fatalf("want deny by no-rm-rf, got matched=%v %+v", ok, dec)
	}
	// The raw text still selects the allow rule as before.
	if dec, ok := i.Match("Bash", bashInput("rm -rf ./safe")); !ok || dec.Action != "allow" {
		t.Fatalf("raw allow: got matched=%v %+v", ok, dec)
	}
}

// Match runs concurrently on every tool call while rule edits invalidate the cache.
func TestMatchWithDecodingIsRaceFree(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	i := New(pg)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for k := 0; k < 30; k++ {
				cmd := commandBypassCases[(g+k)%len(commandBypassCases)].cmd
				if dec, ok := i.Match("Bash", bashInput(cmd)); !ok || dec.Action != "deny" {
					t.Errorf("concurrent %q: want deny, got matched=%v %+v", cmd, ok, dec)
				}
				if g%4 == 0 {
					i.Invalidate()
				}
			}
		}(g)
	}
	wg.Wait()
}
