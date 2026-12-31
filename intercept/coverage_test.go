package intercept

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// sendInput is the guard's decoded shell_send form: the text the call really types.
func sendInput(text string) []byte {
	b, _ := json.Marshal(map[string]string{"session_id": "s1", "text": text})
	return b
}

// MatchRestrictive takes Match's decoded, fail-closed path for deny and ask rules (#904): typed text is matched on
// its decoded command forms, an undecodable command takes the rule's action, and allow rules never decide.
func TestMatchRestrictiveDecodesTypedText(t *testing.T) {
	allowAll := db.InterceptRule{Name: "allow-all", Priority: 200, MatchTarget: "tool_input", MatchType: "regex", Pattern: `.`, Action: "allow"}
	i := memInterceptor(allowAll, denyRule("no-nmap", `\bnmap\b`))
	cases := []struct {
		text string
		deny bool
	}{
		{"nmap -sV 127.0.0.1\r", true},      // raw match
		{"'nm'ap -sV 127.0.0.1\r", true},    // quoting: decoded form only
		{"n\\map -sV 127.0.0.1\r", true},    // backslash: decoded form only
		{"bash -c 'nmap -sV x'\r", true},    // wrapper
		{"$x -sV 127.0.0.1\r", true},        // program unknown until run time: the rule's action
		{"echo 'unterminated\r", true},      // unbalanced quoting
		{"ls -la\r", false},                 // legitimate
		{"echo nmapper is a word\r", false}, // not the program
	}
	for _, c := range cases {
		dec, ok := i.MatchRestrictive("shell_send", sendInput(c.text))
		if c.deny && (!ok || dec.Action != "deny") {
			t.Errorf("%q: want deny, got matched=%v %+v", c.text, ok, dec)
		}
		if !c.deny && ok {
			t.Errorf("%q: want no restrictive match, got %+v", c.text, dec)
		}
	}
}

// A rule set that cannot be read denies the decoded call instead of letting it through (it failed open before).
func TestMatchRestrictiveFailsClosedOnRuleLoadError(t *testing.T) {
	pg := openAskDB(t)
	i := New(pg)
	pg.Close() // every statement now fails
	dec, ok := i.MatchRestrictive("shell_send", sendInput("ls\r"))
	if !ok || dec.Action != "deny" {
		t.Fatalf("rule load error: want deny, got matched=%v %+v", ok, dec)
	}
}

func TestMatchRestrictiveIsRaceFree(t *testing.T) {
	i := memInterceptor(denyRule("no-nmap", `\bnmap\b`))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 50; k++ {
				if dec, ok := i.MatchRestrictive("shell_send", sendInput("'nm'ap x\r")); !ok || dec.Action != "deny" {
					t.Errorf("concurrent: got matched=%v %+v", ok, dec)
				}
			}
		}()
	}
	wg.Wait()
}
