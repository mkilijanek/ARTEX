package intercept

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #889: an http custom tool's call is matched on its decoded fields as well as on its JSON, and one call can answer to
// several tool names. Rules are tried in priority order and the first match decides, as Match does.

// builtinDeleteMethod is the text of the built-in "Declaring the HTTP DELETE method in scripts" rule (db/db.go).
const builtinDeleteMethod = `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`

// builtinDropSQL is the text of the built-in "SQL DROP" rule (db/db.go).
const builtinDropSQL = `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`

func interceptorWith(rules ...db.InterceptRule) *Interceptor {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		c := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			c.re = regexp.MustCompile(r.Pattern)
		}
		out = append(out, c)
	}
	return &Interceptor{cached: out, pending: newPendingManager()}
}

func rule(action, target, typ, pattern string) db.InterceptRule {
	return db.InterceptRule{Name: action + ":" + pattern, Enabled: true, Action: action, MatchTarget: target, MatchType: typ, Pattern: pattern}
}

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The regression: the built-in DELETE rule does not match the JSON of a structured DELETE, and does match its decoded
// text. Before the fix only the JSON was matched.
func TestStructuredDeleteIsMatchedByTheBuiltinRule(t *testing.T) {
	i := interceptorWith(rule("deny", "tool_input", "regex", builtinDeleteMethod))
	for _, method := range []string{"DELETE", "delete", "Delete"} {
		call := map[string]any{"method": method, "url": "http://t.example/api/item/1"}
		asJSON := jsonOf(t, call)
		if _, ok := i.Match("WebFetch", asJSON); ok {
			t.Fatalf("the JSON form %s matched on its own: the premise of the bug has changed", asJSON)
		}
		text := HTTPCallText(method, "http://t.example/api/item/1", nil, "")
		if dec, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{asJSON, text}); !ok || dec.Action != "deny" {
			t.Fatalf("method %q: structured DELETE not matched: %+v %v", method, dec, ok)
		}
	}
	// Allowed use: the other methods are not DELETE.
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "HEAD"} {
		text := HTTPCallText(method, "http://t.example/api/item/1", map[string]string{"X-Note": "delete me later"}, "remove")
		if _, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{jsonOf(t, map[string]any{"method": method}), text}); ok {
			t.Fatalf("method %s was matched as DELETE", method)
		}
	}
}

// Every field is matched on its decoded text: a newline, a quote or a backslash in the url, a header or the body is
// escaped in the JSON and broke rules written against the text the tool sends.
func TestStructuredFieldsAreMatchedDecoded(t *testing.T) {
	i := interceptorWith(rule("deny", "tool_input", "regex", builtinDropSQL))
	cases := []struct {
		name           string
		url, body, hdr string
	}{
		{"body with a newline between the words", "http://t.example/q", "DROP\nTABLE users", ""},
		{"body with a tab", "http://t.example/q", "drop\ttable users", ""},
		{"header value with a tab", "http://t.example/q", "", "DROP\tTABLE x"},
		{"body with a quote before", "http://t.example/q", `"; DROP` + "\n" + `TABLE x`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hdrs := map[string]string{}
			if c.hdr != "" {
				hdrs["X-Q"] = c.hdr
			}
			call := map[string]any{"method": "POST", "url": c.url, "headers": hdrs, "body": c.body}
			if _, ok := i.Match("WebFetch", jsonOf(t, call)); ok {
				t.Fatalf("the JSON form matched on its own")
			}
			text := HTTPCallText("POST", c.url, hdrs, c.body)
			if _, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{jsonOf(t, call), text}); !ok {
				t.Fatalf("the decoded text was not matched: %q", text)
			}
		})
	}
	t.Run("a clean operation matches nothing", func(t *testing.T) {
		text := HTTPCallText("POST", "http://t.example/q", map[string]string{"X-Q": "select 1"}, "hello")
		if _, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{[]byte(`{"method":"POST"}`), text}); ok {
			t.Fatal("matched")
		}
	})
}

// HTTPCallText is deterministic and carries every field once.
func TestHTTPCallTextShape(t *testing.T) {
	got := string(HTTPCallText("PUT", "http://t.example/a?b=1", map[string]string{"B-Hdr": "2", "A-Hdr": "1"}, "payload\nline2"))
	want := "method: \"PUT\"\nurl: http://t.example/a?b=1\nA-Hdr: 1\nB-Hdr: 2\nbody: payload\nline2\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// MatchCall: priority order across names and renderings, the first match decides, and a rule of the other target does
// not match by accident.
func TestMatchCallPriorityAndTargets(t *testing.T) {
	i := interceptorWith(
		rule("allow", "tool_name", "exact", "trusted_tool"), // highest priority first, as the cache holds them
		rule("deny", "tool_input", "contains", "FORBIDDEN"),
		rule("ask", "tool_name", "contains", "Bash"),
	)
	in := [][]byte{[]byte(`{"command":"FORBIDDEN"}`)}
	t.Run("an allow rule first decides for the tool's own key", func(t *testing.T) {
		if dec, ok, _ := i.MatchCall([]string{"trusted_tool", "Bash"}, in); !ok || dec.Action != "allow" {
			t.Fatalf("%+v %v", dec, ok)
		}
	})
	t.Run("the deny rule decides when the allow rule does not match", func(t *testing.T) {
		if dec, ok, _ := i.MatchCall([]string{"other_tool", "Bash"}, in); !ok || dec.Action != "deny" {
			t.Fatalf("%+v %v", dec, ok)
		}
	})
	t.Run("a tool_name rule matches any of the names", func(t *testing.T) {
		if dec, ok, _ := i.MatchCall([]string{"other_tool", "Bash"}, [][]byte{[]byte(`{}`)}); !ok || dec.Action != "ask" {
			t.Fatalf("%+v %v", dec, ok)
		}
	})
	t.Run("a tool_input rule is not matched against a name, and a tool_name rule not against an input", func(t *testing.T) {
		j := interceptorWith(rule("deny", "tool_input", "contains", "Bash"), rule("deny", "tool_name", "contains", "SECRETPAYLOAD"))
		if _, ok, _ := j.MatchCall([]string{"Bash"}, [][]byte{[]byte(`SECRETPAYLOAD`)}); ok {
			t.Fatal("a rule matched the wrong subject")
		}
	})
	t.Run("no names and no inputs match nothing", func(t *testing.T) {
		if _, ok, _ := i.MatchCall(nil, nil); ok {
			t.Fatal("matched")
		}
	})
	t.Run("Match is MatchCall of one name and one input", func(t *testing.T) {
		a, aok := i.Match("Bash", []byte(`{}`))
		b, bok, _ := i.MatchCall([]string{"Bash"}, [][]byte{[]byte(`{}`)})
		if aok != bok || a.RuleName != b.RuleName || a.Action != b.Action {
			t.Fatalf("%+v/%v vs %+v/%v", a, aok, b, bok)
		}
	})
}

// A method override replaces the method an origin acts on: the structured matcher sees each as a method line, so the
// built-in DELETE rule matches them (#1014 review). Reintroduction table over every supported form.
func TestMethodOverrideIsMatchedAsTheEffectiveMethod(t *testing.T) {
	i := interceptorWith(rule("deny", "tool_input", "regex", builtinDeleteMethod))
	const u = "http://t.example/api/item/1"
	hit := []struct {
		name    string
		url     string
		headers map[string]string
		body    string
	}{
		{"X-HTTP-Method-Override", u, map[string]string{"X-HTTP-Method-Override": "DELETE"}, ""},
		{"X-Method-Override lower case name and value", u, map[string]string{"x-method-override": "delete"}, ""},
		{"X-HTTP-Method", u, map[string]string{"X-HTTP-Method": " Delete "}, ""},
		{"X-Method", u, map[string]string{"X-Method": "DELETE"}, ""},
		{"a comma list", u, map[string]string{"X-HTTP-Method-Override": "GET, DELETE"}, ""},
		{"a semicolon list in a form body", u, nil, "_method=put%3Bdelete"},
		{"_method in the query", u + "?_method=delete", nil, ""},
		{"_method in a form body", u, nil, "a=1&_method=DELETE"},
		{"method in a form body", u, nil, "method=DELETE"},
		{"method in a JSON body", u, nil, `{"method":"DELETE"}`},
		{"_method in a JSON body", u, nil, `{"x":1,"_method":"delete"}`},
	}
	for _, c := range hit {
		t.Run(c.name, func(t *testing.T) {
			raw := jsonOf(t, map[string]any{"method": "POST", "url": c.url, "headers": c.headers, "body": c.body})
			if _, ok := i.Match("WebFetch", raw); ok {
				t.Fatalf("the JSON form matched on its own: %s", raw)
			}
			text := HTTPCallText("POST", c.url, c.headers, c.body)
			if _, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{raw, text}); !ok {
				t.Fatalf("override not matched: %q", text)
			}
		})
	}
	miss := []struct {
		name    string
		headers map[string]string
		body    string
	}{
		{"override to GET", map[string]string{"X-HTTP-Method-Override": "GET"}, ""},
		{"a header that merely mentions delete", map[string]string{"X-Note": "DELETE"}, ""},
		{"a JSON value under another key", nil, `{"name":"DELETE"}`},
		{"a form value under another key", nil, "action=DELETE"},
		{"a body that is only text", nil, "please delete this"},
	}
	for _, c := range miss {
		t.Run("no match: "+c.name, func(t *testing.T) {
			text := HTTPCallText("POST", u, c.headers, c.body)
			if _, ok, _ := i.MatchCall([]string{"WebFetch"}, [][]byte{[]byte(`{"method":"POST"}`), text}); ok {
				t.Fatalf("matched as DELETE: %q", text)
			}
		})
	}
}
