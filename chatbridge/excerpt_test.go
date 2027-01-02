package chatbridge

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Reintroduction table for GHSA-hx8x: every shape in which a credential hides inside serialized tool input. Masking
// the serialized text with a pattern (the old approach) fails most rows; each row must stay masked.
func TestApprovalExcerptMasksEveryEncodingOfASecret(t *testing.T) {
	const taskSecret = `pa"ss-W0rd\9`
	inner := mustJSON(t, map[string]any{"Auth": map[string]any{"PassWord": "S-NESTED"}})
	cases := []struct {
		name, in string
		leaks    []string
	}{
		{"plain key", mustJSON(t, map[string]string{"password": "S-PLAIN"}), []string{"S-PLAIN"}},
		{"mixed-case key", mustJSON(t, map[string]string{"ApiKey": "S-MIXED"}), []string{"S-MIXED"}},
		{"non-string secret value", `{"token":{"a":"S-OBJ","b":[1,2]}}`, []string{"S-OBJ"}},
		{"numeric secret value", `{"pin_code":1,"auth":987654}`, []string{"987654"}},
		{"escaped JSON in a command", mustJSON(t, map[string]string{"command": `curl -d '{"password":"S-ESC"}' http://127.0.0.1:9/`}), []string{"S-ESC"}},
		{"double-encoded", mustJSON(t, map[string]string{"body": inner}), []string{"S-NESTED"}},
		{"triple-encoded", mustJSON(t, map[string]string{"b": mustJSON(t, map[string]string{"c": mustJSON(t, map[string]string{"client_secret": "S-TRIPLE"})})}), []string{"S-TRIPLE"}},
		{"double-escaped in prose", mustJSON(t, map[string]string{"command": `echo "{\"api_key\":\"S-DBL\"}"`}), []string{"S-DBL"}},
		{"header map", mustJSON(t, map[string]any{"headers": map[string]string{"Authorization": "Bearer S-HDR1", "COOKIE": "sid=S-HDR2", "x-api-key": "S-HDR3"}}), []string{"S-HDR1", "S-HDR2", "S-HDR3"}},
		{"header line in a string", mustJSON(t, map[string]any{"headers": []string{"Proxy-Authorization: Basic S-HDR4"}}), []string{"S-HDR4"}},
		{"name/value pair", mustJSON(t, []map[string]string{{"Name": "Set-Cookie", "Value": "S-PAIR"}}), []string{"S-PAIR"}},
		{"secret in a key", `{"S-KEY-` + "Correct-Horse-9" + `":1}`, []string{"Correct-Horse-9"}},
		{"task credential", mustJSON(t, map[string]string{"command": "login admin Correct-Horse-9"}), []string{"Correct-Horse-9"}},
		{"task credential with a quote", mustJSON(t, map[string]string{"note": "pw " + taskSecret}), []string{"W0rd"}},
		{"task credential with a quote, encoded twice", mustJSON(t, map[string]string{"cmd": "curl -d '" + mustJSON(t, map[string]string{"x": taskSecret}) + "'"}), []string{"W0rd"}},
		// Review of #903 (G1): every row below reached the chat with the excerpt marked complete.
		{"short key pass", `{"user":"admin","pass":"S-PASS"}`, []string{"S-PASS"}},
		{"short key pw", `{"user":"admin","PW":"S-PW"}`, []string{"S-PW"}},
		{"key with a space", `{"Api Key":"S-SPACE"}`, []string{"S-SPACE"}},
		{"key with a dash", `{"api-key":"S-DASH"}`, []string{"S-DASH"}},
		{"key upper snake", `{"API_KEY":"S-SNAKE"}`, []string{"S-SNAKE"}},
		{"key with a zero-width space", "{\"pass\u200bword\":\"S-ZW\"}", []string{"S-ZW"}},
		{"key with a bidi control", "{\"pass\u202eword\":\"S-BIDI\"}", []string{"S-BIDI"}},
		{"key in fullwidth letters", "{\"\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\":\"S-FULL\"}", []string{"S-FULL"}},
		{"key with long s", "{\"pa\u017f\u017fword\":\"S-LONGS\"}", []string{"S-LONGS"}},
		{"unterminated quote", mustJSON(t, map[string]string{"command": `echo password="S-UNTERM tail`}), []string{"S-UNTERM", "tail"}},
		{"unterminated escaped quote", mustJSON(t, map[string]string{"command": `echo {\"password\":\"S-UNESC tail`}), []string{"S-UNESC", "tail"}},
		{"multi-line quoted value", mustJSON(t, map[string]string{"command": "echo password=\"S-ML1\nS-ML2\" done"}), []string{"S-ML1", "S-ML2"}},
		{"unterminated multi-line quoted value", mustJSON(t, map[string]string{"command": "echo password=\"S-UML1\nS-UML2\nmore"}), []string{"S-UML1", "S-UML2", "more"}},
		// G1 delta probes (#903 @9b055b09): quoted flag values that span lines.
		{"curl --password multi-line", mustJSON(t, map[string]string{"command": "curl --password \"S1A\nS1B\" x"}), []string{"S1A", "S1B"}},
		{"mysql -p\"…\" multi-line", mustJSON(t, map[string]string{"command": "mysql -u r -p\"S2A\nS2B\" db"}), []string{"S2A", "S2B"}},
		{"sshpass -p multi-line", mustJSON(t, map[string]string{"command": "sshpass -p \"S3A\nS3B\" ssh h"}), []string{"S3A", "S3B"}},
		{"redis-cli -a multi-line", mustJSON(t, map[string]string{"command": "redis-cli -a \"S4A\nS4B\""}), []string{"S4A", "S4B"}},
		{"/p: multi-line", mustJSON(t, map[string]string{"command": "net use /p:\"S5A\nS5B\""}), []string{"S5A", "S5B"}},
		{"curl -u multi-line", mustJSON(t, map[string]string{"command": "curl -u \"user:S6A\nS6B\" x"}), []string{"S6A", "S6B"}},
		{"--token single-quoted multi-line", mustJSON(t, map[string]string{"command": "tool --token 'S7A\nS7B' x"}), []string{"S7A", "S7B"}},
		{"mysql -p word with a quoted part", mustJSON(t, map[string]string{"command": "mysql -pab\"S8A c\nS8B\" db"}), []string{"S8A", "S8B"}},
		{"smbclient -U quoted multi-line", mustJSON(t, map[string]string{"command": "smbclient -U \"admin%S9A\nS9B\" //h/c"}), []string{"S9A", "S9B"}},
		{"auth header quoted multi-line", mustJSON(t, map[string]string{"command": "curl -H 'Authorization: Basic S10A\nS10B' x"}), []string{"S10A", "S10B"}},
		{"session id quoted multi-line", mustJSON(t, map[string]string{"command": "PHPSESSID=\"S11A\nS11B\" x"}), []string{"S11A", "S11B"}},
		{"unterminated quoted flag", mustJSON(t, map[string]string{"command": "tool --secret \"S12A\nS12B\nrest"}), []string{"S12A", "S12B", "rest"}},
		{"lazy match across pairs", mustJSON(t, map[string]string{"command": `password="S8 open and token=\"S9 x`}), []string{"S8", "S9"}},
		{"mysql -p", mustJSON(t, map[string]string{"command": "mysql -u root -pS-MYSQL db"}), []string{"S-MYSQL"}},
		{"mysqldump -p quoted", mustJSON(t, map[string]string{"command": "mysqldump -h 127.0.0.1 -p'S-DUMP x' db"}), []string{"S-DUMP"}},
		{"--password value", mustJSON(t, map[string]string{"command": "tool --password S-LONGFLAG --verbose"}), []string{"S-LONGFLAG"}},
		{"--password=value", mustJSON(t, map[string]string{"command": "wget --http-password=S-EQ http://127.0.0.1:9/"}), []string{"S-EQ"}},
		{"PGPASSWORD", mustJSON(t, map[string]string{"command": "PGPASSWORD=S-PG psql -h 127.0.0.1"}), []string{"S-PG"}},
		{"sshpass -p", mustJSON(t, map[string]string{"command": "sshpass -p S-SSHPASS ssh admin@127.0.0.1"}), []string{"S-SSHPASS"}},
		{"hydra -p", mustJSON(t, map[string]string{"command": "hydra -l admin -p S-HYDRA 127.0.0.1 ssh"}), []string{"S-HYDRA"}},
		{"redis-cli -a", mustJSON(t, map[string]string{"command": "redis-cli -h 127.0.0.1 -a S-REDIS ping"}), []string{"S-REDIS"}},
		{"xfreerdp /p:", mustJSON(t, map[string]string{"command": "xfreerdp /u:admin /p:S-RDP /v:127.0.0.1"}), []string{"S-RDP"}},
		{"smbclient -U user%pass", mustJSON(t, map[string]string{"command": "smbclient //127.0.0.1/c -U admin%S-SMB"}), []string{"S-SMB"}},
		{"impacket user:pass@host", mustJSON(t, map[string]string{"command": "secretsdump.py lab/admin:S-IMPK@127.0.0.1"}), []string{"S-IMPK"}},
		{"Authorization Basic", mustJSON(t, map[string]string{"command": "curl -H 'Authorization: Basic S-BASIC1234' http://127.0.0.1:9/"}), []string{"S-BASIC1234"}},
		{"URL userinfo", mustJSON(t, map[string]string{"url": "http://admin:S-URLPW@127.0.0.1:9/"}), []string{"S-URLPW"}},
		{"secret with a zero-width space", mustJSON(t, map[string]string{"note": "pw is Correct-\u200bHorse-9"}), []string{"Horse"}},
		{"bearer token", mustJSON(t, map[string]string{"command": "curl -H 'X: y' --oauth2-bearer x; echo Bearer S-BEARER-123456"}), []string{"S-BEARER-123456"}},
	}
	secrets := []string{"Correct-Horse-9", taskSecret}
	for _, c := range cases {
		out, complete := ApprovalExcerpt([]byte(c.in), secrets, 0)
		for _, leak := range c.leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked in %q", c.name, leak, out)
			}
		}
		if complete {
			t.Errorf("%s: a masked excerpt is reported complete: %q", c.name, out)
		}
		if out == "" {
			t.Errorf("%s: masked input lost its excerpt", c.name)
		}
	}
}

func TestApprovalExcerptKeepsOrdinaryInput(t *testing.T) {
	for _, in := range []string{
		`{"command":"nmap -sV 127.0.0.1","description":"service scan of the lab host"}`,
		`{"url":"https://target.example/login","method":"GET"}`,
		`{"file_path":"/tmp/report.json","content":"{\"findings\":[1,2]}"}`,
		`{"count":3,"dry_run":false,"note":null}`,
		`{"command":"nmap -p 80,443 -sV 127.0.0.1","bypass_cache":false}`,
		`{"command":"ssh -p 2222 admin@127.0.0.1","description":"spin up the compass check"}`,
	} {
		out, complete := ApprovalExcerpt([]byte(in), []string{"Correct-Horse-9"}, 0)
		if !complete || out == "" {
			t.Errorf("ordinary input marked incomplete: %q -> %q", in, out)
		}
		var a, b any
		if json.Unmarshal([]byte(in), &a) != nil || json.Unmarshal([]byte(out), &b) != nil || mustJSON(t, a) != mustJSON(t, b) {
			t.Errorf("ordinary input changed: %q -> %q", in, out)
		}
	}
}

// GHSA-6rjm: anything that hides part of the input says so through complete=false.
func TestApprovalExcerptReportsEveryLoss(t *testing.T) {
	cases := []struct{ name, in string }{
		{"cookie header swallowing the rest", `{"command":"curl -H 'cookie: a=b' http://127.0.0.1:9/ && echo tail"}`},
		{"fenced code", "{\"command\":\"```rm -rf /tmp/x```\"}"},
		{"indented code", `{"text":"see\n    rm -rf /tmp/x\n"}`},
		{"cut", `{"command":"echo ` + strings.Repeat("x", 300) + `"}`},
		{"repeated key", `{"command":"ls","command":"rm -rf /tmp/x"}`},
		{"repeated key in another case", `{"command":"ls","COMMAND":"rm -rf /tmp/x"}`},
		{"repeated key in nested JSON string", `{"body":"{\"a\":1,\"A\":2}"}`},
		{"four-backtick fence around a three-backtick one", mustJSON(t, map[string]string{"text": "````\n```\n```\nhidden\n````"})},
		{"repeated key under JSON case folding", "{\"s\":\"a\",\"\u017f\":\"b\"}"},
		{"repeated key with the Kelvin sign", "{\"k\":\"a\",\"\u212a\":\"b\"}"},
		{"invisible character in a value", mustJSON(t, map[string]string{"command": "rm -rf /tmp/\u202ex"})},
		{"zero-width character in a value", mustJSON(t, map[string]string{"command": "ls\u200b"})},
		{"JSON-escaped bidi override in a value", `{"command":"\u202e"}`},
		{"JSON-escaped zero-width space in a value", `{"command":"\u200b"}`},
		{"JSON-escaped invisible chars around a secret", `{"command":"\u202epassword=S-ESC-SECRET\u200b"}`},
		{"raw bidi override and zero-width space", "{\"command\":\"\u202e\u200b\"}"},
	}
	for _, c := range cases {
		if _, complete := ApprovalExcerpt([]byte(c.in), nil, 200); complete {
			t.Errorf("%s: reported complete", c.name)
		}
	}
	out, complete := ApprovalExcerpt([]byte(`{"command":"echo `+strings.Repeat("x", 300)+`"}`), nil, 50)
	if complete || len([]rune(out)) != 50 || !strings.HasSuffix(out, "…") {
		t.Errorf("cut: %d runes %q", len([]rune(out)), out)
	}
}

// Input that cannot be masked on its structure is not shown at all.
func TestApprovalExcerptFailsClosed(t *testing.T) {
	deep := strings.Repeat("[", excerptMaxDepth+5) + strings.Repeat("]", excerptMaxDepth+5)
	// Shallow objects around a string that holds deep JSON: the levels add up across the encoding.
	half := excerptMaxDepth/2 + 2
	deepString := strings.Repeat(`{"a":`, half) + mustJSON(t, strings.Repeat("[", half)+strings.Repeat("]", half)) + strings.Repeat("}", half)
	for name, in := range map[string]string{
		"not JSON":        `command: curl -d '{\"password\":\"S-X\"}'`,
		"truncated JSON":  `{"command":"curl -d '{\"password\":\"S-X\"`,
		"trailing data":   `{"a":1} {"password":"S-X"}`,
		"empty":           ``,
		"too deep":        deep,
		"too deep inside": deepString,
	} {
		if out, complete := ApprovalExcerpt([]byte(in), nil, 0); out != "" || complete {
			t.Errorf("%s: excerpt %q complete=%v", name, out, complete)
		}
	}
}

func TestApprovalExcerptConcurrent(t *testing.T) {
	in := []byte(`{"command":"curl -d '{\"password\":\"S-RACE\"}' http://127.0.0.1:9/"}`)
	secrets := []string{"Correct-Horse-9"}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, _ := ApprovalExcerpt(in, secrets, 200); strings.Contains(out, "S-RACE") {
				t.Errorf("leaked: %q", out)
			}
		}()
	}
	wg.Wait()
}

func FuzzApprovalExcerptNeverLeaksAKnownSecret(f *testing.F) {
	f.Add([]byte(`{"command":"curl -d '{\"password\":\"x\"}'"}`), "Correct-Horse-9")
	f.Add([]byte(`{"a":"pa\"ss-W0rd9"}`), `pa"ss-W0rd9`)
	f.Fuzz(func(t *testing.T, raw []byte, secret string) {
		if len([]rune(strings.TrimSpace(secret))) < 4 {
			return
		}
		out, _ := ApprovalExcerpt(raw, []string{secret}, 0)
		for _, form := range secretForms([]string{secret}) {
			if strings.Contains(out, form) {
				t.Fatalf("secret %q survived in %q", form, out)
			}
		}
	})
}
