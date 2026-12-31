package chatbridge

import (
	"strings"
	"testing"
)

func TestSafeTextDropsCodeAndMasksSecrets(t *testing.T) {
	in := strings.Join([]string{
		"Found SQL injection on /login.",
		"```http",
		"POST /login HTTP/1.1",
		"Cookie: sid=abc123def456",
		"```",
		"Logged in as admin with password=Hunter2Hunter2 and the stored one s3cr3t-Value.",
		"Authorization: Bearer abcdefghijklmnop",
		"token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl",
		"aws AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA",
		"-----END RSA PRIVATE KEY-----",
		"Next: try the admin panel.",
	}, "\n")
	out := SafeText(in, []string{"s3cr3t-Value", "pin"}, 0)
	for _, leak := range []string{"abc123def456", "POST /login", "Hunter2Hunter2", "s3cr3t-Value", "abcdefghijklmnop", "eyJhbGci", "AKIAABCDEFGHIJKLMNOP", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"Found SQL injection on /login.", CodeOmitted, "Logged in as admin with password=" + Redacted, "Authorization: " + Redacted, "Next: try the admin panel."} {
		if !strings.Contains(out, keep) {
			t.Errorf("missing %q in:\n%s", keep, out)
		}
	}
	// A short known secret does not mask ordinary words.
	if !strings.Contains(SafeText("ping the host", []string{"pin"}, 0), "ping") {
		t.Error("a 3-letter secret masked an ordinary word")
	}
}

func TestSafeTextUnclosedFenceAndCut(t *testing.T) {
	if out := SafeText("Summary first.\n```\nraw response body", nil, 0); strings.Contains(out, "raw response") {
		t.Fatalf("an unclosed code block leaked: %q", out)
	}
	out := SafeText(strings.Repeat("a", 50), nil, 10)
	if n := len([]rune(out)); n != 10 || !strings.HasSuffix(out, "…") {
		t.Fatalf("cut = %q (%d runes)", out, n)
	}
}

// The shapes from the #598 review, as agents write them in plain prose.
func TestSafeTextReviewCases(t *testing.T) {
	cases := []struct {
		name, in string
		leaks    []string
	}{
		{"quoted value with spaces", `"password": "correct horse battery"`, []string{"correct", "horse", "battery"}},
		{"session cookies", `PHPSESSID=8f2a9c1d77e04b and connect.sid=s%3Aabc123def`, []string{"8f2a9c1d77e04b", "abc123def"}},
		{"tilde fence", "Found it:\n~~~\nuser=admin&pw=Winter2026!\n~~~\ndone", []string{"Winter2026!", "user=admin"}},
		{"indented code", "Reproduce with:\n\n    curl -u admin:Winter2026! https://target.example/api\n\nThen check.", []string{"Winter2026!", "curl -u"}},
		{"curl -u in prose", "I ran curl -u admin:Winter2026! https://target.example/api", []string{"Winter2026!"}},
		{"curl -u quoted with spaces", `I ran curl -u "admin:my pass 2026!" https://target.example/api`, []string{"my", "pass", "2026!"}},
		{"api keys in prose", "keys sk-proj-AbCdEf1234567890XyZ and ghp_1234567890abcdefghijABCDEFGHIJ012345 work", []string{"AbCdEf1234567890XyZ", "ghp_1234567890"}},
		{"unquoted value with a backslash", `password=abc\def and more`, []string{"abc", "def"}},
		{"windows path value", `pwd=C:\secret\vault next`, []string{"secret", "vault"}},
		{"escaped quotes around a value", `{\"token\":\"tail-of-it\"} rest`, []string{"tail-of-it"}},
		{"credentials in a URL", "connect to https://admin:Winter2026!@db.target.example:5432/prod now", []string{"Winter2026!", "admin:"}},
	}
	for _, c := range cases {
		out := SafeText(c.in, nil, 0)
		for _, leak := range c.leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked in %q", c.name, leak, out)
			}
		}
	}
	// Free-text forms from the review of #903 (G1).
	for _, c := range []struct{ in, leak string }{
		{`login with pass: S-PROSE1 then`, "S-PROSE1"},
		{`set Api Key: S-PROSE2 now`, "S-PROSE2"},
		{`password="S-PROSE3 and the rest`, "S-PROSE3"},
		{`password="S8 open and token=\"S9 x`, "S9"},
		{"pass\u200bword=S-PROSE4", "S-PROSE4"},
		{`mysql -uroot -pS-PROSE5 lab`, "S-PROSE5"},
		{"password=\"S1-LINE\nS2-LINE\" then", "S2-LINE"},
		{"password=\"S1-OPEN\nS2-OPEN\nmore", "S2-OPEN"},
		{"{\\\"token\\\":\\\"S1-ESC\nS2-ESC\\\"}", "S2-ESC"},
	} {
		if out := SafeText(c.in, nil, 0); strings.Contains(out, c.leak) {
			t.Errorf("%q leaked in %q", c.leak, out)
		}
	}
	// GHSA-mrv3: fences the old pattern ended too early, so code after the inner fence was relayed.
	for name, in := range map[string]string{
		"four backticks around three": "Look:\n````\n```json\n{}\n```\nINNER-1 evidence\n````\nafter",
		"five backticks":              "`````md\n```\n````\nINNER-2\n`````\nafter",
		"tilde inside backticks":      "```\n~~~\nINNER-3\n```\nafter",
		"backticks inside tildes":     "~~~~\n```\nINNER-4\n~~~~\nafter",
		"unterminated long fence":     "text\n````python\n```\nINNER-5",
		"mixed opener and closer":     "```\nfirst\n~~~\nINNER-6\n```\nafter",
		"fence in a blockquote":       "> ```\n> INNER-7\n> ```\nafter",
		"fence in a list item":        "1. ```sh\n   INNER-8\n   ```\nafter",
		"inline fence on one line":    "run ```INNER-9``` then",
		"info string with backticks":  "```` ```x\nINNER-10\n````\nafter",
	} {
		out := SafeText(in, nil, 0)
		if strings.Contains(out, "INNER") || !strings.Contains(out, CodeOmitted) {
			t.Errorf("%s: %q", name, out)
		}
	}
	if out := SafeText("before\n```\ncode\n```\nafter", nil, 0); !strings.Contains(out, "before") || !strings.Contains(out, "after") {
		t.Errorf("text around a closed fence lost: %q", out)
	}
	// Ordinary prose is left alone.
	for _, keep := range []string{"The inside of the session looked fine.", "Run the assessment again tomorrow.", "We used 1200 tokens today.", "Visit https://target.example/login next.", "The bypass worked: the compass points north.", "Scan with nmap -p 80 and ssh -p 2222."} {
		if out := SafeText(keep, nil, 0); out != keep {
			t.Errorf("ordinary text changed: %q -> %q", keep, out)
		}
	}
}

// GHSA-hx8x: a credential written with JSON-escaped quotes, as it appears in serialized tool input or in prose that
// quotes it, is masked like the plain spelling.
func TestSafeTextMasksEscapedQuotedSecrets(t *testing.T) {
	cases := []struct{ name, in, leak string }{
		{"escaped JSON pair", `curl -d '{\"password\":\"SENTINEL-E1\"}' http://127.0.0.1:9/`, "SENTINEL-E1"},
		{"double-escaped JSON pair", `{\\\"api_key\\\":\\\"SENTINEL-E2\\\"}`, "SENTINEL-E2"},
		{"mixed case escaped", `{\"Client_Secret\": \"SENTINEL-E3\"}`, "SENTINEL-E3"},
	}
	for _, c := range cases {
		if out := SafeText(c.in, nil, 0); strings.Contains(out, c.leak) {
			t.Errorf("%s: %q leaked in %q", c.name, c.leak, out)
		}
	}
	// A task credential that holds a quote is masked in its JSON-escaped spelling too.
	if out := SafeText(`{"note":"use pa\"ss-W0rd9 here"}`, []string{`pa"ss-W0rd9`}, 0); strings.Contains(out, "W0rd9") {
		t.Errorf("escaped task secret leaked: %q", out)
	}
}
