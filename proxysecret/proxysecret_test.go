package proxysecret

import (
	"net/url"
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: synthetic values only.
func TestScrubRemovesProxySecretsFromErrors(t *testing.T) {
	for _, raw := range []string{
		"ftp://synthuser:synthpw-123@proxy.example",
		"synthuser:synthpw-123@proxy.example:3128",
		"http://synthuser:synthpw-123/x@proxy.example",
		"http://synthuser:synthpw-123#x@proxy.example",
		"http://synthpw-123@proxy.example",
		"http://synthuser:synthpw%2D123@proxy.example",
		"http://synthuser:synthpw-123@proxy.example:%zz",
	} {
		_, perr := url.Parse(raw)
		msgs := []string{
			`invalid proxy URL "` + raw + `": nope`,
			"lookup synthuser: no such host",
			`invalid port ":synthpw-123" after host`,
		}
		if perr != nil {
			msgs = append(msgs, perr.Error())
		}
		for _, msg := range msgs {
			got := Scrub(msg, "", raw)
			if strings.Contains(got, "synthpw") || (strings.Contains(raw, "synthuser") && strings.Contains(got, "synthuser")) {
				t.Errorf("Scrub(%q, %q) = %q", msg, raw, got)
			}
		}
	}
}

func TestScrubLeavesOtherTextAlone(t *testing.T) {
	const msg = `Post "http://llm.example/v1": dial tcp proxy.example:3128: connection refused`
	for _, raw := range []string{"", "http://proxy.example:3128", "proxy.example:3128", "http://u:p@proxy.example:3128"} {
		if got := Scrub(msg, raw); got != msg {
			t.Errorf("Scrub with %q changed the message: %q", raw, got)
		}
	}
	if user, s := Secrets("http://proxy.example:3128"); user != "" || s != nil {
		t.Errorf("secrets of a proxy without credentials: %q %q", user, s)
	}
}
