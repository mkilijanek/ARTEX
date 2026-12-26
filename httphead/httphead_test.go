package httphead

import (
	"strings"
	"testing"
)

// Synthetic values only. A failure names the case, never a credential value.

// TestSanitizeRequestHeadIsIdempotent backs the #656 remediation's no-op
// re-run: a filtered head is never filtered further.
func TestSanitizeRequestHeadIsIdempotent(t *testing.T) {
	for i, head := range []string{
		"",
		"GET / HTTP/1.1\n",
		"GET / HTTP/1.1\nProxy-Authorization: Basic synthetic\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\n",
		"GET / HTTP/1.1\r\nConnection: X-A, x-b\r\nX-A: 1\r\nx-b: 2\r\nX-C: 3\r\n",
		"POST / HTTP/1.1\nproxy-connection: keep-alive\nte: trailers\n\nbody\nProxy-Authorization: kept-as-body\n",
		"GET / HTTP/1.1\nConnection: Authorization\nAuthorization: kept-e2e\n",
		"GET / HTTP/1.1\nproxy-authorization: Basic synth\nsplit-tail\n folded-tail\nX-K: kept\n",
		"GET / HTTP/1.1\nx-a: v\n\nProxy-Authorization: Basic synth\n\tfolded-tail\nbody-line\n",
		"GET / HTTP/1.1\nX-Foo: a\rProxy-Authorization: Basic synth\rtail\r\nX-K: kept\r\n",
		"GET / HTTP/1.1\nX-Foo: a\n Proxy-Authorization: Basic synth\nX-K: kept\n",
	} {
		once := SanitizeRequestHead(head)
		if twice := SanitizeRequestHead(once); twice != once {
			t.Errorf("case %d: not idempotent", i)
		}
		once = SanitizeStoredHead(head)
		if twice := SanitizeStoredHead(once); twice != once {
			t.Errorf("case %d: stored variant not idempotent", i)
		}
	}
}

// TestEvidencePolicyRemovesHistoricalCredentialVariants covers every shape a
// proxy credential took in a stored head before #656: canonical, lowercase
// (extension ingest), whitespace before the colon, stray bytes around the name,
// a bare LF splitting the value, an obs-fold tail, a folded line shaped like the
// header, a lone CR splitting a line, and a blank line injected ahead of it.
func TestEvidencePolicyRemovesHistoricalCredentialVariants(t *testing.T) {
	const secret = "SYNTH-PROXY-SECRET"
	cases := []struct {
		name, head, want string
		stored           bool
	}{
		{"canonical", "GET / HTTP/1.1\nProxy-Authorization: Basic " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"lowercase", "GET / HTTP/1.1\nproxy-authorization: Basic " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"uppercase crlf", "GET / HTTP/1.1\r\nPROXY-AUTHORIZATION: Basic " + secret + "\r\nX-K: kept\r\n", "GET / HTTP/1.1\r\nX-K: kept\r\n", false},
		{"space before colon", "GET / HTTP/1.1\nProxy-Authorization : Basic " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"tab and NUL around name", "GET / HTTP/1.1\n\x00Proxy-Authorization\t: Basic " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"auth info", "GET / HTTP/1.1\nProxy-Authentication-Info: nextnonce=" + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"bare LF split", "GET / HTTP/1.1\nproxy-authorization: Basic SYNTH-PROXY\n-SECRET\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"obs-fold tail", "GET / HTTP/1.1\nProxy-Authorization: Basic\n " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"folded header shape", "GET / HTTP/1.1\nX-Foo: a\n\tProxy-Authorization: Basic " + secret + "\nX-K: kept\n", "GET / HTTP/1.1\nX-Foo: a\nX-K: kept\n", false},
		{"lone CR", "GET / HTTP/1.1\r\nX-Foo: a\rProxy-Authorization: Basic " + secret + "\r\nX-K: kept\r\n", "GET / HTTP/1.1\r\nX-Foo: a\r\nX-K: kept\r\n", false},
		{"lone CR split tail", "GET / HTTP/1.1\nX-Foo: a\rproxy-authorization: Basic SYNTH-PROXY\r-SECRET\nX-K: kept\n", "GET / HTTP/1.1\nX-Foo: a\nX-K: kept\n", false},
		{"blank line injected", "GET / HTTP/1.1\nx-a: v\n\n proxy-authorization: Basic " + secret + "\nX-After: kept\n", "GET / HTTP/1.1\nx-a: v\n\nX-After: kept\n", true},
		{"blank line injected, folded", "GET / HTTP/1.1\nx-a: v\n\nProxy-Authorization: Basic\n\t" + secret + "\nX-After: kept\n", "GET / HTTP/1.1\nx-a: v\n\nX-After: kept\n", true},
		{"blank line injected, bare LF split", "GET / HTTP/1.1\nx-a: v\n\nProxy-Authorization: Basic SYNTH-PROXY\n-SECRET\nX-After: kept\n", "GET / HTTP/1.1\nx-a: v\n\nX-After: kept\n", true},
		{"obs-fold with colon", "GET / HTTP/1.1\nProxy-Authorization: Digest username=\"u\",\n uri=\"http://h/a:b\", response=\"" + secret + "\"\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"digest uri with colon", "GET / HTTP/1.1\nProxy-Authorization: Digest username=\"u\"\nuri=\"http://h/a:b\", response=\"" + secret + "\"\nX-K: kept\n", "GET / HTTP/1.1\nX-K: kept\n", false},
		{"blank line injected, lone CR", "GET / HTTP/1.1\nx-a: v\n\nbody\rProxy-Authorization: " + secret + "\n", "GET / HTTP/1.1\nx-a: v\n\nbody\n", true},
	}
	for _, c := range cases {
		got := SanitizeRequestHead(c.head)
		if c.stored {
			got = SanitizeStoredHead(c.head)
		}
		if strings.Contains(got, "SECRET") || strings.Contains(strings.ToLower(got), "proxy-auth") {
			t.Errorf("%s: credential material survived", c.name)
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, strings.ReplaceAll(got, secret, "<s>"), c.want)
		}
	}
	// The request-head variant keeps a legacy body unchanged: a body line shaped
	// like the header is data there.
	legacy := "POST / HTTP/1.1\nx-a: v\n\nProxy-Authorization: in-body\n"
	if got := SanitizeRequestHead(legacy); got != legacy {
		t.Error("request-head variant changed a legacy body")
	}
}

// TestEvidencePolicyKeepsProtocolEvidence is the B1 regression: the evidence
// policy is not the forwarding policy. Conflicting framing headers, duplicate
// smuggling-style headers, h2c/WebSocket upgrades, Connection and the
// end-to-end headers it names all stay exactly as stored.
func TestEvidencePolicyKeepsProtocolEvidence(t *testing.T) {
	for name, head := range map[string]string{
		"conflicting CL and TE":      "POST / HTTP/1.1\nHost: t\nContent-Length: 6\nTransfer-Encoding: chunked\n",
		"duplicate CL":               "POST / HTTP/1.1\nHost: t\nContent-Length: 6\nContent-Length: 0\n",
		"obfuscated TE":              "POST / HTTP/1.1\nHost: t\nTransfer-Encoding: chunked\nTransfer-Encoding : identity\n Transfer-Encoding: x\n",
		"TE trailers and Trailer":    "POST / HTTP/1.1\nTE: trailers\nTrailer: X-Sum\n",
		"h2c upgrade":                "GET / HTTP/1.1\nConnection: Upgrade, HTTP2-Settings\nUpgrade: h2c\nHTTP2-Settings: AAMAAABkAAQAAP__\n",
		"websocket":                  "GET /ws HTTP/1.1\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Key: c3ludGg=\n",
		"connection names e2e":       "GET / HTTP/1.1\nConnection: close, Authorization, Cookie\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\n",
		"keep-alive, proxy-conn":     "GET / HTTP/1.1\nConnection: keep-alive\nKeep-Alive: timeout=5\nProxy-Connection: keep-alive\n",
		"proxy-authenticate kept":    "GET / HTTP/1.1\nProxy-Authenticate: Basic realm=\"synthetic\"\n",
		"value mentions header name": "GET / HTTP/1.1\nX-Note: Proxy-Authorization: is not a header here\n",
	} {
		if got := SanitizeStoredHead(head); got != head {
			t.Errorf("%s: evidence changed: %q", name, got)
		}
		if got := SanitizeRequestHead(head); got != head {
			t.Errorf("%s: request variant changed evidence: %q", name, got)
		}
	}
	// With a credential mixed in, only the credential line goes.
	mixed := "POST / HTTP/1.1\nConnection: close, Proxy-Authorization, X-E2E\nProxy-Authorization: Basic SYNTH\nX-E2E: kept\nContent-Length: 4\nTransfer-Encoding: chunked\n"
	want := "POST / HTTP/1.1\nConnection: close, Proxy-Authorization, X-E2E\nX-E2E: kept\nContent-Length: 4\nTransfer-Encoding: chunked\n"
	if got := SanitizeStoredHead(mixed); got != want {
		t.Errorf("mixed: got %q, want %q", got, want)
	}
}

func TestEvidenceView(t *testing.T) {
	v := NewEvidenceView(false, ReqHeadObserved)
	if !v.Sanitized || v.WireExact || v.HeadModified || v.RedactionPolicy != EvidencePolicyVersion || v.ReqHeadSource != ReqHeadObserved {
		t.Errorf("unexpected view %+v", v)
	}
	if !NewEvidenceView(true, ReqHeadUnknown).HeadModified {
		t.Error("a changed head must be marked modified")
	}
}

// TestReviewR3Vectors pins the two gaps of the #670 review (R3) with the
// reviewer's own synthetic vectors (S = sentinel).
func TestReviewR3Vectors(t *testing.T) {
	const s = "SENTINELR3"
	// 1. A bare-LF continuation that contains a colon (a Digest uri) is part of the dropped header.
	digest := "GET / HTTP/1.1\nProxy-Authorization: Digest username=\"u\"\nuri=\"/a:b\", response=\"" + s + "\"\nHost: a\n"
	for name, f := range map[string]func(string) string{"request": SanitizeRequestHead, "stored": SanitizeStoredHead} {
		got := f(digest)
		if strings.Contains(got, s) || strings.Contains(got, "uri=") {
			t.Errorf("%s: bare-LF continuation with a colon kept: %q", name, got)
		}
		if !strings.Contains(got, "Host: a\n") {
			t.Errorf("%s: the next header was dropped: %q", name, got)
		}
		if f(got) != got {
			t.Errorf("%s: not idempotent", name)
		}
	}
	// 2. Stored head: injected blank line, then a header split by a bare LF.
	stored := "GET / HTTP/1.1\nHost: a\n\nProxy-Authorization: Basic A\n" + s + "\n"
	if got := SanitizeStoredHead(stored); strings.Contains(got, s) {
		t.Errorf("stored: colon-less continuation after an injected blank line kept: %q", got)
	}
	// A legacy request.http body after the blank line is still untouched by SanitizeRequestHead.
	legacy := "POST / HTTP/1.1\nHost: a\n\nbody-line\nuri=\"/a:b\"\n"
	if got := SanitizeRequestHead(legacy); got != legacy {
		t.Errorf("legacy body changed: %q", got)
	}
	// Ordinary headers after a dropped one survive in both modes, including after an injected blank line.
	ok := "GET / HTTP/1.1\nProxy-Authorization: Basic A\nX-Token: t\n\nProxy-Authorization: Basic B\nCookie: c=1\n"
	if got := SanitizeStoredHead(ok); got != "GET / HTTP/1.1\nX-Token: t\n\nCookie: c=1\n" {
		t.Errorf("stored: legitimate headers not kept: %q", got)
	}
}

// TestReqHeadSourceOf (#670 review R8): only exchanges recorded from the
// cutover on are labelled observed; older ones, imports with old IDs and IDs
// that cannot be read are forwarded_or_unknown.
func TestReqHeadSourceOf(t *testing.T) {
	const since = 1_800_000_000
	for id, want := range map[string]string{
		"1800000000-0001":           ReqHeadObserved,
		"1900000000-0042":           ReqHeadObserved,
		"1799999999-9999":           ReqHeadUnknown,
		"9-0000":                    ReqHeadUnknown,
		"":                          ReqHeadUnknown,
		"abc-1":                     ReqHeadUnknown,
		"-1":                        ReqHeadUnknown,
		"18000000000000000000000-1": ReqHeadUnknown,
	} {
		if got := ReqHeadSourceOf(id, since); got != want {
			t.Errorf("%q: got %s, want %s", id, got, want)
		}
	}
	if ReqHeadSourceOf("1900000000-0001", 0) != ReqHeadUnknown {
		t.Error("an unknown cutover must label every exchange unknown")
	}
}
