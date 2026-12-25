package httphead

import "testing"

// TestSanitizeRequestHeadIsIdempotent backs the #656 remediation's no-op
// re-run: a filtered head is never filtered further. Synthetic values only.
func TestSanitizeRequestHeadIsIdempotent(t *testing.T) {
	for _, head := range []string{
		"",
		"GET / HTTP/1.1\n",
		"GET / HTTP/1.1\nProxy-Authorization: Basic synthetic\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\n",
		"GET / HTTP/1.1\r\nConnection: X-A, x-b\r\nX-A: 1\r\nx-b: 2\r\nX-C: 3\r\n",
		"POST / HTTP/1.1\nproxy-connection: keep-alive\nte: trailers\n\nbody\nProxy-Authorization: kept-as-body\n",
		"GET / HTTP/1.1\nConnection: Authorization\nAuthorization: dropped-because-named\n",
	} {
		once := SanitizeRequestHead(head)
		if twice := SanitizeRequestHead(once); twice != once {
			t.Errorf("not idempotent for %q: %q then %q", head, once, twice)
		}
		once = SanitizeStoredHead(head)
		if twice := SanitizeStoredHead(once); twice != once {
			t.Errorf("stored variant not idempotent for %q: %q then %q", head, once, twice)
		}
	}
	// A pre-#656 extension header value that held a blank line ended the head
	// early; the stored variant still drops the credential line behind it.
	injected := "GET / HTTP/1.1\nx-a: v\n\n proxy-authorization: Basic synthetic\nbody-line\n"
	if got, want := SanitizeStoredHead(injected), "GET / HTTP/1.1\nx-a: v\n\nbody-line\n"; got != want {
		t.Errorf("stored variant: got %q, want %q", got, want)
	}
	if got := SanitizeRequestHead(injected); got != injected {
		t.Errorf("request-head variant must keep a legacy body unchanged: %q", got)
	}
	got := SanitizeRequestHead("GET / HTTP/1.1\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\nProxy-Authorization: Basic synthetic\n")
	if want := "GET / HTTP/1.1\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
