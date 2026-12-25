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
	}
	got := SanitizeRequestHead("GET / HTTP/1.1\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\nProxy-Authorization: Basic synthetic\n")
	if want := "GET / HTTP/1.1\nAuthorization: Bearer synthetic-e2e\nCookie: a=b\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
