package traffic

import (
	"net/http"
	"strings"
	"sync"
)

// RedactedSecret replaces the value of a protected request header in what the
// store keeps (head and full-text index).
const RedactedSecret = "[REDACTED by ARTEX: custom tool secret]"

// protectedHeaders is the set of request header values that must not be
// stored: the operator-configured headers of an HTTP custom tool sent through
// the recording proxy (GHSA-g4mw-cg56-22h8). Entries are reference-counted so
// overlapping calls with the same header can release independently.
type protectedHeaders struct {
	mu sync.Mutex
	n  map[string]int
}

func protectedKey(name, value string) string {
	return http.CanonicalHeaderKey(strings.TrimSpace(name)) + "\x00" + value
}

// ProtectRequestHeaders keeps the given header values out of recorded
// exchanges until release is called: a recorded request carrying one of these
// headers with exactly this value stores RedactedSecret in its place. Callers
// register before sending and release once the response has been received (the
// proxy records an exchange before it answers the client).
func (t *Traffic) ProtectRequestHeaders(headers map[string]string) (release func()) {
	if t == nil || len(headers) == 0 {
		return func() {}
	}
	keys := make([]string, 0, len(headers))
	for k, v := range headers {
		if strings.TrimSpace(k) == "" || v == "" {
			continue
		}
		keys = append(keys, protectedKey(k, v))
	}
	p := &t.protected
	p.mu.Lock()
	if p.n == nil {
		p.n = map[string]int{}
	}
	for _, k := range keys {
		p.n[k]++
	}
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, k := range keys {
				if p.n[k]--; p.n[k] <= 0 {
					delete(p.n, k)
				}
			}
		})
	}
}

// redactProtected replaces protected header values in h (an observed copy).
func (t *Traffic) redactProtected(h http.Header) {
	p := &t.protected
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.n) == 0 {
		return
	}
	for name, values := range h {
		for i, v := range values {
			if p.n[protectedKey(name, v)] > 0 {
				values[i] = RedactedSecret
			}
		}
	}
}
