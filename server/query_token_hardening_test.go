package server

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Q-STREAM (#977, owner decision): ?token= is a credential only on GET/HEAD of the three event streams; a response to
// a request that carries it is never stored or referred from; and no log line, error body or redirect repeats it.

// Path spellings that must not pass for a stream: case variants, dot segments (raw and percent-encoded), empty
// segments, an encoded slash anywhere, and the id segment reduced to a dot segment.
func TestQueryTokenRefusesOddPathSpellings(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	for _, path := range []string{
		"/API/logs/stream", "/api/Logs/stream", "/api/logs/STREAM", "/api/exploration/Activity/stream",
		"/api/side-questions/abc/EVENTS", "/api/Side-Questions/abc/events",
		"//api/logs/stream", "/api//logs/stream", "/api/logs//stream", "/api/logs/stream//",
		"/api/logs/./stream", "/api/logs/../logs/stream", "/api/exploration/../logs/stream",
		"/api/side-questions/../events", "/api/side-questions/./events", "/api/side-questions/%2e%2e/events",
		"/api/side-questions/%2e/events", "/api/side-questions/x/../x/events",
		"/api%2Flogs%2Fstream", "/api/logs%2Fstream", "/api/side-questions%2Fabc%2Fevents",
		"/api/side-questions/a%2Fb/events", "/api/side-questions/a%2fb/events", "/api/side-questions/%2F/events",
		"/api/logs/%73tream", "/api/%6cogs/stream", "/api/logs/stream%20", "/api/logs/stream%00", "/api/logs/stream;x=1", "/api/logs/stream/..;/x",
	} {
		for _, method := range []string{"GET", "HEAD"} {
			reached = false
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(method, "http://artex.test/", nil)
			req.URL.Path, req.URL.RawPath, req.URL.RawQuery = decodePathForTest(path), path, "token="+tok
			req.RequestURI = path + "?token=" + tok
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || reached {
				t.Errorf("%s %s?token=: status=%d reached=%v, want 401", method, path, rec.Code, reached)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("%s %s: redirect to %q", method, path, loc)
			}
		}
	}
	// The exact spellings still work (HEAD and GET), with a non-dot id.
	for _, path := range []string{"/api/logs/stream", "/api/exploration/activity/stream", "/api/side-questions/x.y-1_2/events", "/api/side-questions/..a/events"} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path+"?token="+tok, nil))
		if rec.Code != 200 || !reached {
			t.Errorf("GET %s?token=: status=%d reached=%v, want the handler", path, rec.Code, reached)
		}
	}
	// Other methods on the exact streams.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, "/api/logs/stream?token="+tok, nil))
		if rec.Code != http.StatusUnauthorized || reached {
			t.Errorf("%s /api/logs/stream?token=: status=%d reached=%v, want 401", method, rec.Code, reached)
		}
	}
}

func decodePathForTest(p string) string {
	r := strings.NewReplacer("%2F", "/", "%2f", "/", "%2e", ".", "%2E", ".", "%20", " ", "%00", "\x00", "%73", "s", "%6c", "l")
	return r.Replace(p)
}

// Every answer to a request that carries ?token= is no-store and no-referrer: the stream, a refusal, a public route,
// a route that does not take the token at all. A request without the parameter is left alone.
func TestQueryTokenResponsesAreNoStore(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, tc := range []struct{ method, target string }{
		{"GET", "/api/logs/stream?token=" + tok},
		{"HEAD", "/api/logs/stream?since=3&token=" + tok},
		{"GET", "/api/exploration/activity/stream?token=" + tok},
		{"GET", "/api/side-questions/abc/events?token=" + tok},
		{"POST", "/api/logs/stream?token=" + tok},
		{"GET", "/api/mcp?token=" + tok},
		{"GET", "/api/logs/stream?token=not-a-jwt"},
		{"GET", "/api/logs/stream?token="},
		{"GET", "/api/auth/login?token=" + tok},
		{"GET", "/api/mcp?a=1&token=x"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s: Cache-Control=%q, want no-store", tc.method, tc.target, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("%s %s: Referrer-Policy=%q, want no-referrer", tc.method, tc.target, got)
		}
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/logs/stream", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, r)
	if rec.Header().Get("Referrer-Policy") != "" {
		t.Errorf("a request without ?token= got a Referrer-Policy: %v", rec.Header())
	}
}

// The token never comes back: not in a log line (refusals included), not in a body, not in any header.
func TestQueryTokenIsNotEchoed(t *testing.T) {
	s := csrfAuthServer(t)
	valid, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	secrets := []string{valid, "SECRETTOKEN0123456789", valid[:len(valid)-3] + "abc"}
	for _, sec := range secrets {
		for _, target := range []string{"/api/logs/stream", "/api/exploration/activity/stream", "/api/side-questions/x/events", "/api/mcp", "/api/side-questions/../events"} {
			for _, method := range []string{"GET", "HEAD", "POST"} {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(method, target+"?token="+sec, nil))
				if strings.Contains(rec.Body.String(), sec) {
					t.Errorf("%s %s: the body repeats the token", method, target)
				}
				for k, v := range rec.Header() {
					if strings.Contains(strings.Join(v, ","), sec) {
						t.Errorf("%s %s: header %s repeats the token", method, target, k)
					}
				}
			}
		}
	}
	for _, sec := range secrets {
		if strings.Contains(logs.String(), sec) {
			t.Errorf("a log line contains the token %q", sec[:8])
		}
	}
	if strings.Contains(logs.String(), "token=") {
		t.Errorf("a log line contains the query:\n%s", logs.String())
	}
}

// The real log stream answers no-store (it used to say no-cache, which lets a shared cache store it).
func TestLogStreamAnswersNoStore(t *testing.T) {
	s := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/api/logs/stream?token=x", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.streamLogs(rec, req); close(done) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not end when the client went away")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q, want no-store", got)
	}
}

// Reintroduction guard: every handler in this package that starts an event stream sets no-store with it.
func TestEveryEventStreamHandlerSetsNoStore(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	ct := regexp.MustCompile(`Header\(\)\.Set\("Content-Type", "text/event-stream"`)
	streams := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			if !ct.MatchString(line) {
				continue
			}
			streams++
			window := strings.Join(lines[i:min(i+4, len(lines))], "\n")
			if !strings.Contains(window, `Header().Set("Cache-Control", "no-store")`) {
				t.Errorf("%s:%d starts an event stream without Cache-Control: no-store", f, i+1)
			}
		}
	}
	if streams < 3 {
		t.Fatalf("found only %d event-stream handlers, want at least 3 (logs, activity, side question)", streams)
	}
}
