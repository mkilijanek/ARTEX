package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// #970 (follow-up to GHSA-722v-v7rm-x93c): a session token in the URL leaks through proxy logs, history and Referer.
// ?token= is a credential only where the browser cannot send a header: GET (and HEAD) on the three event streams the
// panel opens with EventSource. Everywhere else only the Authorization: Bearer header authenticates.

// queryTokenStreams are the routes the panel opens with EventSource (web/src/lib/api.ts sseUrl).
var queryTokenStreams = map[string]bool{
	"GET /api/logs/stream":                       true,
	"GET /api/exploration/activity/stream":       true,
	"GET /api/side-questions/{requestID}/events": true,
}

// Every registered non-public route, through requireAuth and through the class gate alone, with stub handlers: a
// query-only token reaches the handler only on the event streams; the header token reaches every route. A route added
// later is covered by default. No log line written meanwhile contains the token.
func TestQueryTokenOnlyOnEventStreams(t *testing.T) {
	s := routeServer(t)
	restoreTestAdmin(t, s.m.pg)
	if err := seedTestAdmin(s.m.pg); err != nil {
		t.Fatal(err)
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	reached := ""
	rt := newRouter(s)
	for _, line := range s.routeTable() {
		class, method, pat := splitRoute(line)
		c := map[string]routeClass{"public": routePublic, "any": routeAny, "admin": routeAdmin}[class]
		key := method + " " + pat
		rt.Route(key, c, func(w http.ResponseWriter, r *http.Request) { reached = key; w.WriteHeader(http.StatusTeapot) })
	}
	streams := 0
	for name, h := range map[string]http.Handler{"requireAuth": s.requireAuth(rt.mux), "classGate": rt.mux} {
		n := 0
		for _, line := range s.routeTable() {
			class, method, pat := splitRoute(line)
			if class == "public" {
				continue
			}
			key := method + " " + pat
			path := concreteRoutePath(pat)
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			reached = ""
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(method, path+sep+"token="+tok, strings.NewReader("{}")))
			if queryTokenStreams[key] {
				streams++
				if rec.Code != http.StatusTeapot || reached != key {
					t.Errorf("%s: %s with the query token = %d, want the handler", name, key, rec.Code)
				}
			} else if rec.Code != http.StatusUnauthorized || reached != "" {
				t.Errorf("%s: %s with the query token only = %d, handler reached %q; want 401", name, key, rec.Code, reached)
			}
			reached = ""
			r := httptest.NewRequest(method, path, strings.NewReader("{}"))
			r.Header.Set("Authorization", "Bearer "+tok)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusTeapot || reached != key {
				t.Errorf("%s: %s with the header token = %d, want the handler", name, key, rec.Code)
			}
			n++
		}
		if n < 100 {
			t.Fatalf("%s: only %d routes checked", name, n)
		}
	}
	if streams != 2*len(queryTokenStreams) {
		t.Fatalf("checked %d stream routes, want %d: a stream in queryTokenStreams is not registered", streams/2, len(queryTokenStreams))
	}
	if strings.Contains(logs.String(), tok) || strings.Contains(logs.String(), "token=") {
		t.Fatalf("a log line contains the query token:\n%s", logs.String())
	}
}

// The exact paths and methods only: no other method, no neighbouring path, no extra or empty segment.
func TestQueryTokenPathMatchIsExact(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/logs/stream", 200},
		{"HEAD", "/api/logs/stream", 200},
		{"GET", "/api/exploration/activity/stream", 200},
		{"GET", "/api/side-questions/abc-123/events", 200},
		{"POST", "/api/logs/stream", 401},
		{"DELETE", "/api/side-questions/abc-123/events", 401},
		{"PUT", "/api/exploration/activity/stream", 401},
		{"GET", "/api/logs/stream/", 401},
		{"GET", "/api/logs/streamx", 401},
		{"GET", "/api/logs/history", 401},
		{"GET", "/api/logs", 401},
		{"GET", "/api/exploration/activity", 401},
		{"GET", "/api/side-questions//events", 401},
		{"GET", "/api/side-questions/a/b/events", 401},
		{"GET", "/api/side-questions/a/events/x", 401},
		{"GET", "/api/side-questions/a/cancel", 401},
		{"GET", "/api/x/side-questions/a/events", 401},
		{"GET", "/api/mcp", 401},
		{"GET", "/api/tasks/1/report/export", 401},
		{"POST", "/api/mcp", 401},
	} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path+"?token="+tok, nil))
		if rec.Code != tc.want || reached != (tc.want == 200) {
			t.Errorf("%s %s?token=: status=%d reached=%v, want %d", tc.method, tc.path, rec.Code, reached, tc.want)
		}
		// The header token is unaffected.
		reached = false
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 || !reached {
			t.Errorf("%s %s with the header: status=%d", tc.method, tc.path, rec.Code)
		}
	}
	// An escaped slash does not turn a two-segment path into one segment.
	reached = false
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/side-questions/a%2Fb/events?token="+tok, nil))
	if rec.Code != 401 || reached {
		t.Errorf("escaped slash: status=%d reached=%v, want 401", rec.Code, reached)
	}
}

// Concurrent stream and non-stream requests each get their own answer.
func TestQueryTokenConcurrent(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path, want := "/api/logs/stream", 200
			if i%2 == 1 {
				path, want = "/api/mcp", 401
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", path+"?token="+tok, nil))
			if rec.Code != want {
				errs <- path
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for p := range errs {
		t.Errorf("concurrent %s: wrong status", p)
	}
}
