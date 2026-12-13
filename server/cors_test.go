package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestCORSAllowlistParsing(t *testing.T) {
	got := corsAllowlist(" https://Panel.Example.com , http://localhost:3000/,*,https://*.example.com,ftp://x,https://a.example/path,https://u@a.example,,https://ok.example?x=1")
	want := map[string]bool{"https://panel.example.com": true, "http://localhost:3000": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowlist = %v, want %v", got, want)
	}
	if len(corsAllowlist("")) != 0 {
		t.Fatal("an empty variable must allow nothing")
	}
}

func TestCORSSameOriginByDefault(t *testing.T) {
	t.Setenv(CORSOriginsEnv, "")
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	for _, method := range []string{http.MethodGet, http.MethodOptions} {
		r := httptest.NewRequest(method, "/api/asm/schedules", nil)
		r.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		for k := range w.Header() {
			if len(k) > 14 && k[:14] == "Access-Control" {
				t.Errorf("%s: %s set without an allowlist: %q", method, k, w.Header().Get(k))
			}
		}
		if w.Header().Get("Vary") != "Origin" {
			t.Errorf("%s: Vary = %q", method, w.Header().Get("Vary"))
		}
	}
}

func TestCORSAllowlistedOriginOnly(t *testing.T) {
	t.Setenv(CORSOriginsEnv, "https://panel.example.com")
	called := 0
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called++; w.WriteHeader(200) }))
	do := func(method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/health", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do(http.MethodGet, "https://panel.example.com")
	if w.Header().Get("Access-Control-Allow-Origin") != "https://panel.example.com" || w.Header().Get("Access-Control-Allow-Headers") != "Content-Type, Authorization" {
		t.Fatalf("allowed origin: %v", w.Header())
	}
	if w.Header().Get("Access-Control-Allow-Methods") != "GET,POST,PUT,PATCH,DELETE,OPTIONS" {
		t.Fatalf("allowed methods: %q", w.Header().Get("Access-Control-Allow-Methods"))
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("credentials must not be allowed cross-origin")
	}
	if w = do(http.MethodOptions, "https://panel.example.com"); w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") == "" || called != 1 {
		t.Fatalf("preflight: %d %v called=%d", w.Code, w.Header(), called)
	}
	for _, o := range []string{"https://evil.example", "http://panel.example.com", "https://panel.example.com.evil.example", "null", ""} {
		if w = do(http.MethodGet, o); w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("origin %q was allowed", o)
		}
	}
}
