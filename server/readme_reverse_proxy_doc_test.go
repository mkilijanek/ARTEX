package server

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Issue 983 (tracker 981): the nginx block in README.md is the only reverse-proxy artifact in the tree, and it is
// optional and operator-owned. This test reads it as text (no nginx binary, no network) so that an edit cannot
// turn the recipe into a plain-HTTP public listener, a public backend, or a buffered (broken) SSE proxy.
func TestReadmeNginxExampleKeepsTLSLoopbackBackendAndUnbufferedSSE(t *testing.T) {
	raw, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	blocks := regexp.MustCompile("(?s)```nginx\n(.*?)```").FindAllStringSubmatch(readme, -1)
	if len(blocks) != 1 {
		t.Fatalf("README.md has %d nginx blocks, want exactly 1 (the optional operator-owned example)", len(blocks))
	}
	conf := blocks[0][1]

	for _, m := range regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`).FindAllStringSubmatch(conf, -1) {
		args := strings.Fields(m[1])
		loopback := strings.HasPrefix(args[0], "127.") || strings.HasPrefix(args[0], "[::1]")
		if !loopback && !contains(args, "ssl") {
			t.Errorf("nginx example: listen %q is not loopback and has no ssl", m[1])
		}
	}
	if !regexp.MustCompile(`(?m)^\s*listen\s+[^;]*\bssl\b`).MatchString(conf) {
		t.Error("nginx example: no TLS listener")
	}

	passes := regexp.MustCompile(`(?m)^\s*proxy_pass\s+https?://([^/:;\s]+)`).FindAllStringSubmatch(conf, -1)
	if len(passes) == 0 {
		t.Error("nginx example: no proxy_pass")
	}
	for _, m := range passes {
		h := m[1]
		private := h == "localhost" || strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "10.") ||
			strings.HasPrefix(h, "192.168.") || regexp.MustCompile(`^172\.(1[6-9]|2[0-9]|3[01])\.`).MatchString(h)
		if !private {
			t.Errorf("nginx example: proxy_pass backend %q is not loopback or private", h)
		}
	}

	if !regexp.MustCompile(`(?m)^\s*proxy_buffering\s+off\s*;`).MatchString(conf) ||
		regexp.MustCompile(`(?m)^\s*proxy_buffering\s+on\s*;`).MatchString(conf) {
		t.Error("nginx example: SSE needs proxy_buffering off (and never on)")
	}
	if !regexp.MustCompile(`(?m)^\s*proxy_http_version\s+1\.1\s*;`).MatchString(conf) ||
		!regexp.MustCompile(`(?m)^\s*proxy_set_header\s+Connection\s+"";`).MatchString(conf) {
		t.Error(`nginx example: needs proxy_http_version 1.1 and proxy_set_header Connection ""`)
	}
	rt := regexp.MustCompile(`(?m)^\s*proxy_read_timeout\s+(\d+)s\s*;`).FindStringSubmatch(conf)
	if rt == nil {
		t.Fatal("nginx example: no proxy_read_timeout in seconds")
	}
	if secs, _ := strconv.Atoi(rt[1]); secs < 300 {
		t.Errorf("nginx example: proxy_read_timeout %ds is too short for SSE", secs)
	}

	// The guidance stays operator-owned and points at the vendor, with no version number invented here.
	for _, want := range []string{"CVE-2026-123007", "CVE-2026-123633", "https://my.f5.com/manage/s/article/K000163928", "No NGINX ships with ARTEX"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md reverse-proxy section does not mention %q", want)
		}
	}
}
