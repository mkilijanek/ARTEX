package main

import (
	"flag"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The recording proxy has no authentication, so it must listen on loopback only (issue 657): in the
// binary's default, in the image's CMD, and no shipped Compose file may publish its port.

func assertLoopback(t *testing.T, where, addr string) {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s: -proxy %q is not host:port: %v", where, addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Errorf("%s: -proxy %q does not bind a loopback address", where, addr)
	}
}

func TestProxyFlagDefaultIsLoopback(t *testing.T) {
	// main registers the flag on flag.CommandLine inside run(); mirror the declaration's default here by
	// reading it from the source, so a change there is caught without starting the server.
	lines := codeLines(t, "main.go")
	re := regexp.MustCompile(`flag\.String\("proxy",\s*"([^"]*)"`)
	for _, l := range lines {
		if m := re.FindStringSubmatch(l); m != nil {
			assertLoopback(t, "cmd/artex/main.go", m[1])
			return
		}
	}
	t.Fatal(`cmd/artex/main.go: flag.String("proxy", ...) not found`)
}

func TestImageProxyBindsLoopback(t *testing.T) {
	var cmd string
	for _, l := range codeLines(t, "../../Dockerfile") {
		if strings.HasPrefix(strings.TrimSpace(l), "CMD ") {
			cmd = l // the last CMD wins
		}
	}
	if cmd == "" {
		t.Fatal("Dockerfile has no CMD")
	}
	args := regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(cmd, -1)
	fs := flag.NewFlagSet("cmd", flag.ContinueOnError)
	fs.String("addr", "", "")
	proxy := fs.String("proxy", "", "")
	var argv []string
	for _, a := range args {
		argv = append(argv, a[1])
	}
	if err := fs.Parse(argv); err != nil {
		t.Fatalf("Dockerfile CMD %v: %v", argv, err)
	}
	if *proxy == "" {
		t.Fatalf("Dockerfile CMD %v sets no -proxy; the image must pin a loopback address", argv)
	}
	assertLoopback(t, "Dockerfile CMD", *proxy)
	for _, l := range codeLines(t, "../../Dockerfile") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "EXPOSE" {
			for _, p := range f[1:] {
				if strings.HasPrefix(p, "8788") {
					t.Errorf("Dockerfile EXPOSEs the recording proxy port: %s", strings.TrimSpace(l))
				}
			}
		}
	}
}

func TestComposeDoesNotPublishRecordingProxy(t *testing.T) {
	var files []string
	for _, pattern := range []string{"../../docker-compose*.yml", "../../example-deployment/docker-compose*.yml"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 3 {
		t.Fatalf("expected the shipped Compose files, found %v", files)
	}
	// A port entry whose container side is 8788: "8788", "127.0.0.1:8788:8788", "x:8788/tcp", target: 8788.
	publish := regexp.MustCompile(`(^|[:"'\s-])8788(/tcp)?["']?\s*$|target:\s*8788\b`)
	for _, f := range files {
		for _, l := range codeLines(t, f) {
			if publish.MatchString(l) {
				t.Errorf("%s publishes the recording proxy port: %s", f, strings.TrimSpace(l))
			}
		}
	}
}
