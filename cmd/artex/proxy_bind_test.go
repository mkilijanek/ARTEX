package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The recording proxy has no authentication, so it must listen on loopback only (issue 657): in the
// binary's default, in the image's CMD, and no shipped Compose file may publish its port or start it
// on another address.

const recordingProxyPort = 8788

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func assertLoopback(t *testing.T, where, addr string) {
	t.Helper()
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("%s: -proxy %q is not host:port: %v", where, addr, err)
	}
	if !isLoopbackAddr(addr) {
		t.Errorf("%s: -proxy %q does not bind a loopback address", where, addr)
	}
}

// proxyArg returns the last -proxy value in argv ("-proxy x", "--proxy x", "-proxy=x", "--proxy=x"); other
// flags are ignored, so adding one to the CMD does not break the check.
func proxyArg(argv []string) (string, bool) {
	val, found := "", false
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		name, v, hasEq := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "proxy" {
			continue
		}
		if hasEq {
			val, found = v, true
		} else if i+1 < len(argv) {
			val, found = argv[i+1], true
			i++
		}
	}
	return val, found
}

// dockerfileCMD returns the argv of the last CMD in a Dockerfile, JSON or shell form, with "\" line
// continuations joined.
func dockerfileCMD(src string) ([]string, error) {
	var logical []string
	var cur strings.Builder
	for _, l := range strings.Split(src, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") && cur.Len() == 0 {
			continue
		}
		if s := strings.TrimRight(l, " \t\r"); strings.HasSuffix(s, "\\") {
			cur.WriteString(strings.TrimSuffix(s, "\\") + " ")
			continue
		}
		cur.WriteString(l)
		logical = append(logical, cur.String())
		cur.Reset()
	}
	cmd := ""
	for _, l := range logical {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "CMD") {
			cmd = strings.TrimSpace(strings.TrimSpace(l)[len(f[0]):])
		}
	}
	if cmd == "" {
		return nil, fmt.Errorf("no CMD")
	}
	if strings.HasPrefix(cmd, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(cmd), &argv); err != nil {
			return nil, fmt.Errorf("CMD %s: %v", cmd, err)
		}
		return argv, nil
	}
	return strings.Fields(cmd), nil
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
	b, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	argv, err := dockerfileCMD(string(b))
	if err != nil {
		t.Fatalf("Dockerfile: %v", err)
	}
	proxy, ok := proxyArg(argv)
	if !ok || proxy == "" {
		t.Fatalf("Dockerfile CMD %v sets no -proxy; the image must pin a loopback address", argv)
	}
	assertLoopback(t, "Dockerfile CMD", proxy)
	for _, l := range codeLines(t, "../../Dockerfile") {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "EXPOSE") {
			for _, p := range f[1:] {
				if portSpecCovers(p, recordingProxyPort) {
					t.Errorf("Dockerfile EXPOSEs the recording proxy port: %s", strings.TrimSpace(l))
				}
			}
		}
	}
}

// portSpecCovers reports whether a Compose short-syntax port ("8788", "127.0.0.1:8788:8788/tcp",
// "8780-8790:8780-8790") or EXPOSE entry has port on its container side.
func portSpecCovers(spec string, port int) bool {
	spec = strings.Trim(strings.TrimSpace(spec), `"'`)
	spec, _, _ = strings.Cut(spec, "/")
	if i := strings.LastIndex(spec, ":"); i >= 0 {
		spec = spec[i+1:]
	}
	lo, hi, isRange := strings.Cut(spec, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return false
	}
	z := a
	if isRange {
		if z, err = strconv.Atoi(hi); err != nil {
			return false
		}
	}
	return a <= port && port <= z
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// composeProxyExposure lists every way a Compose file publishes or exposes the recording proxy port, or
// starts it on a non-loopback address: ports (short and long syntax, ranges), expose, and a -proxy in
// command or entrypoint (string or list form). It reads yaml.Node so custom tags such as !override parse.
func composeProxyExposure(src []byte) ([]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	services := mapValue(doc.Content[0], "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil, nil
	}
	var bad []string
	for i := 0; i+1 < len(services.Content); i += 2 {
		name, svc := services.Content[i].Value, services.Content[i+1]
		for _, key := range []string{"ports", "expose"} {
			list := mapValue(svc, key)
			if list == nil {
				continue
			}
			for _, item := range list.Content {
				switch item.Kind {
				case yaml.ScalarNode:
					if portSpecCovers(item.Value, recordingProxyPort) {
						bad = append(bad, fmt.Sprintf("%s.%s: %q", name, key, item.Value))
					}
				case yaml.MappingNode:
					if tgt := mapValue(item, "target"); tgt != nil && portSpecCovers(tgt.Value, recordingProxyPort) {
						bad = append(bad, fmt.Sprintf("%s.%s: target %s", name, key, tgt.Value))
					}
				}
			}
		}
		for _, key := range []string{"command", "entrypoint"} {
			n := mapValue(svc, key)
			if n == nil {
				continue
			}
			var argv []string
			switch n.Kind {
			case yaml.ScalarNode:
				argv = strings.Fields(n.Value)
			case yaml.SequenceNode:
				for _, a := range n.Content {
					argv = append(argv, a.Value)
				}
			}
			if p, ok := proxyArg(argv); ok && p != "" && !isLoopbackAddr(p) {
				bad = append(bad, fmt.Sprintf("%s.%s: -proxy %q", name, key, p))
			}
		}
	}
	return bad, nil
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
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		bad, err := composeProxyExposure(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, b := range bad {
			t.Errorf("%s exposes the recording proxy: %s", f, b)
		}
	}
}

// The checks above must catch every spelling, not only the one main used to have.
func TestProxyExposureCheckersBite(t *testing.T) {
	compose := `
services:
  a:
    ports:
      - "127.0.0.1:8788:8788"
      - 8788
      - "0.0.0.0:18788:8788/tcp"
      - "8780-8790:8780-8790"
      - target: 8788
        published: "8788"
      - target: "8788"
    expose: ["8788"]
    command: ["-addr", ":8787", "-proxy", ":8788"]
  b:
    ports: !override ["127.0.0.1:8788:8788"]
    command: -addr :8787 --proxy=0.0.0.0:8788
  c:
    entrypoint: ["/app/start.sh", "-proxy=172.18.0.2:8788"]
  ok:
    ports: ["127.0.0.1:8787:8787", "18788:8787", "8789"]
    command: ["-proxy", "127.0.0.1:8788", "-egress", "127.0.0.1:8789"]
`
	bad, err := composeProxyExposure([]byte(compose))
	if err != nil {
		t.Fatal(err)
	}
	if want := 11; len(bad) != want {
		t.Errorf("found %d exposures, want %d: %q", len(bad), want, bad)
	}
	for _, b := range bad {
		if strings.HasPrefix(b, "ok.") {
			t.Errorf("false positive: %s", b)
		}
	}

	for _, tc := range []struct {
		src, want string
	}{
		{`CMD ["-addr", ":8787", "-proxy", "127.0.0.1:8788"]`, "127.0.0.1:8788"},
		{"CMD [\"-addr\", \":8787\", \\\n    \"-proxy\", \":8788\"]", ":8788"},
		{`CMD -addr :8787 -proxy=0.0.0.0:8788`, "0.0.0.0:8788"},
		{"CMD [\"-proxy\", \":1\"]\n# CMD [\"-proxy\", \"127.0.0.1:8788\"]\ncmd [\"-egress\", \"x\", \"--proxy\", \":8788\"]", ":8788"},
	} {
		argv, err := dockerfileCMD(tc.src)
		if err != nil {
			t.Fatalf("%q: %v", tc.src, err)
		}
		if got, _ := proxyArg(argv); got != tc.want {
			t.Errorf("%q: -proxy %q, want %q", tc.src, got, tc.want)
		}
	}
	for _, a := range []string{":8788", "0.0.0.0:8788", "[::]:8788", "172.18.0.2:8788", "localhost:8788"} {
		if isLoopbackAddr(a) {
			t.Errorf("%s counted as loopback", a)
		}
	}
	for _, a := range []string{"127.0.0.1:8788", "[::1]:8788"} {
		if !isLoopbackAddr(a) {
			t.Errorf("%s not counted as loopback", a)
		}
	}
}
