package server

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func cspDirective(policy, name string) string {
	for _, d := range strings.Split(policy, ";") {
		d = strings.TrimSpace(d)
		if d == name || strings.HasPrefix(d, name+" ") {
			return d
		}
	}
	return ""
}

func TestWebUICSPHashesExactlyTheInlineScripts(t *testing.T) {
	boot := `(function(){document.documentElement.dataset.theme="light"})()`
	push := `self.__next_f.push([1,"x</div>"])`
	html := `<!DOCTYPE html><html><head><script>` + boot + `</script>` +
		`<script src="/_next/static/chunks/a.js" async=""></script>` +
		`<SCRIPT id="_R_">` + push + `</SCRIPT>` +
		`<script type="application/json">{"not":"run"}</script>` +
		`<script type="module">import "/m.js"</script>` +
		`<script>` + boot + `</script>` +
		`</head><body style="margin:0"></body></html>`
	got := cspDirective(webuiCSPFor([]byte(html)), "script-src")
	want := "script-src 'self'"
	for _, h := range []string{cspHash(boot), cspHash(push), cspHash(`import "/m.js"`)} {
		if !strings.Contains(got, h) {
			t.Errorf("script-src lacks %s: %s", h, got)
		}
	}
	if strings.Contains(got, cspHash(`{"not":"run"}`)) || strings.Count(got, "'sha256-") != 3 {
		t.Errorf("script-src admits more than the three distinct inline scripts: %s", got)
	}
	if !strings.HasPrefix(got, want) {
		t.Errorf("script-src = %s", got)
	}
}

// The policy confines every fetching directive to the panel's own origin and never allows inline or eval'd script.
func TestWebUICSPDirectives(t *testing.T) {
	p := webuiCSPFor([]byte(`<script>a()</script>`))
	for name, want := range map[string]string{
		"default-src":     "default-src 'self'",
		"img-src":         "img-src 'self' data: blob:",
		"connect-src":     "connect-src 'self'",
		"font-src":        "font-src 'self' data:",
		"media-src":       "media-src 'self'",
		"object-src":      "object-src 'none'",
		"frame-src":       "frame-src 'none'",
		"frame-ancestors": "frame-ancestors 'none'",
		"base-uri":        "base-uri 'self'",
		"form-action":     "form-action 'self'",
		"worker-src":      "worker-src 'self' blob:",
	} {
		if got := cspDirective(p, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	script := cspDirective(p, "script-src")
	for _, bad := range []string{"'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:"} {
		if strings.Contains(script, bad) {
			t.Errorf("script-src contains %s: %s", bad, script)
		}
	}
	for _, d := range strings.Split(p, ";") {
		if strings.Contains(d, "*") || strings.Contains(d, "http") {
			t.Errorf("directive admits another origin: %s", d)
		}
	}
	if cspDirective(webuiAssetCSP, "script-src") != "script-src 'self'" {
		t.Errorf("asset policy script-src = %s", cspDirective(webuiAssetCSP, "script-src"))
	}
}

func TestWebUICSPCachePerPage(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":           {Data: []byte(`<script>one()</script>`)},
		"dashboard/index.html": {Data: []byte(`<script>two()</script>`)},
		"_next/static/a.js":    {Data: []byte(`x()`)},
	}
	c := &webuiCSPCache{fsys: fsys}
	if p := c.policy("index.html"); !strings.Contains(p, cspHash("one()")) || strings.Contains(p, cspHash("two()")) {
		t.Errorf("index policy: %s", p)
	}
	if p := c.policy("dashboard/index.html"); !strings.Contains(p, cspHash("two()")) || strings.Contains(p, cspHash("one()")) {
		t.Errorf("dashboard policy: %s", p)
	}
	if p := c.policy("_next/static/a.js"); p != webuiAssetCSP {
		t.Errorf("asset policy: %s", p)
	}
	if p := c.policy("missing.html"); p != webuiAssetCSP {
		t.Errorf("unreadable page policy: %s", p)
	}
}

// Every request shares one cache: concurrent lookups of the same and different pages each get their own page's policy.
func TestWebUICSPCacheConcurrent(t *testing.T) {
	fsys := fstest.MapFS{}
	want := map[string]string{}
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("p%d/index.html", i)
		body := fmt.Sprintf("page%d()", i)
		fsys[name] = &fstest.MapFile{Data: []byte("<script>" + body + "</script>")}
		want[name] = cspHash(body)
	}
	c := &webuiCSPCache{fsys: fsys}
	var wg sync.WaitGroup
	errs := make(chan string, 256)
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				name := fmt.Sprintf("p%d/index.html", (g+i)%8)
				p := c.policy(name)
				if !strings.Contains(p, want[name]) || strings.Count(p, "'sha256-") != 1 {
					errs <- name + ": " + p
					return
				}
				if c.policy("_next/static/x.js") != webuiAssetCSP {
					errs <- "asset policy changed"
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
