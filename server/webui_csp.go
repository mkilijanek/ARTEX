package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Content-Security-Policy of the embedded web UI (GHSA-p3h6-j5w2-883w).
//
// The panel renders text that agents wrote from target content. The policy keeps the browser from contacting any
// origin but the panel's own, whatever that text contains:
//
//   - img-src/connect-src/font-src/media-src: the panel's own origin (plus inline data: and blob: images and fonts);
//   - script-src: the panel's own files plus exactly the inline scripts of the page being served (Next's static export
//     inlines its bootstrap and the theme boot script), by SHA-256 hash; no 'unsafe-inline', no 'unsafe-eval';
//   - style-src keeps 'unsafe-inline': four libraries insert <style> elements at run time (measured with style-src
//     'self': sonner's toaster CSS, vaul's drawer CSS, React's hoisted <style> of the chart colours (components/ui/
//     chart.tsx, selectors built from a per-render id) and react-remove-scroll's scroll lock (gap computed at run time,
//     used by the Radix dialogs). The last two change per render, so no hash can name them, and a nonce would need a
//     per-response nonce in a static export. A style cannot run script, and with img-src/font-src limited to the
//     origin it cannot fetch from elsewhere either;
//   - no plugins, no frames, no framing of the panel, no <base> or form posts elsewhere.
const webuiCSPBase = "default-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; " +
	"font-src 'self' data:; " +
	"connect-src 'self'; " +
	"media-src 'self'; " +
	"worker-src 'self' blob:; " +
	"object-src 'none'; " +
	"frame-src 'none'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'"

// webuiCSPFor returns the policy of a page whose HTML is html: the base policy and a script-src admitting the page's
// own scripts and its inline scripts by hash.
func webuiCSPFor(html []byte) string {
	hashes := inlineScriptHashes(html)
	src := "script-src 'self'"
	for _, h := range hashes {
		src += " 'sha256-" + h + "'"
	}
	return webuiCSPBase + "; " + src
}

// webuiAssetCSP is the policy of a non-HTML response (scripts, workers, fonts): the same, with no inline scripts.
var webuiAssetCSP = webuiCSPFor(nil)

var (
	scriptOpenRE = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	scriptSrcRE  = regexp.MustCompile(`(?is)(?:^|\s)src\s*=`)
	scriptTypeRE = regexp.MustCompile(`(?is)(?:^|\s)type\s*=\s*["']?([^"'\s>]+)`)
)

// inlineScriptHashes returns the base64 SHA-256 of every inline executable script of html (sorted, deduplicated): the
// exact text between <script ...> and </script>, as the browser hashes it. Scripts with src, and data blocks (a type
// other than JavaScript or module), are skipped: the browser does not run them as inline script.
func inlineScriptHashes(html []byte) []string {
	seen := map[string]bool{}
	s := string(html)
	for _, m := range scriptOpenRE.FindAllStringSubmatchIndex(s, -1) {
		attrs := s[m[2]:m[3]]
		end := strings.Index(strings.ToLower(s[m[1]:]), "</script")
		if end < 0 {
			break
		}
		if scriptSrcRE.MatchString(attrs) {
			continue
		}
		if t := scriptTypeRE.FindStringSubmatch(attrs); t != nil {
			switch strings.ToLower(t[1]) {
			case "text/javascript", "application/javascript", "module":
			default:
				continue
			}
		}
		sum := sha256.Sum256([]byte(s[m[1] : m[1]+end]))
		seen[base64.StdEncoding.EncodeToString(sum[:])] = true
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// webuiCSPCache computes each embedded page's policy once.
type webuiCSPCache struct {
	fsys fs.FS
	mu   sync.Mutex
	byID map[string]string
}

// policy returns the policy for serving name from the cache's file system. A page that cannot be read gets the
// asset policy (no inline script runs).
func (c *webuiCSPCache) policy(name string) string {
	if !strings.HasSuffix(name, ".html") {
		return webuiAssetCSP
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.byID[name]; ok {
		return p
	}
	b, err := fs.ReadFile(c.fsys, name)
	p := webuiAssetCSP
	if err == nil {
		p = webuiCSPFor(b)
	}
	if c.byID == nil {
		c.byID = map[string]string{}
	}
	c.byID[name] = p
	return p
}
