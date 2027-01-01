package intercept

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// overrideHeaders are the headers web frameworks and proxies honour to replace the request method.
var overrideHeaders = map[string]bool{
	"x-http-method-override": true, "x-method-override": true, "x-http-method": true, "x-method": true,
}

// overrideKeys are the names under which a query string, a form body or a JSON body carries a method override.
var overrideKeys = map[string]bool{"_method": true, "method": true, "http_method": true, "httpmethod": true, "_http_method": true}

// effectiveMethods returns the methods an origin may treat the request as besides its own: the values of the method
// override headers, of an override parameter in the query or in a form body, and of an override key in a JSON object
// body. The encodings it does not read (XML, multipart, nested JSON, an override the origin alone defines) stay
// outside what a rule can see; docs/SANDBOX.md says so.
func effectiveMethods(rawURL string, headers map[string]string, body string) []string {
	var out []string
	add := func(v string) {
		// A list value ("DELETE, GET") is read item by item.
		for _, m := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' }) {
			if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
				out = append(out, m)
			}
		}
	}
	for k, v := range headers {
		if overrideHeaders[strings.ToLower(strings.TrimSpace(k))] {
			add(v)
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		for k, vs := range u.Query() {
			if strings.ToLower(k) == "_method" {
				for _, v := range vs {
					add(v)
				}
			}
		}
	}
	if form, err := url.ParseQuery(body); err == nil {
		for k, vs := range form {
			if overrideKeys[strings.ToLower(k)] {
				for _, v := range vs {
					add(v)
				}
			}
		}
	}
	var obj map[string]any
	if json.Unmarshal([]byte(body), &obj) == nil {
		for k, v := range obj {
			if sv, ok := v.(string); ok && overrideKeys[strings.ToLower(k)] {
				add(sv)
			}
		}
	}
	sort.Strings(out)
	return out
}

// HTTPCallText renders the decoded fields of an http operation as plain text, one field per line: the method as
// `method: "DELETE"`, the url, each header as `Name: value` and the body. Rules are written against the text a
// script or a command carries, and the built-in DELETE rule looks for `method: "DELETE"`; the JSON an http custom
// tool's call is matched on spells that `"method":"DELETE"` with its own quoting and escapes every quote, newline and
// backslash of the url, headers and body. Matching the decoded text as well means a rule sees the operation as it is
// sent (#889). It is an additional rendering: the JSON is still matched.
func HTTPCallText(method, rawURL string, headers map[string]string, body string) []byte {
	var b strings.Builder
	b.WriteString(`method: "` + method + "\"\n")
	// The effective method may be set by an override header or parameter: each is a method line of its own, so a rule
	// written for the method sees it. The original header or body text follows unchanged.
	for _, m := range effectiveMethods(rawURL, headers, body) {
		b.WriteString(`method: "` + m + "\"\n")
	}
	b.WriteString("url: " + rawURL + "\n")
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		b.WriteString(k + ": " + headers[k] + "\n")
	}
	if body != "" {
		b.WriteString("body: " + body + "\n")
	}
	return []byte(b.String())
}
