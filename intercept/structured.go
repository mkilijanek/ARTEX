package intercept

import (
	"sort"
	"strings"
)

// HTTPCallText renders the decoded fields of an http operation as plain text, one field per line: the method as
// `method: "DELETE"`, the url, each header as `Name: value` and the body. Rules are written against the text a
// script or a command carries, and the built-in DELETE rule looks for `method: "DELETE"`; the JSON an http custom
// tool's call is matched on spells that `"method":"DELETE"` with its own quoting and escapes every quote, newline and
// backslash of the url, headers and body. Matching the decoded text as well means a rule sees the operation as it is
// sent (#889). It is an additional rendering: the JSON is still matched.
func HTTPCallText(method, rawURL string, headers map[string]string, body string) []byte {
	var b strings.Builder
	b.WriteString(`method: "` + method + "\"\n")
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
