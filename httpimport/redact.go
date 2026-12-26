package httpimport

import (
	"net/url"
	"regexp"
	"strings"
)

// The redaction rules follow the ones ARTEX already has, but none could be
// imported: package httphead (#656) is not on this branch, chatbridge.SafeText
// also drops indented text and pulls in the notification stack, and
// detectvalidate.RedactCell cuts text to 256 characters. The credential shapes
// below are those of chatbridge/outbound.go.
//
// Masked: every header named like a credential (Authorization,
// Proxy-Authorization, Cookie, Set-Cookie, API keys, tokens, sessions); in the
// URL the userinfo, the fragment and the values of credential-like parameters;
// in every other header value the same parameters and well-known token shapes.
// Masking by name and shape cannot know every credential, so an operator still
// reviews the preview.

// RedactionPolicyVersion names the rules of this file. Change it with them.
const RedactionPolicyVersion = "artex/http-import-redaction/v1"

// Redacted replaces a masked value.
const Redacted = "[redacted]"

// maxParams bounds the parameters of one query, matrix list or header value
// that are masked one by one. A value with more is masked whole: no client
// sends that many, and masking each costs regexp runs.
const maxParams = 64

// minTokenBytes is the length of the shortest text tokenRe matches ("basic "
// and eight characters).
const minTokenBytes = 14

var (
	secretParts = []string{
		"pass", "pwd", "secret", "token", "auth", "sess", "cred", "cookie", "jwt", "apikey", "accesskey",
		"privatekey", "signature", "csrf", "xsrf", "otp", "saml", "assertion",
	}
	secretNames = map[string]bool{"sid": true, "key": true, "sig": true, "code": true, "ticket": true, "pin": true}
	// secretSuffixes end a credential name such as Ocp-Apim-Subscription-Key,
	// X-Functions-Key or subscription-key. Sec-WebSocket-Key is masked too,
	// which costs nothing.
	secretSuffixes = []string{"key", "secret", "token", "signature", "sig"}
	// plainHeaders match a secret part but hold no secret.
	plainHeaders = map[string]bool{
		"www-authenticate": true, "proxy-authenticate": true, "access-control-allow-credentials": true,
	}
	// urlHeaders hold exactly one URL.
	urlHeaders     = map[string]bool{"location": true, "content-location": true, "referer": true}
	nameSeparators = strings.NewReplacer("-", "", "_", "", ".", "")

	tokenRe = regexp.MustCompile(`(?i:\b(?:bearer|basic)\s+[a-z0-9._~+/=-]{8,})` +
		`|\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*` +
		`|\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}` +
		`|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})`)
	userinfoRe = regexp.MustCompile(`(://)[^\s/?#]*@`)
	// paramRe is a parameter inside free text; assignRe any name before "=".
	paramRe  = regexp.MustCompile(`([?&;#])([^\s?&;#=]+)=([^\s&<>]*)`)
	assignRe = regexp.MustCompile(`([^\s?&;#=/]+)=`)
)

// secretName reports whether a header or (possibly percent-encoded) parameter
// name says that its value is a credential.
func secretName(name string) bool {
	decoded, err := url.QueryUnescape(name)
	if err != nil {
		return true
	}
	n := nameSeparators.Replace(strings.ToLower(decoded))
	if secretNames[n] {
		return true
	}
	for _, sfx := range secretSuffixes {
		if strings.HasSuffix(n, sfx) {
			return true
		}
	}
	for _, p := range secretParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// holdsSecret reports whether a parameter value carries a credential of its
// own, for example a redirect target with a token in it. It looks through three
// levels of percent-encoding and treats anything deeper, or undecodable, as
// secret.
func holdsSecret(v string) bool {
	for range 4 {
		// The length and Contains checks only save regexp runs on tiny values.
		if (len(v) >= minTokenBytes && tokenRe.MatchString(v)) || (strings.Contains(v, "://") && userinfoRe.MatchString(v)) {
			return true
		}
		if strings.Contains(v, "=") {
			for _, m := range assignRe.FindAllStringSubmatch(v, -1) {
				if secretName(m[1]) {
					return true
				}
			}
		}
		if !strings.Contains(v, "%") {
			return false
		}
		d, err := url.PathUnescape(v)
		if err != nil {
			return true
		}
		v = d
	}
	return true
}

// maskParam masks one "name=value" or bare parameter.
func maskParam(p string) string {
	name, value, ok := strings.Cut(p, "=")
	switch {
	case !ok && holdsSecret(p):
		return Redacted
	case ok && holdsSecret(name):
		return Redacted + "=" + Redacted
	case ok && value != "" && (secretName(name) || holdsSecret(value)):
		return name + "=" + Redacted
	}
	return p
}

func maskList(s, sep string) string {
	if strings.Count(s, sep) >= maxParams {
		return Redacted
	}
	parts := strings.Split(s, sep)
	for i := range parts {
		parts[i] = maskParam(parts[i])
	}
	return strings.Join(parts, sep)
}

// maskPath masks matrix parameters (";jsessionid=...") and token-shaped parts,
// and leaves every other segment alone.
func maskPath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		first, params, ok := strings.Cut(s, ";")
		first = tokenRe.ReplaceAllString(first, Redacted)
		if ok {
			first += ";" + maskList(params, ";")
		}
		segs[i] = first
	}
	return strings.Join(segs, "/")
}

// maskURL returns an absolute or relative URL without userinfo and fragment and
// with credential parameters masked, and the names of the parts it changed.
func maskURL(u *url.URL) (out string, changed []string) {
	if u.User != nil {
		changed = append(changed, "userinfo")
	}
	if u.Fragment != "" {
		changed = append(changed, "fragment")
	}
	path, query := maskPath(u.EscapedPath()), maskList(u.RawQuery, "&")
	if path != u.EscapedPath() {
		changed = append(changed, "path")
	}
	if query != u.RawQuery {
		changed = append(changed, "query")
	}
	if u.Scheme != "" {
		out = strings.ToLower(u.Scheme) + ":"
	}
	if u.Host != "" {
		out += (&url.URL{Host: u.Host}).String()
	}
	out += path
	if query != "" || u.ForceQuery {
		out += "?" + query
	}
	return strings.ToValidUTF8(out, "\uFFFD"), changed
}

// redactURL is maskURL for the request URL; it notes what it changed.
func (e *Exchange) redactURL(u *url.URL) string {
	out, changed := maskURL(u)
	for _, part := range changed {
		e.noteRedacted("url." + part)
	}
	return out
}

// maskText masks credentials inside a header value that is not itself one.
func maskText(s string) string {
	if strings.Count(s, "=") > maxParams {
		return Redacted
	}
	s = userinfoRe.ReplaceAllString(s, "${1}"+Redacted+"@")
	s = paramRe.ReplaceAllStringFunc(s, func(m string) string { return m[:1] + maskParam(m[1:]) })
	return tokenRe.ReplaceAllString(s, Redacted)
}

// redactHeader returns the value to keep and whether it differs from the input.
func redactHeader(name, value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if !plainHeaders[strings.ToLower(name)] && secretName(name) {
		return Redacted, true
	}
	if urlHeaders[strings.ToLower(name)] {
		// Parsed, not matched as text: "&" is plain text in a path or fragment.
		u, err := url.Parse(value)
		if err != nil || u.Opaque != "" {
			return Redacted, true
		}
		out, changed := maskURL(u)
		if len(changed) == 0 {
			return value, false
		}
		return out, true
	}
	out := maskText(value)
	return out, out != value
}
