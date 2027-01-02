package traffic

import (
	"net/url"
	"strings"
)

// Shared redaction of proxy credentials for everything a proxy URL is returned in or logged with
// (GHSA-vh6w-8q8w-qc48). The stored value keeps its credentials; only what leaves the server, or
// goes to a log, is redacted.

// MaskedProxyUserinfo replaces the user and password of a proxy URL shown for editing
// (MaskProxyUserinfo). It is never accepted as a credential (UnmaskProxyURL).
const MaskedProxyUserinfo = "__masked__"

// ReadableProxyURL reports whether raw can be taken apart safely: scheme://[userinfo@]host[:port]
// with at most a "/" after it. Anything else may hold a password somewhere a redaction would not
// look, such as "http://user:12/34@host", which url.Parse reads as host "user:12" and a path.
func ReadableProxyURL(raw string) bool {
	_, ok := readableProxy(raw)
	return ok
}

func readableProxy(raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.User == nil && strings.Contains(raw, "@")) {
		return nil, false
	}
	return u, true
}

// ProxyWithoutUserinfo returns raw as scheme://host[:port], and whether it carried a user or
// password. A value that cannot be read safely is not shown at all ("").
func ProxyWithoutUserinfo(raw string) (string, bool) {
	u, ok := readableProxy(raw)
	if !ok {
		return "", false
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(), u.User != nil
}

// MaskProxyUserinfo returns raw with its user and password replaced by MaskedProxyUserinfo, for a
// form that edits the URL: the rest of the URL stays as stored. A URL without credentials is
// returned unchanged. A value that cannot be read safely is shown as MaskedProxyUserinfo alone, so
// that the form still says a proxy is set; only an unset proxy is "".
func MaskProxyUserinfo(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, ok := readableProxy(raw)
	if !ok {
		return MaskedProxyUserinfo
	}
	if u.User == nil {
		return raw
	}
	u.User = url.User(MaskedProxyUserinfo)
	return u.String()
}

// UnmaskProxyURL turns a submitted proxy URL back into the value to store: the masked form of
// stored (sent back unchanged) means stored. Any other value that holds the placeholder is refused,
// so it never becomes a credential, the stored credentials never move to another host, and a stored
// proxy is never replaced by something less restrictive. Only an empty submit clears the proxy.
func UnmaskProxyURL(submitted, stored string) (string, error) {
	if submitted == "" {
		return "", nil
	}
	if masked := MaskProxyUserinfo(stored); masked != "" && masked != stored && strings.TrimSpace(submitted) == masked {
		return stored, nil
	}
	if u, err := url.Parse(submitted); strings.Contains(submitted, MaskedProxyUserinfo) ||
		(err == nil && u.User != nil && u.User.Username() == MaskedProxyUserinfo) {
		return "", errMaskedProxyCredentials
	}
	return submitted, nil
}

var errMaskedProxyCredentials = maskedProxyError("the proxy's credentials are masked: enter them again to change the proxy address")

type maskedProxyError string

func (e maskedProxyError) Error() string { return string(e) }
