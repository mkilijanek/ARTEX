package traffic

import "net/url"

// Shared redaction of proxy credentials for everything a proxy URL is returned in or logged with
// (GHSA-vh6w-8q8w-qc48). The stored value keeps its credentials; only what leaves the server, or
// goes to a log, is redacted.

// MaskedProxyUserinfo replaces the user and password of a proxy URL shown for editing
// (MaskProxyUserinfo). It is never accepted as a credential (UnmaskProxyURL).
const MaskedProxyUserinfo = "__masked__"

// ProxyWithoutUserinfo returns raw as scheme://host[:port], and whether it carried a user or
// password. A value that cannot be read as a proxy URL is not shown at all ("").
func ProxyWithoutUserinfo(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(), u.User != nil
}

// MaskProxyUserinfo returns raw with its user and password replaced by MaskedProxyUserinfo, for a
// form that edits the URL: the rest of the URL stays as stored. A URL without credentials is
// returned unchanged; one that cannot be read is not shown at all ("").
func MaskProxyUserinfo(raw string) string {
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if u.User == nil {
		return raw
	}
	u.User = url.User(MaskedProxyUserinfo)
	return u.String()
}

// UnmaskProxyURL turns a submitted proxy URL back into the value to store: the masked form of
// stored (sent back unchanged) means stored. Any other URL with the mask as its user is refused, so
// the placeholder never becomes a credential and the stored credentials never move to another host.
func UnmaskProxyURL(submitted, stored string) (string, error) {
	if submitted == "" {
		return "", nil
	}
	if masked := MaskProxyUserinfo(stored); masked != "" && masked != stored && submitted == masked {
		return stored, nil
	}
	if u, err := url.Parse(submitted); err == nil && u.User != nil && u.User.Username() == MaskedProxyUserinfo {
		return "", errMaskedProxyCredentials
	}
	return submitted, nil
}

var errMaskedProxyCredentials = maskedProxyError("the proxy's credentials are masked: enter them again to change the proxy address")

type maskedProxyError string

func (e maskedProxyError) Error() string { return string(e) }
