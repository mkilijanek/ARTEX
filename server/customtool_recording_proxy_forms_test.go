package server

import (
	"net/http"
	"testing"
)

// Issue 643: with capture off, use_recording_proxy goes through the operator's global proxy, whose
// configured URL is used as it is: its scheme, host and credentials are kept, never given a second
// scheme. A value without a scheme is not used at all (the last row).
func TestHTTPToolRecordingProxyKeepsTheGlobalProxyURL(t *testing.T) {
	for _, c := range []struct {
		global, want, scheme, host, user, pass string
	}{
		{"https://proxy.example.test:8443", "https://proxy.example.test:8443", "https", "proxy.example.test:8443", "", ""},
		{"socks5://proxy.example.test:1080", "socks5://proxy.example.test:1080", "socks5", "proxy.example.test:1080", "", ""},
		{"http://user:pa%3Ass@proxy.example.test:3128", "http://user:pa%3Ass@proxy.example.test:3128", "http", "proxy.example.test:3128", "user", "pa:ss"},
		{"http://proxy.example.test:3128", "http://proxy.example.test:3128", "http", "proxy.example.test:3128", "", ""},
		// A value without a scheme is invalid (SetGlobalProxy refuses it): the tool gets the unusable
		// address, never a guess at what was meant and never a direct connection.
		{"192.0.2.7:3128", blockedProxyAddr, "http", "global-proxy-invalid.invalid:0", "", ""},
	} {
		t.Run(c.global, func(t *testing.T) {
			s := &Server{m: &Manager{globalProxy: c.global}} // no traffic: capture off
			tr, proxyStr, _ := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
			if tr == nil || proxyStr != c.want {
				t.Fatalf("transport=%v proxy=%q, want %q", tr != nil, proxyStr, c.want)
			}
			if tr.TLSClientConfig != nil {
				t.Errorf("capture off: no recording proxy CA, but the transport has its own TLS roots")
			}
			req, err := http.NewRequest(http.MethodGet, "https://target.example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			pu, err := tr.Proxy(req)
			if err != nil || pu == nil {
				t.Fatalf("Proxy: %v %v", pu, err)
			}
			pass, _ := pu.User.Password()
			if pu.Scheme != c.scheme || pu.Host != c.host || pu.User.Username() != c.user || pass != c.pass {
				t.Errorf("proxy URL scheme=%q host=%q user=%q pass set=%v; want %q %q %q %v",
					pu.Scheme, pu.Host, pu.User.Username(), pass != "", c.scheme, c.host, c.user, c.pass != "")
			}
		})
	}
}
