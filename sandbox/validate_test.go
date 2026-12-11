package sandbox

import "testing"

// The panel's tool env carries the recording proxy's CA bundle variables while traffic capture is
// on. The path names a file inside the panel container; a worker container does not have it and
// talks to its own egress proxy, which does not re-sign certificates. Passing the variables on
// made every verified HTTPS request in the worker fail (curl exit 77, "error setting certificate
// file"), so they must be dropped like the panel's proxy variables.
func TestFilterPanelEnvDropsPanelProxyAndCABundleVars(t *testing.T) {
	const ca = "/app/data/public/traffic-ca-cert.pem"
	in := []string{
		"HTTP_PROXY=http://127.0.0.1:8788", "https_proxy=http://127.0.0.1:8788",
		"ALL_PROXY=http://127.0.0.1:8788", "no_proxy=localhost",
		"SSL_CERT_FILE=" + ca, "CURL_CA_BUNDLE=" + ca, "REQUESTS_CA_BUNDLE=" + ca,
		"GIT_SSL_CAINFO=" + ca, "NODE_EXTRA_CA_CERTS=" + ca,
		"ssl_cert_file=" + ca, // case-insensitive, like the proxy names
		"PATH=/usr/bin", "HOME=/root", "XDG_CACHE_HOME=/root/.cache",
		"NODE_USE_ENV_PROXY=1", "LANG=C.UTF-8", "TERM=xterm",
	}
	got := FilterPanelEnv(in)
	for _, k := range []string{
		"HTTP_PROXY", "https_proxy", "ALL_PROXY", "no_proxy",
		"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
		"ssl_cert_file", "PATH", "HOME", "XDG_CACHE_HOME",
	} {
		if v, ok := got[k]; ok {
			t.Errorf("%s=%q reached the worker env, want it dropped", k, v)
		}
	}
	for k, want := range map[string]string{"NODE_USE_ENV_PROXY": "1", "LANG": "C.UTF-8", "TERM": "xterm"} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q (non-proxy, non-CA variables pass through)", k, got[k], want)
		}
	}
}
