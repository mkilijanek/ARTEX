package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// Delivery must not use the environment proxy (HTTP_PROXY / HTTPS_PROXY): a proxy
// receives the dial, so the dial guard would check the proxy address and never the
// destination, and a refused destination (cloud metadata, loopback, link-local) in any
// spelling would be reached through the proxy. Delivery goes direct, like the chat
// bridge and the Signal clients.

// TestNotifyTransportIgnoresProxyEnvironment pins the structural property: the
// delivery transport has no proxy function and keeps the dial guard.
func TestNotifyTransportIgnoresProxyEnvironment(t *testing.T) {
	if notifyTransport.Proxy != nil {
		t.Fatal("notifyTransport has a proxy function; the dial guard would see the proxy address, not the destination")
	}
	if notifyTransport.DialContext == nil {
		t.Fatal("notifyTransport has no dial guard")
	}
	tr, ok := httpClient.Transport.(*http.Transport)
	if !ok || tr != notifyTransport {
		t.Fatalf("httpClient.Transport = %#v, want notifyTransport", httpClient.Transport)
	}
	for _, c := range []*http.Client{httpClient, NewGuardedClient(time.Second)} {
		if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatalf("client transport %#v uses a proxy", c.Transport)
		}
	}
}

const proxyChildEnv = "ARTEX_NOTIFY_PROXY_GUARD_CHILD"

// proxyGuardTargets are refused destinations in several spellings. Each is a literal,
// so no name is resolved; refused at dial, none is ever contacted.
var proxyGuardTargets = []string{
	"http://169.254.169.254/latest/meta-data/",
	"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
	"http://[fd20:ce::254]/computeMetadata/v1/",
	"https://169.254.169.254/latest/meta-data/",
	"https://[fd00:ec2::254]/latest/meta-data/",
}

// TestNotifyDeliveryDoesNotUseEnvironmentProxy runs delivery in a child process whose
// environment points HTTP_PROXY and HTTPS_PROXY at a loopback recorder (net/http reads
// the proxy environment once per process, so a child is the only reliable way to set
// it). The local-target escape hatch is on in the child, so the dial guard would let a
// connection to the loopback proxy through: the recorder must still see no request.
func TestNotifyDeliveryDoesNotUseEnvironmentProxy(t *testing.T) {
	if os.Getenv(proxyChildEnv) == "1" {
		runProxyGuardChild()
		return
	}
	var (
		mu  sync.Mutex
		got []string
	)
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.Host)
		mu.Unlock()
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, "metadata-from-proxy")
	}))
	defer rec.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestNotifyDeliveryDoesNotUseEnvironmentProxy$", "-test.count=1")
	cmd.Env = append(filteredEnv(),
		proxyChildEnv+"=1",
		AllowLocalTargetsEnv+"=1",
		"HTTP_PROXY="+rec.URL, "http_proxy="+rec.URL,
		"HTTPS_PROXY="+rec.URL, "https_proxy="+rec.URL,
		"NO_PROXY=", "no_proxy=",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("delivery went through the environment proxy: %q\nchild output:\n%s", got, out)
	}
	if !strings.Contains(string(out), "proxy-guard-child: done") {
		t.Fatalf("child did not run the deliveries:\n%s", out)
	}
}

func filteredEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(kv[:strings.IndexByte(kv, '=')+1])
		switch k {
		case "HTTP_PROXY=", "HTTPS_PROXY=", "NO_PROXY=", "ALL_PROXY=", proxyChildEnv + "=":
			continue
		}
		env = append(env, kv)
	}
	return env
}

func runProxyGuardChild() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, u := range proxyGuardTargets {
		body, err := doJSON(ctx, http.MethodGet, u, nil, nil)
		if err == nil || strings.Contains(string(body), "metadata-from-proxy") {
			// The parent fails on the recorder's log; report here too.
			os.Stdout.WriteString("proxy-guard-child: delivery to " + redactRequestTarget(u) + " was not refused\n")
		}
	}
	os.Stdout.WriteString("proxy-guard-child: done\n")
}
