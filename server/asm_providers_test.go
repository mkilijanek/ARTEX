package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// asmTestProviders is a local server that plays crt.sh, an RDAP service and RIPEstat.
func asmTestProviders(t *testing.T) (*asmNet, *httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var uas []string
	mux := http.NewServeMux()
	note := func(r *http.Request) {
		mu.Lock()
		uas = append(uas, r.Header.Get("User-Agent"))
		mu.Unlock()
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		if r.URL.Query().Get("q") != "%.asm-t.example" || r.URL.Query().Get("output") != "json" {
			http.Error(w, "bad query "+r.URL.RawQuery, 400)
			return
		}
		_, _ = w.Write([]byte(`[{"common_name":"www.asm-t.example","name_value":"www.asm-t.example\nmail.asm-t.example"},{"common_name":"*.asm-t.example","name_value":"*.asm-t.example"}]`))
	})
	mux.HandleFunc("/domain/asm-t.example", func(w http.ResponseWriter, r *http.Request) {
		note(r)
		_, _ = w.Write([]byte(`{"handle":"D1","ldhName":"ASM-T.EXAMPLE","status":["active"],"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}],
			"nameservers":[{"ldhName":"NS1.ASM-T.EXAMPLE"}],
			"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Org"]]]},{"roles":["abuse"],"handle":"AB-1"}]}`))
	})
	mux.HandleFunc("/autnum/64500", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"AS64500","name":"EXAMPLE-AS","country":"PL"}`))
	})
	mux.HandleFunc("/ip/203.0.113.1", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-1","startAddress":"203.0.113.0","endAddress":"203.0.113.255","country":"PL"}`))
	})
	mux.HandleFunc("/data/announced-prefixes/data.json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resource") != "AS64500" {
			http.Error(w, "bad resource", 400)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"prefixes":[{"prefix":"203.0.113.0/24"},{"prefix":"2001:db8::/32"}]}}`))
	})
	mux.HandleFunc("/data/prefix-overview/data.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"resource":"203.0.113.0/24","asns":[{"asn":64500,"holder":"EXAMPLE"}]}}`))
	})
	mux.HandleFunc("/missing/x", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/boom/x", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) })
	mux.HandleFunc("/big/x", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`["` + strings.Repeat("a", 3<<20) + `"]`))
	})
	mux.HandleFunc("/notjson/x", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>")) })
	mux.HandleFunc("/loop/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path+"x", http.StatusFound) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	n := &asmNet{ct: srv.URL, rdap: srv.URL, bgp: srv.URL, allowLocal: true}
	n.client = n.httpClient()
	return n, srv, &uas
}

func TestASMProvidersParse(t *testing.T) {
	n, _, uas := asmTestProviders(t)
	ctx := context.WithValue(context.Background(), asmUAKey{}, "ASM-agent/1.0 (+mailto:soc@asm-t.example)")

	names, err := n.CT(ctx, "asm-t.example")
	if err != nil || strings.Join(names, ",") != "www.asm-t.example,www.asm-t.example,mail.asm-t.example,*.asm-t.example,*.asm-t.example" {
		t.Fatalf("CT: %v %v", names, err)
	}
	info, err := n.RDAP(ctx, "domain", "asm-t.example")
	if err != nil || info.Handle != "D1" || info.Name != "ASM-T.EXAMPLE" || info.Events["registration"] == "" ||
		len(info.Nameservers) != 1 || info.Nameservers[0] != "ns1.asm-t.example" || len(info.Entities) != 2 ||
		info.Entities[0] != "registrant:Example Org" || info.Entities[1] != "abuse:AB-1" {
		t.Fatalf("RDAP domain: %+v %v", info, err)
	}
	if info, err = n.RDAP(ctx, "autnum", "64500"); err != nil || info.Name != "EXAMPLE-AS" || info.Country != "PL" {
		t.Fatalf("RDAP autnum: %+v %v", info, err)
	}
	if info, err = n.RDAP(ctx, "ip", "203.0.113.1"); err != nil || info.StartAddress != "203.0.113.0" || info.EndAddress != "203.0.113.255" {
		t.Fatalf("RDAP ip: %+v %v", info, err)
	}
	pfx, err := n.Prefixes(ctx, 64500)
	if err != nil || strings.Join(pfx, ",") != "203.0.113.0/24,2001:db8::/32" {
		t.Fatalf("prefixes: %v %v", pfx, err)
	}
	o, err := n.Origin(ctx, netip.MustParseAddr("203.0.113.1"))
	if err != nil || o.Prefix != "203.0.113.0/24" || len(o.ASNs) != 1 || o.ASNs[0] != "AS64500 EXAMPLE" {
		t.Fatalf("origin: %+v %v", o, err)
	}
	if len((*uas)) == 0 || (*uas)[0] != "ASM-agent/1.0 (+mailto:soc@asm-t.example)" {
		t.Fatalf("user agent: %v", *uas)
	}
	// without a user agent in the context the fixed default is sent.
	*uas = nil
	if _, err := n.CT(context.Background(), "asm-t.example"); err != nil || (*uas)[0] != "ARTEX-ASM/1.0" {
		t.Fatalf("default user agent: %v %v", *uas, err)
	}
	if n.Host("ct") == "" || n.Host("nope") != "nope.provider.invalid" {
		t.Fatalf("hosts: %q %q", n.Host("ct"), n.Host("nope"))
	}
}

func TestASMProviderErrors(t *testing.T) {
	n, _, _ := asmTestProviders(t)
	var v any
	if err := n.getJSON(context.Background(), n.ct, "/missing/x", nil, 1<<20, &v); !errors.Is(err, errASMNoData) {
		t.Errorf("404: %v", err)
	}
	if err := n.getJSON(context.Background(), n.ct, "/boom/x", nil, 1<<20, &v); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("500: %v", err)
	}
	if err := n.getJSON(context.Background(), n.ct, "/big/x", nil, 1<<20, &v); err == nil || !strings.Contains(err.Error(), "larger than the cap") {
		t.Errorf("over the cap: %v", err)
	}
	if err := n.getJSON(context.Background(), n.ct, "/notjson/x", nil, 1<<20, &v); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Errorf("not json: %v", err)
	}
	if err := n.getJSON(context.Background(), n.ct, "/loop/", nil, 1<<20, &v); err == nil {
		t.Error("a redirect loop was followed")
	}
	// a provider URL that is not https is refused unless tests allow it.
	strict := &asmNet{ct: "http://crt.example", allowLocal: false}
	strict.client = strict.httpClient()
	if err := strict.getJSON(context.Background(), strict.ct, "/", nil, 1<<20, &v); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("http provider: %v", err)
	}
	// the error text carries no URL or argument.
	if err := n.getJSON(context.Background(), n.ct, "/boom/x", nil, 1<<20, &v); err != nil && strings.Contains(err.Error(), "/boom") {
		t.Errorf("error echoes the URL: %v", err)
	}
}

// The HTTP client of the providers dials public addresses only: a provider name that resolves to loopback or a private
// range (rebinding, a hostile environment variable) is refused at dial time, whatever the scheme.
func TestASMProviderClientRefusesNonPublicAddresses(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("[]")) }))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("[]")) }))
	defer tls.Close()
	n := newASMNet()
	if n.allowLocal {
		t.Fatal("the real client allows local addresses")
	}
	for _, target := range []string{plain.URL, tls.URL, "http://169.254.169.254/latest/meta-data", "https://10.0.0.1/", "http://[::1]:9/"} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		resp, err := n.client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: the client connected", target)
			continue
		}
		if !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("%s: refused for another reason: %v", target, err)
		}
	}
}

func TestASMProviderEnvironment(t *testing.T) {
	t.Setenv("ARTEX_ASM_CT_URL", "https://ct.example.test/")
	t.Setenv("ARTEX_ASM_RDAP_URL", "")
	n := newASMNet()
	if n.ct != "https://ct.example.test" || n.rdap != "https://rdap.org" || n.bgp != "https://stat.ripe.net" {
		t.Fatalf("providers: %q %q %q", n.ct, n.rdap, n.bgp)
	}
	if n.Host("ct") != "ct.example.test" || n.Host("bgp") != "stat.ripe.net" {
		t.Fatalf("hosts: %q %q", n.Host("ct"), n.Host("bgp"))
	}
}

func TestASMDNSPresentation(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc("asm-t.example.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Name == "gone.asm-t.example." {
			m.Rcode = dns.RcodeNameError
		}
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
		switch q.Qtype {
		case dns.TypeTXT:
			m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr, Txt: []string{"v=spf1 -all"}})
		case dns.TypeCAA:
			m.Answer = append(m.Answer, &dns.CAA{Hdr: hdr, Flag: 0, Tag: "issue", Value: "letsencrypt.org"})
		case dns.TypeMX:
			m.Answer = append(m.Answer, &dns.MX{Hdr: hdr, Preference: 10, Mx: "mail.asm-t.example."})
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.ParseIP("203.0.113.10")})
			// a record of another type in the answer section is not returned.
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"stray"}})
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no local UDP socket:", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	defer srv.Shutdown() //nolint:errcheck

	n := &asmNet{dnsAddr: pc.LocalAddr().String()}
	cases := map[string]string{
		"TXT": `"v=spf1 -all"`, "CAA": `0 issue "letsencrypt.org"`, "MX": "10 mail.asm-t.example.", "A": "203.0.113.10",
	}
	for typ, want := range cases {
		got, err := n.DNS(context.Background(), "asm-t.example", typ)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s: %q %v, want %q", typ, got, err, want)
		}
	}
	if _, err := n.DNS(context.Background(), "gone.asm-t.example", "A"); !errors.Is(err, errASMNoData) {
		t.Errorf("nxdomain: %v", err)
	}
	if _, err := n.DNS(context.Background(), "asm-t.example", "AXFR"); err == nil {
		t.Error("AXFR accepted")
	}
	if _, err := (&asmNet{resolvConf: "/nonexistent/resolv.conf"}).DNS(context.Background(), "asm-t.example", "A"); err == nil {
		t.Error("no resolver configured but the query succeeded")
	}
}
