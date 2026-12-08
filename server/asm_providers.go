package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// The passive lookups of the ASM agent (ADR 0018 section 4.1: asm_ct_lookup, asm_dns_query, asm_whois_asn). They run in
// the panel, never through a shell, and they talk to three fixed third-party services and to the DNS: the providers
// are named by environment variables read once (ARTEX_ASM_CT_URL, ARTEX_ASM_RDAP_URL, ARTEX_ASM_BGP_URL) and not by
// anything the model or a tool argument can supply. Nothing here contacts the target's own hosts except DNS, and a
// name is queried only after the tool layer decided it is under a seed domain and not excluded.

// asmLookups is the injected network side of the tools. Tests replace it with a fake that counts calls.
type asmLookups interface {
	// Host is the provider host a kind of call goes to ("ct", "rdap", "bgp"), the key of its rate limit.
	Host(kind string) string
	CT(ctx context.Context, domain string) ([]string, error)
	DNS(ctx context.Context, name, qtype string) ([]string, error)
	RDAP(ctx context.Context, kind, query string) (*asmRDAPInfo, error)
	Prefixes(ctx context.Context, asn uint32) ([]string, error)
	Origin(ctx context.Context, ip netip.Addr) (*asmOriginInfo, error)
}

// asmRDAPInfo is the trimmed RDAP answer: the fields an analyst reads, not the whole object.
type asmRDAPInfo struct {
	Handle       string            `json:"handle,omitempty"`
	Name         string            `json:"name,omitempty"`
	Status       []string          `json:"status,omitempty"`
	Country      string            `json:"country,omitempty"`
	StartAddress string            `json:"start_address,omitempty"`
	EndAddress   string            `json:"end_address,omitempty"`
	Events       map[string]string `json:"events,omitempty"`
	Nameservers  []string          `json:"nameservers,omitempty"`
	Entities     []string          `json:"entities,omitempty"`
}

// asmOriginInfo is the origin of an address in the BGP table.
type asmOriginInfo struct {
	Prefix string   `json:"prefix,omitempty"`
	ASNs   []string `json:"asns"`
}

const (
	asmProviderBodyMax = 8 << 20
	asmProviderTimeout = 25 * time.Second
	asmDNSTimeout      = 5 * time.Second
	asmResultListMax   = 2000
)

var asmDNSTypes = map[string]uint16{
	"A": dns.TypeA, "AAAA": dns.TypeAAAA, "CNAME": dns.TypeCNAME, "MX": dns.TypeMX,
	"NS": dns.TypeNS, "TXT": dns.TypeTXT, "CAA": dns.TypeCAA,
}

// asmDNSTypeNames is the enum of asm_dns_query, sorted.
func asmDNSTypeNames() []string {
	out := make([]string, 0, len(asmDNSTypes))
	for k := range asmDNSTypes {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type asmUAKey struct{}

// asmNet is the real asmLookups.
type asmNet struct {
	ct, rdap, bgp string
	client        *http.Client
	resolvConf    string
	// dnsAddr overrides the resolver taken from resolvConf ("host:port"). Only tests set it.
	dnsAddr string
	// allowLocal lets the HTTP dial reach loopback and private addresses. Only tests set it.
	allowLocal bool
}

func newASMNet() *asmNet {
	env := func(k, def string) string {
		if v := strings.TrimRight(strings.TrimSpace(os.Getenv(k)), "/"); v != "" {
			return v
		}
		return def
	}
	n := &asmNet{
		ct:         env("ARTEX_ASM_CT_URL", "https://crt.sh"),
		rdap:       env("ARTEX_ASM_RDAP_URL", "https://rdap.org"),
		bgp:        env("ARTEX_ASM_BGP_URL", "https://stat.ripe.net"),
		resolvConf: "/etc/resolv.conf",
	}
	n.client = n.httpClient()
	return n
}

// httpClient dials only public addresses (checked on the address actually dialled, so a rebinding answer cannot
// reach loopback, a private range or the metadata address), follows at most three redirects and only to https.
func (n *asmNet) httpClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if !n.allowLocal && (!ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return errors.New("the provider address is not a public address")
		}
		return nil
	}}
	return &http.Client{
		Timeout:   asmProviderTimeout,
		Transport: &http.Transport{DialContext: d.DialContext, Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && !n.allowLocal {
				return errors.New("redirect to a non-https URL")
			}
			return nil
		},
	}
}

func (n *asmNet) Host(kind string) string {
	base := map[string]string{"ct": n.ct, "rdap": n.rdap, "bgp": n.bgp}[kind]
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return kind + ".provider.invalid"
}

func (n *asmNet) getJSON(ctx context.Context, base, path string, q url.Values, max int64, v any) error {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && !(n.allowLocal && u.Scheme == "http")) || u.Host == "" {
		return errors.New("the provider URL is not an https URL")
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	ua, _ := ctx.Value(asmUAKey{}).(string)
	if ua == "" {
		ua = "ARTEX-ASM/1.0"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json, application/rdap+json")
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("the provider could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errASMNoData
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the provider answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return errors.New("the provider answer could not be read")
	}
	if int64(len(body)) > max {
		return errors.New("the provider answer is larger than the cap")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errors.New("the provider answer is not JSON")
	}
	return nil
}

// errASMNoData is an answer of "nothing registered": not a failure of the run.
var errASMNoData = errors.New("the provider has no data for this query")

func (n *asmNet) CT(ctx context.Context, domain string) ([]string, error) {
	var rows []struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"`
	}
	if err := n.getJSON(ctx, n.ct, "/", url.Values{"q": {"%." + domain}, "output": {"json"}}, asmProviderBodyMax, &rows); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.CommonName)
		out = append(out, strings.Split(r.NameValue, "\n")...)
		if len(out) > 20*asmResultListMax {
			break
		}
	}
	return out, nil
}

func (n *asmNet) RDAP(ctx context.Context, kind, query string) (*asmRDAPInfo, error) {
	var raw struct {
		Handle      string   `json:"handle"`
		LdhName     string   `json:"ldhName"`
		Name        string   `json:"name"`
		Status      []string `json:"status"`
		Country     string   `json:"country"`
		StartAddr   string   `json:"startAddress"`
		EndAddr     string   `json:"endAddress"`
		StartAutnum int64    `json:"startAutnum"`
		Events      []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Nameservers []struct {
			LdhName string `json:"ldhName"`
		} `json:"nameservers"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VcardArray []any    `json:"vcardArray"`
			Handle     string   `json:"handle"`
		} `json:"entities"`
	}
	if err := n.getJSON(ctx, n.rdap, "/"+kind+"/"+url.PathEscape(query), nil, 2<<20, &raw); err != nil {
		return nil, err
	}
	info := &asmRDAPInfo{Handle: raw.Handle, Name: raw.Name, Status: raw.Status, Country: raw.Country, StartAddress: raw.StartAddr, EndAddress: raw.EndAddr}
	if info.Name == "" {
		info.Name = raw.LdhName
	}
	if len(raw.Events) > 0 {
		info.Events = map[string]string{}
		for _, e := range raw.Events {
			info.Events[e.Action] = e.Date
		}
	}
	for _, ns := range raw.Nameservers {
		info.Nameservers = append(info.Nameservers, strings.ToLower(ns.LdhName))
	}
	for _, e := range raw.Entities {
		label := strings.Join(e.Roles, ",") + ":" + rdapVcardName(e.VcardArray)
		if rdapVcardName(e.VcardArray) == "" {
			label = strings.Join(e.Roles, ",") + ":" + e.Handle
		}
		info.Entities = append(info.Entities, label)
	}
	return info, nil
}

// rdapVcardName reads the "fn" property of a jCard (["vcard", [[name, params, type, value], ...]]).
func rdapVcardName(v []any) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		row, _ := p.([]any)
		if len(row) >= 4 && row[0] == "fn" {
			if s, ok := row[3].(string); ok {
				return s
			}
		}
	}
	return ""
}

func (n *asmNet) Prefixes(ctx context.Context, asn uint32) ([]string, error) {
	var raw struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := n.getJSON(ctx, n.bgp, "/data/announced-prefixes/data.json", url.Values{"resource": {fmt.Sprintf("AS%d", asn)}}, asmProviderBodyMax, &raw); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range raw.Data.Prefixes {
		out = append(out, p.Prefix)
	}
	return out, nil
}

func (n *asmNet) Origin(ctx context.Context, ip netip.Addr) (*asmOriginInfo, error) {
	var raw struct {
		Data struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN    int64  `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	if err := n.getJSON(ctx, n.bgp, "/data/prefix-overview/data.json", url.Values{"resource": {ip.String()}}, 2<<20, &raw); err != nil {
		return nil, err
	}
	out := &asmOriginInfo{Prefix: raw.Data.Resource, ASNs: []string{}}
	for _, a := range raw.Data.ASNs {
		out.ASNs = append(out.ASNs, fmt.Sprintf("AS%d %s", a.ASN, a.Holder))
	}
	return out, nil
}

// DNS asks the system's resolver for one record type and returns the records in presentation form.
func (n *asmNet) DNS(ctx context.Context, name, qtype string) ([]string, error) {
	qt, ok := asmDNSTypes[qtype]
	if !ok {
		return nil, errors.New("unsupported record type")
	}
	server := n.dnsAddr
	if server == "" {
		cfg, err := dns.ClientConfigFromFile(n.resolvConf)
		if err != nil || len(cfg.Servers) == 0 {
			return nil, errors.New("no DNS resolver is configured")
		}
		server = net.JoinHostPort(cfg.Servers[0], cfg.Port)
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qt)
	m.RecursionDesired = true
	c := &dns.Client{Timeout: asmDNSTimeout}
	r, _, err := c.ExchangeContext(ctx, m, server)
	if err == nil && r != nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return nil, errors.New("the DNS query failed")
	}
	if r.Rcode == dns.RcodeNameError {
		return nil, errASMNoData
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("the DNS answer was %s", dns.RcodeToString[r.Rcode])
	}
	var out []string
	for _, rr := range r.Answer {
		if rr.Header().Rrtype != qt {
			continue
		}
		// The presentation form without the owner name, class and TTL.
		out = append(out, strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String())))
		if len(out) >= asmResultListMax {
			break
		}
	}
	return out, nil
}
