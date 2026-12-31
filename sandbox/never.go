package sandbox

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/mkilijanek/artex/sandbox/ipmatch"
)

// neverPrefixes are never reachable through any egress policy, whatever its scope
// (GHSA-x658-jhf8-jxvx): the unspecified addresses (they reach the dialling host),
// link-local including the cloud metadata services, the other metadata endpoints,
// and multicast/reserved space. They are checked before the scope CIDRs, over every
// IPv4 address embedded in an IPv6 address (ipmatch.Forms).
var neverPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"169.254.0.0/16",     // link-local, AWS/GCP/Azure IMDS 169.254.169.254, ECS 169.254.170.2
	"100.100.100.200/32", // Alibaba Cloud metadata
	"168.63.129.16/32",   // Azure wireserver / metadata
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
})

// ProxyNeverPrefixes are the additional prefixes the egress proxy binary never
// dials: its own loopback. The proxy also never dials the subnets of its own
// interfaces (InterfacePrefixes): the task network, egress-net and their gateways.
func ProxyNeverPrefixes() []netip.Prefix {
	return mustParsePrefixes([]string{"127.0.0.0/8", "::1/128"})
}

// InterfacePrefixes returns the subnet of every address configured on this host's
// interfaces.
func InterfacePrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ones, _ := ipn.Mask.Size()
		ip = ip.Unmap()
		if ip.Is4() && ones > 32 {
			ones -= 96
		}
		out = append(out, netip.PrefixFrom(ip, ones).Masked())
	}
	return out, nil
}

var errNeverList = errors.New("egress denied: destination is on the never-list (metadata, link-local, loopback or the sandbox's own networks)")

// neverAddr reports whether addr, in any of its embedded IPv4 forms, is on the
// never-list of this policy. It fails closed: when the local prefixes cannot be read
// every address is refused.
func (p *EgressPolicy) neverAddr(addr netip.Addr) error {
	var local []netip.Prefix
	if p.LocalNever != nil {
		l, err := p.LocalNever()
		if err != nil {
			return fmt.Errorf("egress denied: cannot read the sandbox's own networks: %v", err)
		}
		local = l
	}
	for _, f := range ipmatch.Forms(addr) {
		for _, set := range [][]netip.Prefix{neverPrefixes, p.Never, local} {
			for _, pfx := range set {
				if pfx.Contains(f) {
					return errNeverList
				}
			}
		}
	}
	return nil
}
