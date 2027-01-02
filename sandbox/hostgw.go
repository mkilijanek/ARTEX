package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
)

// Docker host addresses on its bridges (GHSA-x658-jhf8-jxvx, the part of the host's own addresses
// that the Docker API reports). The host holds the gateway address of every bridge network, and
// a packet to one of them from a container is delivered to the host, not forwarded: a published
// port or any service bound to 0.0.0.0 answers there. The egress proxy already refuses the
// subnets of its own interfaces; the runner adds the gateway of every other network so a scope
// CIDR that covers one (172.17.0.0/16 ...) grants nothing.
//
// The entries ride in the proxy's scope CIDR list as block entries (DenyRuleEntries, "!cidr=...").
// A proxy that predates block entries rejects them and does not start, so the worker has no
// egress (it never runs with fewer restrictions). If the list cannot be read, the proxy is not
// created and the command fails: there is no fallback to an empty list.

// dockerNetworkList is the part of GET /networks the runner reads.
type dockerNetworkList []struct {
	Name   string `json:"Name"`
	Driver string `json:"Driver"`
	IPAM   struct {
		Config []struct {
			Subnet  string `json:"Subnet"`
			Gateway string `json:"Gateway"`
		} `json:"Config"`
	} `json:"IPAM"`
}

// hostGatewayEntries returns the block entries for the host address of every Docker network
// that has one: its IPAM gateway, or the first address of its subnet when none is reported
// (Docker's default gateway). Sorted, so the list is stable.
func (b *DockerBackend) hostGatewayEntries(ctx context.Context) ([]string, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks", nil)
	if err != nil {
		return nil, fmt.Errorf("list docker networks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("list docker networks: HTTP %d: %s", resp.StatusCode, raw)
	}
	var nets dockerNetworkList
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&nets); err != nil {
		return nil, fmt.Errorf("list docker networks: %w", err)
	}
	return gatewayEntries(nets)
}

func gatewayEntries(nets dockerNetworkList) ([]string, error) {
	seen := map[netip.Addr]bool{}
	for _, n := range nets {
		if n.Driver == "host" || n.Driver == "null" {
			continue
		}
		for _, c := range n.IPAM.Config {
			var gw netip.Addr
			switch {
			case c.Gateway != "":
				a, err := netip.ParseAddr(c.Gateway)
				if err != nil {
					return nil, fmt.Errorf("docker network %q: unreadable gateway %q", n.Name, c.Gateway)
				}
				gw = a
			case c.Subnet != "":
				p, err := netip.ParsePrefix(c.Subnet)
				if err != nil {
					return nil, fmt.Errorf("docker network %q: unreadable subnet %q", n.Name, c.Subnet)
				}
				gw = p.Masked().Addr().Next()
			default:
				continue
			}
			seen[gw.WithZone("").Unmap()] = true
		}
	}
	addrs := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	var out []string
	for _, a := range addrs {
		es := DenyRuleEntries("cidr", netip.PrefixFrom(a, a.BitLen()).String())
		if len(es) == 0 {
			return nil, fmt.Errorf("docker host address %s cannot be expressed as a block entry", a)
		}
		out = append(out, es...)
	}
	return out, nil
}
