package ipembed

import "net/netip"

// metadataPrefixes are the cloud metadata and platform credential endpoints: the
// link-local IMDS (AWS, GCP, Azure, OpenStack), the AWS ECS task credential endpoint,
// Alibaba Cloud metadata, the Azure wireserver, AWS IPv6 IMDS and GCP IPv6 metadata.
// Every egress check that must never reach a credential service (notification
// delivery, WebFetch) uses this one list, so a provider added here reaches all of them.
var metadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("169.254.170.2/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

// MetadataPrefixes returns a copy of the cloud metadata endpoint list.
func MetadataPrefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), metadataPrefixes...)
}

// IsMetadata reports whether ip, or any IPv4 address embedded in it (Forms), is a cloud
// metadata endpoint. An invalid address is not one; callers that receive an unparsable
// address refuse it themselves.
func IsMetadata(ip netip.Addr) bool {
	for _, a := range Forms(ip) {
		for _, p := range metadataPrefixes {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}
