package ipembed

import (
	"net/netip"
	"testing"
)

// The cloud metadata endpoints every egress check of ARTEX refuses (notification
// delivery, WebFetch). One list, so a provider added for one path covers all of them.
var wantMetadata = []string{
	"169.254.169.254", // AWS, GCP, Azure, OpenStack IMDS
	"169.254.170.2",   // AWS ECS task credentials
	"100.100.100.200", // Alibaba Cloud
	"168.63.129.16",   // Azure wireserver
	"fd00:ec2::254",   // AWS IPv6 IMDS
	"fd20:ce::254",    // GCP IPv6 metadata
}

func TestMetadataPrefixesListsEveryProvider(t *testing.T) {
	got := MetadataPrefixes()
	for _, s := range wantMetadata {
		a := netip.MustParseAddr(s)
		found := false
		for _, p := range got {
			if p.Contains(a) {
				found = true
			}
		}
		if !found {
			t.Errorf("MetadataPrefixes() misses %s", s)
		}
	}
	// A caller cannot change the shared list through the returned slice.
	got[0] = netip.MustParsePrefix("192.0.2.0/24")
	if MetadataPrefixes()[0] == got[0] {
		t.Fatal("MetadataPrefixes returns the shared backing array")
	}
}

func TestIsMetadataInEverySpelling(t *testing.T) {
	for _, s := range []string{
		"169.254.169.254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",
		"::ffff:0:a9fe:a9fe", "::a9fe:a9fe", "2001:db8::5efe:a9fe:a9fe",
		"169.254.170.2", "64:ff9b::a9fe:aa02", "100.100.100.200", "64:ff9b::6464:64c8",
		"168.63.129.16", "2002:a83f:8110::", "fd00:ec2::254", "fd20:ce::254", "fd20:ce::254%eth0",
	} {
		if !IsMetadata(netip.MustParseAddr(s)) {
			t.Errorf("IsMetadata(%s) = false", s)
		}
	}
	for _, s := range []string{
		"169.254.169.253", "169.254.1.1", "100.100.100.199", "168.63.129.17", "fd00:ec2::253",
		"fd20:ce::253", "10.0.0.5", "8.8.8.8", "2606:4700::1111", "::1", "127.0.0.1",
	} {
		if IsMetadata(netip.MustParseAddr(s)) {
			t.Errorf("IsMetadata(%s) = true", s)
		}
	}
	if IsMetadata(netip.Addr{}) {
		t.Error("IsMetadata(invalid) = true; callers decide how to treat an invalid address")
	}
}
