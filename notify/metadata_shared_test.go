package notify

import (
	"net"
	"testing"

	"github.com/mkilijanek/artex/ipembed"
)

// Notification delivery refuses every shared cloud metadata endpoint, with the
// local-target escape hatch on or off, including the SIIT IPv4-translated spelling, at
// dial time and at configuration time (GHSA-3v2q, GHSA-663x review: 100.100.100.200 and
// 168.63.129.16 included).
func TestNotifyGuardCoversSharedMetadataList(t *testing.T) {
	for _, hatch := range []string{"", "1"} {
		t.Setenv(AllowLocalTargetsEnv, hatch)
		for _, p := range ipembed.MetadataPrefixes() {
			spellings := []string{p.Addr().String()}
			if p.Addr().Is4() {
				spellings = append(spellings, "::ffff:"+p.Addr().String(), "::ffff:0:"+p.Addr().String())
			}
			for _, s := range spellings {
				if !isMetadataIP(net.ParseIP(s)) {
					t.Errorf("isMetadataIP(%s) = false", s)
				}
				if err := blockInternalDial("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
					t.Errorf("dial guard admits %s (hatch=%q)", s, hatch)
				}
				if err := validateHTTPURL("http://" + bracket(s) + "/hook"); err == nil {
					t.Errorf("configuration check admits %s (hatch=%q)", s, hatch)
				}
			}
		}
	}
}
