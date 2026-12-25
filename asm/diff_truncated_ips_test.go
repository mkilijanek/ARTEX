package asm

import (
	"fmt"
	"reflect"
	"testing"
)

// Owner decision D3-a on #386 (2026-12-24): a host whose resolution returned more addresses of a family than an
// observation holds is stored with a truncated ips set, and DiffOptions.TruncatedIPs names it. An omitted address is
// not absent: the inventory reconciliation reports no false shadow IT and no false possibly decommissioned from it,
// under the legacy rule and with coverage, and a match through a stored address is kept.
func TestDiffTruncatedIPsAreNotAbsent(t *testing.T) {
	// www resolved to 192.0.2.1..40; the run stored the first 32. Its inventory entry is the address 192.0.2.40, left
	// out. matched resolved to more than fit as well, but its stored set holds its inventory address. v6 is truncated in
	// IPv6 only. other is a complete host that matches nothing: still shadow IT.
	www := asset("www.example.test")
	for i := 1; i <= 32; i++ {
		www.IPs = append(www.IPs, fmt.Sprintf("192.0.2.%d", i))
	}
	matched := asset("matched.example.test")
	matched.IPs = []string{"198.51.100.1", "198.51.100.2"}
	v6 := asset("v6.example.test")
	v6.IPs = []string{"2001:db8::1", "2001:db8::2"}
	other := asset("other.example.test")
	other.IPs = []string{"203.0.113.7"}
	cur := Snapshot{Assets: []Asset{www, matched, v6, other}}
	inv := []string{"192.0.2.40", "198.51.100.2", "2001:db8::99", "gone.example.test"}
	truncated := []string{"matched.example.test", "v6.example.test", "www.example.test"}

	for name, o := range map[string]DiffOptions{
		"legacy rule":   {Complete: true, Now: t1, Inventory: inv, TruncatedIPs: truncated},
		"with coverage": {Complete: true, Now: t1, Inventory: inv, TruncatedIPs: truncated, CoverageVersion: DiffCoverageVersion, Coverage: &CoverageManifest{}},
	} {
		t.Run(name, func(t *testing.T) {
			ch := Diff(Snapshot{}, cur, o).Changes
			if want := []string{"other.example.test"}; !reflect.DeepEqual(ch.ShadowITCandidates, want) {
				t.Errorf("shadow IT %v, want %v: a truncated host is not shadow IT, a complete one is", ch.ShadowITCandidates, want)
			}
			// The host name entry is matched by key, never hidden by truncation; under the legacy rule it is the only
			// possibly decommissioned entry. With coverage it has no DNS entry, so it is unverified as before.
			want := []string{"gone.example.test"}
			if o.Coverage != nil {
				want = nil
			}
			if len(ch.PossiblyDecommissioned)+len(want) > 0 && !reflect.DeepEqual(ch.PossiblyDecommissioned, want) {
				t.Errorf("possibly decommissioned %v, want %v: an address may be one the run left out", ch.PossiblyDecommissioned, want)
			}
		})
	}

	// Without the signal the same snapshot reports the omitted address as gone and www as shadow IT: the field is what
	// keeps them unknown.
	ch := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Now: t1, Inventory: inv}).Changes
	if want := []string{"other.example.test", "v6.example.test", "www.example.test"}; !reflect.DeepEqual(ch.ShadowITCandidates, want) {
		t.Errorf("without TruncatedIPs: shadow IT %v, want %v", ch.ShadowITCandidates, want)
	}
	if want := []string{"192.0.2.40", "2001:db8::99", "gone.example.test"}; !reflect.DeepEqual(ch.PossiblyDecommissioned, want) {
		t.Errorf("without TruncatedIPs: possibly decommissioned %v, want %v", ch.PossiblyDecommissioned, want)
	}

	// No inventory: the field changes nothing at all (production passes none today).
	plain := Diff(Snapshot{Assets: []Asset{www}}, cur, DiffOptions{Complete: true, Now: t1})
	withSignal := Diff(Snapshot{Assets: []Asset{www}}, cur, DiffOptions{Complete: true, Now: t1, TruncatedIPs: truncated})
	if !reflect.DeepEqual(plain, withSignal) {
		t.Errorf("TruncatedIPs changed a diff without an inventory:\n%+v\n%+v", plain.Changes, withSignal.Changes)
	}
}
