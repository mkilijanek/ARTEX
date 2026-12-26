package asm

import (
	"reflect"
	"testing"
)

// Edge cases of the TLS carry (owner decisions Q1 and Q2 on #654), from the independent review of PR #660. With a
// coverage version the carry ends only when every baseline port of the asset closed on qualifying evidence; any port
// that is present, carried as unverified or not qualifiable (UDP, outside the scanned set) keeps it. No case may
// record a certificate change to an empty value.
func TestDiffTLSCarryEdgeCases(t *testing.T) {
	const v6 = "2001:db8::10"
	exp := t0.AddDate(0, 3, 0)
	manifest := func(host string) *CoverageManifest {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: host, Outcome: CoverageOK})
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: host, Outcome: CoverageOK})
		return &m
	}
	opts := func(host string, scanned ...int) DiffOptions {
		o := covOpts(manifest(host))
		o.ScannedPorts = map[string][]int{host: scanned}
		return o
	}
	candidate := func(a Asset) Asset { a.Ownership = OwnershipUnverified; return a }
	thirdParty := func(a Asset) Asset { a.Ownership, a.ThirdParty = OwnershipUnverified, true; return a }
	multiIP := func(a Asset) Asset { a.IPs = []string{"203.0.113.1", "203.0.113.2", "2001:db8::1"}; return a }

	const h = "w.example.test"
	cases := []struct {
		name    string
		host    string
		base    Asset
		cur     Asset
		opts    DiffOptions
		wantTLS bool
	}{
		{"ssh closed, 443 outside the scanned set (unverified)",
			h, withTLS(asset(h, port(22, "ssh", ""), port(443, "https", "")), "aa", "R3", exp), asset(h), opts(h, 22), true},
		{"ports still present, TLS not observed",
			h, withTLS(asset(h, port(443, "https", "")), "aa", "R3", exp), asset(h, port(443, "https", "")), opts(h, 443), true},
		{"baseline UDP port cannot be closed on port_scan evidence",
			h, withTLS(asset(h, port(443, "https", ""), Port{Port: 53, Proto: "udp"}), "aa", "R3", exp), asset(h), opts(h, 443), true},
		{"IPv6 asset, every port closed",
			v6, withTLS(asset(v6, port(443, "https", "")), "aa", "R3", exp), asset(v6), opts(v6, 443), false},
		{"IPv6 asset, one port unverified",
			v6, withTLS(asset(v6, port(443, "https", ""), port(8443, "", "")), "aa", "R3", exp), asset(v6), opts(v6, 443), true},
		{"several addresses, every port closed",
			h, multiIP(withTLS(asset(h, port(443, "https", "")), "aa", "R3", exp)), multiIP(asset(h)), opts(h, 443), false},
		{"candidate, TLS not observed, port present",
			h, candidate(withTLS(asset(h, port(443, "https", "")), "aa", "R3", exp)), candidate(asset(h, port(443, "https", ""))), opts(h, 443), true},
		{"third party, TLS not observed, port present",
			h, thirdParty(withTLS(asset(h, port(443, "https", "")), "aa", "R3", exp)), thirdParty(asset(h, port(443, "https", ""))), opts(h, 443), true},
		{"coverage error (no manifest): fail closed, carried",
			h, withTLS(asset(h, port(443, "https", "")), "aa", "R3", exp), asset(h), func() DiffOptions {
				o := opts(h, 443)
				o.Coverage = nil
				return o
			}(), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Diff(Snapshot{Assets: []Asset{tc.base}}, Snapshot{Assets: []Asset{tc.cur}}, tc.opts)
			if got := r.Changes.CertificateChanges; len(got) != 0 {
				t.Errorf("certificate_changes %+v: want none", got)
			}
			a, ok := findAsset(t, r.Assets, tc.host)
			if !ok {
				t.Fatalf("asset %s not stored", tc.host)
			}
			if tc.wantTLS != (a.TLS != nil) || (tc.wantTLS && !reflect.DeepEqual(a.TLS, tc.base.TLS)) {
				t.Errorf("stored tls %+v, want carried=%v", a.TLS, tc.wantTLS)
			}
			tlsU := 0
			for _, u := range r.Unverified {
				if u.Kind == FactTLS {
					tlsU++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.wantTLS]; tlsU != want {
				t.Errorf("%d unverified tls entries, want %d", tlsU, want)
			}
			// replay: the same inputs give the same result
			if r2 := Diff(Snapshot{Assets: []Asset{tc.base}}, Snapshot{Assets: []Asset{tc.cur}}, tc.opts); !reflect.DeepEqual(r, r2) {
				t.Errorf("not deterministic")
			}
		})
	}
}

// A carried TLS keeps a baseline not_retained issuer mark, so the run after it does not compare an unretained issuer
// against a retained one.
func TestDiffTLSCarryKeepsNotRetainedIssuer(t *testing.T) {
	const h = "w.example.test"
	base := withTLS(asset(h, port(443, "https", "")), "aa", "", t0)
	base.NotRetained = []string{NotRetainedIssuer}
	for _, o := range []DiffOptions{{Complete: false, Now: t1}, func() DiffOptions {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: h, Outcome: CoverageOK})
		return covOpts(&m)
	}()} {
		r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{asset(h, port(443, "https", ""))}}, o)
		a, _ := findAsset(t, r.Assets, h)
		if len(r.Changes.CertificateChanges) != 0 || !reflect.DeepEqual(a.NotRetained, []string{NotRetainedIssuer}) || a.TLS == nil {
			t.Fatalf("coverage %d: certificate_changes %+v, not_retained %v, tls %+v", o.CoverageVersion, r.Changes.CertificateChanges, a.NotRetained, a.TLS)
		}
		next := withTLS(asset(h, port(443, "https", "")), "aa", "R3", t0)
		r = Diff(Snapshot{Assets: r.Assets}, Snapshot{Assets: []Asset{next}}, DiffOptions{Complete: true, Now: t1})
		if len(r.Changes.CertificateChanges) != 0 {
			t.Errorf("coverage %d, next run: certificate_changes %+v, want none (issuer not retained in the baseline)", o.CoverageVersion, r.Changes.CertificateChanges)
		}
	}
}
