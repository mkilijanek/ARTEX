package asm

import (
	"reflect"
	"testing"
	"time"
)

// An endpoint check that did not run, or did not succeed, in this run is not evidence (ADR 0022 C1): the facts it
// would have observed are missing, not changed. The baseline holds the TLS, HTTP and addresses of w.example.test; the
// current run observed the host and its port but not the value under test. changes.json must carry no change for a
// value the run did not observe, and assets.json must not lose the baseline's TLS (else the next run that observes it
// again reports a second, equally false change).
func TestDiffUncoveredEndpointFieldsAreNoChange(t *testing.T) {
	const host = "w.example.test"
	ep := epKey("a")
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0.AddDate(0, 3, 0))
	base.IPs = []string{"192.0.2.1", "192.0.2.2"}
	base.HTTP = &HTTPInfo{Status: 200, RequestedStatus: 200}

	noTLS := func(a Asset) Asset { a.TLS = nil; return a }
	noHTTP := func(a Asset) Asset { a.HTTP = nil; return a }
	fewerIPs := func(a Asset) Asset { a.IPs = []string{"192.0.2.1"}; return a }
	manifest := func(es ...CoverageEntry) *CoverageManifest {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: host, Outcome: CoverageOK})
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: host, Outcome: CoverageOK})
		for _, e := range es {
			mustAdd(t, &m, e)
		}
		return &m
	}
	cov := func(complete bool, m *CoverageManifest) DiffOptions {
		o := covOpts(m)
		o.Complete = complete
		o.EndpointTargets = map[PortRef]string{{Asset: host, Port: 443, Proto: "tcp"}: ep}
		o.ScannedPorts = map[string][]int{host: {443}}
		return o
	}

	cases := []struct {
		name    string
		cur     func(Asset) Asset
		opts    DiffOptions
		wantTLS bool // the baseline TLS is expected in the stored asset
	}{
		{"legacy partial, TLS probe not executed", noTLS, DiffOptions{Complete: false, Now: t1}, true},
		{"coverage partial, tls not_run", noTLS, cov(false, manifest(CoverageEntry{Check: CheckTLS, Target: ep, Outcome: CoverageNotRun})), true},
		{"coverage partial, no tls entry", noTLS, cov(false, manifest()), true},
		{"coverage complete, tls timeout", noTLS, cov(true, manifest(CoverageEntry{Check: CheckTLS, Target: ep, Outcome: CoverageTimeout})), true},
		{"coverage complete, tls failed", noTLS, cov(true, manifest(CoverageEntry{Check: CheckTLS, Target: ep, Outcome: CoverageFailed, Detail: "FILTERED"})), true},
		{"coverage complete, tls interrupted", noTLS, cov(true, manifest(CoverageEntry{Check: CheckTLS, Target: ep, Outcome: CoverageInterrupted})), true},
		{"coverage complete, no tls entry", noTLS, cov(true, manifest()), true},
		{"coverage partial, http not_run", noHTTP, cov(false, manifest(CoverageEntry{Check: CheckHTTP, Target: ep, Outcome: CoverageNotRun})), true},
		{"coverage complete, http timeout", noHTTP, cov(true, manifest(CoverageEntry{Check: CheckHTTP, Target: ep, Outcome: CoverageTimeout})), true},
		{"coverage partial, dns truncated (D3-a omitted)", fewerIPs, func() DiffOptions {
			o := cov(false, manifest())
			o.TruncatedIPs = []string{host}
			return o
		}(), true},
		{"coverage complete, dns truncated (D3-a omitted)", fewerIPs, func() DiffOptions {
			o := cov(true, manifest())
			o.TruncatedIPs = []string{host}
			return o
		}(), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cur := tc.cur(base)
			r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{cur}}, tc.opts)
			if got := r.Changes.CertificateChanges; len(got) != 0 {
				t.Errorf("certificate_changes %+v: a value the run did not observe is not a change", got)
			}
			if got := r.Changes.VersionChanges; len(got) != 0 {
				t.Errorf("version_changes %+v, want none", got)
			}
			if got := r.Changes.ClosedPorts; len(got) != 0 {
				t.Errorf("closed_ports %+v, want none", got)
			}
			a, ok := findAsset(t, r.Assets, host)
			if !ok {
				t.Fatalf("asset %s not stored", host)
			}
			if tc.wantTLS && !reflect.DeepEqual(a.TLS, base.TLS) {
				t.Errorf("stored tls %+v, want the baseline's %+v carried", a.TLS, base.TLS)
			}
			var tlsU []UnverifiedAbsence
			for _, u := range r.Changes.Unverified {
				if u.Kind == FactTLS {
					tlsU = append(tlsU, u)
				}
			}
			want := []UnverifiedAbsence(nil)
			if cur.TLS == nil && tc.opts.CoverageVersion != 0 {
				want = []UnverifiedAbsence{{Kind: FactTLS, Asset: host, Check: CheckTLS, Status: AbsenceUnverified, Reason: AbsenceReasonNotCapable}}
			}
			if !reflect.DeepEqual(tlsU, want) {
				t.Errorf("unverified tls %+v, want %+v: a carried value is listed as missing, not silently kept", tlsU, want)
			}
			t.Logf("stored ips=%v http=%+v", a.IPs, a.HTTP)
		})
	}
}

// One TLS field the run lacks (an empty not_after next to an observed fingerprint) is missing too; the observed field
// is compared as usual.
func TestDiffMissingTLSFieldIsCarried(t *testing.T) {
	const host = "w.example.test"
	exp := t0.AddDate(0, 3, 0)
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", exp)
	for name, o := range map[string]DiffOptions{
		"legacy partial":    {Complete: false, Now: t1},
		"coverage complete": covOpts(&CoverageManifest{}),
	} {
		t.Run(name, func(t *testing.T) {
			cur := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", time.Time{})
			r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{cur}}, o)
			if got := r.Changes.CertificateChanges; len(got) != 0 {
				t.Errorf("certificate_changes %+v, want none", got)
			}
			a, _ := findAsset(t, r.Assets, host)
			if a.TLS == nil || !a.TLS.NotAfter.Equal(exp) || a.TLS.Fingerprint != "aa11" {
				t.Errorf("stored tls %+v, want fingerprint aa11 and the baseline not_after", a.TLS)
			}
			if cur.TLS.NotAfter != (time.Time{}) {
				t.Errorf("the current input was modified: %+v", cur.TLS)
			}
			cur = withTLS(asset(host, port(443, "https", "")), "bb22", "R3", time.Time{})
			r = Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{cur}}, o)
			want := []CertChange{{Asset: host, Field: "fingerprint", From: "aa11", To: "bb22"}}
			if !reflect.DeepEqual(r.Changes.CertificateChanges, want) {
				t.Errorf("certificate_changes %+v, want %+v: an observed field is still compared", r.Changes.CertificateChanges, want)
			}
		})
	}
}

// A legacy complete run (coverage version 0) keeps the legacy rule (ADR 0022 C4, TestDiffAssetChanges): the gone TLS
// is a change there.
func TestDiffLegacyCompleteTLSGoneIsUnchanged(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host), "aa11", "R3", t0)
	r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{asset(host)}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.CertificateChanges) != 3 {
		t.Errorf("certificate_changes %+v, want the legacy three", r.Changes.CertificateChanges)
	}
}

// The second half of the false change: a run that skips the TLS probe, then a run that observes the same certificate
// again. Neither run changed anything.
func TestDiffSkippedTLSThenSameTLSIsNoChange(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0.AddDate(0, 3, 0))
	skipped := base
	skipped.TLS = nil
	partialCov := covOpts(&CoverageManifest{})
	partialCov.Complete = false
	for name, o := range map[string]DiffOptions{
		"legacy partial":    {Complete: false, Now: t1},
		"coverage partial":  partialCov,
		"coverage complete": covOpts(&CoverageManifest{}),
	} {
		t.Run(name, func(t *testing.T) {
			r2 := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{skipped}}, o)
			r3 := Diff(Snapshot{Assets: r2.Assets}, Snapshot{Assets: []Asset{base}}, covOpts(&CoverageManifest{}))
			if n := len(r2.Changes.CertificateChanges) + len(r3.Changes.CertificateChanges); n != 0 {
				t.Errorf("run 2 certificate_changes %+v, run 3 %+v: the same certificate, observed, skipped, observed, is no change",
					r2.Changes.CertificateChanges, r3.Changes.CertificateChanges)
			}
		})
	}
}

// A certificate the run did observe and that differs is still a change: the carry only covers a missing observation.
func TestDiffObservedTLSChangeIsStillAChange(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0.AddDate(0, 3, 0))
	cur := withTLS(asset(host, port(443, "https", "")), "bb22", "R3", t0.AddDate(0, 6, 0))
	want := []CertChange{
		{Asset: host, Field: "fingerprint", From: "aa11", To: "bb22"},
		{Asset: host, Field: "not_after", From: fmtTime(t0.AddDate(0, 3, 0)), To: fmtTime(t0.AddDate(0, 6, 0))},
	}
	for name, o := range map[string]DiffOptions{
		"legacy partial":    {Complete: false, Now: t1},
		"legacy complete":   {Complete: true, Now: t1},
		"coverage partial":  func() DiffOptions { o := covOpts(&CoverageManifest{}); o.Complete = false; return o }(),
		"coverage complete": covOpts(&CoverageManifest{}),
	} {
		t.Run(name, func(t *testing.T) {
			r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{cur}}, o)
			if !reflect.DeepEqual(r.Changes.CertificateChanges, want) {
				t.Errorf("certificate_changes %+v, want %+v", r.Changes.CertificateChanges, want)
			}
		})
	}
}

// Owner decision Q2 on #654 (2026-12-25): the baseline TLS stops being carried only when qualifying evidence confirms
// that every relevant TLS endpoint closed, or the asset is removed. assets.json does not tie the TLS to a port, so every
// baseline port is relevant. A closure is reported in closed_ports, never as a certificate change to an empty value.
func TestDiffTLSCarryEndsOnlyWhenEveryEndpointClosed(t *testing.T) {
	const host = "w.example.test"
	exp := t0.AddDate(0, 3, 0)
	base := withTLS(asset(host, port(443, "https", ""), port(8443, "https", "")), "aa11", "R3", exp)
	scan := func(detail string) *CoverageManifest {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: host, Outcome: CoverageOK})
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: host, Outcome: CoverageOK, Detail: detail})
		return &m
	}
	opts := func(complete bool, m *CoverageManifest, scanned ...int) DiffOptions {
		o := covOpts(m)
		o.Complete = complete
		o.ScannedPorts = map[string][]int{host: scanned}
		return o
	}
	pr := func(n int) PortRef { return PortRef{Asset: host, Port: n, Proto: "tcp"} }
	tlsU := []UnverifiedAbsence{{Kind: FactTLS, Asset: host, Check: CheckTLS, Status: AbsenceUnverified, Reason: AbsenceReasonNotCapable}}

	cases := []struct {
		name       string
		base       Asset
		cur        Asset
		opts       DiffOptions
		wantTLS    bool
		wantClosed []PortRef
		wantU      []UnverifiedAbsence // the tls entries of unverified
	}{
		{"all TLS ports closed", base, asset(host), opts(true, scan(""), 443, 8443), false, []PortRef{pr(443), pr(8443)}, nil},
		{"one TLS endpoint closed, one remaining", base, asset(host, port(8443, "https", "")), opts(true, scan(""), 443, 8443), true, []PortRef{pr(443)}, tlsU},
		{"partial coverage: one port not in the scanned set", base, asset(host), opts(true, scan(""), 443), true, []PortRef{pr(443)}, tlsU},
		{"filtered scan: no port closure qualifies", base, asset(host), opts(true, scan("FILTERED"), 443, 8443), true, nil, tlsU},
		{"partial run: no port closure qualifies", base, asset(host), opts(false, scan(""), 443, 8443), true, nil, tlsU},
		{"a new port opened: it may serve the TLS", base, asset(host, port(9443, "", "")), opts(true, scan(""), 443, 8443, 9443), true, []PortRef{pr(443), pr(8443)}, tlsU},
		{"missing endpoint provenance: baseline TLS without ports", withTLS(asset(host), "aa11", "R3", exp), asset(host), opts(true, scan("")), true, nil, tlsU},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Diff(Snapshot{Assets: []Asset{tc.base}}, Snapshot{Assets: []Asset{tc.cur}}, tc.opts)
			if got := r.Changes.CertificateChanges; len(got) != 0 {
				t.Errorf("certificate_changes %+v: a closure or a missing value is never a certificate change", got)
			}
			if got := r.Changes.ClosedPorts; !reflect.DeepEqual(got, tc.wantClosed) && !(len(got) == 0 && len(tc.wantClosed) == 0) {
				t.Errorf("closed_ports %+v, want %+v", got, tc.wantClosed)
			}
			a, ok := findAsset(t, r.Assets, host)
			if !ok {
				t.Fatalf("asset %s not stored", host)
			}
			if tc.wantTLS && !reflect.DeepEqual(a.TLS, tc.base.TLS) {
				t.Errorf("stored tls %+v, want the baseline's carried", a.TLS)
			}
			if !tc.wantTLS && a.TLS != nil {
				t.Errorf("stored tls %+v, want none: every endpoint closed on qualifying evidence", a.TLS)
			}
			var u []UnverifiedAbsence
			for _, x := range r.Changes.Unverified {
				if x.Kind == FactTLS {
					u = append(u, x)
				}
			}
			if !reflect.DeepEqual(u, tc.wantU) {
				t.Errorf("unverified tls %+v, want %+v", u, tc.wantU)
			}
		})
	}
}

// An asset removed on qualifying evidence leaves the inventory with its TLS: a removal, not a certificate change.
func TestDiffRemovedAssetTLSIsNoCertificateChange(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0)
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: host, Outcome: CoverageEmpty})
	o := covOpts(&m)
	o.RemovalAfterRuns = 1
	r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{}, o)
	if !reflect.DeepEqual(r.Changes.RemovedAssets, []string{host}) || len(r.Changes.CertificateChanges) != 0 {
		t.Errorf("removed %v, certificate_changes %+v: want the removal only", r.Changes.RemovedAssets, r.Changes.CertificateChanges)
	}
}

// A salvaged run (asm_salvage.go: legacy rule, Complete false, TruncatedIPs) carries the TLS like any partial run.
func TestDiffSalvagedRunCarriesTLS(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0)
	r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{asset(host)}}, DiffOptions{Complete: false, TruncatedIPs: []string{host}})
	a, _ := findAsset(t, r.Assets, host)
	if len(r.Changes.CertificateChanges) != 0 || len(r.Changes.ClosedPorts) != 0 || !reflect.DeepEqual(a.TLS, base.TLS) {
		t.Errorf("certificate_changes %+v, closed %+v, stored tls %+v: want nothing changed and the tls carried",
			r.Changes.CertificateChanges, r.Changes.ClosedPorts, a.TLS)
	}
}

// Legacy compatibility (ADR 0022 C4): a legacy complete run that closes every port keeps the legacy rule, a gone TLS
// is compared as "".
func TestDiffLegacyCompleteAllPortsClosedKeepsLegacyRule(t *testing.T) {
	const host = "w.example.test"
	base := withTLS(asset(host, port(443, "https", "")), "aa11", "R3", t0)
	r := Diff(Snapshot{Assets: []Asset{base}}, Snapshot{Assets: []Asset{asset(host)}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.ClosedPorts) != 1 || len(r.Changes.CertificateChanges) != 3 {
		t.Errorf("closed %+v, certificate_changes %+v: want the legacy closure and three changes", r.Changes.ClosedPorts, r.Changes.CertificateChanges)
	}
}
