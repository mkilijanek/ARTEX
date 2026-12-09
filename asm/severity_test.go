package asm

import (
	"reflect"
	"strings"
	"testing"
)

func TestSeverityOrder(t *testing.T) {
	order := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	for i, s := range order {
		if s.Rank() != i || !s.Valid() {
			t.Errorf("%s rank %d", s, s.Rank())
		}
	}
	if Severity("urgent").Valid() || Severity("").Valid() || Severity("urgent").AtLeast(SeverityInfo) {
		t.Error("unknown severity must be invalid and never at-least anything")
	}
	if !SeverityCritical.AtLeast(SeverityHigh) || !SeverityHigh.AtLeast(SeverityHigh) || SeverityMedium.AtLeast(SeverityHigh) {
		t.Error("AtLeast")
	}
}

func TestAssessFloor(t *testing.T) {
	kev := NewKEVSet("cve-2021-44228", "CVE-2023-0001", "not-a-cve")
	tests := []struct {
		name     string
		in       FindingInput
		wantSev  Severity
		wantKEV  bool
		wantCVEs []string
	}{
		{"rdp", FindingInput{Class: ClassExposedRDP}, SeverityCritical, false, nil},
		{"smb", FindingInput{Class: ClassExposedSMB}, SeverityCritical, false, nil},
		{"ssh password", FindingInput{Class: ClassSSHPasswordAuth}, SeverityCritical, false, nil},
		{"db", FindingInput{Class: ClassExposedDatabase}, SeverityCritical, false, nil},
		{"admin", FindingInput{Class: ClassExposedAdminPanel}, SeverityCritical, false, nil},
		{".env", FindingInput{Class: ClassExposedSensitive}, SeverityCritical, false, nil},
		{"cert", FindingInput{Class: ClassCertInvalid}, SeverityHigh, false, nil},
		{"tls legacy", FindingInput{Class: ClassLegacyTLSOnly}, SeverityHigh, false, nil},
		{"branded", FindingInput{Class: ClassBrandedUnverify}, SeverityHigh, false, nil},
		{"deprecated", FindingInput{Class: ClassDeprecatedProtocol}, SeverityMedium, false, nil},
		{"headers", FindingInput{Class: ClassMissingHeaders}, SeverityMedium, false, nil},
		{"version disclosure", FindingInput{Class: ClassVersionDisclosure}, SeverityMedium, false, nil},
		{"minor", FindingInput{Class: ClassMinorHeader}, SeverityLow, false, nil},
		{"fingerprint", FindingInput{Class: ClassFingerprint}, SeverityInfo, false, nil},
		{"new asset", FindingInput{Class: ClassNewAssetClean}, SeverityInfo, false, nil},

		{"sw critical cve", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-1111"}, CVESeverity: SeverityCritical}, SeverityHigh, false, []string{"CVE-2022-1111"}},
		{"sw high cve", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-1111"}, CVESeverity: SeverityHigh}, SeverityHigh, false, []string{"CVE-2022-1111"}},
		{"sw medium cve", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-1111"}, CVESeverity: SeverityMedium}, SeverityMedium, false, []string{"CVE-2022-1111"}},
		{"sw low cve", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-1111"}, CVESeverity: SeverityLow}, SeverityLow, false, []string{"CVE-2022-1111"}},
		{"sw no dataset answer", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-1111"}}, SeverityMedium, false, []string{"CVE-2022-1111"}},
		{"sw kev beats cve severity", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"cve-2021-44228"}, CVESeverity: SeverityLow}, SeverityCritical, true, []string{"CVE-2021-44228"}},
		{"kev on another class raises", FindingInput{Class: ClassVersionDisclosure, CVEs: []string{"CVE-2023-0001"}}, SeverityCritical, true, []string{"CVE-2023-0001"}},
		{"cves deduped and sorted", FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2022-2222", "cve-2022-1111", "CVE-2022-2222"}, CVESeverity: SeverityHigh}, SeverityHigh, false, []string{"CVE-2022-1111", "CVE-2022-2222"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := Assess(tc.in, kev)
			if err != nil {
				t.Fatal(err)
			}
			if a.Severity != tc.wantSev || a.KEV != tc.wantKEV || !reflect.DeepEqual(a.CVEs, tc.wantCVEs) {
				t.Errorf("got %+v", a)
			}
		})
	}
}

func TestAssessModelCannotMoveSeverity(t *testing.T) {
	for _, proposed := range []Severity{SeverityInfo, SeverityLow, SeverityCritical} {
		a, err := Assess(FindingInput{Class: ClassDeprecatedProtocol, ProposedSeverity: proposed}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.Severity != SeverityMedium {
			t.Errorf("proposed %s moved severity to %s", proposed, a.Severity)
		}
		if !a.Ignored || a.Proposed != proposed {
			t.Errorf("override not reported: %+v", a)
		}
	}
	a, _ := Assess(FindingInput{Class: ClassDeprecatedProtocol, ProposedSeverity: SeverityMedium}, nil)
	if a.Ignored {
		t.Error("agreeing proposal reported as ignored")
	}
}

func TestAssessErrors(t *testing.T) {
	if _, err := Assess(FindingInput{Class: "rce_verified"}, nil); err == nil {
		t.Error("unknown class accepted")
	}
	if _, err := Assess(FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-1-1"}}, nil); err == nil {
		t.Error("bad CVE accepted")
	}
	// nil KEV lookup means "not listed".
	a, err := Assess(FindingInput{Class: ClassVulnerableSoftware, CVEs: []string{"CVE-2021-44228"}, CVESeverity: SeverityCritical}, nil)
	if err != nil || a.KEV || a.Severity != SeverityHigh {
		t.Errorf("%+v %v", a, err)
	}
}

func TestClassesEnum(t *testing.T) {
	cs := Classes()
	if len(cs) != len(classFloor)+1 {
		t.Fatalf("%d classes", len(cs))
	}
	for i, c := range cs {
		if !c.Valid() {
			t.Errorf("%s invalid", c)
		}
		if i > 0 && cs[i-1] >= c {
			t.Error("not sorted")
		}
	}
	if FindingClass("").Valid() {
		t.Error("empty class valid")
	}
}

func TestNormalizeCVE(t *testing.T) {
	for in, want := range map[string]string{"cve-2021-44228": "CVE-2021-44228", " CVE-2023-12345678 ": "CVE-2023-12345678"} {
		if got, ok := NormalizeCVE(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "CVE-21-1", "CVE-2021-123", "CVE-2021-12a4", "GHSA-xxxx"} {
		if _, ok := NormalizeCVE(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestKEVSet(t *testing.T) {
	s := NewKEVSet("CVE-2021-44228", "garbage")
	if len(s) != 1 || !s.IsKEV("cve-2021-44228") || s.IsKEV("CVE-2021-44229") || s.IsKEV("garbage") {
		t.Errorf("%v", s)
	}
}

func TestFingerprint(t *testing.T) {
	a := Fingerprint("WWW.Example.com.", ClassExposedRDP, "3389/tcp")
	if a != Fingerprint("www.example.com", ClassExposedRDP, "3389/tcp") {
		t.Error("asset key must be normalised")
	}
	if len(a) != 64 {
		t.Errorf("len %d", len(a))
	}
	for _, other := range []string{
		Fingerprint("www.example.com", ClassExposedSMB, "3389/tcp"),
		Fingerprint("www.example.com", ClassExposedRDP, "3390/tcp"),
		Fingerprint("api.example.com", ClassExposedRDP, "3389/tcp"),
	} {
		if other == a {
			t.Error("collision across different inputs")
		}
	}
	// The separator is unambiguous: moving text between fields changes the hash.
	if Fingerprint("a.example.com", "x", "yz") == Fingerprint("a.example.com", "xy", "z") {
		t.Error("field boundary ambiguity")
	}
}

func TestAssessBrandedSeedSubdomainThirdParty(t *testing.T) {
	// outside the seed (or unknown placement): the class floor, high
	a, err := Assess(FindingInput{Class: ClassBrandedUnverify}, nil)
	if err != nil || a.Severity != SeverityHigh || a.Class != ClassBrandedUnverify {
		t.Fatalf("branded asset: %+v %v", a, err)
	}
	// the operator's own subdomain on third-party hosting: rated and stored as its own, lower class
	a, err = Assess(FindingInput{Class: ClassBrandedUnverify, SeedSubdomainThirdParty: true, ProposedSeverity: SeverityCritical}, nil)
	if err != nil || a.Severity != SeverityInfo || a.Class != ClassSeedThirdParty || !a.Ignored {
		t.Fatalf("seed subdomain: %+v %v", a, err)
	}
	// the flag changes nothing for other classes
	a, _ = Assess(FindingInput{Class: ClassExposedRDP, SeedSubdomainThirdParty: true}, nil)
	if a.Severity != SeverityCritical || a.Class != ClassExposedRDP {
		t.Fatalf("rdp: %+v", a)
	}
	// the new class is in the tool enum
	found := false
	for _, c := range Classes() {
		found = found || c == ClassSeedThirdParty
	}
	if !found {
		t.Error("class missing from Classes()")
	}
}

func TestSeedSubdomainThirdParty(t *testing.T) {
	sc := &Scope{SeedDomains: []string{"example.com"}}
	un := func(host string, ips ...string) Asset {
		return Asset{Host: host, IPs: ips, Ownership: OwnershipUnverified}
	}
	for _, tc := range []struct {
		name string
		a    Asset
		want bool
	}{
		{"seed subdomain, resolved elsewhere", un("www.example.com", "104.16.0.1"), true},
		{"seed apex", un("example.com", "104.16.0.1"), true},
		{"seed subdomain, did not resolve", un("old.example.com"), false},
		{"outside the seed", un("example-shop.net", "104.16.0.1"), false},
		{"owned", Asset{Host: "www.example.com", IPs: []string{"192.0.2.1"}, Ownership: OwnershipOwned}, false},
	} {
		if got := SeedSubdomainThirdParty(sc, tc.a); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if SeedSubdomainThirdParty(nil, un("www.example.com", "104.16.0.1")) {
		t.Error("nil scope")
	}
}

func TestStableDetailNormalisesAndSeparates(t *testing.T) {
	base := StableDetail(443, "", "/.Git/config/?x=1#f", " OpenSSH  ")
	if base != StableDetail(443, "TCP", ".git/config", "openssh") {
		t.Errorf("same finding, different spelling: %q", base)
	}
	for name, other := range map[string]string{
		"port":      StableDetail(8443, "", "/.git/config", "openssh"),
		"protocol":  StableDetail(443, "udp", "/.git/config", "openssh"),
		"path":      StableDetail(443, "", "/.env", "openssh"),
		"component": StableDetail(443, "", "/.git/config", "nginx"),
	} {
		if other == base {
			t.Errorf("%s does not change the identity", name)
		}
	}
	// the legacy form was "port|detail"; it can never equal a v2 string.
	if strings.HasPrefix("3389|rdp", "v2|") || !strings.HasPrefix(StableDetail(3389, "", "", ""), "v2|") {
		t.Error("v2 prefix")
	}
}
