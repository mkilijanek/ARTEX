package asm

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Severity is the finding severity. The values are the strings of
// findings.json.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Rank orders severities (info 0 .. critical 4); unknown values rank -1.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	}
	return -1
}

// Valid reports whether s is one of the five known severities.
func (s Severity) Valid() bool { return s.Rank() >= 0 }

// AtLeast reports whether s ranks at or above min. Used for "notify on new
// high/critical" (AtLeast(SeverityHigh)).
func (s Severity) AtLeast(min Severity) bool { return s.Valid() && s.Rank() >= min.Rank() }

// FindingClass is the enum the model picks from when it records a finding
// (ADR 4.1 asm_record_finding: "class (an enum)"). The ADR does not list the
// members; these are derived one-to-one from the severity criteria of the
// issue so each criterion has a class.
type FindingClass string

const (
	// Critical criteria.
	ClassExposedRDP         FindingClass = "exposed_rdp"
	ClassExposedSMB         FindingClass = "exposed_smb"
	ClassSSHPasswordAuth    FindingClass = "ssh_password_auth"
	ClassExposedDatabase    FindingClass = "exposed_database"
	ClassExposedAdminPanel  FindingClass = "exposed_admin_console"
	ClassExposedSensitive   FindingClass = "exposed_sensitive_file" // .git, .env, backups
	ClassVulnerableSoftware FindingClass = "vulnerable_software"    // severity from CVEs / KEV

	// High criteria.
	ClassCertInvalid     FindingClass = "certificate_expired_or_untrusted"
	ClassLegacyTLSOnly   FindingClass = "tls_legacy_only" // TLS 1.0/1.1 only
	ClassBrandedUnverify FindingClass = "unverified_branded_asset"

	// Medium criteria.
	ClassDeprecatedProtocol FindingClass = "deprecated_protocol"
	ClassMissingHeaders     FindingClass = "missing_security_headers_login"
	ClassVersionDisclosure  FindingClass = "version_disclosure"

	// Low / info criteria.
	// ClassSeedThirdParty: a subdomain of a seed domain that resolves outside the owned networks (the operator's own
	// name served by Cloudflare, a SaaS, a hosting provider). It is not a brand name outside the seed domains, which is
	// ClassBrandedUnverify, and does not rate high.
	ClassSeedThirdParty FindingClass = "seed_subdomain_third_party_hosting"
	ClassMinorHeader    FindingClass = "minor_header_issue"
	ClassFingerprint    FindingClass = "informational_fingerprint"
	ClassNewAssetClean  FindingClass = "new_asset"
)

// classFloor is the code table (ADR 4.4). ClassVulnerableSoftware is absent on
// purpose: its floor depends on the CVE data, see Floor.
var classFloor = map[FindingClass]Severity{
	ClassExposedRDP:        SeverityCritical,
	ClassExposedSMB:        SeverityCritical,
	ClassSSHPasswordAuth:   SeverityCritical,
	ClassExposedDatabase:   SeverityCritical,
	ClassExposedAdminPanel: SeverityCritical,
	ClassExposedSensitive:  SeverityCritical,

	ClassCertInvalid:     SeverityHigh,
	ClassLegacyTLSOnly:   SeverityHigh,
	ClassBrandedUnverify: SeverityHigh,

	ClassDeprecatedProtocol: SeverityMedium,
	ClassMissingHeaders:     SeverityMedium,
	ClassVersionDisclosure:  SeverityMedium,

	ClassSeedThirdParty: SeverityInfo,
	ClassMinorHeader:    SeverityLow,
	ClassFingerprint:    SeverityInfo,
	ClassNewAssetClean:  SeverityInfo,
}

// Classes returns every known class, sorted, for building the tool enum.
func Classes() []FindingClass {
	out := make([]FindingClass, 0, len(classFloor)+1)
	for c := range classFloor {
		out = append(out, c)
	}
	out = append(out, ClassVulnerableSoftware)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Valid reports whether c is a known class.
func (c FindingClass) Valid() bool {
	if c == ClassVulnerableSoftware {
		return true
	}
	_, ok := classFloor[c]
	return ok
}

var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// NormalizeCVE upper-cases and validates a CVE id.
func NormalizeCVE(id string) (string, bool) {
	n := strings.ToUpper(strings.TrimSpace(id))
	return n, cveRE.MatchString(n)
}

// KEVLookup answers "is this CVE listed in CISA KEV". Which dataset backs it,
// where it is stored and how it is refreshed is open question 7 of ADR 0018
// and is NOT decided here; the guard of this phase is only the interface plus
// a static in-memory implementation for tests and for the later wiring.
type KEVLookup interface {
	IsKEV(cve string) bool
}

// KEVSet is a static KEVLookup. Keys are normalised CVE ids.
type KEVSet map[string]struct{}

// NewKEVSet builds a KEVSet, dropping ids that are not valid CVE ids.
func NewKEVSet(ids ...string) KEVSet {
	s := KEVSet{}
	for _, id := range ids {
		if n, ok := NormalizeCVE(id); ok {
			s[n] = struct{}{}
		}
	}
	return s
}

// IsKEV implements KEVLookup.
func (s KEVSet) IsKEV(cve string) bool {
	n, ok := NormalizeCVE(cve)
	if !ok {
		return false
	}
	_, in := s[n]
	return in
}

// FindingInput is what the model supplies when recording a finding. Severity
// is deliberately absent as an input that counts: see Assess.
type FindingInput struct {
	Class FindingClass
	CVEs  []string
	// CVESeverity is the highest severity among CVEs according to the local
	// CVE dataset (open question 7). Only used for ClassVulnerableSoftware;
	// empty means the dataset has no answer.
	CVESeverity Severity
	// ProposedSeverity is what the model suggested. It is recorded in
	// Assessment.Proposed and ignored.
	ProposedSeverity Severity
	// SeedSubdomainThirdParty is set by the server from what it recorded, not by the model: the asset is a name under a
	// seed domain that resolves outside the owned networks. A ClassBrandedUnverify finding for such an asset is
	// reclassified to ClassSeedThirdParty (see SeedSubdomainThirdParty).
	SeedSubdomainThirdParty bool
}

// Assessment is the code-owned part of a finding.
type Assessment struct {
	// Class is the class the finding is stored under: the input class, except that a branded-asset finding for a seed
	// subdomain hosted by a third party becomes ClassSeedThirdParty.
	Class    FindingClass
	Severity Severity
	KEV      bool
	CVEs     []string // normalised, de-duplicated, sorted
	Proposed Severity // what the model asked for (to be logged)
	Ignored  bool     // true if Proposed was set and differs from Severity
}

// Assess computes severity and the KEV flag for a finding.
//
// ADR 4.4 and open question 8 (assumed answer): the severity is a code floor;
// the model can neither raise nor lower it. A proposed severity that differs
// is reported in Assessment (Ignored) so the caller can log it. Rules:
//
//   - any CVE listed in KEV makes the finding critical and sets KEV (the
//     issue lists "software with a KEV-listed CVE" under Critical), whatever
//     the class;
//   - ClassVulnerableSoftware: critical or high CVE -> high ("known
//     critical/high CVE -> high", ADR 4.4); medium -> medium; low -> low; no
//     CVE severity from the dataset -> medium (a conservative choice of this
//     package; the ADR does not say, and the CVE source is open question 7);
//   - any other class: the fixed floor from the table.
//
// KEV applies to a nil lookup as "not listed".
func Assess(in FindingInput, kev KEVLookup) (Assessment, error) {
	if !in.Class.Valid() {
		return Assessment{}, fmt.Errorf("asm: unknown finding class %q", in.Class)
	}
	seen := map[string]bool{}
	var cves []string
	for _, c := range in.CVEs {
		n, ok := NormalizeCVE(c)
		if !ok {
			return Assessment{}, fmt.Errorf("asm: %q is not a CVE id", c)
		}
		if !seen[n] {
			seen[n] = true
			cves = append(cves, n)
		}
	}
	sort.Strings(cves)

	class := in.Class
	if class == ClassBrandedUnverify && in.SeedSubdomainThirdParty {
		class = ClassSeedThirdParty
	}
	a := Assessment{Class: class, CVEs: cves, Proposed: in.ProposedSeverity}
	if kev != nil {
		for _, c := range cves {
			if kev.IsKEV(c) {
				a.KEV = true
				break
			}
		}
	}
	switch {
	case a.KEV:
		a.Severity = SeverityCritical
	case in.Class == ClassVulnerableSoftware:
		a.Severity = softwareFloor(in.CVESeverity)
	default:
		a.Severity = classFloor[class]
	}
	a.Ignored = in.ProposedSeverity != "" && in.ProposedSeverity != a.Severity
	return a, nil
}

// SeedSubdomainThirdParty reports whether an asset is a name under a seed domain that was recorded as unverified
// although it resolved: the operator's own name pointing to someone else's network (a CDN, a DNS proxy, a SaaS). A
// name that did not resolve (no addresses) is not hosted anywhere and does not count.
func SeedSubdomainThirdParty(sc *Scope, a Asset) bool {
	return sc != nil && a.Ownership == OwnershipUnverified && len(a.IPs) > 0 && sc.IsUnderSeed(a.Host)
}

func softwareFloor(cve Severity) Severity {
	switch cve {
	case SeverityCritical, SeverityHigh:
		return SeverityHigh
	case SeverityMedium:
		return SeverityMedium
	case SeverityLow:
		return SeverityLow
	}
	return SeverityMedium
}
