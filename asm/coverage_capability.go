package asm

// Coverage capability table (ADR 0022 C1, issue #380). A coverage manifest
// entry says that a check ran against a target and how it ended; it does not
// say which facts that run could have proven absent. This table does: for
// each check type, the kinds of fact (and, for findings, the finding classes)
// whose absence an ok or empty outcome of that check can establish. A check
// that is not listed for a fact never qualifies its removal or resolution,
// however it ended: a DNS lookup says nothing about a port, a TCP connect
// says nothing about HTTP or about a finding.
//
// The check names are the Check values of the coverage manifest. They are
// the step names of ADR 0022 C3 (one entry per step, never inherited from an
// earlier step) and the discovery work kind dns_resolve; the server records
// coverage under exactly these names (#378, #381).

// DiffCoverageVersion is the coverage version Diff understands
// (DiffOptions.CoverageVersion). A run created with coverage support stores
// it at run start; a historical run has none (0).
const DiffCoverageVersion = 1

// Check types of the coverage manifest that the capability table knows.
const (
	CheckDNS      = "dns_resolve" // DNS resolution of a name; target: the host
	CheckPortScan = "port_scan"   // TCP connect scan of a host's configured port list; target: the host
	CheckService  = "service"     // service probe of one endpoint; target: the endpoint
	CheckTLS      = "tls"         // TLS inspection of one endpoint; target: the endpoint
	CheckHTTP     = "http"        // HTTP fingerprint of one endpoint; target: the endpoint
	CheckPath     = "path"        // sensitive path check of one endpoint; target: the endpoint
)

// FactKind is the kind of fact Diff carries from run to run.
type FactKind string

const (
	FactAsset   FactKind = "asset"   // the asset (host) exists
	FactPort    FactKind = "port"    // a port of an asset is open
	FactService FactKind = "service" // the service/version of an open port is known
	FactFinding FactKind = "finding" // a finding is present
	// FactTLS is a certificate value of an asset (tls.fingerprint, tls.issuer,
	// tls.not_after). No check is capable of it: a TLS value the run did not
	// observe is always carried, never a change (#654).
	FactTLS FactKind = "tls"
)

type checkCapability struct {
	facts   []FactKind
	classes []FindingClass // the finding classes this check can establish absent (FactFinding)
}

// coverageCapabilities is the table. Checks not listed (ct_names, rdap_asn,
// ...) qualify nothing. Finding classes not listed under any check
// (unverified_branded_asset, seed_subdomain_third_party_hosting, new_asset)
// describe the asset or its registration, not something a probe re-tests,
// so no check qualifies their resolution.
var coverageCapabilities = map[string]checkCapability{
	// A name that no longer resolves is gone. Not an IP literal: there is
	// nothing to resolve, so no check here establishes an IP asset absent.
	CheckDNS: {facts: []FactKind{FactAsset}},
	// A connect scan proves a port closed, nothing else: not the service,
	// not HTTP, not a finding. Required coverage: see portScanCoverage.
	CheckPortScan: {facts: []FactKind{FactPort}},
	CheckService: {
		facts: []FactKind{FactService, FactFinding},
		classes: []FindingClass{
			ClassExposedRDP, ClassExposedSMB, ClassSSHPasswordAuth, ClassExposedDatabase,
			ClassVulnerableSoftware, ClassDeprecatedProtocol, ClassVersionDisclosure, ClassFingerprint,
		},
	},
	CheckTLS: {
		facts:   []FactKind{FactFinding},
		classes: []FindingClass{ClassCertInvalid, ClassLegacyTLSOnly},
	},
	CheckHTTP: {
		facts: []FactKind{FactFinding},
		classes: []FindingClass{
			ClassExposedAdminPanel, ClassMissingHeaders, ClassMinorHeader, ClassVersionDisclosure, ClassFingerprint,
		},
	},
	CheckPath: {
		facts:   []FactKind{FactFinding},
		classes: []FindingClass{ClassExposedSensitive, ClassExposedAdminPanel},
	},
}

// CoverageCapable reports whether an ok or empty outcome of check can
// establish the absence of a fact of kind. For FactFinding, class is the
// finding's class and must be one the check is capable of; for other kinds
// class is ignored.
func CoverageCapable(check string, kind FactKind, class FindingClass) bool {
	c, ok := coverageCapabilities[check]
	if !ok {
		return false
	}
	has := false
	for _, f := range c.facts {
		has = has || f == kind
	}
	if !has || kind != FactFinding {
		return has
	}
	for _, k := range c.classes {
		if k == class {
			return true
		}
	}
	return false
}

// findingCheckOrder is the order in which FindingChecks lists the checks: the
// most specific step first (a path check addresses one resource, the TLS
// inspection one handshake, the HTTP fingerprint one response, the service
// probe the whole endpoint).
var findingCheckOrder = []string{CheckPath, CheckTLS, CheckHTTP, CheckService}

// FindingChecks returns the checks capable of establishing the absence of a
// finding of class (CoverageCapable), in a fixed order, most specific first.
// It is empty for a class no check re-tests.
func FindingChecks(class FindingClass) []string {
	var out []string
	for _, c := range findingCheckOrder {
		if CoverageCapable(c, FactFinding, class) {
			out = append(out, c)
		}
	}
	return out
}
