package asm

import (
	"encoding/json"
	"fmt"
)

type scopeDoc struct {
	SeedDomains []string `json:"seed_domains"`
	// SeedIPs is omitted when empty, so a scope without it keeps its stored form.
	SeedIPs    []string `json:"seed_ips,omitempty"`
	OwnedCIDRs []string `json:"owned_cidrs"`
	OwnedASNs  []string `json:"owned_asns"`
	Exclusions struct {
		Domains []string `json:"domains"`
		CIDRs   []string `json:"cidrs"`
		IPs     []string `json:"ips"`
	} `json:"exclusions"`
	CustomPorts    []int    `json:"custom_ports"`
	SensitivePaths []string `json:"sensitive_paths"`
	// APIDocPaths is written only when the scope declares the key; an explicit empty list stays [] (disabled).
	APIDocPaths *[]string `json:"api_doc_paths,omitempty"`
}

// CanonicalJSON renders the validated scope in the layout ParseScope reads (JSON is
// YAML), normalised: lower-case domains, masked prefixes, "AS<n>" for ASNs. This is
// what asm_schedules.scope stores, and ParseScope of it yields an equal scope.
//
// The wordlist is not part of the stored document: the owner decided on passive
// discovery only (ADR 0018 section 13, question 13: no subdomain brute force, no
// wordlist), so a stored schedule never carries one even though ParseScope still
// accepts the key. Callers that must refuse it check Scope.Wordlist.
func (s *Scope) CanonicalJSON() ([]byte, error) {
	var d scopeDoc
	d.SeedDomains = append([]string{}, s.SeedDomains...)
	for _, a := range s.SeedIPs {
		d.SeedIPs = append(d.SeedIPs, a.String())
	}
	d.OwnedCIDRs = []string{}
	for _, p := range s.OwnedCIDRs {
		d.OwnedCIDRs = append(d.OwnedCIDRs, p.String())
	}
	d.OwnedASNs = []string{}
	for _, a := range s.OwnedASNs {
		d.OwnedASNs = append(d.OwnedASNs, fmt.Sprintf("AS%d", a))
	}
	d.Exclusions.Domains = append([]string{}, s.Exclusions.Domains...)
	d.Exclusions.CIDRs = []string{}
	for _, p := range s.Exclusions.CIDRs {
		d.Exclusions.CIDRs = append(d.Exclusions.CIDRs, p.String())
	}
	d.Exclusions.IPs = []string{}
	for _, a := range s.Exclusions.IPs {
		d.Exclusions.IPs = append(d.Exclusions.IPs, a.String())
	}
	d.CustomPorts = append([]int{}, s.CustomPorts...)
	d.SensitivePaths = append([]string{}, s.SensitivePaths...)
	if s.APIDocPaths != nil {
		docPaths := append([]string{}, s.APIDocPaths...)
		d.APIDocPaths = &docPaths
	}
	return json.Marshal(d)
}
