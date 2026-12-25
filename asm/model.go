package asm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Ownership values stored in assets.json (issue: candidates are recorded with
// `ownership: unverified`).
const (
	OwnershipOwned      = "owned"
	OwnershipUnverified = "unverified"
)

// FindingStatus is the status field of findings.json. It is computed by Diff,
// never stated by the model (ADR 4.4).
type FindingStatus string

const (
	StatusNew      FindingStatus = "new"
	StatusExisting FindingStatus = "existing"
	StatusResolved FindingStatus = "resolved"
)

// Port is one observed service endpoint on an asset.
type Port struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // "tcp"
	Service string `json:"service,omitempty"`
	Version string `json:"version,omitempty"`
}

func (p Port) key() string { return fmt.Sprintf("%d/%s", p.Port, strings.ToLower(p.proto())) }
func (p Port) proto() string {
	if p.Proto == "" {
		return "tcp"
	}
	return p.Proto
}

// TLSInfo is the certificate and protocol data of the TLS inspection.
type TLSInfo struct {
	Fingerprint string    `json:"fingerprint,omitempty"` // SHA-256 of the leaf certificate
	Issuer      string    `json:"issuer,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	SANs        []string  `json:"sans,omitempty"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	Protocols   []string  `json:"protocols,omitempty"`
	Ciphers     []string  `json:"ciphers,omitempty"`
}

// HTTPInfo is the capped HTTP fingerprint (no bodies are kept).
type HTTPInfo struct {
	// Status is the status of the final same-host hop after redirects (the meaning released with v0.8.9m).
	Status int `json:"status,omitempty"`
	// RequestedStatus is the status of the response to the requested URL itself (owner decision D1 on #386, 2026-12-25).
	// Omitted when unknown; a reader that predates it refuses a document carrying it (strict reader).
	RequestedStatus int               `json:"requested_status,omitempty"`
	Title           string            `json:"title,omitempty"`
	Server          string            `json:"server,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Redirects       []string          `json:"redirects,omitempty"`
}

// Asset is one entry of assets.json. Host is a lower-case name or an IP
// literal. FirstSeen/LastSeen are carried over by Diff.
//
// MissedRuns is bookkeeping for the removal rule (see Diff): the number of
// consecutive complete runs that did not observe the asset. It is omitted
// while zero, so ordinary entries match the issue's shape.
type Asset struct {
	Host       string    `json:"host"`
	IPs        []string  `json:"ips"`
	Ownership  string    `json:"ownership"`
	Ports      []Port    `json:"ports"`
	TLS        *TLSInfo  `json:"tls,omitempty"`
	HTTP       *HTTPInfo `json:"http,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	MissedRuns int       `json:"missed_runs,omitempty"`
	// ThirdParty marks an unverified asset outside every seed domain (a name server, a mail host, a SaaS the
	// organisation depends on). It is set by the server. Diff does not report it as a new asset and does not track its
	// removal: such names change without the organisation doing anything.
	ThirdParty bool `json:"third_party,omitempty"`
	// ExternalHosting marks an unverified name under a seed domain that resolved to addresses outside the owned
	// networks: the operator's own name on someone else's hosting (a CDN, a DNS proxy, a SaaS). It is set by the
	// server and is information only. Unlike ThirdParty it does not change the removal rule: a name under a seed domain
	// that vanishes is the organisation's own change, so it still goes through it. Being unverified it is never a new
	// asset (owner decision Q-C, variant B, on #386 of 2026-12-24): its first sighting is in assets.json only.
	ExternalHosting bool `json:"external_hosting,omitempty"`
	// Conflicts marks the conflict-sensitive fields on which the sources of
	// one run disagree (#561, ADR 0022 C7), with every competing value and
	// its provenance: no winner was picked. Diff keeps the last verified
	// baseline value of a conflicting field and takes none of its related
	// facts as qualifying evidence (see Diff). Omitted while empty, so the
	// output of a single source is unchanged; a consumer that ignores it
	// keeps working.
	Conflicts []FieldConflict `json:"conflicts,omitempty"`
	// NotRetained names the fields of the asset the durable model does not
	// store (NotRetainedVersion, NotRetainedIssuer; ADR 0022 C7): their value
	// is unknown, not absent. Diff reports no change of a marked field.
	// Omitted while empty, so the output of the run's buffer is unchanged.
	NotRetained []string `json:"not_retained,omitempty"`
}

// MaxConflictCandidates bounds FieldConflict.Candidates.
const MaxConflictCandidates = 8

// FieldConflict.Projected: what the asset's own field holds while it is in
// conflict.
const (
	// ConflictWithheld: no value was picked. In the projection the field is
	// empty; in a Diff result it is the last verified baseline value (or
	// empty for a fact with no baseline).
	ConflictWithheld = "withheld"
	// ConflictObservedCandidates: the field (ips) is the union of the
	// candidates the sources observed, not an authoritative resolved set.
	// In a Diff result of an asset with a baseline it is the last verified
	// baseline value (ConflictLastVerified).
	ConflictObservedCandidates = "observed_candidates"
	// ConflictLastVerified: Diff replaced the field with the last verified
	// baseline value.
	ConflictLastVerified = "last_verified"
)

// FieldConflict is one conflict-sensitive field of an asset (by its
// assets.json path, such as "ips" or "ports[].service", with the port and
// transport for a ports[] field) on which sources disagree after
// canonicalization. Candidates are every competing value with its source and
// observation time, sorted by source, then time, then value, at most
// MaxConflictCandidates (the number left out in CandidatesOmitted). Their
// order is deterministic and is no evidence of truth.
type FieldConflict struct {
	Field             string              `json:"field"`
	Port              int                 `json:"port,omitempty"`
	Proto             string              `json:"proto,omitempty"`
	Projected         string              `json:"projected"`
	Candidates        []ConflictCandidate `json:"candidates"`
	CandidatesOmitted int                 `json:"candidates_omitted,omitempty"`
}

// ConflictCandidate is one source's canonical value of a conflicting field
// (a set for ips, one element for a scalar) and when it was observed.
type ConflictCandidate struct {
	Source     string    `json:"source"`
	ObservedAt time.Time `json:"observed_at"`
	Values     []string  `json:"values"`
}

// NewFieldConflict returns the conflict of field (port, proto for a ports[]
// field) with its candidates sorted and bounded by MaxConflictCandidates.
func NewFieldConflict(field string, port int, proto, projected string, cands []ConflictCandidate) FieldConflict {
	cs := append([]ConflictCandidate{}, cands...)
	sort.Slice(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if !a.ObservedAt.Equal(b.ObservedAt) {
			return a.ObservedAt.Before(b.ObservedAt)
		}
		return strings.Join(a.Values, "\x00") < strings.Join(b.Values, "\x00")
	})
	c := FieldConflict{Field: field, Port: port, Proto: proto, Projected: projected, Candidates: cs}
	if len(cs) > MaxConflictCandidates {
		c.Candidates, c.CandidatesOmitted = cs[:MaxConflictCandidates:MaxConflictCandidates], len(cs)-MaxConflictCandidates
	}
	return c
}

// Key is the identity of an asset across runs.
func (a Asset) Key() string {
	h, _, ok := NormalizeHost(a.Host)
	if !ok {
		return strings.ToLower(strings.TrimSpace(a.Host))
	}
	return h
}

// Finding is one object of findings.json, field for field as in the issue.
// ID is the fingerprint (see Fingerprint), which is how Diff matches a finding
// across runs. Status is set by Diff, severity and kev by Assess.
type Finding struct {
	ID             string        `json:"id"`
	Asset          string        `json:"asset"`
	Severity       Severity      `json:"severity"`
	Title          string        `json:"title"`
	Evidence       string        `json:"evidence"`
	CVE            []string      `json:"cve"`
	KEV            bool          `json:"kev"`
	Status         FindingStatus `json:"status"`
	Recommendation string        `json:"recommendation"`
	TicketSummary  string        `json:"ticket_summary"`

	// Coverage names the deterministic check and target that produced the
	// finding (#468, ADR 0022 C1): an attribute, not part of the identity.
	// nil (omitted) for a finding no capable check could be tied to, such as
	// one the model reported from nothing a check observed, and for every
	// finding written before this field existed: such a finding is never
	// resolved by a run with a coverage version (no_target).
	Coverage *FindingCheck `json:"coverage,omitempty"`
	// MissedRuns counts the consecutive qualifying misses of the finding in
	// runs with a coverage version (ADR 0022 C2), like Asset.MissedRuns. It is
	// omitted while zero and never set by the legacy rule.
	MissedRuns int `json:"missed_runs,omitempty"`
}

// FindingCheckVersion is the version of FindingCheck this package writes and
// understands. A finding whose Coverage has another version is parsed but
// treated as unmapped (no_target) by Diff.
const FindingCheckVersion = 1

// FindingCheck is the coverage reference of a finding in findings.json: the
// finding's class, the check type that observed it, the exact coverage
// target that check addressed (an endpoint key, or the host for a host-level
// check) and the producer that decided the finding. Version is
// FindingCheckVersion. A findings.json without it (every file before #468)
// still parses: the field is optional.
type FindingCheck struct {
	Version  int          `json:"v"`
	Class    FindingClass `json:"class"`
	Check    string       `json:"check"`
	Target   string       `json:"target"`
	Producer string       `json:"producer"`
}

// Producers of a finding (FindingCheck.Producer, FindingCoverageRef.Producer).
//
// A clean run of a check is negative evidence for a finding only if the
// producer that decides the finding looked at that check's result again (ADR
// 0022 C1): a check that never emits the finding itself cannot prove it gone.
//
//   - FindingProducerModel: the model judged the finding from the check's
//     output (asm_record_finding). A miss counts only when, in that run, an
//     ok or empty attempt of the (check, target) came from a model-driven
//     tool call (DiffOptions.ModelAttempt). Every finding today is of this
//     kind, and so is any other or empty value: the strictest rule applies.
//   - FindingProducerCheck: the check itself emits the finding, with no
//     model judgement; its own qualifying outcome is enough. No finding
//     class is produced this way today.
const (
	FindingProducerModel = "model"
	FindingProducerCheck = "check"
)

// Fingerprint is the ADR 4.4 finding identity: sha256(asset_key | class |
// stable_detail), hex encoded. The parts are joined with a NUL byte so no
// choice of detail text can make two different triples collide. assetKey is
// normalised like Asset.Key. stableDetail must not contain anything that
// changes between runs (timestamps, banners with build dates, ...); choosing
// it is the caller's job.
func Fingerprint(assetKey string, class FindingClass, stableDetail string) string {
	k, _, ok := NormalizeHost(assetKey)
	if !ok {
		k = strings.ToLower(strings.TrimSpace(assetKey))
	}
	sum := sha256.Sum256([]byte(k + "\x00" + string(class) + "\x00" + stableDetail))
	return hex.EncodeToString(sum[:])
}

// StableDetail builds the stable_detail part of the finding identity from
// structured fields only, never from model prose: the port, the transport
// protocol (tcp unless "udp"), the URL path and the product/component name.
// Each field is normalised (case, whitespace, query string, trailing slash) so
// that two runs that saw the same thing produce the same string. The "v2"
// prefix keeps it apart from the legacy "port|detail" form (see the CHANGELOG).
func StableDetail(port int, protocol, path, component string) string {
	proto := "tcp"
	if strings.EqualFold(strings.TrimSpace(protocol), "udp") {
		proto = "udp"
	}
	p := strings.ToLower(strings.TrimSpace(path))
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if len(p) > 1 {
			p = strings.TrimRight(p, "/")
			if p == "" {
				p = "/"
			}
		}
	}
	c := strings.ToLower(strings.Join(strings.Fields(component), " "))
	return fmt.Sprintf("v2|%d|%s|%s|%s", port, proto, p, c)
}

// Snapshot is the inventory of one run: the content of assets.json and
// findings.json. As a baseline it is the ADR's "baseline.json view": built by
// code from the previous complete run's two artifacts, never stored separately.
type Snapshot struct {
	Assets   []Asset   `json:"assets"`
	Findings []Finding `json:"findings"`
}

// ParseSnapshot builds the baseline view from the raw bytes of a run's
// assets.json and findings.json. Empty input means an empty list (first run).
func ParseSnapshot(assetsJSON, findingsJSON []byte) (Snapshot, error) {
	var s Snapshot
	if len(bytes.TrimSpace(assetsJSON)) > 0 {
		if err := strictUnmarshal(assetsJSON, &s.Assets); err != nil {
			return Snapshot{}, fmt.Errorf("assets.json: %w", err)
		}
	}
	if len(bytes.TrimSpace(findingsJSON)) > 0 {
		if err := strictUnmarshal(findingsJSON, &s.Findings); err != nil {
			return Snapshot{}, fmt.Errorf("findings.json: %w", err)
		}
	}
	for i := range s.Findings {
		if !s.Findings[i].Status.valid() && s.Findings[i].Status != "" {
			return Snapshot{}, fmt.Errorf("findings.json: finding %q has unknown status %q", s.Findings[i].ID, s.Findings[i].Status)
		}
	}
	return s, nil
}

func (s FindingStatus) valid() bool {
	return s == StatusNew || s == StatusExisting || s == StatusResolved
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// MarshalAssets renders assets.json: a JSON array sorted by host, never null.
func MarshalAssets(assets []Asset) ([]byte, error) {
	out := make([]Asset, len(assets))
	copy(out, assets)
	for i := range out {
		if out[i].IPs == nil {
			out[i].IPs = []string{}
		}
		if out[i].Ports == nil {
			out[i].Ports = []Port{}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return json.MarshalIndent(out, "", "  ")
}

// MarshalFindings renders findings.json: a JSON array sorted by id, never
// null, with cve never null.
func MarshalFindings(findings []Finding) ([]byte, error) {
	out := make([]Finding, len(findings))
	copy(out, findings)
	for i := range out {
		if out[i].CVE == nil {
			out[i].CVE = []string{}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return json.MarshalIndent(out, "", "  ")
}

// MarshalChanges renders changes.json.
func MarshalChanges(c Changes) ([]byte, error) {
	return json.MarshalIndent(c.normalised(), "", "  ")
}
