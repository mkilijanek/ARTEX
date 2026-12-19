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
	Status    int               `json:"status,omitempty"`
	Title     string            `json:"title,omitempty"`
	Server    string            `json:"server,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Redirects []string          `json:"redirects,omitempty"`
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
	// server and is information only. Unlike ThirdParty it does not change the diff: a new or removed name under a
	// seed domain is the organisation's own change (a takeover candidate included), so it is still reported.
	ExternalHosting bool `json:"external_hosting,omitempty"`
	// Conflicts marks the lifecycle-relevant fields on which the sources of
	// one run disagree (#561, ADR 0022 C7): no winner was picked for them.
	// Diff treats every fact of such an asset as not qualifying evidence
	// (see Diff). Omitted while empty, so the output of a single source is
	// unchanged; a consumer that ignores it keeps working.
	Conflicts []FieldConflict `json:"conflicts,omitempty"`
}

// MaxConflictSources bounds FieldConflict.Sources.
const MaxConflictSources = 8

// FieldConflict is one lifecycle-relevant field of an asset (by its
// assets.json path, such as "ips") on which sources disagree after
// normalization, with the disagreeing sources: sorted in byte order, at most
// MaxConflictSources, the number left out in SourcesOmitted. It names
// sources, never values, and ranks none of them.
type FieldConflict struct {
	Field          string   `json:"field"`
	Sources        []string `json:"sources"`
	SourcesOmitted int      `json:"sources_omitted,omitempty"`
}

// NewFieldConflict returns the conflict of field among sources, sorted,
// de-duplicated and bounded by MaxConflictSources.
func NewFieldConflict(field string, sources []string) FieldConflict {
	s := append([]string{}, sources...)
	sort.Strings(s)
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	c := FieldConflict{Field: field, Sources: out}
	if len(out) > MaxConflictSources {
		c.Sources, c.SourcesOmitted = out[:MaxConflictSources:MaxConflictSources], len(out)-MaxConflictSources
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
