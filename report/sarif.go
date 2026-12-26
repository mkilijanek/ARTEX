package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
)

// SARIF 2.1.0 projection of findings (issue #582). The projection is pure: no clock, no database, no network. The
// same findings and tool version always give the same bytes.
//
// Only an allowlist of finding fields is written: id, title (name, else vulnclass), vulnclass, severity, status,
// task id and creation time. Summary, evidence, the detailed report, the task description, the ticket id, the
// assignee and the traffic bindings are never read here, because they are free text or raw traffic that can carry
// target data or secrets, and this export runs no secret scrub.
//
// The ARTEX findings model has no confidence, CVSS, CWE or CVE fields and no source location, so none of them is
// written, and none is derived from free text. See docs/report-export.md, section "SARIF export".

// SARIFSchemaURI is the official OASIS SARIF 2.1.0 schema (errata 01) the output claims to conform to.
const SARIFSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// SARIFVersion is the SARIF version of the output.
const SARIFVersion = "2.1.0"

// sarifFingerprintKey names the fingerprint algorithm. A change of the algorithm must change the key.
const sarifFingerprintKey = "artex/finding/v1"

const sarifToolName = "ARTEX"
const sarifToolURI = "https://github.com/mkilijanek/ARTEX"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	RuleIndex    int                `json:"ruleIndex"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Fingerprints map[string]string  `json:"fingerprints"`
	Suppressions []sarifSuppression `json:"suppressions"`
	Properties   map[string]any     `json:"properties"`
}

// SARIFLevel maps an ARTEX severity to a SARIF result level. Unknown and empty severities map to "none": ARTEX has
// no basis to rank them, and the original value stays in the result's properties.
func SARIFLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low", "info", "informational":
		return "note"
	}
	return "none"
}

// sarifSevRank orders results: critical, high, medium, low, everything else.
func sarifSevRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

// sarifReviewed reports whether an analyst has taken a decision on the finding. pending, in_progress and any
// unknown status are unreviewed.
func sarifReviewed(status string) bool {
	switch status {
	case db.FindingConfirmed, db.FindingResolved, db.FindingFixed, db.FindingFalsePositive, db.FindingIgnored,
		db.FindingDuplicate, db.FindingRiskAccepted:
		return true
	}
	return false
}

// sarifSuppressed reports whether the triage status dismisses the finding.
func sarifSuppressed(status string) bool {
	switch status {
	case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate, db.FindingRiskAccepted:
		return true
	}
	return false
}

// SARIFRuleID returns the stable rule id of a vulnerability class: "artex/" and the class in lowercase, with every
// run of characters other than a-z and 0-9 replaced by one "-", cut at 64 characters. An empty class gives
// "artex/uncategorized"; a class with no such character at all gives "artex/class-" and 16 hex digits of its SHA-256.
func SARIFRuleID(vulnclass string) string {
	raw := strings.TrimSpace(vulnclass)
	if raw == "" {
		return "artex/uncategorized"
	}
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	slug := strings.TrimRight(b.String(), "-")
	if len(slug) > 64 {
		slug = strings.TrimRight(slug[:64], "-")
	}
	if slug == "" {
		sum := sha256.Sum256([]byte(raw))
		slug = "class-" + hex.EncodeToString(sum[:8])
	}
	return "artex/" + slug
}

// SARIFFingerprint returns the stable fingerprint of a finding. It depends only on the finding id, so triage edits
// (severity, status, name, class) do not change it.
func SARIFFingerprint(findingID int64) string {
	sum := sha256.Sum256([]byte(sarifFingerprintKey + "\x00" + strconv.FormatInt(findingID, 10)))
	return hex.EncodeToString(sum[:])
}

// FindingsSARIF renders findings as one SARIF 2.1.0 log with one run. toolVersion is the ARTEX build version; an empty
// value leaves driver.version out. Results are ordered by severity (critical, high, medium, low, other), then by id;
// rules by id.
func FindingsSARIF(fs []*db.DBFinding, toolVersion string) ([]byte, error) {
	items := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		if f != nil {
			items = append(items, f)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := sarifSevRank(items[i].Severity), sarifSevRank(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return items[i].ID < items[j].ID
	})

	// Rules: one per rule id. When several classes normalize to one id, the description is the smallest of them.
	ruleDesc := map[string]string{}
	for _, f := range items {
		id := SARIFRuleID(f.VulnClass)
		desc := nz(strings.TrimSpace(f.VulnClass), "Uncategorized")
		if cur, ok := ruleDesc[id]; !ok || desc < cur {
			ruleDesc[id] = desc
		}
	}
	ruleIDs := make([]string, 0, len(ruleDesc))
	for id := range ruleDesc {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	ruleIndex := map[string]int{}
	for i, id := range ruleIDs {
		ruleIndex[id] = i
		rules = append(rules, sarifRule{ID: id, ShortDescription: sarifMessage{Text: ruleDesc[id]},
			Properties: map[string]any{"tags": []string{"security"}}})
	}

	results := make([]sarifResult, 0, len(items))
	for _, f := range items {
		status := nz(f.Status, db.FindingPending)
		id := SARIFRuleID(f.VulnClass)
		props := map[string]any{
			"artex/findingId": f.ID,
			"artex/severity":  f.Severity,
			"artex/status":    status,
			"artex/reviewed":  sarifReviewed(status),
			"artex/vulnclass": f.VulnClass,
		}
		if f.TaskID != nil {
			props["artex/taskId"] = *f.TaskID
		}
		if !f.CreatedAt.IsZero() {
			props["artex/createdAt"] = f.CreatedAt.UTC().Format(time.RFC3339)
		}
		supp := []sarifSuppression{}
		if sarifSuppressed(status) {
			supp = append(supp, sarifSuppression{Kind: "external", Status: "accepted", Justification: "ARTEX triage status: " + status})
		}
		results = append(results, sarifResult{
			RuleID:       id,
			RuleIndex:    ruleIndex[id],
			Level:        SARIFLevel(f.Severity),
			Message:      sarifMessage{Text: findingTitle(f)},
			Fingerprints: map[string]string{sarifFingerprintKey: SARIFFingerprint(f.ID)},
			Suppressions: supp,
			Properties:   props,
		})
	}

	out := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: sarifToolName, Version: toolVersion, InformationURI: sarifToolURI, Rules: rules}},
			Results: results,
			Properties: map[string]any{
				"artex/findingCount": len(results),
				"artex/locations":    "none",
			},
		}},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
