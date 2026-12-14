package asm

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// legacyGoldenPath holds the output of Diff for legacyGoldenCases as produced
// by the code before coverage-qualified removal (#380). A run without a
// coverage version must keep producing it byte for byte (ADR 0022 C4).
// Regenerate only for an intended legacy change: ASM_UPDATE_GOLDEN=1.
const legacyGoldenPath = "testdata/diff_legacy_golden.json"

type legacyGoldenCase struct {
	name     string
	baseline Snapshot
	current  Snapshot
	opts     DiffOptions
}

// legacyGoldenFixture exercises every branch of the legacy Diff: new, removed,
// pending and third-party assets, opened and closed ports, version and
// certificate changes, ownership changes, new, existing and resolved findings
// and the inventory reconciliation.
func legacyGoldenFixture() (Snapshot, Snapshot) {
	stay := withTLS(asset("www.example.test", port(22, "ssh", "8.0"), port(80, "http", "nginx"), port(443, "https", "nginx"), Port{Port: 53, Proto: "udp"}), "aa", "CA1", t0)
	stayNow := withTLS(asset("www.example.test", port(22, "ssh", "9.0"), port(443, "", ""), port(8443, "https", "")), "bb", "CA1", t1)
	owner := asset("claimed.example.test")
	owner.Ownership = OwnershipUnverified
	ownerNow := asset("claimed.example.test")
	gone := asset("gone.example.test", port(25, "smtp", ""))
	pending := asset("pending.example.test")
	pending.MissedRuns = 0
	twice := asset("twice.example.test")
	twice.MissedRuns = 1
	third := asset("ns1.provider.test")
	third.ThirdParty = true
	ipAsset := asset("2001:DB8::10", port(3389, "rdp", ""))
	fresh := asset("new.example.test", port(80, "http", ""))
	fresh.FirstSeen, fresh.LastSeen = t1, t1

	base := Snapshot{
		Assets: []Asset{stay, owner, gone, pending, twice, third, ipAsset},
		Findings: []Finding{
			finding("f-keep", "www.example.test", SeverityHigh),
			finding("f-gone", "www.example.test", SeverityMedium),
			finding("f-ip", "2001:db8::10", SeverityCritical),
			resolvedBefore2(),
		},
	}
	base.Assets[3].MissedRuns = 0
	cur := Snapshot{
		Assets: []Asset{stayNow, ownerNow, fresh},
		Findings: []Finding{
			finding("f-keep", "www.example.test", SeverityHigh),
			finding("f-new", "new.example.test", SeverityLow),
		},
	}
	return base, cur
}

func legacyGoldenCases() []legacyGoldenCase {
	base, cur := legacyGoldenFixture()
	inv := []string{"www.example.test", "decom.example.test", "198.51.100.7", "not a host"}
	return []legacyGoldenCase{
		{"complete", base, cur, DiffOptions{Complete: true, Now: t1}},
		{"complete_n1_inventory", base, cur, DiffOptions{Complete: true, RemovalAfterRuns: 1, Now: t1, Inventory: inv}},
		{"partial_inventory", base, cur, DiffOptions{Complete: false, Now: t1, Inventory: inv}},
		{"complete_zero_now", base, cur, DiffOptions{Complete: true}},
		{"initial", Snapshot{}, cur, DiffOptions{Complete: true, Now: t1}},
	}
}

// renderLegacyGolden renders every case as changes.json, assets.json and
// findings.json, the artifacts a run stores.
func renderLegacyGolden(t *testing.T, cases []legacyGoldenCase, mod func(*DiffOptions)) []byte {
	t.Helper()
	type out struct {
		Name     string          `json:"name"`
		Changes  json.RawMessage `json:"changes"`
		Assets   json.RawMessage `json:"assets"`
		Findings json.RawMessage `json:"findings"`
	}
	var all []out
	for _, c := range cases {
		opts := c.opts
		if mod != nil {
			mod(&opts)
		}
		r := Diff(c.baseline, c.current, opts)
		ch, err := MarshalChanges(r.Changes)
		if err != nil {
			t.Fatal(err)
		}
		as, err := MarshalAssets(r.Assets)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := MarshalFindings(r.Findings)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, out{c.name, ch, as, fs})
	}
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestDiffLegacyGolden(t *testing.T) {
	got := renderLegacyGolden(t, legacyGoldenCases(), nil)
	if os.Getenv("ASM_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(legacyGoldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyGoldenPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(legacyGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("legacy Diff output changed:\n%s", got)
	}
}
