package asm

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

var (
	t0 = time.Date(2026, 12, 1, 22, 0, 0, 0, time.UTC)
	t1 = time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
)

func asset(host string, ports ...Port) Asset {
	return Asset{Host: host, IPs: []string{"203.0.113.1"}, Ownership: OwnershipOwned, Ports: ports, FirstSeen: t0, LastSeen: t0}
}

func finding(id, assetKey string, sev Severity) Finding {
	return Finding{ID: id, Asset: assetKey, Severity: sev, Title: "t-" + id, CVE: []string{}}
}

func port(n int, svc, ver string) Port {
	return Port{Port: n, Proto: "tcp", Service: svc, Version: ver}
}

func withTLS(a Asset, fp, issuer string, exp time.Time) Asset {
	a.TLS = &TLSInfo{Fingerprint: fp, Issuer: issuer, NotAfter: exp}
	return a
}

func TestDiffAssetChanges(t *testing.T) {
	claimed := asset("claimed.example.com")
	claimed.Ownership = OwnershipUnverified
	base := Snapshot{Assets: []Asset{
		asset("keep.example.com", port(22, "ssh", "OpenSSH 8.9"), port(80, "http", "nginx 1.18"), port(8080, "http", "")),
		withTLS(asset("tls.example.com", port(443, "https", "")), "aa", "R3", t0.AddDate(0, 3, 0)),
		withTLS(asset("tlsgone.example.com"), "bb", "R3", t0),
		asset("gone.example.com", port(80, "http", "")),
		claimed,
	}}
	cur := Snapshot{Assets: []Asset{
		asset("KEEP.example.com.", port(22, "ssh", "OpenSSH 9.6"), port(80, "http", "nginx 1.18"), port(3306, "mysql", "")),
		withTLS(asset("tls.example.com", port(443, "https", "")), "cc", "E5", t0.AddDate(0, 6, 0)),
		asset("tlsgone.example.com"),
		asset("new.example.com", port(443, "https", "")),
		asset("claimed.example.com"), // now owned
	}}
	cur.Assets[3].FirstSeen = time.Time{}
	r := Diff(base, cur, DiffOptions{Complete: true, RemovalAfterRuns: 1, Now: t1})
	c := r.Changes

	if c.Initial {
		t.Error("not an initial run")
	}
	check := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	check("new", c.NewAssets, []string{"new.example.com"})
	check("removed", c.RemovedAssets, []string{"gone.example.com"})
	check("pending", c.PendingRemoval, []PendingRemoval{})
	check("opened", c.OpenedPorts, []PortRef{{"keep.example.com", 3306, "tcp"}})
	check("closed", c.ClosedPorts, []PortRef{{"keep.example.com", 8080, "tcp"}})
	check("versions", c.VersionChanges, []VersionChange{{
		Asset: "keep.example.com", Port: 22, Proto: "tcp",
		FromService: "ssh", ToService: "ssh", FromVersion: "OpenSSH 8.9", ToVersion: "OpenSSH 9.6",
	}})
	check("ownership", c.OwnershipChanges, []OwnershipChange{{"claimed.example.com", OwnershipUnverified, OwnershipOwned}})
	check("certs", c.CertificateChanges, []CertChange{
		{"tls.example.com", "fingerprint", "aa", "cc"},
		{"tls.example.com", "issuer", "R3", "E5"},
		{"tls.example.com", "not_after", t0.AddDate(0, 3, 0).Format(time.RFC3339), t0.AddDate(0, 6, 0).Format(time.RFC3339)},
		{"tlsgone.example.com", "fingerprint", "bb", ""},
		{"tlsgone.example.com", "issuer", "R3", ""},
		{"tlsgone.example.com", "not_after", t0.Format(time.RFC3339), ""},
	})

	// Inventory: first_seen carried, last_seen stamped, new asset stamped.
	byHost := map[string]Asset{}
	for _, a := range r.Assets {
		byHost[a.Key()] = a
	}
	if len(byHost) != len(cur.Assets) {
		t.Fatalf("inventory has %d assets: %v", len(byHost), r.Assets)
	}
	if k := byHost["keep.example.com"]; !k.FirstSeen.Equal(t0) || !k.LastSeen.Equal(t1) {
		t.Errorf("keep first/last = %v / %v", k.FirstSeen, k.LastSeen)
	}
	if n := byHost["new.example.com"]; !n.FirstSeen.Equal(t1) || !n.LastSeen.Equal(t1) {
		t.Errorf("new first/last = %v / %v", n.FirstSeen, n.LastSeen)
	}
	if _, ok := byHost["gone.example.com"]; ok {
		t.Error("removed asset still in inventory")
	}
}

func TestDiffInputsNotMutated(t *testing.T) {
	base := Snapshot{Assets: []Asset{asset("a.example.com")}, Findings: []Finding{finding("f1", "a.example.com", SeverityHigh)}}
	cur := Snapshot{Assets: []Asset{asset("b.example.com")}, Findings: []Finding{finding("f2", "b.example.com", SeverityLow)}}
	bj, _ := json.Marshal(base)
	cj, _ := json.Marshal(cur)
	Diff(base, cur, DiffOptions{Complete: true, Now: t1})
	bj2, _ := json.Marshal(base)
	cj2, _ := json.Marshal(cur)
	if string(bj) != string(bj2) || string(cj) != string(cj2) {
		t.Error("Diff modified its inputs")
	}
}

func TestDiffAssetRemovalAfterNCompleteRuns(t *testing.T) {
	a := asset("flaky.example.com")
	other := asset("stable.example.com")
	for _, tc := range []struct {
		name        string
		n           int
		wantDefault bool
	}{{"N=1", 1, false}, {"N=2", 2, false}, {"N=3", 3, false}, {"default", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.n
			if tc.wantDefault {
				n = DefaultRemovalRuns
			}
			base := Snapshot{Assets: []Asset{a, other}}
			cur := Snapshot{Assets: []Asset{other}}
			for run := 1; run <= n; run++ {
				r := Diff(base, cur, DiffOptions{Complete: true, RemovalAfterRuns: tc.n, Now: t1})
				if r.Changes.RemovalAfterRuns != n {
					t.Fatalf("applied N = %d, want %d", r.Changes.RemovalAfterRuns, n)
				}
				if run < n {
					if len(r.Changes.RemovedAssets) != 0 {
						t.Fatalf("run %d/%d removed too early", run, n)
					}
					want := []PendingRemoval{{"flaky.example.com", run}}
					if !reflect.DeepEqual(r.Changes.PendingRemoval, want) {
						t.Fatalf("run %d pending %+v", run, r.Changes.PendingRemoval)
					}
					// The pending asset stays in the inventory so the counter persists
					// through the next baseline.
					base = Snapshot{Assets: r.Assets}
					found := false
					for _, x := range r.Assets {
						if x.Key() == "flaky.example.com" {
							found = x.MissedRuns == run && x.LastSeen.Equal(t0)
						}
					}
					if !found {
						t.Fatalf("run %d: pending asset not carried with missed_runs=%d: %+v", run, run, r.Assets)
					}
					continue
				}
				if !reflect.DeepEqual(r.Changes.RemovedAssets, []string{"flaky.example.com"}) {
					t.Fatalf("run %d: removed %v", run, r.Changes.RemovedAssets)
				}
				for _, x := range r.Assets {
					if x.Key() == "flaky.example.com" {
						t.Fatal("removed asset kept in inventory")
					}
				}
			}
		})
	}
}

func TestDiffAssetReappearsResetsCounter(t *testing.T) {
	a := asset("flaky.example.com")
	a.MissedRuns = 1
	r := Diff(Snapshot{Assets: []Asset{a}}, Snapshot{Assets: []Asset{asset("flaky.example.com")}}, DiffOptions{Complete: true, RemovalAfterRuns: 2, Now: t1})
	if len(r.Changes.NewAssets) != 0 || len(r.Changes.PendingRemoval) != 0 || len(r.Changes.RemovedAssets) != 0 {
		t.Errorf("a pending asset that reappears is neither new, pending nor removed: %+v", r.Changes)
	}
	if r.Assets[0].MissedRuns != 0 {
		t.Error("missed_runs not reset")
	}
	if !r.Assets[0].FirstSeen.Equal(t0) {
		t.Error("first_seen lost")
	}
}

func TestDiffPartialRunNeverRemovesOrCloses(t *testing.T) {
	base := Snapshot{
		Assets: []Asset{
			asset("seen.example.com", port(80, "http", ""), port(22, "ssh", "")),
			asset("unseen.example.com"),
		},
		Findings: []Finding{finding("f-open", "unseen.example.com", SeverityCritical), finding("f-seen", "seen.example.com", SeverityHigh)},
	}
	cur := Snapshot{
		Assets:   []Asset{asset("seen.example.com", port(80, "http", ""))}, // 22 not rescanned
		Findings: []Finding{finding("f-seen", "seen.example.com", SeverityHigh), finding("f-new", "seen.example.com", SeverityLow)},
	}
	r := Diff(base, cur, DiffOptions{Complete: false, RemovalAfterRuns: 1, Now: t1})
	c := r.Changes

	if c.Complete {
		t.Error("complete flag")
	}
	if len(c.RemovedAssets) != 0 || len(c.PendingRemoval) != 0 {
		t.Errorf("partial run removed or counted assets: %+v", c)
	}
	if len(c.ClosedPorts) != 0 {
		t.Errorf("partial run reported closed ports: %+v", c.ClosedPorts)
	}
	if len(c.ResolvedFindings) != 0 {
		t.Fatalf("partial run resolved findings: %+v", c.ResolvedFindings)
	}
	st := map[string]FindingStatus{}
	for _, f := range r.Findings {
		st[f.ID] = f.Status
	}
	want := map[string]FindingStatus{"f-open": StatusExisting, "f-seen": StatusExisting, "f-new": StatusNew}
	if !reflect.DeepEqual(st, want) {
		t.Errorf("statuses %v want %v", st, want)
	}
	// The unseen asset is carried unchanged and not counted as missed.
	var kept bool
	for _, a := range r.Assets {
		if a.Key() == "unseen.example.com" {
			kept = a.MissedRuns == 0 && a.LastSeen.Equal(t0)
		}
	}
	if !kept {
		t.Errorf("unseen asset not carried unchanged: %+v", r.Assets)
	}
}

func TestDiffFindings(t *testing.T) {
	resolvedBefore := finding("was-resolved", "a.example.com", SeverityHigh)
	resolvedBefore.Status = StatusResolved
	base := Snapshot{Findings: []Finding{
		finding("persist", "a.example.com", SeverityHigh),
		finding("fixed", "a.example.com", SeverityCritical),
		resolvedBefore,
		resolvedBefore2(),
	}}
	cur := Snapshot{Findings: []Finding{
		finding("persist", "a.example.com", SeverityHigh),
		finding("fresh", "b.example.com", SeverityMedium),
		finding("was-resolved", "a.example.com", SeverityHigh), // came back
		{ID: "model-lied", Asset: "a.example.com", Status: StatusResolved, Severity: SeverityLow},
	}}
	r := Diff(base, cur, DiffOptions{Complete: true})
	c := r.Changes
	ids := func(refs []FindingRef) []string {
		out := []string{}
		for _, x := range refs {
			out = append(out, x.ID)
		}
		return out
	}
	if got := ids(c.ExistingFindings); !reflect.DeepEqual(got, []string{"persist"}) {
		t.Errorf("existing %v", got)
	}
	if got := ids(c.NewFindings); !reflect.DeepEqual(got, []string{"fresh", "model-lied", "was-resolved"}) {
		t.Errorf("new %v (a reappearing fingerprint is new again; a status stated by the model is overwritten)", got)
	}
	if got := ids(c.ResolvedFindings); !reflect.DeepEqual(got, []string{"fixed"}) {
		t.Errorf("resolved %v", got)
	}
	for _, f := range r.Findings {
		switch f.ID {
		case "also-resolved":
			t.Error("an already-resolved baseline finding must not be carried forward")
		case "was-resolved", "fresh", "model-lied":
			if f.Status != StatusNew {
				t.Errorf("%s status %s", f.ID, f.Status)
			}
		case "fixed":
			if f.Status != StatusResolved {
				t.Errorf("fixed status %s", f.Status)
			}
		}
	}
	if c.NewFindings[0].Severity != SeverityMedium || c.NewFindings[0].Asset != "b.example.com" {
		t.Errorf("ref %+v", c.NewFindings[0])
	}
}

func resolvedBefore2() Finding {
	f := finding("also-resolved", "a.example.com", SeverityLow)
	f.Status = StatusResolved
	return f
}

func TestDiffInitialRun(t *testing.T) {
	cur := Snapshot{
		Assets:   []Asset{asset("a.example.com", port(80, "http", "")), asset("b.example.com")},
		Findings: []Finding{finding("f1", "a.example.com", SeverityHigh)},
	}
	r := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Now: t1})
	c := r.Changes
	if !c.Initial || len(c.NewAssets) != 2 || len(c.NewFindings) != 1 {
		t.Errorf("%+v", c)
	}
	if len(c.OpenedPorts) != 0 {
		t.Errorf("ports of new assets belong to the new asset, not to opened_ports: %+v", c.OpenedPorts)
	}
	if len(c.RemovedAssets)+len(c.ResolvedFindings) != 0 {
		t.Error("nothing can be removed or resolved on a first run")
	}
}

func TestDiffEmptyEverything(t *testing.T) {
	r := Diff(Snapshot{}, Snapshot{}, DiffOptions{Complete: true})
	b, err := MarshalChanges(r.Changes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("changes.json contains null:\n%s", b)
	}
}

func TestDiffDuplicateAssetsAndDeterminism(t *testing.T) {
	cur := Snapshot{Assets: []Asset{
		asset("z.example.com"), asset("a.example.com"), asset("m.example.com"), asset("A.example.com"),
	}}
	r1 := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Now: t1})
	if !reflect.DeepEqual(r1.Changes.NewAssets, []string{"a.example.com", "m.example.com", "z.example.com"}) {
		t.Errorf("new assets %v", r1.Changes.NewAssets)
	}
	for i := 0; i < 20; i++ {
		r := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Now: t1})
		if !reflect.DeepEqual(r, r1) {
			t.Fatal("Diff is not deterministic")
		}
	}
}

func TestDiffPortIdentityIncludesProtocol(t *testing.T) {
	b := asset("a.example.com", Port{Port: 53, Proto: "tcp"})
	c := asset("a.example.com", Port{Port: 53, Proto: "udp"})
	d := Diff(Snapshot{Assets: []Asset{b}}, Snapshot{Assets: []Asset{c}}, DiffOptions{Complete: true})
	if len(d.Changes.OpenedPorts) != 1 || len(d.Changes.ClosedPorts) != 1 {
		t.Errorf("%+v", d.Changes)
	}
	// An empty proto means tcp.
	e := asset("a.example.com", Port{Port: 80})
	f := asset("a.example.com", Port{Port: 80, Proto: "tcp"})
	d = Diff(Snapshot{Assets: []Asset{e}}, Snapshot{Assets: []Asset{f}}, DiffOptions{Complete: true})
	if len(d.Changes.OpenedPorts)+len(d.Changes.ClosedPorts) != 0 {
		t.Errorf("%+v", d.Changes)
	}
}

// Issue shapes: key names of assets.json, findings.json and changes.json.
func TestJSONShapes(t *testing.T) {
	a := asset("a.example.com", port(443, "https", "nginx"))
	a.TLS = &TLSInfo{Fingerprint: "aa", NotAfter: t0}
	a.HTTP = &HTTPInfo{Status: 200, Title: "Hi"}
	ab, err := MarshalAssets([]Asset{a})
	if err != nil {
		t.Fatal(err)
	}
	var ar []map[string]any
	if err := json.Unmarshal(ab, &ar); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"host", "ips", "ownership", "ports", "tls", "http", "first_seen", "last_seen"} {
		if _, ok := ar[0][k]; !ok {
			t.Errorf("assets.json lacks %q", k)
		}
	}
	if _, ok := ar[0]["missed_runs"]; ok {
		t.Error("missed_runs must be omitted while zero")
	}

	f := finding("abc", "a.example.com", SeverityHigh)
	f.Status = StatusNew
	f.CVE = nil
	fb, err := MarshalFindings([]Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	var fr []map[string]any
	if err := json.Unmarshal(fb, &fr); err != nil {
		t.Fatal(err)
	}
	want := []string{"id", "asset", "severity", "title", "evidence", "cve", "kev", "status", "recommendation", "ticket_summary"}
	if len(fr[0]) != len(want) {
		t.Errorf("findings.json has keys %v, want exactly %v", keys(fr[0]), want)
	}
	for _, k := range want {
		if _, ok := fr[0][k]; !ok {
			t.Errorf("findings.json lacks %q", k)
		}
	}
	if cve, ok := fr[0]["cve"].([]any); !ok || len(cve) != 0 {
		t.Errorf("cve must be [] not null: %v", fr[0]["cve"])
	}
	if fr[0]["status"] != "new" || fr[0]["severity"] != "high" || fr[0]["kev"] != false {
		t.Errorf("%v", fr[0])
	}

	cb, err := MarshalChanges(Changes{})
	if err != nil {
		t.Fatal(err)
	}
	var cm map[string]any
	if err := json.Unmarshal(cb, &cm); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"initial", "complete", "removal_after_runs", "new_assets", "removed_assets", "pending_removal",
		"ownership_changes", "opened_ports", "closed_ports", "version_changes", "certificate_changes",
		"new_findings", "existing_findings", "resolved_findings", "shadow_it_candidates", "possibly_decommissioned"} {
		if cm[k] == nil {
			t.Errorf("changes.json lacks or nulls %q", k)
		}
	}
	empty, _ := MarshalAssets(nil)
	if strings.TrimSpace(string(empty)) != "[]" {
		t.Errorf("empty assets.json = %s", empty)
	}
}

func keys(m map[string]any) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	return k
}

// The baseline view of run N+1 is exactly assets.json + findings.json of run N.
func TestBaselineCarryOverRoundTrip(t *testing.T) {
	run1 := Diff(Snapshot{}, Snapshot{
		Assets:   []Asset{asset("a.example.com", port(80, "http", "nginx 1.18")), asset("b.example.com")},
		Findings: []Finding{finding("f1", "a.example.com", SeverityHigh), finding("f2", "b.example.com", SeverityLow)},
	}, DiffOptions{Complete: true, Now: t0})
	ab, err := MarshalAssets(run1.Assets)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := MarshalFindings(run1.Findings)
	if err != nil {
		t.Fatal(err)
	}
	base, err := ParseSnapshot(ab, fb)
	if err != nil {
		t.Fatal(err)
	}
	// Run 2: a's nginx upgraded, b gone for one run, f1 fixed, f3 new.
	run2 := Diff(base, Snapshot{
		Assets:   []Asset{asset("a.example.com", port(80, "http", "nginx 1.24"))},
		Findings: []Finding{finding("f2", "b.example.com", SeverityLow), finding("f3", "a.example.com", SeverityMedium)},
	}, DiffOptions{Complete: true, Now: t1})
	c := run2.Changes
	if len(c.VersionChanges) != 1 || c.VersionChanges[0].ToVersion != "nginx 1.24" {
		t.Errorf("versions %+v", c.VersionChanges)
	}
	if len(c.PendingRemoval) != 1 || len(c.RemovedAssets) != 0 {
		t.Errorf("default N=2 should keep b pending: %+v", c)
	}
	if len(c.NewFindings) != 1 || len(c.ResolvedFindings) != 1 || len(c.ExistingFindings) != 1 {
		t.Errorf("findings %+v", c)
	}
	// Run 3: b still gone -> removed after the second complete miss.
	ab2, _ := MarshalAssets(run2.Assets)
	fb2, _ := MarshalFindings(run2.Findings)
	base2, err := ParseSnapshot(ab2, fb2)
	if err != nil {
		t.Fatal(err)
	}
	run3 := Diff(base2, Snapshot{Assets: []Asset{asset("a.example.com", port(80, "http", "nginx 1.24"))}}, DiffOptions{Complete: true, Now: t1})
	if !reflect.DeepEqual(run3.Changes.RemovedAssets, []string{"b.example.com"}) {
		t.Errorf("run 3: %+v", run3.Changes)
	}
	// f1 was resolved in run 2: history in run 3's baseline, not re-reported.
	// f2 and f3 were open and are now gone.
	ids := []string{}
	for _, x := range run3.Changes.ResolvedFindings {
		ids = append(ids, x.ID)
	}
	if !reflect.DeepEqual(ids, []string{"f2", "f3"}) {
		t.Errorf("run 3 resolved %v", ids)
	}
}

func TestParseSnapshot(t *testing.T) {
	s, err := ParseSnapshot(nil, []byte("  "))
	if err != nil || len(s.Assets) != 0 || len(s.Findings) != 0 {
		t.Errorf("empty input: %+v %v", s, err)
	}
	for name, in := range map[string][2]string{
		"bad assets":      {`{"host":"x"}`, ``},
		"unknown field":   {`[{"host":"x","bogus":1}]`, ``},
		"bad findings":    {``, `{}`},
		"bad status":      {``, `[{"id":"1","status":"closed"}]`},
		"trailing":        {`[] []`, ``},
		"unknown finding": {``, `[{"id":"1","exploit":"x"}]`},
	} {
		if _, err := ParseSnapshot([]byte(in[0]), []byte(in[1])); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDiffThirdPartyAssetsAreQuiet(t *testing.T) {
	ns := Asset{Host: "ns1.dns-provider.example", Ownership: OwnershipUnverified, ThirdParty: true}
	own := asset("www.example.com")
	// a third-party asset is kept in the inventory but is not a new asset
	r := Diff(Snapshot{}, Snapshot{Assets: []Asset{own, ns}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Assets) != 2 || !reflect.DeepEqual(r.Changes.NewAssets, []string{"www.example.com"}) {
		t.Fatalf("new run: assets %d new %v", len(r.Assets), r.Changes.NewAssets)
	}
	// when it disappears from complete runs it is dropped without a removal report or a pending entry
	r2 := Diff(Snapshot{Assets: r.Assets}, Snapshot{Assets: []Asset{own}}, DiffOptions{Complete: true, Now: t1})
	if len(r2.Changes.RemovedAssets) != 0 || len(r2.Changes.PendingRemoval) != 0 || len(r2.Assets) != 1 {
		t.Fatalf("third-party miss reported: %+v", r2.Changes)
	}
	// a partial run keeps it
	r3 := Diff(Snapshot{Assets: r.Assets}, Snapshot{Assets: []Asset{own}}, DiffOptions{Complete: false, Now: t1})
	if len(r3.Assets) != 2 {
		t.Fatalf("partial run lost the third-party asset")
	}
	// an owned asset still goes through the removal rule
	r4 := Diff(Snapshot{Assets: []Asset{own}}, Snapshot{}, DiffOptions{Complete: true, Now: t1})
	if len(r4.Changes.PendingRemoval) != 1 {
		t.Fatalf("owned asset removal: %+v", r4.Changes)
	}
}

// An externally hosted seed subdomain is information only: unlike a third-party asset it goes through the removal
// rule, because a name of the organisation's own that vanishes is the organisation's change. Being an unverified
// candidate it is never a new asset (owner decision Q-C, variant B, on #386 of 2026-12-24; before it, it was).
func TestDiffExternalHostingKeepsTheRemovalRule(t *testing.T) {
	cdn := Asset{Host: "cdn.example.com", Ownership: OwnershipUnverified, ExternalHosting: true}
	r := Diff(Snapshot{}, Snapshot{Assets: []Asset{cdn}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.NewAssets) != 0 || len(r.Assets) != 1 {
		t.Fatalf("new assets: %v, assets %d (want none, 1)", r.Changes.NewAssets, len(r.Assets))
	}
	r2 := Diff(Snapshot{Assets: r.Assets}, Snapshot{}, DiffOptions{Complete: true, Now: t1})
	if len(r2.Changes.PendingRemoval) != 1 {
		t.Fatalf("removal rule skipped: %+v", r2.Changes)
	}
}
