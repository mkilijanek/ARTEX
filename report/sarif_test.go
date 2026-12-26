package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/mkilijanek/artex/db"
)

// Issue #582: the SARIF 2.1.0 projection. Synthetic data only; no database and no network.

// sarifOfficialSchemaSHA256 pins the official OASIS SARIF 2.1.0 errata 01 schema (SARIFSchemaURI). The file is not
// vendored (its repository states no redistribution license); TestFindingsSARIFOfficialSchema validates against a
// local copy named by ARTEX_SARIF_SCHEMA and refuses any other content.
const sarifOfficialSchemaSHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"

const sarifSubsetID = "https://artex.invalid/schemas/sarif-2.1.0-artex-subset.json"

type refusingLoader struct{ asked []string }

func (l *refusingLoader) Load(url string) (any, error) {
	l.asked = append(l.asked, url)
	return nil, errors.New("offline test: remote $ref refused")
}

func compileSchema(t *testing.T, id string, raw []byte) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	l := &refusingLoader{}
	c.UseLoader(l)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.asked) != 0 {
		t.Fatalf("compiling the schema asked the loader for %v", l.asked)
	}
	return sch
}

func sarifSubsetSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sarif-2.1.0-subset.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return compileSchema(t, sarifSubsetID, raw)
}

func validateSARIF(sch *jsonschema.Schema, body []byte) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return err
	}
	return sch.Validate(inst)
}

func sarifFixture() []*db.DBFinding {
	t0 := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	task := int64(42)
	return []*db.DBFinding{
		{ID: 9, TaskID: &task, VulnClass: "xss", Name: "Reflected XSS", Severity: "medium", Status: "pending", CreatedAt: t0.Add(time.Hour)},
		{ID: 7, TaskID: &task, VulnClass: "sqli", Name: "SQL injection in /login", Severity: "high", Status: "confirmed", CreatedAt: t0},
		{ID: 12, TaskID: &task, VulnClass: "SQLi", Name: "Second SQL injection", Severity: "critical", Status: "false_positive", CreatedAt: t0},
		{ID: 11, VulnClass: "", Name: "", Severity: "", Status: "", CreatedAt: t0.Add(2 * time.Hour)},
		{ID: 13, VulnClass: "Open Redirect / login", Name: "Open redirect", Severity: "low", Status: "fixed", CreatedAt: t0},
		{ID: 14, VulnClass: "跨站", Name: "Unicode class", Severity: "weird", Status: "in_progress"},
	}
}

func TestFindingsSARIFGolden(t *testing.T) {
	got, err := FindingsSARIF(sarifFixture(), "0.9.0-test")
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "findings.sarif", got)
	if err := validateSARIF(sarifSubsetSchema(t), got); err != nil {
		t.Fatalf("golden output fails the subset schema: %v", err)
	}
	// Input order does not matter.
	rev := sarifFixture()
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	again, err := FindingsSARIF(rev, "0.9.0-test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, again) {
		t.Fatal("output depends on the input order")
	}
}

func TestFindingsSARIFEmpty(t *testing.T) {
	for _, in := range [][]*db.DBFinding{nil, {}, {nil}} {
		got, err := FindingsSARIF(in, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := validateSARIF(sarifSubsetSchema(t), got); err != nil {
			t.Fatalf("empty export fails the subset schema: %v\n%s", err, got)
		}
		var v struct {
			Runs []struct {
				Results []json.RawMessage `json:"results"`
				Tool    struct {
					Driver struct {
						Rules   []json.RawMessage `json:"rules"`
						Version *string           `json:"version"`
					} `json:"driver"`
				} `json:"tool"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(got, &v); err != nil {
			t.Fatal(err)
		}
		r := v.Runs[0]
		if r.Results == nil || len(r.Results) != 0 || r.Tool.Driver.Rules == nil || len(r.Tool.Driver.Rules) != 0 || r.Tool.Driver.Version != nil {
			t.Fatalf("empty export: %s", got)
		}
		if !strings.Contains(string(got), `"results": []`) || !strings.Contains(string(got), `"rules": []`) {
			t.Fatalf("empty arrays must be written as [], not null: %s", got)
		}
	}
}

// Every field outside the allowlist carries a sentinel; none may reach the output.
func TestFindingsSARIFExcludesNonAllowlistedFields(t *testing.T) {
	const s = "SENTINEL-582-SECRET"
	assignee := int64(5)
	f := &db.DBFinding{ID: 3, VulnClass: "rce", Name: "Command injection", Severity: "critical", Status: "confirmed",
		Summary: "summary " + s, Evidence: "evidence " + s, Report: "report " + s, Worker: "worker " + s,
		TaskDescription: "task " + s, TicketID: "ticket " + s, AssigneeID: &assignee, AssigneeName: "assignee " + s,
		TrafficBindings: []db.FindingTrafficBinding{{ID: 1, Role: "request " + s, Note: "note " + s,
			Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://target.example/?token=" + s, ReqHead: "Authorization: " + s, RespHead: "Set-Cookie: " + s}}},
	}
	got, err := FindingsSARIF([]*db.DBFinding{f}, "v")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), s) || strings.Contains(string(got), "target.example") {
		t.Fatalf("a non-allowlisted field reached the SARIF output:\n%s", got)
	}
}

func TestFindingsSARIFFingerprintIgnoresTriage(t *testing.T) {
	a := &db.DBFinding{ID: 77, VulnClass: "xss", Name: "A", Severity: "low", Status: "pending"}
	b := &db.DBFinding{ID: 77, VulnClass: "sqli", Name: "B", Severity: "critical", Status: "fixed"}
	fp := func(f *db.DBFinding) string {
		out, err := FindingsSARIF([]*db.DBFinding{f}, "")
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Runs []struct {
				Results []struct {
					Fingerprints map[string]string `json:"fingerprints"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatal(err)
		}
		return v.Runs[0].Results[0].Fingerprints["artex/finding/v1"]
	}
	if fp(a) != fp(b) || fp(a) != SARIFFingerprint(77) {
		t.Fatalf("fingerprint changed with triage: %s %s", fp(a), fp(b))
	}
	if SARIFFingerprint(77) == SARIFFingerprint(78) {
		t.Fatal("different findings share a fingerprint")
	}
}

func TestSARIFLevelAndRuleID(t *testing.T) {
	for sev, want := range map[string]string{"critical": "error", "High": "error", "medium": "warning", "low": "note",
		"info": "note", "": "none", "weird": "none"} {
		if got := SARIFLevel(sev); got != want {
			t.Errorf("SARIFLevel(%q) = %q, want %q", sev, got, want)
		}
	}
	for in, want := range map[string]string{"": "artex/uncategorized", "  ": "artex/uncategorized", "SQLi": "artex/sqli",
		"Open Redirect / login": "artex/open-redirect-login", "--x--": "artex/x",
		strings.Repeat("a", 70): "artex/" + strings.Repeat("a", 64)} {
		if got := SARIFRuleID(in); got != want {
			t.Errorf("SARIFRuleID(%q) = %q, want %q", in, got, want)
		}
	}
	if id := SARIFRuleID("跨站"); !strings.HasPrefix(id, "artex/class-") || len(id) != len("artex/class-")+16 || id != SARIFRuleID("跨站") {
		t.Errorf("non-ASCII class id %q", id)
	}
}

// The validator must reject broken documents, or a passing validation proves nothing.
func TestSARIFSchemaRejectsInvalid(t *testing.T) {
	good, err := FindingsSARIF(sarifFixture(), "v")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"bad level":       {`"level": "error"`, `"level": "critical"`},
		"no message text": {`"text": "SQL injection in /login"`, `"txt": "SQL injection in /login"`},
		"bad version":     {`"version": "2.1.0"`, `"version": "2.0.0"`},
		"bad suppression": {`"kind": "external"`, `"kind": "dismissed"`},
	} {
		bad := strings.Replace(string(good), edit[0], edit[1], 1)
		if bad == string(good) {
			t.Fatalf("%s: edit did not apply", name)
		}
		if err := validateSARIF(sarifSubsetSchema(t), []byte(bad)); err == nil {
			t.Errorf("%s: the subset schema accepted an invalid document", name)
		}
		if sch := officialSchema(t, false); sch != nil {
			if err := validateSARIF(sch, []byte(bad)); err == nil && name != "no message text" {
				t.Errorf("%s: the official schema accepted an invalid document", name)
			}
		}
	}
}

// officialSchema compiles the official SARIF schema from ARTEX_SARIF_SCHEMA, or returns nil (and skips when skip is
// set) without it. The file must match the pinned sha256.
func officialSchema(t *testing.T, skip bool) *jsonschema.Schema {
	t.Helper()
	path := os.Getenv("ARTEX_SARIF_SCHEMA")
	if path == "" {
		if skip {
			t.Skip("ARTEX_SARIF_SCHEMA is not set; see docs/report-export.md, section SARIF export")
		}
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != sarifOfficialSchemaSHA256 {
		t.Fatalf("%s: sha256 %x, want %s", path, sum, sarifOfficialSchemaSHA256)
	}
	return compileSchema(t, SARIFSchemaURI, raw)
}

func TestFindingsSARIFOfficialSchema(t *testing.T) {
	sch := officialSchema(t, true)
	for _, in := range [][]*db.DBFinding{sarifFixture(), nil} {
		got, err := FindingsSARIF(in, "0.9.0-test")
		if err != nil {
			t.Fatal(err)
		}
		if err := validateSARIF(sch, got); err != nil {
			t.Fatalf("output fails the official SARIF 2.1.0 schema: %v", err)
		}
	}
}
