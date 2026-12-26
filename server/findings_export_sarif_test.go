package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/report"
)

// Issue #582: GET /api/exploration/findings/export/sarif. The selection and its error answers are findingsExport's
// (findingsExportSelection); the body is report.FindingsSARIF. Synthetic data; the test needs ARTEX_PG_DSN.

func TestFindingsExportSARIF(t *testing.T) {
	a := newCommentAPI(t)
	const s = "SENTINEL-582-ROUTE"
	if _, err := a.s.m.pg.Exec(`UPDATE findings SET summary=$1, evidence=$2, report=$3, ticket_id=$4, status='confirmed' WHERE id=$5`,
		"summary "+s, "evidence "+s, "report "+s, "ticket "+s, a.finding); err != nil {
		t.Fatal(err)
	}

	w := a.get(fmt.Sprintf("/api/exploration/findings/export/sarif?scope=selected&ids=%d", a.finding))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	h := w.Header()
	if h.Get("Content-Type") != "application/sarif+json" || h.Get("Cache-Control") != "no-store" ||
		h.Get("X-Content-Type-Options") != "nosniff" || !strings.HasSuffix(h.Get("Content-Disposition"), `.sarif"`) {
		t.Fatalf("headers: %v", h)
	}
	body := w.Body.String()
	if strings.Contains(body, s) {
		t.Fatalf("a non-allowlisted field reached the SARIF export:\n%s", body)
	}
	var v struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID       string            `json:"ruleId"`
				Level        string            `json:"level"`
				Fingerprints map[string]string `json:"fingerprints"`
				Properties   map[string]any    `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != "2.1.0" || len(v.Runs) != 1 || len(v.Runs[0].Results) != 1 {
		t.Fatalf("unexpected log: %s", body)
	}
	r := v.Runs[0].Results[0]
	if r.RuleID != "artex/test" || r.Level != "note" || r.Fingerprints["artex/finding/v1"] != report.SARIFFingerprint(a.finding) ||
		r.Properties["artex/status"] != "confirmed" || r.Properties["artex/reviewed"] != true || r.Properties["artex/severity"] != "low" {
		t.Fatalf("unexpected result: %s", body)
	}

	// The selection's error answers are the existing export's, byte for byte.
	for _, q := range []string{"scope=bogus", "scope=selected", "scope=selected&ids=abc", "scope=selected&ids=0"} {
		sarif := a.get("/api/exploration/findings/export/sarif?" + q)
		csv := a.get("/api/exploration/findings/export?format=csv&" + q)
		if sarif.Code != 400 || sarif.Code != csv.Code || sarif.Body.String() != csv.Body.String() {
			t.Errorf("%s: sarif %d %q, csv %d %q", q, sarif.Code, sarif.Body, csv.Code, csv.Body)
		}
	}

	// A selection that matches nothing is an empty, valid log.
	w = a.get("/api/exploration/findings/export/sarif?scope=selected&ids=999999999")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"results": []`) {
		t.Fatalf("empty selection: %d %s", w.Code, w.Body)
	}
}
