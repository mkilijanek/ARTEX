package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report/docx"
)

var docxNow = time.Date(2026, 11, 4, 9, 30, 0, 0, time.UTC)

// docxFindings are the golden findings plus one with traffic evidence and an outdated report.
func docxFindings() []*db.DBFinding {
	return append(goldenFindings(), &db.DBFinding{
		ID: 12, VulnClass: "idor", Name: "Zażółć gęślą jaźń 漢字", Severity: "critical", Status: "in_progress", Summary: "Line 1\nLine 2\tend",
		Evidence: "GET /a?b=1&c=2 HTTP/1.1\n\n<html>", Report: "# Heading\n\n**bold** <b>x</b>", AssigneeName: "Łucja",
		CreatedAt: docxNow.Add(-time.Hour), EvidenceVersion: 3, ReportEvidenceVersion: 2,
		TrafficBindings: []db.FindingTrafficBinding{{ID: 5, FindingID: 12, Role: "proof", Note: "see <id>", Snapshot: db.TrafficEvidenceSnapshot{
			Method: "GET", URL: "https://lab.example/a?b=1&c=2", Status: 200, ReqHead: "Cookie: head-secret", RespHead: "Set-Cookie: head-secret"}}},
	})
}

func docxPart(t *testing.T, data []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	body, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// docxContent returns the visible text (a line per paragraph) and the number of each element of the main part.
func docxContent(t *testing.T, data []byte) (string, map[string]int) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(docxPart(t, data, "word/document.xml")))
	var text strings.Builder
	elements := map[string]int{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return text.String(), elements
		}
		if err != nil {
			t.Fatal(err)
		}
		switch x := tok.(type) {
		case xml.StartElement:
			elements[x.Name.Local]++
			switch x.Name.Local {
			case "br":
				text.WriteByte('\n')
			case "tab":
				text.WriteByte('\t')
			}
		case xml.EndElement:
			if x.Name.Local == "p" {
				text.WriteByte('\n')
			}
		case xml.CharData:
			text.Write(x)
		}
	}
}

func mustDOCX(t *testing.T, fs []*db.DBFinding, o DOCXOptions) []byte {
	t.Helper()
	out, err := FindingsDOCX(fs, o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The hashes cover the whole file. After an intended change of the output, check the diff of the document.xml golden
// files (UPDATE_GOLDEN=1 rewrites them) and copy the new hashes from the failure message.
func TestFindingsDOCXGolden(t *testing.T) {
	want := map[string]string{
		"en": "282d70f9e7cc5ac227026166c5382ce43a82cd9ee260a4cfd9ffef791b8bf603",
		"pl": "8a071cc0bd38a7d8761793413e6781249732116af5cecddfd73fa6a59c89bf0c",
	}
	for _, locale := range []string{"en", "pl"} {
		out := mustDOCX(t, docxFindings(), DOCXOptions{Locale: locale, GeneratedAt: docxNow})
		// The same instant in another zone, and the same selection in another order, are the same input.
		fs := docxFindings()
		fs[0], fs[3] = fs[3], fs[0]
		again := mustDOCX(t, fs, DOCXOptions{Locale: locale, GeneratedAt: docxNow.In(time.FixedZone("x", 7200))})
		if !bytes.Equal(out, again) {
			t.Errorf("%s: two renderings of the same selection differ", locale)
		}
		checkGolden(t, "findings_docx_"+locale+".document.xml", []byte(docxPart(t, out, "word/document.xml")))
		sum := sha256.Sum256(out)
		if got := hex.EncodeToString(sum[:]); got != want[locale] {
			t.Errorf("%s: sha256 = %s, want %s", locale, got, want[locale])
		}
	}
}

func TestFindingsDOCXShowsExactlyTheSelection(t *testing.T) {
	fs := docxFindings()
	out := mustDOCX(t, fs, DOCXOptions{GeneratedAt: docxNow})
	text, _ := docxContent(t, out)
	last := -1
	for _, s := range []string{"1. [CRITICAL] Zażółć gęślą jaźń 漢字", "2. [HIGH] SQL injection in /login", "3. [MEDIUM] Reflected XSS", "4. [INFO] info"} {
		at := strings.Index(text, s)
		if at <= last {
			t.Errorf("%q is missing or out of order", s)
		}
		last = at
	}
	for _, s := range []string{"Line 1\nLine 2\tend", "GET /a?b=1&c=2 HTTP/1.1\n\n<html>", "# Heading\n\n**bold** <b>x</b>", "GET https://lab.example/a?b=1&c=2", "see <id>",
		"Evidence version\n3\n", "SEC-1", "No evidence text is recorded", "No detailed report is recorded"} {
		if !strings.Contains(text, s) {
			t.Errorf("%q is missing", s)
		}
	}
	if n := strings.Count(text, "The evidence changed after"); n != 1 {
		t.Errorf("%d stale notices, want 1", n)
	}
	if bytes.Contains(out, []byte("head-secret")) {
		t.Error("a request or response head reached the document")
	}
	one, _ := docxContent(t, mustDOCX(t, fs[1:2], DOCXOptions{GeneratedAt: docxNow}))
	if strings.Contains(one, "SQL injection") || !strings.Contains(one, "Reflected XSS") {
		t.Error("the document does not hold exactly the selected finding")
	}
	if none, _ := docxContent(t, mustDOCX(t, nil, DOCXOptions{GeneratedAt: docxNow})); !strings.Contains(none, "No findings were selected.") {
		t.Error("the empty selection is not stated")
	}
}

// Every caller string is hostile: the document must have the elements of the harmless one and show the text as is.
func TestFindingsDOCXTextIsInert(t *testing.T) {
	const evil = `</w:t></w:r></w:p><w:p><w:r><w:fldSimple w:instr="INCLUDETEXT http://x"/><w:t>&e;]]><!--`
	build := func(s string) []byte {
		return mustDOCX(t, []*db.DBFinding{{ID: 1, Name: s, VulnClass: s, Severity: s, Status: s, Summary: s, Evidence: s, Report: s, TaskDescription: s, TicketID: s,
			AssigneeName: s, CreatedAt: docxNow, TrafficBindings: []db.FindingTrafficBinding{{ID: 1, Role: s, Note: s, Snapshot: db.TrafficEvidenceSnapshot{Method: s, URL: s}}}}},
			DOCXOptions{Title: s, GeneratedAt: docxNow})
	}
	out := build(evil)
	text, elements := docxContent(t, out)
	_, plain := docxContent(t, build("x"))
	if fmt.Sprint(elements) != fmt.Sprint(plain) {
		t.Errorf("the text changed the structure:\n%v\n%v", elements, plain)
	}
	if n := strings.Count(text, evil); n != 14 {
		t.Errorf("the text appears %d times, want 14", n)
	}
	if err := docx.Validate(out); err != nil {
		t.Error(err)
	}
}

func TestFindingsDOCXLongContentIsComplete(t *testing.T) {
	long := strings.Repeat("ąb<&\n", 200_000)
	text, _ := docxContent(t, mustDOCX(t, []*db.DBFinding{{ID: 1, Evidence: long, CreatedAt: docxNow}}, DOCXOptions{GeneratedAt: docxNow}))
	if !strings.Contains(text, strings.TrimSpace(long)) {
		t.Error("the long evidence is not complete")
	}
}

func TestFindingsDOCXLimitsAndOptions(t *testing.T) {
	big := []*db.DBFinding{{ID: 1, Evidence: strings.Repeat("x", MaxDOCXBytes+1), CreatedAt: docxNow}}
	if out, err := FindingsDOCX(big, DOCXOptions{GeneratedAt: docxNow}); !errors.Is(err, docx.ErrTooLarge) || out != nil {
		t.Errorf("size limit: %d bytes, %v", len(out), err)
	}
	if _, err := FindingsDOCX(make([]*db.DBFinding, MaxDOCXFindings+1), DOCXOptions{GeneratedAt: docxNow}); err == nil {
		t.Error("too many findings: no error")
	}
	if _, err := FindingsDOCX(nil, DOCXOptions{Locale: "de", GeneratedAt: docxNow}); err == nil {
		t.Error("unknown locale: no error")
	}
	if _, err := FindingsDOCX(nil, DOCXOptions{}); err == nil {
		t.Error("missing time: no error")
	}
}

// A label missing in one locale would be an empty cell or heading.
func TestFindingsDOCXLocalesAreComplete(t *testing.T) {
	for locale, x := range docxTexts {
		if strings.Contains(strings.ReplaceAll(fmt.Sprintf("%q", []string{x.lang, x.title, x.generated, x.total, x.confidential, x.scope, x.summary, x.severity, x.count,
			x.details, x.none, x.id, x.class, x.status, x.ticket, x.assignee, x.task, x.found, x.description, x.evidence, x.report, x.noEvidence, x.noReport, x.traffic,
			x.evidenceVersion, x.reportVersion, x.bindings, x.stale, x.role, x.request, x.response, x.note, x.uncategorized}), `\"`, ""), `""`) {
			t.Errorf("%s: an empty label", locale)
		}
		for _, k := range docxSeverities {
			if x.severities[k] == "" {
				t.Errorf("%s: no label for severity %s", locale, k)
			}
		}
		for k := range docxTexts["en"].statuses {
			if !db.ValidFindingStatus(k) || x.statuses[k] == "" {
				t.Errorf("%s: no label for status %s", locale, k)
			}
		}
	}
}
