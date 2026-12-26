package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report/docx"
)

// DOCX rendering of a selection of findings (issue #576). The input is the one of FindingsMarkdown: the rows the
// caller selected, with their traffic bindings. Nothing here reads the database, the clock, a file or the network,
// and equal input gives equal bytes.

// Limits of one DOCX export. Beyond them FindingsDOCX fails; it never shortens a text or drops a finding.
const (
	MaxDOCXFindings = 2000
	MaxDOCXBytes    = 32 << 20 // of the main document part, markup included
)

// DOCXOptions are the choices of one export.
type DOCXOptions struct {
	// Locale of the fixed texts: "en" or "pl". Empty means "en". The stored texts are never translated.
	Locale string
	// Title replaces the default title.
	Title string
	// GeneratedAt is printed on the cover, in UTC. It must be set.
	GeneratedAt time.Time
}

type docxText struct {
	lang, title, generated, total, confidential, scope       string
	summary, severity, count, details, none                  string
	id, class, status, ticket, assignee, task, found         string
	description, evidence, report, noEvidence, noReport      string
	traffic, evidenceVersion, reportVersion, bindings, stale string
	role, request, response, note, uncategorized             string
	severities, statuses                                     map[string]string
}

var docxTexts = map[string]docxText{
	"en": {
		lang: "en-US", title: "Vulnerability Findings Report", generated: "Generated at", total: "Findings in this report",
		confidential: "Confidential. This document contains client data, including raw evidence.",
		scope:        "This report contains only the findings selected for the export. Detection rules and the raw request and response messages are not included.",
		summary:      "Summary", severity: "Severity", count: "Count", details: "Findings", none: "No findings were selected.",
		id: "Finding ID", class: "Class", status: "Status", ticket: "Ticket ID", assignee: "Assignee", task: "Task", found: "Found at",
		description: "Description", evidence: "Evidence", report: "Detailed report",
		noEvidence: "No evidence text is recorded for this finding.", noReport: "No detailed report is recorded for this finding.",
		traffic: "Traffic evidence", evidenceVersion: "Evidence version", reportVersion: "Evidence version of the detailed report", bindings: "Linked traffic records",
		stale: "The evidence changed after the detailed report was written. The detailed report may be out of date.",
		role:  "Role", request: "Request", response: "Response status", note: "Note", uncategorized: "Uncategorized",
		severities: map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
		statuses: map[string]string{
			db.FindingPending: "Pending", db.FindingInProgress: "In progress", db.FindingConfirmed: "Confirmed", db.FindingResolved: "Resolved",
			db.FindingFixed: "Fixed", db.FindingFalsePositive: "False positive", db.FindingIgnored: "Ignored", db.FindingDuplicate: "Duplicate",
			db.FindingRiskAccepted: "Risk accepted",
		},
	},
	"pl": {
		lang: "pl-PL", title: "Raport z wykrytych podatności", generated: "Wygenerowano", total: "Liczba podatności w raporcie",
		confidential: "Poufne. Dokument zawiera dane klienta, w tym surowe dowody.",
		scope:        "Raport zawiera wyłącznie podatności wybrane do eksportu. Nie obejmuje reguł detekcji ani pełnej treści żądań i odpowiedzi.",
		summary:      "Podsumowanie", severity: "Poziom zagrożenia", count: "Liczba", details: "Podatności", none: "Nie wybrano żadnych podatności.",
		id: "ID podatności", class: "Klasa", status: "Status", ticket: "ID zgłoszenia", assignee: "Osoba przypisana", task: "Zadanie", found: "Data wykrycia",
		description: "Opis", evidence: "Dowody", report: "Raport szczegółowy",
		noEvidence: "Dla tej podatności nie zapisano treści dowodu.", noReport: "Dla tej podatności nie zapisano raportu szczegółowego.",
		traffic: "Dowody z ruchu sieciowego", evidenceVersion: "Wersja dowodów", reportVersion: "Wersja dowodów w raporcie szczegółowym", bindings: "Powiązane zapisy ruchu",
		stale: "Dowody zmieniły się po napisaniu raportu szczegółowego. Raport szczegółowy może być nieaktualny.",
		role:  "Rola", request: "Żądanie", response: "Status odpowiedzi", note: "Uwaga", uncategorized: "Bez kategorii",
		severities: map[string]string{"critical": "Krytyczny", "high": "Wysoki", "medium": "Średni", "low": "Niski", "info": "Informacyjny"},
		statuses: map[string]string{
			db.FindingPending: "Oczekuje", db.FindingInProgress: "W toku", db.FindingConfirmed: "Potwierdzona", db.FindingResolved: "Rozwiązana",
			db.FindingFixed: "Naprawiona", db.FindingFalsePositive: "Fałszywy alarm", db.FindingIgnored: "Zignorowana", db.FindingDuplicate: "Duplikat",
			db.FindingRiskAccepted: "Ryzyko zaakceptowane",
		},
	},
}

var docxSeverities = []string{"critical", "high", "medium", "low", "info"}

// docxSeverity maps a stored severity to one of docxSeverities. An empty or unknown one is "info", as the label of
// the other exports; the summary table therefore always adds up to the number of findings.
func docxSeverity(s string) (key string, rank int) {
	s = strings.ToLower(strings.TrimSpace(s))
	for i, k := range docxSeverities {
		if s == k {
			return k, i
		}
	}
	return "info", len(docxSeverities) - 1
}

// FindingsDOCX renders exactly the given findings as an editable Word document, ordered by severity, then newest
// first, then id. Every stored text, the detailed report's Markdown included, is inserted as inert plain text.
// It does not scrub secrets: like the Markdown export it shows the findings as stored.
func FindingsDOCX(fs []*db.DBFinding, o DOCXOptions) ([]byte, error) {
	locale := o.Locale
	if locale == "" {
		locale = "en"
	}
	t, ok := docxTexts[locale]
	if !ok {
		return nil, fmt.Errorf("report: unsupported DOCX locale %q", o.Locale)
	}
	if o.GeneratedAt.IsZero() {
		return nil, fmt.Errorf("report: the DOCX export needs a generation time")
	}
	if len(fs) > MaxDOCXFindings {
		return nil, fmt.Errorf("report: %d findings exceed the DOCX limit of %d", len(fs), MaxDOCXFindings)
	}
	items := append([]*db.DBFinding(nil), fs...)
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		_, ra := docxSeverity(a.Severity)
		_, rb := docxSeverity(b.Severity)
		if ra != rb {
			return ra < rb
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})

	title := docxLine(nz(o.Title, t.title))
	d := docx.New(docx.Properties{Title: title, Lang: t.lang, Created: o.GeneratedAt, Footer: title + " |", MaxBytes: MaxDOCXBytes})
	d.Title(title)
	d.Table([]int{1, 2}, nil, [][]string{{t.generated, docxTime(o.GeneratedAt)}, {t.total, fmt.Sprint(len(items))}})
	d.Notice(t.confidential)
	d.Paragraph(t.scope)
	d.PageBreak()

	counts := map[string]int{}
	for _, f := range items {
		key, _ := docxSeverity(f.Severity)
		counts[key]++
	}
	d.Heading(1, t.summary)
	rows := make([][]string, 0, len(docxSeverities))
	for _, k := range docxSeverities {
		rows = append(rows, []string{t.severities[k], fmt.Sprint(counts[k])})
	}
	d.Table([]int{2, 1}, []string{t.severity, t.count}, rows)

	d.Heading(1, t.details)
	if len(items) == 0 {
		d.Paragraph(t.none)
	}
	for i, f := range items {
		docxFinding(d, t, i+1, f)
	}
	out, err := d.Bytes()
	if err != nil {
		return nil, fmt.Errorf("report: DOCX export: %w", err)
	}
	return out, nil
}

func docxFinding(d *docx.Builder, t docxText, n int, f *db.DBFinding) {
	sev, _ := docxSeverity(f.Severity)
	d.Heading(2, fmt.Sprintf("%d. [%s] %s", n, strings.ToUpper(t.severities[sev]), docxLine(nz(f.Name, nz(f.VulnClass, t.uncategorized)))))

	status := nz(f.Status, db.FindingPending)
	if label := t.statuses[status]; label != "" {
		status = label
	}
	rows := [][]string{{t.id, fmt.Sprint(f.ID)}, {t.severity, t.severities[sev]}, {t.status, status}}
	optional := func(label, value string) {
		if v := strings.TrimSpace(value); v != "" {
			rows = append(rows, []string{label, v})
		}
	}
	optional(t.class, f.VulnClass)
	optional(t.ticket, f.TicketID)
	optional(t.assignee, f.AssigneeName)
	optional(t.task, f.TaskDescription)
	rows = append(rows, []string{t.found, docxTime(f.CreatedAt)}, []string{t.evidenceVersion, fmt.Sprint(f.EvidenceVersion)})
	hasReport := strings.TrimSpace(f.Report) != ""
	if hasReport {
		rows = append(rows, []string{t.reportVersion, fmt.Sprint(f.ReportEvidenceVersion)})
	}
	rows = append(rows, []string{t.bindings, fmt.Sprint(len(f.TrafficBindings))})
	d.Table([]int{1, 2}, nil, rows)

	if hasReport && f.EvidenceVersion != f.ReportEvidenceVersion {
		d.Notice(t.stale)
	}
	if s := strings.TrimSpace(f.Summary); s != "" {
		d.Heading(3, t.description)
		d.Paragraph(s)
	}
	d.Heading(3, t.evidence)
	if e := strings.TrimSpace(f.Evidence); e != "" {
		d.Code(e)
	} else {
		d.Paragraph(t.noEvidence)
	}
	d.Heading(3, t.report)
	if hasReport {
		d.Paragraph(strings.TrimSpace(f.Report))
	} else {
		d.Paragraph(t.noReport)
	}
	if len(f.TrafficBindings) == 0 {
		return
	}
	d.Heading(3, t.traffic)
	refs := make([][]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		// Only the reference: the message heads can carry cookies and tokens.
		refs = append(refs, []string{fmt.Sprint(b.ID), b.Role, b.Snapshot.Method + " " + b.Snapshot.URL, fmt.Sprint(b.Snapshot.Status), b.Note})
	}
	d.Table([]int{2, 3, 8, 3, 5}, []string{"ID", t.role, t.request, t.response, t.note}, refs)
}

// docxLine keeps a heading on one line.
func docxLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func docxTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") + " UTC" }
