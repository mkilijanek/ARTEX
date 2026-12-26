package server

import (
	"net/http"
	"time"

	"github.com/mkilijanek/artex/report"
)

// findingsExportSARIF exports the Findings page's vulnerabilities as one SARIF 2.1.0 log (issue #582).
//
//	GET /api/exploration/findings/export/sarif
//
// The finding selection and the access class are those of findingsExport: the same scope, ids and filter
// parameters (findingsExportSelection), the same error answers, and routeAny. The body is report.FindingsSARIF, an
// allowlisted projection without evidence, report, summary, traffic or operator metadata; no evidence is staged and
// no detection data is loaded. See docs/report-export.md, section "SARIF export".
func (s *Server) findingsExportSARIF(w http.ResponseWriter, r *http.Request) {
	fs, ok := s.findingsExportSelection(w, r)
	if !ok {
		return
	}
	data, err := report.FindingsSARIF(fs, BuildVersion)
	if err != nil {
		writeErr(w, 500, "SARIF export failed")
		return
	}
	stamp := time.Now().Format("20060102-150405")
	w.Header().Set("Content-Type", "application/sarif+json")
	w.Header().Set("Content-Disposition", `attachment; filename="findings-`+stamp+`.sarif"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}
