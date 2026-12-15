package asm

import "strings"

// Provenance kinds of an API inventory source (#463, owner decision on #322): what readers are told about where a
// source's facts come from. The stored source_kind is only "specification" or "observation" (a CHECK of migration
// 5012), so the kind is derived from the server-built source id, never stored and never taken from a document:
//
//	disc-<origin>-<path digest>  documented-discovered (declared metadata the scanner fetched, server/asm_api_doc.go)
//	import-<origin>              documented-imported (the administrator's offline import, server/asm_api_import.go)
//	scan-<origin>                observed (responses of the scanner's own requests, server/asm_api_scan.go)
//
// Inferred facts have no source of their own today; APIProvenanceInferred names them for readers that show the four
// kinds. A source id of any other form is "unknown", never one of the documented kinds.
const (
	APIProvenanceDocumentedDiscovered = "documented-discovered"
	APIProvenanceDocumentedImported   = "documented-imported"
	APIProvenanceObserved             = "observed"
	APIProvenanceInferred             = "inferred"
	APIProvenanceUnknown              = "unknown"
)

// APISourceProvenance returns the provenance kind of a source id.
func APISourceProvenance(sourceID string) string {
	switch {
	case strings.HasPrefix(sourceID, "disc-"):
		return APIProvenanceDocumentedDiscovered
	case strings.HasPrefix(sourceID, "import-"):
		return APIProvenanceDocumentedImported
	case strings.HasPrefix(sourceID, "scan-"):
		return APIProvenanceObserved
	}
	return APIProvenanceUnknown
}
