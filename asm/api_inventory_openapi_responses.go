package asm

import "sort"

// Declared responses of the OpenAPI projection (#324, owner decision of 2026-12-19, option 3).
//
// The documented sources of an operation state what it declares about its responses (stored by migration 5024): a set
// status and, per declared response, the status selector, whether it declares content and its description or the reason
// the description was withheld. The projection renders them as follows, never synthesizing a status, a description, a
// media type, a schema or an example:
//   - a retained description becomes the response's "description" (marked x-artex-description "documented"), on a
//     response with stored headers or bodies too, where it replaces the fixed label; a response that declares no content
//     has no "content" unless stored body records of that selector exist;
//   - a withheld description cannot be emitted (OpenAPI requires one): the response is left out and listed in the
//     omissions with its operation, status and reason "response_description_<status>"; a response that has stored
//     headers or bodies keeps the fixed label, marked x-artex-placeholder and x-artex-description "withheld";
//   - a response that declares content whose bodies were not stored is never shown as bodyless: it carries
//     x-artex-content "not_retained" and is listed in the omissions with reason "response_content_not_retained";
//   - the operation carries x-artex-declared-responses: the set status ("declared", "none", "invalid", "capped"), or
//     "unknown" for a documented operation without a stored set (a revision stored before the declarations existed).
//     An operation without an entry (observed only) has no such member.

// APIDeclaredResponse is one declared response of an operation, merged over its documenting sources.
type APIDeclaredResponse struct {
	Selector        string
	DeclaresContent bool
	// DescriptionStatus is OfflineOpenAPIDescriptionRetained with Description, one of the withholding statuses, or
	// APIDeclaredDescriptionConflict when sources retain different descriptions.
	DescriptionStatus string
	Description       string
}

// APIDeclaredResponses is what the documenting sources of one operation declare about its responses.
type APIDeclaredResponses struct {
	Status    string // declared, none, invalid, capped or unknown
	Responses []APIDeclaredResponse
	Hidden    []string
}

// APIDeclaredDescriptionConflict marks a response whose documenting sources retain different descriptions.
const APIDeclaredDescriptionConflict = "conflict"

// apiOpenAPIDeclaredStatuses is the closed set of x-artex-declared-responses values.
var apiOpenAPIDeclaredStatuses = map[string]bool{"declared": true, "none": true, "invalid": true, "capped": true, "unknown": true}

func apiValidDeclaredResponses(d APIDeclaredResponses) bool {
	if !apiOpenAPIDeclaredStatuses[d.Status] || (d.Status != "declared" && len(d.Responses) > 0) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range d.Responses {
		if !oaSelector(r.Selector) || seen[r.Selector] {
			return false
		}
		seen[r.Selector] = true
		switch {
		case r.DescriptionStatus == OfflineOpenAPIDescriptionRetained:
			if r.Description == "" || !apiSafeText(r.Description, OfflineOpenAPIMaxDescriptionBytes) || oaDescriptionMarkupRE.MatchString(r.Description) {
				return false
			}
		case r.DescriptionStatus == APIDeclaredDescriptionConflict || ValidOfflineOpenAPIDescriptionStatus(r.DescriptionStatus):
			if r.Description != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// apiOpenAPIApplyDeclared renders the declared responses of one operation into its responses object (built from the
// stored parameters) and reports what cannot be rendered through omit(status, reason). bodySelectors are the response
// selectors with stored body records.
func apiOpenAPIApplyDeclared(operation, responses map[string]any, d APIDeclaredResponses, bodySelectors map[string]bool, omit func(status, reason string)) {
	operation["x-artex-declared-responses"] = d.Status
	decls := append([]APIDeclaredResponse(nil), d.Responses...)
	sort.Slice(decls, func(i, j int) bool { return decls[i].Selector < decls[j].Selector })
	for _, r := range decls {
		existing, stored := responses[r.Selector].(map[string]any)
		var resp map[string]any
		if r.DescriptionStatus == OfflineOpenAPIDescriptionRetained {
			resp = apiOpenAPIResponse(responses, r.Selector)
			resp["description"] = r.Description
			resp["x-artex-description"] = "documented"
			delete(resp, "x-artex-placeholder")
		} else {
			omit(r.Selector, "response_description_"+r.DescriptionStatus)
			if stored {
				resp = existing
				resp["x-artex-placeholder"] = true
				resp["x-artex-description"] = "withheld"
			}
		}
		if resp == nil {
			continue
		}
		resp["x-artex-declared"] = true
		if r.DeclaresContent && !bodySelectors[r.Selector] {
			resp["x-artex-content"] = "not_retained"
		}
	}
	for _, r := range decls {
		if r.DeclaresContent && !bodySelectors[r.Selector] {
			omit(r.Selector, "response_content_not_retained")
		}
	}
}
