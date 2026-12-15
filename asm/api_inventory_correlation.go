package asm

import (
	"sort"
	"strconv"
	"strings"
)

// Correlation of an observed operation with the declared operation it is an instance of (#431 requirement 2).
//
// A scan keys an observed operation under the root origin's service with its absolute request path
// (/api/v2/orders/123); an import keys a declared template under the base-path origin's service with a path relative to
// that base (/orders/{id}). ServiceID, Kind and SafePath differ, so the identities differ by construction, and they stay
// different: a correlation is a derived relation computed from the stored identities at read time. It changes no key, no
// revision, no coverage and no removal, and nothing is persisted.
//
// An observed operation O is correlated with a declared operation D (basis base_path_literal or base_path_template) when
// all of the following hold:
//   - both are of the same schedule;
//   - D is in the import's shape: its service is keyed by the origin that serves it (the frame in which the OpenAPI
//     projection reads a declared template as relative to the base path), and that origin's base path B is not the root
//     (a root template already shares the observed frame; root outputs are unchanged) and does not end in "/";
//   - the origin serving O has the same scheme, host, port and virtual host as the origin serving D;
//   - the methods are equal and neither is "unknown";
//   - O's absolute path is B + "/" + rest (a strict path-segment prefix: an exact base path or a "/api/v2x" prefix never
//     matches), and rest matches D's template segment by segment with no normalization of case, encoding or trailing
//     slash: a literal segment equal byte for byte, a "{name}" segment exactly one non-empty segment. A template with a
//     variable that is not a whole segment never matches. No regular expression is used.
//
// More than one matching declared operation is ambiguous and links nothing: the observed operation is listed with reason
// conflicting_base_path when the matches come from more than one base path, ambiguous_template otherwise. There is no
// specificity rule. One declared operation may be observed as several observed operations.

const (
	APICorrelationLiteral  = "base_path_literal"
	APICorrelationTemplate = "base_path_template"

	APICorrelationAmbiguousTemplate   = "ambiguous_template"
	APICorrelationConflictingBasePath = "conflicting_base_path"
)

// APIOperationCorrelation links an observed operation with the declared operation it was matched to.
type APIOperationCorrelation struct {
	Observed string `json:"observed"`
	Declared string `json:"declared"`
	Basis    string `json:"basis"`
}

// APICorrelationOmission names an observed operation that matched more than one declared operation, so is linked to
// none, with the reason and the declared operations it matched.
type APICorrelationOmission struct {
	ID         string   `json:"id"`
	Reason     string   `json:"reason"`
	Candidates []string `json:"candidates"`
}

// APICorrelationSet is the correlation of one schedule's operations, links ordered by observed then declared id,
// omissions by id.
type APICorrelationSet struct {
	Links     []APIOperationCorrelation
	Omissions []APICorrelationOmission
}

// apiTemplateSegments splits a declared template into segments, a variable as "{}" (any one non-empty segment). It
// refuses a template with a variable that is not a whole segment.
func apiTemplateSegments(path string) ([]string, bool) {
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	segs := strings.Split(path[1:], "/")
	for i, s := range segs {
		if !strings.ContainsAny(s, "{}") {
			continue
		}
		if len(s) < 3 || s[0] != '{' || s[len(s)-1] != '}' || !apiOpaqueID(s[1:len(s)-1]) {
			return nil, false
		}
		segs[i] = "{}"
	}
	return segs, true
}

// apiCorrelationRest returns the observed path relative to the base path, or false when it is not strictly under it
// (a root base, a base ending in "/", an exact base or a prefix that is not a path segment).
func apiCorrelationRest(base, observed string) (string, bool) {
	if base == "/" || strings.HasSuffix(base, "/") || !strings.HasPrefix(observed, base+"/") {
		return "", false
	}
	return observed[len(base):], true
}

// apiCorrelationMatch matches the rest of an observed path with template segments; it reports whether the template has
// a variable.
func apiCorrelationMatch(rest string, tmpl []string) (match, variable bool) {
	obs := strings.Split(rest[1:], "/")
	if len(obs) != len(tmpl) {
		return false, false
	}
	for i, t := range tmpl {
		if t == "{}" {
			if obs[i] == "" {
				return false, false
			}
			variable = true
			continue
		}
		if obs[i] != t {
			return false, false
		}
	}
	return true, variable
}

// apiSameAuthority compares the origins' scheme, host, port and virtual host (not the base path).
func apiSameAuthority(a, b APIOrigin) bool {
	return a.ScheduleID == b.ScheduleID && a.Scheme == b.Scheme && a.Host == b.Host && a.Port == b.Port && a.VHost == b.VHost
}

// CorrelateAPIOperation is the pairwise rule: the basis of the correlation of an observed operation served by
// observedOrigin with a declared operation served by declaredOrigin (whose service must be keyed by declaredOrigin), or
// false. It does not see other candidates, so it cannot say whether the match is ambiguous: CorrelateAPIOperations does.
func CorrelateAPIOperation(observedOrigin APIOrigin, obs APIOperationIdentity, declaredOrigin APIOrigin, decl APIOperationIdentity) (string, bool) {
	if obs.Kind != APIObservedSafePath || decl.Kind != APIDeclaredTemplate || obs.ScheduleID != decl.ScheduleID ||
		obs.ScheduleID != observedOrigin.ScheduleID || decl.ServiceID != declaredOrigin.ID ||
		!apiSameAuthority(observedOrigin, declaredOrigin) || obs.Method != decl.Method || obs.Method == APIUnknownMethod {
		return "", false
	}
	rest, ok := apiCorrelationRest(declaredOrigin.BasePath, obs.SafePath)
	if !ok {
		return "", false
	}
	tmpl, ok := apiTemplateSegments(decl.SafePath)
	if !ok {
		return "", false
	}
	match, variable := apiCorrelationMatch(rest, tmpl)
	switch {
	case !match:
		return "", false
	case variable:
		return APICorrelationTemplate, true
	default:
		return APICorrelationLiteral, true
	}
}

// CorrelateAPIOperations correlates every observed operation of one schedule's snapshot with the declared operations of
// the same snapshot. The snapshot must hold every origin and operation of the schedule's authorities it covers (a whole
// authority group, or the whole schedule): a correlation computed over part of a group could miss a competing template
// and link where the group is ambiguous. It refuses an origin or an operation of another schedule, a
// non-canonical origin, an operation whose key does not verify and an operation whose origin is not supplied.
func CorrelateAPIOperations(scheduleID int64, origins []APIOrigin, ops []APIProjectionOperation) (APICorrelationSet, error) {
	set := APICorrelationSet{Links: []APIOperationCorrelation{}, Omissions: []APICorrelationOmission{}}
	if scheduleID <= 0 || len(origins) > apiProjectionMaxOperations || len(ops) > apiProjectionMaxOperations {
		return set, apiProjectionError()
	}
	byID := make(map[string]APIOrigin, len(origins))
	for _, o := range origins {
		if o.ScheduleID != scheduleID || !apiProjectionOrigin(o) {
			return set, apiProjectionError()
		}
		byID[o.ID] = o
	}
	type declared struct {
		id   string
		base string
		tmpl []string
	}
	// Declared candidates by authority and method.
	candidates := map[string][]declared{}
	authority := func(o APIOrigin, method string) string {
		return strings.Join([]string{o.Scheme, o.Host, strconv.Itoa(o.Port), o.VHost, method}, "\x00")
	}
	type observed struct {
		id     string
		origin APIOrigin
		ident  APIOperationIdentity
	}
	var observations []observed
	seen := map[string]bool{}
	for _, op := range ops {
		id, err := APIOperationKey(op.Identity)
		if err != nil || op.Identity.ScheduleID != scheduleID || seen[id] {
			return set, apiProjectionError()
		}
		seen[id] = true
		origin, ok := byID[op.originOf()]
		if !ok {
			return set, apiProjectionError()
		}
		if op.Identity.Method == APIUnknownMethod {
			continue
		}
		switch op.Identity.Kind {
		case APIObservedSafePath:
			observations = append(observations, observed{id: id, origin: origin, ident: op.Identity})
		case APIDeclaredTemplate:
			if op.Identity.ServiceID != origin.ID || origin.BasePath == "/" || strings.HasSuffix(origin.BasePath, "/") {
				continue
			}
			tmpl, ok := apiTemplateSegments(op.Identity.SafePath)
			if !ok {
				continue
			}
			k := authority(origin, op.Identity.Method)
			candidates[k] = append(candidates[k], declared{id: id, base: origin.BasePath, tmpl: tmpl})
		}
	}
	for _, o := range observations {
		var matches []string
		var basis string
		bases := map[string]bool{}
		for _, d := range candidates[authority(o.origin, o.ident.Method)] {
			rest, ok := apiCorrelationRest(d.base, o.ident.SafePath)
			if !ok {
				continue
			}
			if match, variable := apiCorrelationMatch(rest, d.tmpl); match {
				matches = append(matches, d.id)
				bases[d.base] = true
				basis = APICorrelationLiteral
				if variable {
					basis = APICorrelationTemplate
				}
			}
		}
		switch {
		case len(matches) == 1:
			set.Links = append(set.Links, APIOperationCorrelation{Observed: o.id, Declared: matches[0], Basis: basis})
		case len(matches) > 1:
			sort.Strings(matches)
			reason := APICorrelationAmbiguousTemplate
			if len(bases) > 1 {
				reason = APICorrelationConflictingBasePath
			}
			set.Omissions = append(set.Omissions, APICorrelationOmission{ID: o.id, Reason: reason, Candidates: matches})
		}
	}
	sort.Slice(set.Links, func(i, j int) bool {
		if set.Links[i].Observed != set.Links[j].Observed {
			return set.Links[i].Observed < set.Links[j].Observed
		}
		return set.Links[i].Declared < set.Links[j].Declared
	})
	sort.Slice(set.Omissions, func(i, j int) bool { return set.Omissions[i].ID < set.Omissions[j].ID })
	return set, nil
}
