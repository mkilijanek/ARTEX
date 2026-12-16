package asm

import (
	"errors"
	"mime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Schema claim facts. A documented claim comes from a specification source;
// an observed claim comes from an authorized sample. Declared claims can be
// added later without a model change: they use APISchemaFactDocumented.
const (
	APISchemaFactObserved   = "observed"
	APISchemaFactDocumented = "documented"
)

// Schema claim kinds. Values are closed enums or bounded structural tokens,
// never samples, examples, enum members, patterns or defaults.
const (
	APISchemaKindType         = "type"
	APISchemaKindFormat       = "format"
	APISchemaKindConstraint   = "constraint"
	APISchemaKindRequiredness = "requiredness"
	APISchemaKindAuth         = "auth"
	APISchemaKindMediaType    = "media_type"
	// APISchemaKindRef holds the parameter ID (64 lowercase hex) of a shared
	// or recursive schema node. A cycle is just an edge (D5).
	APISchemaKindRef = "ref"
)

// Requiredness values. Unknown is the default and is never inferred from samples.
const (
	APISchemaRequired         = "required"
	APISchemaOptional         = "optional"
	APISchemaRequirednessNone = "unknown"
)

const (
	apiSchemaMaxClaims  = 100000 // hard input cap: larger input is refused
	apiSchemaMaxFields  = apiRevisionMaxParams
	apiSchemaMaxSources = 16 // documented sources per field
	apiSchemaMaxValues  = 32 // values per source and slot, and per observed union
	apiSchemaMaxRefs    = 32 // distinct ref targets per field
	apiSchemaMaxRefHops = 32 // #314: bounded reference hops
)

var (
	apiSchemaObservedTypes = map[string]bool{
		"null": true, "boolean": true, "number": true, "string": true, "object": true, "array": true,
	}
	apiSchemaDocumentedTypes = map[string]bool{
		"null": true, "boolean": true, "number": true, "integer": true, "string": true, "object": true, "array": true,
	}
	apiSchemaFormats = map[string]bool{
		"int32": true, "int64": true, "float": true, "double": true, "byte": true, "binary": true,
		"date": true, "date-time": true, "time": true, "duration": true, "password": true,
		"email": true, "idn-email": true, "hostname": true, "idn-hostname": true, "ipv4": true,
		"ipv6": true, "uri": true, "uri-reference": true, "iri": true, "iri-reference": true,
		"uri-template": true, "uuid": true, "json-pointer": true, "relative-json-pointer": true,
		"regex": true,
	}
	apiSchemaAuth = map[string]bool{
		"none": true, "http_basic": true, "http_bearer": true, "http_digest": true,
		"api_key_header": true, "api_key_query": true, "api_key_cookie": true,
		"oauth2": true, "openid_connect": true, "mutual_tls": true,
	}
	// IANA top-level media types; the subtype is a bounded structural token,
	// the same one the parameter key already carries.
	apiSchemaMediaTops = map[string]bool{
		"application": true, "text": true, "image": true, "audio": true, "video": true,
		"multipart": true, "font": true, "model": true, "message": true,
	}
	// Constraint names with a bounded integer bound ("name=N").
	apiSchemaBoundConstraints = map[string]bool{
		"min_length": true, "max_length": true, "min_items": true, "max_items": true,
		"min_properties": true, "max_properties": true, "minimum": true, "maximum": true,
		"exclusive_minimum": true, "exclusive_maximum": true, "multiple_of": true,
	}
	// The least value JSON Schema allows for a bound constraint: a length, item
	// or property count is >= 0, multipleOf is > 0. A bound not listed takes any
	// integer. The importer (oaBound) and the reader of stored claims
	// (ValidAPISchemaClaim) both apply it through validAPISchemaConstraint (#530).
	apiSchemaBoundFloor = map[string]int{
		"min_length": 0, "max_length": 0, "min_items": 0, "max_items": 0,
		"min_properties": 0, "max_properties": 0, "multiple_of": 1,
	}
	// Presence-only constraint flags. Pattern, enum and default contents are
	// never stored: only the fact that the specification declares one.
	apiSchemaFlagConstraints = map[string]bool{
		"unique_items": true, "nullable": true, "read_only": true, "write_only": true,
		"deprecated": true, "has_pattern": true, "has_enum": true, "has_default": true,
	}
)

// APISchemaClaim is one sanitized statement about one parameter, attributed to
// a source revision. It never carries a sample value.
type APISchemaClaim struct {
	ParameterID string    `json:"parameter_id"`
	Fact        string    `json:"fact"`
	Kind        string    `json:"kind"`
	Value       string    `json:"value"`
	Confidence  string    `json:"confidence"` // low, medium, high or unknown (D3)
	SourceID    string    `json:"source_id"`
	RevisionID  string    `json:"revision_id"`
	ObservedAt  time.Time `json:"observed_at"`
}

// APISchemaValue is one documented value with the source's confidence.
type APISchemaValue struct {
	Value      string `json:"value"`
	Confidence string `json:"confidence"`
}

// APISchemaSourceValues are the values one source states in its latest
// revision for one slot. Sources are kept side by side; none wins.
type APISchemaSourceValues struct {
	SourceID   string           `json:"source_id"`
	RevisionID string           `json:"revision_id"`
	ObservedAt time.Time        `json:"observed_at"`
	Values     []APISchemaValue `json:"values"`
}

// APISchemaSlot groups documented values of one kind (and, for constraints,
// one constraint name). Conflict means sources state different value sets.
type APISchemaSlot struct {
	Kind     string                  `json:"kind"`
	Name     string                  `json:"name,omitempty"`
	Conflict bool                    `json:"conflict"`
	Sources  []APISchemaSourceValues `json:"sources"`
}

type APISchemaField struct {
	ParameterID        string    `json:"parameter_id"`
	ObservedTypes      []string  `json:"observed_types"`
	ObservedMediaTypes []string  `json:"observed_media_types,omitempty"`
	ObservedAuth       []string  `json:"observed_auth,omitempty"`
	ObservedRevisions  int       `json:"observed_revisions"`
	FirstObservedAt    time.Time `json:"first_observed_at"`
	LastObservedAt     time.Time `json:"last_observed_at"`
	// Requiredness is required/optional only when every documenting source
	// agrees; otherwise unknown. Observations never set it.
	Requiredness string          `json:"requiredness"`
	Documented   []APISchemaSlot `json:"documented"`
	Refs         []string        `json:"refs,omitempty"`
	Conflict     bool            `json:"conflict"`
	Partial      bool            `json:"partial"`
}

// APISchemaAggregate is deterministic for a given claim set. Partial with a
// non-zero Omitted count reports every claim dropped by a cap.
type APISchemaAggregate struct {
	Fields  []APISchemaField `json:"fields"`
	Partial bool             `json:"partial"`
	Omitted int              `json:"omitted"`
}

// Generic on purpose: the rejected value may be a secret and is never echoed.
func apiSchemaError() error { return errors.New("invalid API schema claim") }

func apiSchemaBound(v string) bool {
	digits := strings.TrimPrefix(v, "-")
	if digits == "" || len(digits) > 9 || (len(digits) > 1 && digits[0] == '0') || v == "-0" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func apiSchemaConstraintName(v string) string {
	name, _, _ := strings.Cut(v, "=")
	return name
}

func validAPISchemaConstraint(v string) bool {
	name, bound, hasBound := strings.Cut(v, "=")
	if apiSchemaFlagConstraints[name] {
		return !hasBound
	}
	if !apiSchemaBoundConstraints[name] || !hasBound || !apiSchemaBound(bound) {
		return false
	}
	floor, ranged := apiSchemaBoundFloor[name]
	if !ranged {
		return true
	}
	n, err := strconv.Atoi(bound) // apiSchemaBound: at most 9 digits
	return err == nil && n >= floor
}

func validAPISchemaMediaPart(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// validAPISchemaMediaType accepts only a canonical type/subtype without
// parameters, the same structure the parameter key already carries.
func validAPISchemaMediaType(v string) bool {
	mt, params, err := mime.ParseMediaType(v)
	if err != nil || len(params) != 0 || mt != v {
		return false
	}
	top, sub, ok := strings.Cut(v, "/")
	return ok && apiSchemaMediaTops[top] && validAPISchemaMediaPart(sub)
}

func validAPISchemaValue(fact, kind, v string) bool {
	if fact == APISchemaFactObserved {
		switch kind {
		case APISchemaKindType:
			return apiSchemaObservedTypes[v]
		case APISchemaKindMediaType:
			return validAPISchemaMediaType(v)
		case APISchemaKindAuth:
			return apiSchemaAuth[v]
		}
		// A sample never proves requiredness, format, constraints or refs.
		return false
	}
	switch kind {
	case APISchemaKindType:
		return apiSchemaDocumentedTypes[v]
	case APISchemaKindFormat:
		return apiSchemaFormats[v]
	case APISchemaKindConstraint:
		return validAPISchemaConstraint(v)
	case APISchemaKindRequiredness:
		return v == APISchemaRequired || v == APISchemaOptional
	case APISchemaKindAuth:
		return apiSchemaAuth[v]
	case APISchemaKindMediaType:
		return validAPISchemaMediaType(v)
	case APISchemaKindRef:
		return apiRevisionDigest(v)
	}
	return false
}

// ValidAPISchemaClaim reports whether a claim is one AggregateAPISchemaClaims accepts: a reader of stored claims uses it
// to set aside a row it cannot interpret instead of failing the whole read.
func ValidAPISchemaClaim(c APISchemaClaim) bool { return validateAPISchemaClaim(c) == nil }

// ValidAPISchemaClaimValue reports whether value is a value of the claim kind for the fact (documented or observed), as
// ValidAPISchemaClaim checks it: a reader of stored claim changes uses it the same way.
func ValidAPISchemaClaimValue(fact, kind, value string) bool {
	return (fact == APISchemaFactObserved || fact == APISchemaFactDocumented) && validAPISchemaValue(fact, kind, value)
}

func validateAPISchemaClaim(c APISchemaClaim) error {
	if !apiRevisionDigest(c.ParameterID) || !apiOpaqueID(c.SourceID) || !apiOpaqueID(c.RevisionID) ||
		c.ObservedAt.IsZero() {
		return apiSchemaError()
	}
	if c.Fact != APISchemaFactObserved && c.Fact != APISchemaFactDocumented {
		return apiSchemaError()
	}
	switch c.Confidence {
	case "low", "medium", "high", "unknown":
	default:
		return apiSchemaError()
	}
	if !validAPISchemaValue(c.Fact, c.Kind, c.Value) {
		return apiSchemaError()
	}
	return nil
}

type apiSchemaClaimKey struct {
	param, fact, kind, value, source, revision string
}

func apiSchemaKeyOf(c APISchemaClaim) apiSchemaClaimKey {
	return apiSchemaClaimKey{c.ParameterID, c.Fact, c.Kind, c.Value, c.SourceID, c.RevisionID}
}

func apiSchemaKeyLess(a, b apiSchemaClaimKey) bool {
	switch {
	case a.param != b.param:
		return a.param < b.param
	case a.fact != b.fact:
		return a.fact < b.fact
	case a.kind != b.kind:
		return a.kind < b.kind
	case a.value != b.value:
		return a.value < b.value
	case a.source != b.source:
		return a.source < b.source
	}
	return a.revision < b.revision
}

type apiSchemaCanonical struct {
	key         apiSchemaClaimKey
	confidence  string
	first, last time.Time
}

// canonicalAPISchemaClaims validates, deduplicates and sorts claims. Exact
// duplicates collapse; duplicates differing only in time keep the min and max
// time. The same claim with a different confidence is inconsistent input.
func canonicalAPISchemaClaims(claims []APISchemaClaim) ([]apiSchemaCanonical, error) {
	if len(claims) > apiSchemaMaxClaims {
		return nil, apiSchemaError()
	}
	byKey := make(map[apiSchemaClaimKey]*apiSchemaCanonical, len(claims))
	for _, c := range claims {
		if err := validateAPISchemaClaim(c); err != nil {
			return nil, err
		}
		k := apiSchemaKeyOf(c)
		at := c.ObservedAt.UTC()
		if prev := byKey[k]; prev != nil {
			if prev.confidence != c.Confidence {
				return nil, apiSchemaError()
			}
			if at.Before(prev.first) {
				prev.first = at
			}
			if at.After(prev.last) {
				prev.last = at
			}
			continue
		}
		byKey[k] = &apiSchemaCanonical{key: k, confidence: c.Confidence, first: at, last: at}
	}
	out := make([]apiSchemaCanonical, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return apiSchemaKeyLess(out[i].key, out[j].key) })
	return out, nil
}

type apiSchemaRevisionClaims struct {
	revision string
	at       time.Time
	claims   []apiSchemaCanonical
}

func apiSchemaSlotName(kind, value string) string {
	if kind == APISchemaKindConstraint {
		return apiSchemaConstraintName(value)
	}
	return ""
}

func apiSchemaSortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// capAPISchemaSet returns the sorted set, at most limit long, and the number
// of values dropped. Sorting first keeps the kept subset order independent.
func capAPISchemaSet(set map[string]bool, limit int) ([]string, int) {
	out := apiSchemaSortedSet(set)
	if len(out) > limit {
		return out[:limit], len(out) - limit
	}
	return out, 0
}

func sameAPISchemaValues(a, b []APISchemaValue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Value != b[i].Value {
			return false
		}
	}
	return true
}

func aggregateAPISchemaField(param string, claims []apiSchemaCanonical) (APISchemaField, int) {
	f := APISchemaField{ParameterID: param, ObservedTypes: []string{}, Documented: []APISchemaSlot{},
		Requiredness: APISchemaRequirednessNone}
	omitted := 0
	types, media, auth := map[string]bool{}, map[string]bool{}, map[string]bool{}
	observedRevisions := map[string]bool{}
	documented := map[string]map[string]*apiSchemaRevisionClaims{} // source -> revision
	for _, c := range claims {
		if c.key.fact == APISchemaFactObserved {
			switch c.key.kind {
			case APISchemaKindType:
				types[c.key.value] = true
			case APISchemaKindMediaType:
				media[c.key.value] = true
			case APISchemaKindAuth:
				auth[c.key.value] = true
			}
			observedRevisions[c.key.source+"\x00"+c.key.revision] = true
			if f.FirstObservedAt.IsZero() || c.first.Before(f.FirstObservedAt) {
				f.FirstObservedAt = c.first
			}
			if c.last.After(f.LastObservedAt) {
				f.LastObservedAt = c.last
			}
			continue
		}
		revs := documented[c.key.source]
		if revs == nil {
			revs = map[string]*apiSchemaRevisionClaims{}
			documented[c.key.source] = revs
		}
		r := revs[c.key.revision]
		if r == nil {
			r = &apiSchemaRevisionClaims{revision: c.key.revision}
			revs[c.key.revision] = r
		}
		if c.last.After(r.at) {
			r.at = c.last
		}
		r.claims = append(r.claims, c)
	}
	var n int
	f.ObservedTypes, n = capAPISchemaSet(types, apiSchemaMaxValues)
	omitted += n
	f.ObservedMediaTypes, n = capAPISchemaSet(media, apiSchemaMaxValues)
	omitted += n
	f.ObservedAuth, n = capAPISchemaSet(auth, apiSchemaMaxValues)
	omitted += n
	if len(f.ObservedMediaTypes) == 0 {
		f.ObservedMediaTypes = nil
	}
	if len(f.ObservedAuth) == 0 {
		f.ObservedAuth = nil
	}
	f.ObservedRevisions = len(observedRevisions)

	sources := make([]string, 0, len(documented))
	for s := range documented {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	if len(sources) > apiSchemaMaxSources {
		for _, s := range sources[apiSchemaMaxSources:] {
			for _, r := range documented[s] {
				omitted += len(r.claims)
			}
		}
		sources = sources[:apiSchemaMaxSources]
	}
	type slotKey struct{ kind, name string }
	slots := map[slotKey]*APISchemaSlot{}
	refs := map[string]bool{}
	for _, s := range sources {
		// Only the latest revision of a source speaks for it (by time, then ID);
		// older revisions are superseded, not dropped.
		var latest *apiSchemaRevisionClaims
		for _, r := range documented[s] {
			if latest == nil || r.at.After(latest.at) || (r.at.Equal(latest.at) && r.revision > latest.revision) {
				latest = r
			}
		}
		per := map[slotKey][]APISchemaValue{}
		for _, c := range latest.claims {
			k := slotKey{c.key.kind, apiSchemaSlotName(c.key.kind, c.key.value)}
			if len(per[k]) >= apiSchemaMaxValues {
				omitted++
				continue
			}
			per[k] = append(per[k], APISchemaValue{Value: c.key.value, Confidence: c.confidence})
			if c.key.kind == APISchemaKindRef {
				refs[c.key.value] = true
			}
		}
		for k, values := range per {
			slot := slots[k]
			if slot == nil {
				slot = &APISchemaSlot{Kind: k.kind, Name: k.name}
				slots[k] = slot
			}
			slot.Sources = append(slot.Sources, APISchemaSourceValues{SourceID: s,
				RevisionID: latest.revision, ObservedAt: latest.at, Values: values})
		}
	}
	keys := make([]slotKey, 0, len(slots))
	for k := range slots {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].name < keys[j].name
	})
	for _, k := range keys {
		slot := slots[k]
		for i := 1; i < len(slot.Sources); i++ {
			if !sameAPISchemaValues(slot.Sources[0].Values, slot.Sources[i].Values) {
				slot.Conflict = true
			}
		}
		f.Conflict = f.Conflict || slot.Conflict
		if k.kind == APISchemaKindRequiredness && !slot.Conflict && len(slot.Sources[0].Values) == 1 {
			f.Requiredness = slot.Sources[0].Values[0].Value
		}
		f.Documented = append(f.Documented, *slot)
	}
	f.Refs, n = capAPISchemaSet(refs, apiSchemaMaxRefs)
	omitted += n
	if len(f.Refs) == 0 {
		f.Refs = nil
	}
	f.Partial = omitted > 0
	return f, omitted
}

// AggregateAPISchemaClaims folds sanitized claims into a per-parameter view.
// It is order independent and idempotent on duplicates. Observed types are a
// union; absence from a later sample removes nothing. Documented claims of
// different sources are kept side by side with an explicit conflict flag and
// no winner. Requiredness stays unknown unless documented without conflict.
// Caps are applied after canonical sorting; anything dropped is counted in
// Omitted and marks the result Partial. Input over the hard cap is refused.
func AggregateAPISchemaClaims(claims []APISchemaClaim) (APISchemaAggregate, error) {
	canon, err := canonicalAPISchemaClaims(claims)
	if err != nil {
		return APISchemaAggregate{}, err
	}
	out := APISchemaAggregate{Fields: []APISchemaField{}}
	for i := 0; i < len(canon); {
		j := i
		for j < len(canon) && canon[j].key.param == canon[i].key.param {
			j++
		}
		if len(out.Fields) >= apiSchemaMaxFields {
			out.Omitted += j - i
		} else {
			f, omitted := aggregateAPISchemaField(canon[i].key.param, canon[i:j])
			out.Fields = append(out.Fields, f)
			out.Omitted += omitted
		}
		i = j
	}
	out.Partial = out.Omitted > 0
	return out, nil
}

// APISchemaRefWalk is the bounded closure of references from one parameter.
type APISchemaRefWalk struct {
	Reached    []string `json:"reached"`
	Unresolved []string `json:"unresolved,omitempty"`
	Cyclic     bool     `json:"cyclic"`
	Partial    bool     `json:"partial"`
}

// WalkAPISchemaRefs follows reference IDs iteratively, at most 32 hops. A
// shared node is visited once; an edge back to a visited node marks Cyclic.
// Nodes left beyond the hop cap, or a partial aggregate, mark Partial.
func WalkAPISchemaRefs(agg APISchemaAggregate, start string) (APISchemaRefWalk, error) {
	if !apiRevisionDigest(start) {
		return APISchemaRefWalk{}, apiSchemaError()
	}
	byID := make(map[string]*APISchemaField, len(agg.Fields))
	for i := range agg.Fields {
		byID[agg.Fields[i].ParameterID] = &agg.Fields[i]
	}
	out := APISchemaRefWalk{Reached: []string{}, Partial: agg.Partial}
	visited := map[string]bool{start: true}
	unresolved := map[string]bool{}
	frontier := []string{start}
	for hop := 0; len(frontier) > 0; hop++ {
		if hop == apiSchemaMaxRefHops {
			out.Partial = true
			break
		}
		var next []string
		for _, id := range frontier {
			f := byID[id]
			if f == nil {
				if id != start {
					unresolved[id] = true
				}
				continue
			}
			out.Partial = out.Partial || f.Partial
			for _, ref := range f.Refs {
				if visited[ref] {
					// Back edge or shared node: record, never re-walk.
					if ref == start || ref == id || reachesAPISchemaRef(byID, ref, id) {
						out.Cyclic = true
					}
					continue
				}
				visited[ref] = true
				out.Reached = append(out.Reached, ref)
				next = append(next, ref)
			}
		}
		frontier = next
	}
	sort.Strings(out.Reached)
	if len(unresolved) > 0 {
		out.Unresolved = apiSchemaSortedSet(unresolved)
	}
	return out, nil
}

// reachesAPISchemaRef reports whether to is reachable from from within the
// hop cap, iteratively. It distinguishes a cycle from a shared (diamond) node.
func reachesAPISchemaRef(byID map[string]*APISchemaField, from, to string) bool {
	seen := map[string]bool{from: true}
	frontier := []string{from}
	for hop := 0; hop < apiSchemaMaxRefHops && len(frontier) > 0; hop++ {
		var next []string
		for _, id := range frontier {
			if id == to {
				return true
			}
			if f := byID[id]; f != nil {
				for _, ref := range f.Refs {
					if !seen[ref] {
						seen[ref] = true
						next = append(next, ref)
					}
				}
			}
		}
		frontier = next
	}
	return false
}
