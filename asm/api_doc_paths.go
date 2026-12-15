package asm

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Approved declared-metadata paths (#462, A22 slice 1 of #322). The scope key api_doc_paths is the operator's ordered
// list of the absolute paths an authorized run may fetch an API description document (OpenAPI or Swagger) from. This
// file is the contract only: the list, its validation and the per-run budget. It has no network code. Fetching,
// parsing and ingestion are slice 2 (#463).
//
//   - Absent key: DefaultAPIDocPaths applies.
//   - Explicit empty list: discovery is disabled for the schedule.
//   - At most MaxAPIDocPaths entries, each 1 to MaxAPIDocPathBytes bytes, absolute (starting with "/"), with no
//     scheme, host ("//" anywhere), query, fragment, "." or ".." segment, whitespace, control or non-ASCII byte.
//     A "%" must start a valid escape, and an escape may not encode "/", "\" or ".", so no segment boundary or dot
//     segment can hide behind one.
//   - Duplicates and every other invalid value are rejected at scope validation, never trimmed or dropped.
const (
	// MaxAPIDocPaths is the most entries api_doc_paths may hold.
	MaxAPIDocPaths = 8
	// MaxAPIDocPathBytes is the longest api_doc_paths entry, in bytes.
	MaxAPIDocPathBytes = 128
	// APIDocFetchesPerOrigin is the most declared-metadata fetches one run makes against one origin (scheme, host and
	// port). It equals MaxAPIDocPaths, so every approved path can be tried once per origin and nothing more.
	APIDocFetchesPerOrigin = MaxAPIDocPaths
	// APIDocFetchesPerRun is the most declared-metadata fetches one run makes in total, across all origins.
	APIDocFetchesPerRun = 64
)

var defaultAPIDocPaths = [...]string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/openapi.yaml"}

// DefaultAPIDocPaths returns the list that applies when a scope has no api_doc_paths key, in fetch order. The caller
// owns the returned slice.
func DefaultAPIDocPaths() []string { return slices.Clone(defaultAPIDocPaths[:]) }

// EffectiveAPIDocPaths returns the approved declared-metadata paths of the scope, in order: the declared list, or
// DefaultAPIDocPaths when the key is absent. An empty result means discovery is disabled. The caller owns the slice.
func (s *Scope) EffectiveAPIDocPaths() []string {
	if s.APIDocPaths == nil {
		return DefaultAPIDocPaths()
	}
	return slices.Clone(s.APIDocPaths)
}

// apiDocPathsAreDefault reports whether the effective list equals the default, order included.
func (s *Scope) apiDocPathsAreDefault() bool {
	return s.APIDocPaths == nil || slices.Equal(s.APIDocPaths, defaultAPIDocPaths[:])
}

// validateAPIDocPaths checks a declared api_doc_paths list. It returns every problem; it never repairs one.
func validateAPIDocPaths(paths []string) []error {
	if len(paths) > MaxAPIDocPaths {
		return []error{fmt.Errorf("api_doc_paths has %d entries, max %d", len(paths), MaxAPIDocPaths)}
	}
	var errs []error
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if err := validAPIDocPath(p); err != nil {
			errs = append(errs, fmt.Errorf("api_doc_paths: %w", err))
			continue
		}
		if seen[p] {
			errs = append(errs, fmt.Errorf("api_doc_paths: %q is listed twice", p))
			continue
		}
		seen[p] = true
	}
	return errs
}

func validAPIDocPath(p string) error {
	if len(p) == 0 || len(p) > MaxAPIDocPathBytes || p[0] != '/' {
		return fmt.Errorf("%q must start with / and be 1 to %d bytes", p, MaxAPIDocPathBytes)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("%q: an empty segment (//) is not allowed; a path cannot name a host", p)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '%':
			if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
				return fmt.Errorf("%q: %% must start a two-digit hex escape", p)
			}
			switch strings.ToUpper(p[i+1 : i+3]) {
			case "2F", "5C", "2E":
				return fmt.Errorf("%q: an encoded /, \\ or . is not allowed", p)
			}
			i += 2
		case !apiDocPathByte(c):
			return fmt.Errorf("%q: path contains a forbidden character (whitespace, control, non-ASCII, ?, #, \\ or another byte outside the RFC 3986 path set)", p)
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%q: dot segments are not allowed", p)
		}
	}
	return nil
}

// apiDocPathByte is the RFC 3986 path set without "%" (pchar and "/"): unreserved, sub-delims, ":" and "@".
func apiDocPathByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// APIDocBudget is the per-run budget of declared-metadata discovery: fetch caps per origin and in total, and the
// document limits, which are the offline OpenAPI import limits (the size cap is DefaultOfflineOpenAPILimits().JSON.MaxBytes).
type APIDocBudget struct {
	FetchesPerOrigin int
	FetchesPerRun    int
	Document         OfflineOpenAPILimits
}

// DefaultAPIDocBudget returns the #462 budget.
func DefaultAPIDocBudget() APIDocBudget {
	return APIDocBudget{
		FetchesPerOrigin: APIDocFetchesPerOrigin,
		FetchesPerRun:    APIDocFetchesPerRun,
		Document:         DefaultOfflineOpenAPILimits(),
	}
}

// ErrAPIDocBudget reports that a declared-metadata fetch would exceed the run's budget.
var ErrAPIDocBudget = errors.New("asm: declared-metadata fetch budget exhausted")

// APIDocFetchBudget counts the declared-metadata fetches of one run against an APIDocBudget. It is not safe for
// concurrent use. The zero value refuses every fetch; build one with NewAPIDocFetchBudget.
type APIDocFetchBudget struct {
	b         APIDocBudget
	total     int
	perOrigin map[string]int
}

// NewAPIDocFetchBudget returns a counter for one run. Caps above the #462 constants are rejected, not clamped.
func NewAPIDocFetchBudget(b APIDocBudget) (*APIDocFetchBudget, error) {
	if b.FetchesPerOrigin < 1 || b.FetchesPerOrigin > APIDocFetchesPerOrigin ||
		b.FetchesPerRun < 1 || b.FetchesPerRun > APIDocFetchesPerRun || !b.Document.valid() {
		return nil, errors.New("asm: invalid declared-metadata budget")
	}
	return &APIDocFetchBudget{b: b, perOrigin: map[string]int{}}, nil
}

// Take reserves one fetch against origin (an opaque origin key chosen by the caller, such as the scheme, host and
// port). It returns ErrAPIDocBudget, and reserves nothing, when the origin or the run is at its cap.
func (f *APIDocFetchBudget) Take(origin string) error {
	if f == nil || f.perOrigin == nil || f.total >= f.b.FetchesPerRun || f.perOrigin[origin] >= f.b.FetchesPerOrigin {
		return ErrAPIDocBudget
	}
	f.total++
	f.perOrigin[origin]++
	return nil
}

// Used returns the fetches reserved so far, in total.
func (f *APIDocFetchBudget) Used() int {
	if f == nil {
		return 0
	}
	return f.total
}
