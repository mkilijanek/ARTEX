package asm

import (
	"errors"
	"sort"
	"time"
)

// Operation-level claims (issue #442, split out of #323; parent #314). The parameter claim model (APISchemaClaim) holds
// statements about one parameter; the documented security requirement of an operation has no parameter to belong to, so
// it is an operation claim of its own: one sanitized token from a CLOSED set, attributed to a documented source revision.
//
// A token names only the kind of a documented security scheme. The document's scheme names, URLs (token URLs, OpenID
// Connect discovery URLs), scopes, descriptions and the apiKey parameter name are never part of a claim. Each claim is one
// alternative of the operation's requirement list (any one alternative satisfies it); an alternative that combines several
// schemes (all of them required) is not representable as one token and is never claimed (the normalizer reports the
// operation's security partial instead). "none" is the explicit anonymous alternative: `security: []`, or an empty
// requirement object `{}` among the alternatives.
//
// Operation claims are documented only: no scanner-side inference (#442 non-goal). An observation never states one.

// APIOperationClaimKindAuth is the only operation claim kind: the documented authentication of the operation.
const APIOperationClaimKindAuth = "auth"

// The closed set of documented authentication tokens (#442).
const (
	APIAuthAPIKeyHeader  = "apiKey-header"
	APIAuthAPIKeyQuery   = "apiKey-query"
	APIAuthAPIKeyCookie  = "apiKey-cookie"
	APIAuthHTTPBasic     = "http-basic"
	APIAuthHTTPBearer    = "http-bearer"
	APIAuthHTTPOther     = "http-other"
	APIAuthOAuth2        = "oauth2"
	APIAuthOpenIDConnect = "openIdConnect"
	APIAuthMutualTLS     = "mutualTLS"
	APIAuthNone          = "none"
)

// APIAuthTokens lists the closed token set in a fixed order.
var APIAuthTokens = []string{APIAuthAPIKeyHeader, APIAuthAPIKeyQuery, APIAuthAPIKeyCookie, APIAuthHTTPBasic, APIAuthHTTPBearer,
	APIAuthHTTPOther, APIAuthOAuth2, APIAuthOpenIDConnect, APIAuthMutualTLS, APIAuthNone}

var apiAuthTokenSet = func() map[string]bool {
	m := make(map[string]bool, len(APIAuthTokens))
	for _, t := range APIAuthTokens {
		m[t] = true
	}
	return m
}()

// ValidAPIAuthToken reports whether v is one of the closed authentication tokens.
func ValidAPIAuthToken(v string) bool { return apiAuthTokenSet[v] }

// APIOperationClaim is one sanitized statement about one operation of a documented source revision.
type APIOperationClaim struct {
	OperationID string    `json:"operation_id"`
	Kind        string    `json:"kind"`
	Value       string    `json:"value"`
	Confidence  string    `json:"confidence"`
	SourceID    string    `json:"source_id"`
	RevisionID  string    `json:"revision_id"`
	ObservedAt  time.Time `json:"observed_at"`
}

// Generic on purpose: the rejected value may be a secret and is never echoed.
func apiOperationClaimError() error { return errors.New("invalid API operation claim") }

// ValidateAPIOperationClaim checks one claim: a 64-hex operation id, the auth kind, a closed token, a D3 confidence, opaque
// source and revision ids and a time.
func ValidateAPIOperationClaim(c APIOperationClaim) error {
	if !apiRevisionDigest(c.OperationID) || c.Kind != APIOperationClaimKindAuth || !ValidAPIAuthToken(c.Value) ||
		!apiOpaqueID(c.SourceID) || !apiOpaqueID(c.RevisionID) || c.ObservedAt.IsZero() {
		return apiOperationClaimError()
	}
	switch c.Confidence {
	case "low", "medium", "high", "unknown":
		return nil
	}
	return apiOperationClaimError()
}

// APIOperationClaimChange is a field-level change of the operation claims of one source between two of its revisions:
// the values the newer revision states for the operation that the baseline did not (kind documented_changed). Removals
// are never recorded (#314 A11): see DiffAPIOperationClaims.
type APIOperationClaimChange struct {
	Kind        string   `json:"kind"`
	OperationID string   `json:"operation_id"`
	ClaimKind   string   `json:"claim_kind"`
	Added       []string `json:"added"`
}

// DiffAPIOperationClaims compares the operation claims of a documented revision with those of its baseline revision of the
// same source. No baseline, an incomparable pair (another scope, parser or policy revision) or a failed or not tested
// coverage on either side records nothing. Otherwise every operation of current gets one documented_changed change
// listing the values it states that previous did not state for that operation. Nothing is ever recorded as removed: a
// documented source is usually partial (an offline import always is), and a partial source never states a removal
// (#314 A11); the exports show the latest revision's claims instead. Claims of another revision or source are an error.
func DiffAPIOperationClaims(previous *APIRevision, prevClaims []APIOperationClaim, current APIRevision, curClaims []APIOperationClaim) ([]APIOperationClaimChange, error) {
	cur, err := apiOperationClaimSets(current, curClaims)
	if err != nil {
		return nil, err
	}
	out := []APIOperationClaimChange{}
	if previous == nil {
		return out, nil
	}
	prev, err := apiOperationClaimSets(*previous, prevClaims)
	if err != nil {
		return nil, err
	}
	if previous.RevisionID == current.RevisionID || !comparableAPIRevision(*previous, current) {
		return out, nil
	}
	for _, r := range []APIRevision{*previous, current} {
		if r.Coverage == "failed" || r.Coverage == "not_tested" {
			return out, nil
		}
	}
	ops := make([]string, 0, len(cur))
	for op := range cur {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	for _, op := range ops {
		if added := apiSchemaMinus(cur[op], prev[op]); len(added) > 0 {
			out = append(out, APIOperationClaimChange{Kind: APISchemaDocumentedChanged, OperationID: op, ClaimKind: APIOperationClaimKindAuth, Added: added})
		}
	}
	return out, nil
}

// apiOperationClaimSets validates the claims of one revision and groups their values by operation.
func apiOperationClaimSets(r APIRevision, claims []APIOperationClaim) (map[string]map[string]bool, error) {
	if r.SourceKind != "specification" {
		if len(claims) > 0 {
			return nil, apiOperationClaimError()
		}
		return map[string]map[string]bool{}, nil
	}
	idx, err := indexAPIRevision(r)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, c := range claims {
		if err := ValidateAPIOperationClaim(c); err != nil {
			return nil, err
		}
		if c.SourceID != r.SourceID || c.RevisionID != r.RevisionID || !idx.ops[c.OperationID] {
			return nil, apiOperationClaimError()
		}
		if out[c.OperationID] == nil {
			out[c.OperationID] = map[string]bool{}
		}
		out[c.OperationID][c.Value] = true
	}
	return out, nil
}
