package signalsidecar

import (
	"context"
	"errors"
	"net/http"
	"regexp"
)

// Identity trust of a sender (ADR 0017, phase S5). Remote approvals are accepted from, and pushed to, only an account
// whose identity key is trusted: signal-cli's default of --trust-new-identities on-first-use trusts the first key it
// sees and marks a later, different key untrusted until a person verifies it.
//
// NOT VERIFIED on a live account: the shape of listIdentities and the trust levels below come from the signal-cli
// v0.14.10 manual, and so does the behaviour after a key change.

// Trust states the identity route answers with.
const (
	// TrustTrusted means every key signal-cli holds for the account is trusted (verified, or on first use).
	TrustTrusted = "trusted"
	// TrustChanged means a key of the account is untrusted: the safety number changed and nobody verified it.
	TrustChanged = "changed"
	// TrustUnknown means no key is known, or a trust level this code does not know. Callers treat it like TrustChanged.
	TrustUnknown = "unknown"
)

// IdentitySource is the optional part of a Backend that serves GET /v1/identity.
type IdentitySource interface {
	// IdentityTrust reads the trust state of one account UUID for the confirmed account.
	IdentityTrust(ctx context.Context, account, uuid string) (string, error)
}

// trustFromIdentities reduces the identities of one UUID to a state. It fails closed: no entry, an unknown level and
// any untrusted entry all keep the account from approving.
func trustFromIdentities(list []Identity, uuid string) string {
	seen := false
	for _, id := range list {
		if id.UUID != uuid {
			continue
		}
		switch id.TrustLevel {
		case "TRUSTED_VERIFIED", "TRUSTED_UNVERIFIED":
			seen = true
		case "UNTRUSTED":
			return TrustChanged
		default:
			return TrustUnknown
		}
	}
	if !seen {
		return TrustUnknown
	}
	return TrustTrusted
}

// IdentityTrust implements IdentitySource.
func (m *Machine) IdentityTrust(ctx context.Context, account, uuid string) (string, error) {
	if m.sup == nil {
		return "", errors.New("signal-cli is not available")
	}
	list, err := m.sup.ListIdentities(ctx, account)
	if err != nil {
		return "", err
	}
	return trustFromIdentities(list, uuid), nil
}

var identityUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// identity serves GET /v1/identity?uuid=<account uuid>: {"state":"trusted"|"changed"|"unknown"}. An account that is
// not ready is refused like a send. A failed read of signal-cli is an error, never a state, so a caller cannot mistake
// it for "trusted". The answer never carries a key, a fingerprint or a safety number.
func (a *api) identity(w http.ResponseWriter, r *http.Request, src IdentitySource) {
	q := r.URL.Query()
	if len(q) != 1 || len(q["uuid"]) != 1 || !identityUUIDRe.MatchString(q.Get("uuid")) {
		a.failFor(w, "identity", http.StatusBadRequest, "query: exactly one uuid, in canonical lower-case form")
		return
	}
	account, refusal := a.b.Ready(r.Context())
	if refusal != RefuseNone {
		status, text := refusalStatus(refusal)
		a.failFor(w, "identity", status, text)
		return
	}
	state, err := src.IdentityTrust(r.Context(), account, q.Get("uuid"))
	if err != nil {
		a.failFor(w, "identity", http.StatusBadGateway, "the identity list could not be read")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		State string `json:"state"`
	}{state})
}
