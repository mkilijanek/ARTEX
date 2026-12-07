package intercept

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// Channels a human decision can arrive through (ADR 0017, phase A0). Only these values are recorded.
const (
	ViaWeb          = "web"
	ViaSignal       = "chat:signal"
	ViaSignalGroup  = "chat:signal-group"
	approverRefTag  = "artex/intercept-approver/v1"
	approverRefHexN = 32 // 128 bits of the HMAC-SHA256 output, enough to tell approvers apart, short enough to read
	minApproverKey  = 16 // bytes; a shorter key is refused rather than used
)

// Actor says who made a decision on a pending request. It is part of Decide so that no caller can settle a request
// without saying where the decision came from.
type Actor struct {
	// Via is one of ViaWeb, ViaSignal, ViaSignalGroup.
	Via string
	// ApproverRef names the person for a chat decision: build it with ApproverRef(key, uuid). It must be empty for ViaWeb
	// (one operator account) and is required for the chat channels.
	ApproverRef string
}

// ErrBadActor is returned by Decide for an actor that does not fit its channel. The request stays pending.
var ErrBadActor = errors.New("decision actor is not valid for its channel")

func (a Actor) validate() error {
	switch a.Via {
	case ViaWeb:
		if a.ApproverRef != "" {
			return ErrBadActor
		}
	case ViaSignal, ViaSignalGroup:
		if !validApproverRef(a.ApproverRef) {
			return ErrBadActor
		}
	default:
		return ErrBadActor
	}
	return nil
}

func validApproverRef(ref string) bool {
	if len(ref) != approverRefHexN {
		return false
	}
	for _, c := range ref {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ApproverRef returns the audit reference of a chat approver: a keyed hash of the account UUID, lower-case hex.
// Neither a phone number nor a profile name goes in. The same key and UUID always give the same reference, so decisions
// of one person can be grouped; without the key the reference cannot be turned back into the UUID or checked against a
// guessed one. Where the key lives is not decided yet (ADR 0017, section 8), so the caller supplies it; a key shorter
// than 16 bytes or an empty UUID returns "", which Decide refuses.
func ApproverRef(key []byte, uuid string) string {
	uuid = strings.ToLower(strings.TrimSpace(uuid))
	if len(key) < minApproverKey || uuid == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(approverRefTag))
	m.Write([]byte{0})
	m.Write([]byte(uuid))
	return hex.EncodeToString(m.Sum(nil))[:approverRefHexN]
}
