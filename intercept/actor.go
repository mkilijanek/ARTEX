package intercept

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// Channels a human decision can arrive through (ADR 0017, phase A0). Only these values are recorded.
const (
	ViaWeb          = "web"
	ViaTelegram     = "chat:telegram"
	ViaSignal       = "chat:signal"
	ViaSignalGroup  = "chat:signal-group"
	approverRefTag  = "artex/intercept-approver/v1"
	chatRefTag      = "artex/intercept-chat/v1"
	approverRefHexN = 32 // 128 bits of the HMAC-SHA256 output, enough to tell approvers apart, short enough to read
	minApproverKey  = 16 // bytes; a shorter key is refused rather than used
)

// Actor says who made a decision on a pending request. It is part of Decide so that no caller can settle a request
// without saying where the decision came from.
type Actor struct {
	// Via is one of ViaWeb, ViaSignal, ViaSignalGroup.
	Via string
	// ApproverRef names the person: for a chat decision build it with ApproverRef(key, id); it is required for the chat
	// channels. For ViaWeb it is WebApproverRef(account id), or empty when the request carried no account (a legacy
	// session token). A phone number, a chat id or a profile name is never valid here.
	ApproverRef string
	// ChatRef and ApprovalID go to the audit JSON of a chat decision: a keyed hash of the chat (never the chat id
	// itself) and the id of the approval row (chat_bridge_approvals) that authorized the decision. Both are optional
	// and never part of the validation of the actor.
	ChatRef    string
	ApprovalID int64
}

// ErrBadActor is returned by Decide for an actor that does not fit its channel. The request stays pending.
var ErrBadActor = errors.New("decision actor is not valid for its channel")

func (a Actor) validate() error {
	switch a.Via {
	case ViaWeb:
		if a.ApproverRef != "" && !validWebRef(a.ApproverRef) {
			return ErrBadActor
		}
	case ViaTelegram, ViaSignal, ViaSignalGroup:
		if !validApproverRef(a.ApproverRef) {
			return ErrBadActor
		}
	default:
		return ErrBadActor
	}
	return nil
}

// WebApproverRef is the reference of a logged-in account: its numeric id, which survives a rename of the user name.
func WebApproverRef(accountID int64) string {
	if accountID <= 0 {
		return ""
	}
	return webRefPrefix + strconv.FormatInt(accountID, 10)
}

const webRefPrefix = "user:"

func validWebRef(ref string) bool {
	n, ok := strings.CutPrefix(ref, webRefPrefix)
	if !ok || n == "" || len(n) > 18 {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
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
func ApproverRef(key []byte, uuid string) string { return keyedRef(approverRefTag, key, uuid) }

// ChatRef is the audit reference of the chat a decision came from, built the same way under its own tag, so a chat
// reference and an approver reference of equal input differ.
func ChatRef(key []byte, chatID string) string { return keyedRef(chatRefTag, key, chatID) }

func keyedRef(tag string, key []byte, id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(key) < minApproverKey || id == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(tag))
	m.Write([]byte{0})
	m.Write([]byte(id))
	return hex.EncodeToString(m.Sum(nil))[:approverRefHexN]
}
