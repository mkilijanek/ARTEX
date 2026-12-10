package signalsidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Inbound messages (ADR 0017, phase S2). signal-cli delivers every received
// message to the sidecar as a JSON-RPC notification with the method "receive".
// The sidecar offers the plain 1:1 text messages of the confirmed account to
// Core through GET /v1/updates, from a small in-memory queue, and drops
// everything else. Nothing is written to disk or to a log; the queue holds
// text only while a consumer polls (see Inbox).
//
// NOT VERIFIED ON A LIVE ACCOUNT: the envelope shapes below come from the
// signal-cli v0.14.10 manual (signal-cli-jsonrpc.5.adoc), not from a real
// account. The filter is written so that an unexpected shape fails closed (the
// message is dropped and counted by reason in GET /v1/about), and the owner
// checks the real shapes with their own number (docs/chat-bridge.md).

const (
	// MaxInboundText is the longest message text the sidecar offers. A longer
	// message is offered as a stub with TooLong set and no text, so Core can
	// tell the sender once.
	MaxInboundText = 4096
	// MaxInboundName is the longest sender display name kept, in runes.
	MaxInboundName = 64
	// InboxCap is the number of updates kept; the oldest is dropped first.
	InboxCap = 256
	// InboxPresenceTTL is how long after the last poll the queue still keeps
	// and accepts text. Without a consumer the queue is emptied and refuses
	// new text, so a disabled bridge sees none.
	InboxPresenceTTL = 60 * time.Second
	// MaxUpdatesWait caps the wait of one GET /v1/updates.
	MaxUpdatesWait = 30 * time.Second
	// MaxUpdatesBatch caps the updates of one answer.
	MaxUpdatesBatch = 50

	inboxDedupe = 1024
	// inboxIDShift leaves 20 bits of counter below the boot time in
	// milliseconds, so ids rise across a restart of the sidecar.
	inboxIDShift = 20
)

// DropReason says why an incoming message was not offered. The reasons are
// counters in GET /v1/about; they never carry content.
type DropReason string

const (
	DropNoConsumer   DropReason = "no_consumer"   // nobody polled in the last InboxPresenceTTL
	DropNotReady     DropReason = "not_ready"     // account not linked, not confirmed or sidecar stale
	DropNotJSON      DropReason = "not_json"      // the line is not the expected JSON shape
	DropNoEnvelope   DropReason = "no_envelope"   // no envelope in the notification
	DropOtherAccount DropReason = "other_account" // params.account is not the confirmed account
	DropNoSender     DropReason = "no_sender"     // no valid sourceUuid
	DropOwnAccount   DropReason = "own_account"   // sent by the account itself
	DropSync         DropReason = "sync"          // a sync message of another device
	DropNoData       DropReason = "no_data"       // no dataMessage (receipt, typing, edit, call, ...)
	DropUnsupported  DropReason = "unsupported"   // group, quote, reaction, sticker, attachment, view-once, ...
	DropEmptyText    DropReason = "empty_text"    // no message text
	DropBadText      DropReason = "bad_text"      // not valid UTF-8 or holds a NUL
	DropBadTime      DropReason = "bad_time"      // no usable timestamp
	DropDuplicate    DropReason = "duplicate"     // the same (sender, timestamp) was offered already
	DropOverflow     DropReason = "overflow"      // the queue was full and the oldest update was removed
	DropTooLong      DropReason = "too_long"      // offered as a stub without text
)

// InboundUpdate is one message offered to Core. ID is assigned by the Inbox
// and rises with every update, also across a restart of the sidecar.
type InboundUpdate struct {
	ID int64 `json:"id"`
	// UUID is the sender's Signal account id (canonical lower case).
	UUID string `json:"uuid"`
	// Name is the sender's profile name: attacker-controlled display text,
	// stripped of control characters and cut to MaxInboundName runes.
	Name string `json:"name,omitempty"`
	// TimestampMS is the sender's clock in milliseconds. The sender controls
	// it; Core checks it against its own clock.
	TimestampMS int64 `json:"timestamp_ms"`
	// Text is the message. Empty with TooLong set.
	Text    string `json:"text,omitempty"`
	TooLong bool   `json:"too_long,omitempty"`
}

// InboundStats is the content-free view of the Inbox for GET /v1/about.
type InboundStats struct {
	Queued  int               `json:"queued"`
	Offered uint64            `json:"offered"`
	Dropped map[string]uint64 `json:"dropped,omitempty"`
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// parsedInbound is the result of parseReceive before an id is assigned.
type parsedInbound struct {
	uuid, name, text string
	ts               int64
	tooLong          bool
}

// emptyJSON reports whether a JSON value carries nothing: absent, null, false,
// 0, "", [] or {}. A content marker with such a value is not a marker.
func emptyJSON(raw json.RawMessage) bool {
	s := string(bytes.TrimSpace(raw))
	switch s {
	case "", "null", "false", "0", `""`, "[]", "{}":
		return true
	}
	return false
}

// dataMarkers are the keys of a dataMessage that make it something other than
// a plain text message. A marker with a non-empty value drops the message.
// Unknown keys are tolerated (a text message may carry harmless fields such
// as link previews); a marker this list does not know would be offered as the
// text it carries, which is only the text.
var dataMarkers = []string{
	"groupInfo", "groupV2", "groupContext", "quote", "reaction", "remoteDelete", "sticker",
	"attachments", "contacts", "viewOnce", "payment", "storyContext", "giftBadge", "sharedContact",
	"pollCreate", "pollVote", "pollTerminate", "pinMessage",
}

// parseReceive checks one line from signal-cli and extracts a plain 1:1 text
// message of account. It is the hostile-input step: it decodes into fixed
// structures, copies only the listed fields and never keeps the line.
func parseReceive(line []byte, account, aci string) (parsedInbound, DropReason) {
	var frame struct {
		Method string `json:"method"`
		Params *struct {
			Account  string          `json:"account"`
			Envelope json.RawMessage `json:"envelope"`
		} `json:"params"`
	}
	if err := json.Unmarshal(line, &frame); err != nil || frame.Method != "receive" || frame.Params == nil {
		return parsedInbound{}, DropNotJSON
	}
	if emptyJSON(frame.Params.Envelope) {
		return parsedInbound{}, DropNoEnvelope
	}
	if frame.Params.Account != "" && frame.Params.Account != account {
		return parsedInbound{}, DropOtherAccount
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(frame.Params.Envelope, &env); err != nil {
		return parsedInbound{}, DropNotJSON
	}
	if !emptyJSON(env["syncMessage"]) {
		return parsedInbound{}, DropSync
	}
	var uuid string
	if json.Unmarshal(env["sourceUuid"], &uuid) != nil || !uuidRe.MatchString(strings.ToLower(uuid)) {
		return parsedInbound{}, DropNoSender
	}
	uuid = strings.ToLower(uuid)
	if aci != "" && uuid == strings.ToLower(aci) {
		return parsedInbound{}, DropOwnAccount
	}
	if emptyJSON(env["dataMessage"]) {
		return parsedInbound{}, DropNoData
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(env["dataMessage"], &data); err != nil {
		return parsedInbound{}, DropNotJSON
	}
	for _, k := range dataMarkers {
		if !emptyJSON(data[k]) {
			return parsedInbound{}, DropUnsupported
		}
	}
	var text string
	if json.Unmarshal(data["message"], &text) != nil || strings.TrimSpace(text) == "" {
		return parsedInbound{}, DropEmptyText
	}
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return parsedInbound{}, DropBadText
	}
	var ts int64
	if json.Unmarshal(data["timestamp"], &ts) != nil || ts <= 0 {
		if json.Unmarshal(env["timestamp"], &ts) != nil || ts <= 0 {
			return parsedInbound{}, DropBadTime
		}
	}
	var name string
	_ = json.Unmarshal(env["sourceName"], &name)
	out := parsedInbound{uuid: uuid, name: cleanName(name), ts: ts, text: text}
	if len(text) > MaxInboundText {
		out.text, out.tooLong = "", true
	}
	return out, ""
}

// cleanName strips control characters and cuts the display name.
func cleanName(s string) string {
	if !utf8.ValidString(s) {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			continue
		}
		if n >= MaxInboundName {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

type dedupeKey struct {
	uuid string
	ts   int64
}

// Inbox is the bounded in-memory queue between signal-cli and Core. It keeps
// at most InboxCap updates, drops the oldest first, keeps nothing while no
// consumer has polled within InboxPresenceTTL, and never writes anywhere.
type Inbox struct {
	now func() time.Time

	mu       sync.Mutex
	lastID   int64
	q        []InboundUpdate
	seen     map[dedupeKey]struct{}
	order    []dedupeKey // ring of seen keys, oldest first
	lastPoll time.Time
	changed  chan struct{}
	offered  uint64
	dropped  map[DropReason]uint64
	timer    *time.Timer
	done     chan struct{}
	closed   bool
}

// NewInbox returns an empty queue. now may be nil (time.Now). The first id is
// derived from the start time, so ids of a later start are higher than every
// id of an earlier one; the cursor Core stores can therefore only move
// forward across a restart.
func NewInbox(now func() time.Time) *Inbox {
	if now == nil {
		now = time.Now
	}
	return &Inbox{
		now:     now,
		lastID:  now().UnixMilli() << inboxIDShift,
		seen:    map[dedupeKey]struct{}{},
		changed: make(chan struct{}),
		dropped: map[DropReason]uint64{},
		done:    make(chan struct{}),
	}
}

func (in *Inbox) drop(r DropReason) { in.dropped[r]++ }

// Drop counts a message that was not offered, for a reason decided outside
// the Inbox.
func (in *Inbox) Drop(r DropReason) {
	in.mu.Lock()
	in.drop(r)
	in.mu.Unlock()
}

func (in *Inbox) hasConsumerLocked() bool {
	return !in.lastPoll.IsZero() && in.now().Sub(in.lastPoll) <= InboxPresenceTTL
}

// OfferLine parses one "receive" line and queues it when it is a plain text
// message of account. The caller has checked that the account is ready.
func (in *Inbox) OfferLine(line []byte, account, aci string) {
	in.mu.Lock()
	if in.closed || !in.hasConsumerLocked() {
		in.drop(DropNoConsumer)
		in.mu.Unlock()
		return
	}
	in.mu.Unlock()
	p, reason := parseReceive(line, account, aci)
	in.mu.Lock()
	defer in.mu.Unlock()
	if reason != "" {
		in.drop(reason)
		return
	}
	in.offerLocked(p)
}

func (in *Inbox) offerLocked(p parsedInbound) {
	if in.closed || !in.hasConsumerLocked() {
		in.drop(DropNoConsumer)
		return
	}
	k := dedupeKey{p.uuid, p.ts}
	if _, dup := in.seen[k]; dup {
		in.drop(DropDuplicate)
		return
	}
	in.seen[k] = struct{}{}
	in.order = append(in.order, k)
	if len(in.order) > inboxDedupe {
		delete(in.seen, in.order[0])
		in.order = append(in.order[:0], in.order[1:]...)
	}
	in.lastID++
	u := InboundUpdate{ID: in.lastID, UUID: p.uuid, Name: p.name, TimestampMS: p.ts, Text: p.text, TooLong: p.tooLong}
	if p.tooLong {
		in.drop(DropTooLong)
	}
	if len(in.q) >= InboxCap {
		in.q = append(in.q[:0], in.q[1:]...)
		in.drop(DropOverflow)
	}
	in.q = append(in.q, u)
	in.offered++
	close(in.changed)
	in.changed = make(chan struct{})
}

// Poll returns the updates with an id of at least offset, waiting up to wait
// for the first one. Updates below offset are freed: offset is the id after
// the last update the caller has taken over, the same cursor Telegram uses.
// At most MaxUpdatesBatch updates are returned. A poll counts as the consumer
// being present for InboxPresenceTTL.
func (in *Inbox) Poll(ctx context.Context, offset int64, wait time.Duration) []InboundUpdate {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	in.mu.Lock()
	in.touchLocked()
	for {
		n := 0
		for n < len(in.q) && in.q[n].ID < offset {
			n++
		}
		if n > 0 {
			in.q = append(in.q[:0], in.q[n:]...)
		}
		if len(in.q) > 0 || wait <= 0 || in.closed {
			out := append([]InboundUpdate(nil), in.q[:min(len(in.q), MaxUpdatesBatch)]...)
			in.touchLocked()
			in.mu.Unlock()
			return out
		}
		ch := in.changed
		in.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			in.mu.Lock()
			in.touchLocked()
			in.mu.Unlock()
			return nil
		case <-ctx.Done():
			return nil
		case <-in.done:
			return nil
		}
		in.mu.Lock()
	}
}

// touchLocked records a consumer and arms the timer that empties the queue
// when the consumer goes away.
func (in *Inbox) touchLocked() {
	in.lastPoll = in.now()
	if in.timer == nil {
		in.timer = time.AfterFunc(InboxPresenceTTL+time.Second, in.expire)
	} else {
		in.timer.Reset(InboxPresenceTTL + time.Second)
	}
}

// expire empties the queue when no consumer has polled for InboxPresenceTTL.
func (in *Inbox) expire() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.hasConsumerLocked() {
		in.q = nil
	}
}

// Close wakes every waiting poll and stops the queue from taking text.
func (in *Inbox) Close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.closed {
		return
	}
	in.closed = true
	in.q = nil
	close(in.done)
	if in.timer != nil {
		in.timer.Stop()
	}
}

// Stats returns the counters. They carry no content.
func (in *Inbox) Stats() InboundStats {
	in.mu.Lock()
	defer in.mu.Unlock()
	st := InboundStats{Queued: len(in.q), Offered: in.offered}
	if len(in.dropped) > 0 {
		st.Dropped = make(map[string]uint64, len(in.dropped))
		for k, v := range in.dropped {
			st.Dropped[string(k)] = v
		}
	}
	return st
}
