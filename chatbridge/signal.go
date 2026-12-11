package chatbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mkilijanek/artex/notify"
)

// KindSignal is the Signal transport (ADR 0017). It talks to the artex-signal
// sidecar over the private socket the notifications already use: GET
// /v1/updates for what arrived, POST /v2/send for replies. The account is the
// one linked and confirmed under System, Notifications; there is no token and
// no address to configure here.
//
// NOT VERIFIED ON A LIVE ACCOUNT: that signal-cli delivers the messages the
// sidecar parses, and that it accepts an account UUID as the recipient of a
// reply. Both rest on the signal-cli v0.14.10 manual. See docs/chat-bridge.md,
// "Check Signal with your own number".
const KindSignal = "signal"

const (
	signalPollWindow   = 25 * time.Second
	signalClientWindow = signalPollWindow + 15*time.Second
	// signalInboundLimit is the longest inbound text, in bytes. The sidecar
	// already refuses more; Core checks again because the sidecar parses
	// hostile input.
	signalInboundLimit = 4096
	// signalOutboundLimit is the longest reply, in bytes. Conservative against
	// Signal's long-text threshold (not verified), the same value as the
	// notification channel.
	signalOutboundLimit = 2000
	// signalMaxFuture is how far ahead of Core's clock a sender's timestamp
	// may be. The sender controls it.
	signalMaxFuture = 5 * time.Minute
	// signalNameRunes caps the display name of a sender.
	signalNameRunes = 64
	// signalBodyLimit caps a sidecar answer: 50 updates of 4096 bytes fit.
	signalBodyLimit = 1 << 20
	// signalRateLimitWait is the pause after the service reports a rate limit.
	signalRateLimitWait = 30 * time.Second
)

// signalUUIDRe is the canonical, lower-case form of an account UUID.
var signalUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var (
	signalNumberTextRe = regexp.MustCompile(`\+?[1-9][0-9]{6,14}`)
	signalUUIDTextRe   = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
)

// signalTransport is stateless like the others; the two functions are seams
// for tests. The zero value uses the real socket and the confirmed account.
type signalTransport struct {
	client  func(timeout time.Duration) (*http.Client, error)
	account func(ctx context.Context) (string, error)
	// noWait asks the sidecar not to wait for an update (tests).
	noWait bool
}

func (signalTransport) Kind() string { return KindSignal }

// Nothing in the configuration is a credential, and nothing decides where one
// would be sent. Non-nil, so the API renders [] and not null.
func (signalTransport) SecretKeys() []string      { return []string{} }
func (signalTransport) DestinationKeys() []string { return []string{} }

// Validate accepts only refuse_reply. Anything else is refused, so a field
// meant for another transport (a token, an API address) is never stored here.
func (signalTransport) Validate(cfg map[string]any) error {
	for k, v := range cfg {
		if k != "refuse_reply" {
			return fmt.Errorf("unknown setting %q: the Signal bot has only refuse_reply", k)
		}
		if _, ok := v.(bool); !ok {
			return errors.New("refuse_reply must be true or false")
		}
	}
	return nil
}

func (signalTransport) ValidateChatID(id string) error {
	if !signalUUIDRe.MatchString(id) {
		return errors.New("a Signal chat is the sender's account UUID in lower case, for example 123e4567-e89b-42d3-a456-426614174000; a phone number is not accepted because numbers can be reassigned (the UUID of a sender who wrote to the bot is listed in System → Chat Bot)")
	}
	return nil
}

// Groups are not supported yet (ADR 0017, phase G1), so there is no user
// allowlist.
func (signalTransport) ValidateUserID(string) error {
	return errors.New("the Signal bot serves one-to-one chats only; there is no user allowlist")
}

// ConfigureRouter makes strangers silent (unless refuse_reply is on), limits
// each allowed sender and refuses a timestamp far in the future.
func (signalTransport) ConfigureRouter(r *Router, cfg map[string]any) {
	refuse, _ := cfg["refuse_reply"].(bool)
	r.Silent = !refuse
	r.Limit = NewRateLimiter(DefaultRatePerMinute, DefaultRateBurst, nil)
	r.MaxFuture = signalMaxFuture
}

func (t signalTransport) httpClient(timeout time.Duration) (*http.Client, error) {
	if t.client != nil {
		return t.client(timeout)
	}
	return notify.NewSignalSocketClient(timeout)
}

func (t signalTransport) confirmedAccount(ctx context.Context) (string, error) {
	if t.account != nil {
		return t.account(ctx)
	}
	return notify.SignalConfirmedAccount(ctx)
}

// signalScrub removes phone numbers and account UUIDs from a text that came
// from a lower layer before it becomes an error shown in the UI or a log.
func signalScrub(s string) string {
	s = signalNumberTextRe.ReplaceAllString(s, "…")
	s = signalUUIDTextRe.ReplaceAllString(s, "…")
	return notify.OneLine(s, 200)
}

// call runs one request against the sidecar. A non-2xx answer becomes an
// error carrying the sidecar's scrubbed error text; 429 becomes a
// RetryAfterError.
func (t signalTransport) call(ctx context.Context, timeout time.Duration, method, path string, query url.Values, body any, okStatus int, result any) error {
	cl, err := t.httpClient(timeout)
	if err != nil {
		return err
	}
	defer cl.CloseIdleConnections()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	u := "http://signal" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New(signalScrub("Signal service: " + err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, signalBodyLimit+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Signal service: the answer could not be read")
	}
	if len(raw) > signalBodyLimit {
		return errors.New("Signal service: the answer is too large")
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return &RetryAfterError{After: signalRateLimitWait, Msg: "Signal service: rate limited by Signal, waiting before the next call"}
	}
	if resp.StatusCode != okStatus {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			return fmt.Errorf("Signal service: unexpected answer (HTTP %d)", resp.StatusCode)
		}
		return fmt.Errorf("Signal service: %s (HTTP %d)", signalScrub(e.Error), resp.StatusCode)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return errors.New("Signal service: the answer is not the expected JSON")
	}
	return nil
}

// Identity reports the confirmed account, masked, and checks that the sidecar
// answers. It fails closed when the account is not linked and confirmed. The
// number never leaves this function unmasked.
func (t signalTransport) Identity(ctx context.Context, _ map[string]any) (Identity, error) {
	number, err := t.confirmedAccount(ctx)
	if err != nil {
		return Identity{}, errors.New(signalScrub(err.Error()))
	}
	var about struct {
		Service string `json:"service"`
		State   string `json:"state"`
	}
	if err := t.call(ctx, 10*time.Second, http.MethodGet, "/v1/about", nil, nil, http.StatusOK, &about); err != nil {
		return Identity{}, err
	}
	masked := notify.SignalMaskNumber(number)
	return Identity{ID: masked, Name: "Signal " + masked}, nil
}

// IdentityTrust asks the sidecar for the trust state of the account chatID. It is the only place the state is read; an
// unreachable sidecar or an answer outside the three states is an error, never "trusted".
//
// NOT VERIFIED on a live account: what signal-cli reports after a key change (see docs/chat-bridge.md).
func (t signalTransport) IdentityTrust(ctx context.Context, _ map[string]any, chatID string) (Trust, error) {
	if err := t.ValidateChatID(chatID); err != nil {
		return TrustUnknown, errors.New("the account is not a Signal account UUID")
	}
	var ans struct {
		State string `json:"state"`
	}
	q := url.Values{"uuid": {chatID}}
	if err := t.call(ctx, 15*time.Second, http.MethodGet, "/v1/identity", q, nil, http.StatusOK, &ans); err != nil {
		return TrustUnknown, err
	}
	switch Trust(ans.State) {
	case TrustTrusted, TrustChanged, TrustUnknown:
		return Trust(ans.State), nil
	}
	return TrustUnknown, errors.New("Signal service: the identity answer is not one of the known states")
}

func (t signalTransport) waitSeconds() int {
	if t.noWait {
		return 0
	}
	return int(signalPollWindow / time.Second)
}

// signalUpdatesAnswer is the body of GET /v1/updates.
type signalUpdatesAnswer struct {
	Updates []struct {
		ID          int64  `json:"id"`
		UUID        string `json:"uuid"`
		Name        string `json:"name"`
		TimestampMS int64  `json:"timestamp_ms"`
		Text        string `json:"text"`
		TooLong     bool   `json:"too_long"`
	} `json:"updates"`
}

// Poll asks the sidecar for the messages with an id of at least offset (the
// id after the last one already taken over) and waits up to the poll window.
//
// Everything in the answer is untrusted: the UUID is checked again, lengths
// are capped again and the timestamp is taken as the sender's claim. An
// update that fails a check is not dropped from the answer but returned
// without text, so the cursor still moves past it and the sidecar does not
// offer it again.
func (t signalTransport) Poll(ctx context.Context, _ map[string]any, offset int64) ([]Update, error) {
	var ans signalUpdatesAnswer
	q := url.Values{"offset": {strconv.FormatInt(max(offset, 0), 10)}, "wait": {strconv.Itoa(t.waitSeconds())}}
	if err := t.call(ctx, signalClientWindow, http.MethodGet, "/v1/updates", q, nil, http.StatusOK, &ans); err != nil {
		return nil, err
	}
	out := make([]Update, 0, len(ans.Updates))
	for _, u := range ans.Updates {
		if u.ID < offset || u.ID <= 0 {
			continue // already taken over, or not an id
		}
		up := Update{ID: u.ID}
		switch {
		case !signalUUIDRe.MatchString(u.UUID):
			// no sender to attribute: nothing to do but move the cursor
		case u.TooLong:
			up.ChatID, up.ChatType, up.UserID, up.UserName, up.TooLong = u.UUID, ChatTypePrivate, u.UUID, signalName(u.Name), true
			up.Date = signalDate(u.TimestampMS)
		case len(u.Text) > signalInboundLimit || !utf8.ValidString(u.Text) || strings.ContainsRune(u.Text, 0):
			up.ChatID, up.ChatType, up.UserID, up.UserName, up.TooLong = u.UUID, ChatTypePrivate, u.UUID, signalName(u.Name), len(u.Text) > signalInboundLimit
			up.Date = signalDate(u.TimestampMS)
		default:
			up.ChatID, up.ChatType, up.UserID, up.UserName, up.Text = u.UUID, ChatTypePrivate, u.UUID, signalName(u.Name), u.Text
			up.Date = signalDate(u.TimestampMS)
		}
		out = append(out, up)
	}
	return out, nil
}

// signalDate is the sender's timestamp as a time. A missing or absurd value
// becomes the epoch, which the router treats as stale: the zero time would
// skip its age check.
func signalDate(ms int64) time.Time {
	if ms <= 0 || ms > 1<<45 {
		return time.Unix(0, 0)
	}
	return time.UnixMilli(ms)
}

// signalName cleans a display name: no control characters, at most
// signalNameRunes runes. It is shown, never decided on.
func signalName(s string) string {
	if !utf8.ValidString(s) {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			continue
		}
		if n >= signalNameRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// Send delivers one plain-text message to the account UUID chatID. The text
// is cut to signalOutboundLimit bytes on a character boundary and never split
// into several messages; the full text stays in ARTEX behind a link.
func (t signalTransport) Send(ctx context.Context, _ map[string]any, chatID, text string) error {
	if err := t.ValidateChatID(chatID); err != nil {
		return errors.New("the recipient is not a Signal account UUID")
	}
	number, err := t.confirmedAccount(ctx)
	if err != nil {
		return errors.New(signalScrub(err.Error()))
	}
	body := map[string]any{
		"number":     number,
		"recipients": []string{chatID},
		"message":    cutBytes(text, signalOutboundLimit),
		"text_mode":  "normal",
	}
	var res struct {
		Timestamp string `json:"timestamp"`
		Errors    *struct {
			Recipients []json.RawMessage `json:"recipients"`
		} `json:"errors"`
	}
	if err := t.call(ctx, 30*time.Second, http.MethodPost, "/v2/send", nil, body, http.StatusCreated, &res); err != nil {
		return err
	}
	if res.Errors != nil && len(res.Errors.Recipients) > 0 {
		return errors.New("Signal service: the message was not delivered to the recipient")
	}
	return nil
}

// cutBytes cuts s to at most n bytes without splitting a character, marking
// the cut with an ellipsis that fits inside n.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const mark = "…"
	cut := n - len(mark)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + mark
}
