package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// Remote approvals (issue #9, ADR 0017 sections 2.7, phase S6): a pending interception request is pushed to the
// one-to-one chats on a bridge's approval list, and a person decides it from there.
//
// The model of the whole feature, in one place:
//
//   - Fixed wording. The push names the request, the task, the tool and the rule. It carries tool input only when the
//     bridge's approval_excerpt is on, and then filtered, shortened and marked as untrusted.
//   - One code per (request, chat). Eight characters from crypto/rand, shown only in the push (Signal: in the text,
//     Telegram: inside the Allow button), stored only as a keyed hash. Valid for the earlier of ten minutes and the
//     request's own timeout, for three wrong tries, and once.
//   - Deny needs no code. It is the safe direction; it still needs the chat to have been offered the request.
//   - The decision is Interceptor.Decide, the call the web uses, with the chat as the actor. Whoever decides first wins:
//     a second decision, from the web, from another chat or by timeout, finds the row settled and is told so. A request
//     that nobody decides ends the way it always did; a push that fails changes nothing.
//   - Platform-tool approvals are administrator-only in the web UI and are never offered to a chat.
//   - Nothing here is logged with a code, a hash or a tool input. Ids of Signal accounts are shortened (chatBridgeLogID).

const (
	// approvalCodeTTL is the longest a code lives (ADR 0017 section 0, answer 8). A request with a shorter timeout
	// of its own shortens it.
	approvalCodeTTL = 10 * time.Minute
	// approvalMaxAttempts is how many wrong codes kill a code.
	approvalMaxAttempts = 3
	approvalCodeLen     = 8
	// approvalCodeAlphabet has 32 characters and none that can be mistaken for another (no 0, O, 1, I).
	approvalCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	// approvalExcerptRunes caps the tool-input excerpt of a push.
	approvalExcerptRunes = 200
	// Callback data of the Telegram buttons: "ap:a:<id>:<code>" allows, "ap:d:<id>" blocks. Telegram limits it to 64 bytes.
	approvalCallbackPrefix = "ap:"
	approvalNotesKept      = 10
)

// ChatBridgeApprovalNote is a reason a push was not made, for the UI ("identity changed").
type chatBridgeApprovalNote struct {
	Chat   string    `json:"chat"` // shortened, never the full account id
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// approvalAlphabetSize guards the modulo-free draw below: a draw of 5 random bits indexes the alphabet evenly only
// when it has exactly 32 characters.
const approvalAlphabetSize = 1 << 5

func newApprovalCode() (string, error) {
	if len(approvalCodeAlphabet) != approvalAlphabetSize {
		return "", errors.New("approval alphabet has the wrong size")
	}
	raw := make([]byte, approvalCodeLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, approvalCodeLen)
	for i, b := range raw {
		out[i] = approvalCodeAlphabet[b&(approvalAlphabetSize-1)]
	}
	return string(out), nil
}

// normalizeApprovalCode accepts the code as typed: any case, with spaces or dashes. It reports false for anything that
// cannot be a code.
func normalizeApprovalCode(s string) (string, bool) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(s))
	if len(s) != approvalCodeLen {
		return "", false
	}
	for _, c := range s {
		if !strings.ContainsRune(approvalCodeAlphabet, c) {
			return "", false
		}
	}
	return s, true
}

// approvalCodeHMAC binds the code to the bridge key, the request and the chat: a code copied into another chat, or
// onto another request, hashes differently.
func approvalCodeHMAC(key []byte, pendingID int64, chatID, code string) []byte {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "artex/chatbridge-approval/v1\x00%d\x00%s\x00%s", pendingID, chatID, code)
	return m.Sum(nil)
}

// approvalTTL is the life of a code for a request that waits for timeout (zero: no timeout of its own).
func approvalTTL(timeout time.Duration) time.Duration {
	if timeout > 0 && timeout < approvalCodeTTL {
		return timeout
	}
	return approvalCodeTTL
}

// approvalChatsOf returns the chats a bridge may push to and take decisions from: on the approval list, still
// allowed, and one-to-one.
func approvalChatsOf(kind string, b *db.ChatBridge) []string {
	var out []string
	for _, c := range b.ApprovalChats {
		if slices.Contains(b.AllowedChats, c) && privateChatID(kind, c) {
			out = append(out, c)
		}
	}
	return out
}

// privateChatID tells a one-to-one chat id from a group id where the id alone says so: a Telegram group has a negative
// number. A Signal chat is an account UUID, which is one-to-one by construction in this version.
func privateChatID(kind, id string) bool {
	if kind == chatbridge.KindTelegram {
		n, err := strconv.ParseInt(id, 10, 64)
		return err == nil && n > 0
	}
	return true
}

func (r *chatBridgeRunner) noteApproval(kind, chat, reason string) {
	st := r.get(kind)
	r.mu.Lock()
	defer r.mu.Unlock()
	st.approvalNotes = append(st.approvalNotes, chatBridgeApprovalNote{Chat: chatBridgeLogID(kind, chat), Reason: reason, At: time.Now()})
	if len(st.approvalNotes) > approvalNotesKept {
		st.approvalNotes = st.approvalNotes[len(st.approvalNotes)-approvalNotesKept:]
	}
}

// ApprovalNotes returns the recent reasons a push was withheld, newest last.
func (r *chatBridgeRunner) ApprovalNotes(kind string) []chatBridgeApprovalNote {
	if r == nil {
		return nil
	}
	st := r.get(kind)
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(st.approvalNotes)
}

// offerApproval is the Interceptor callback: it offers a request that waits for a person to every bridge. It never
// changes the request; anything that goes wrong here leaves it to decide in the web UI or by its own timeout.
func (s *Server) offerApproval(info intercept.PendingInfo) {
	if s.chatBridges == nil || s.chatBridges.pg == nil || isPlatformApprovalTool(info.ToolName) {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Minute)
	defer cancel()
	for _, kind := range chatbridge.Kinds() {
		s.offerApprovalTo(ctx, kind, info)
	}
	if err := s.chatBridges.pg.PruneChatBridgeApprovals(ctx); err != nil {
		log.Printf("[chatbridge] prune expired approvals: %T", err)
	}
}

func (s *Server) offerApprovalTo(ctx context.Context, kind string, info intercept.PendingInfo) {
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, kind)
	if err != nil {
		return
	}
	chats := approvalChatsOf(kind, b)
	if len(chats) == 0 {
		return
	}
	tag := chatBridgeLogTag(kind)
	pg := s.chatBridges.pg
	key, err := pg.ChatBridgeApprovalKey(ctx, kind)
	if err != nil {
		log.Printf("%s approval key: %T", tag, err)
		return
	}
	for _, chat := range chats {
		if ic, ok := tr.(chatbridge.IdentityChecker); ok {
			state, err := ic.IdentityTrust(ctx, cfg, chat)
			switch {
			case err != nil:
				s.chatBridges.noteApproval(kind, chat, "the identity could not be checked, so no approval was offered")
				log.Printf("%s approval #%d not offered to chat %s: identity check failed (%T)", tag, info.ID, chatBridgeLogID(kind, chat), err)
				continue
			case state != chatbridge.TrustTrusted:
				s.chatBridges.noteApproval(kind, chat, "identity "+string(state)+": verify the safety number on the phone, then decide in ARTEX")
				log.Printf("%s approval #%d not offered to chat %s: identity %s", tag, info.ID, chatBridgeLogID(kind, chat), state)
				continue
			}
		}
		code, err := newApprovalCode()
		if err != nil {
			log.Printf("%s approval code: %T", tag, err)
			return
		}
		ttl := approvalTTL(info.Timeout)
		row := &db.ChatBridgeApproval{
			Kind: kind, PendingID: info.ID, ChatID: chat,
			CodeHMAC:  approvalCodeHMAC(key, info.ID, chat, code),
			ExpiresAt: time.Now().Add(ttl),
		}
		created, err := pg.CreateChatBridgeApproval(ctx, row)
		if err != nil || !created {
			if err != nil {
				log.Printf("%s record approval #%d: %T", tag, info.ID, err)
			}
			continue
		}
		text, offerAllow := s.approvalText(ctx, kind, b, info, code, ttl)
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		var sendErr error
		if it, ok := tr.(chatbridge.Interactive); ok {
			var msgID string
			buttons := []chatbridge.Button{{Text: "Block", Data: fmt.Sprintf("%sd:%d", approvalCallbackPrefix, info.ID)}}
			if offerAllow {
				buttons = append([]chatbridge.Button{{Text: "Allow", Data: fmt.Sprintf("%sa:%d:%s", approvalCallbackPrefix, info.ID, code)}}, buttons...)
			}
			msgID, sendErr = it.SendButtons(sendCtx, cfg, chat, text, [][]chatbridge.Button{buttons})
			if sendErr == nil && msgID != "" {
				_ = pg.SetChatBridgeApprovalMessage(ctx, row.ID, msgID)
			}
		} else {
			sendErr = tr.Send(sendCtx, cfg, chat, text)
		}
		cancel()
		if sendErr != nil {
			// Nothing was delivered, so the code is of no use to anybody: drop the row. The error class only: a
			// transport error must not be able to echo the message.
			_ = pg.DeleteChatBridgeApproval(ctx, row.ID)
			log.Printf("%s approval #%d not delivered to chat %s: %T", tag, info.ID, chatBridgeLogID(kind, chat), sendErr)
			continue
		}
		log.Printf("%s approval #%d offered to chat %s", tag, info.ID, chatBridgeLogID(kind, chat))
	}
}

// approvalExcerptIncompleteNote is said when the excerpt is not the whole input (GHSA-6rjm): Allow is then not offered
// in the chat, only Block.
const approvalExcerptIncompleteNote = "The excerpt is incomplete (values masked, code dropped or text cut), so Allow is not offered here. Allow in ARTEX, or block here."

// approvalInputNotShownNote is said when the excerpt is off: the push shows no input, so Allow is not offered in the
// chat, only Block (GHSA-3p4r-g8cg-6r5m).
const approvalInputNotShownNote = "The tool input is not shown here, so Allow is not offered. Review it and allow in ARTEX, or block here."

// approvalText is the push. Fixed wording; the excerpt is added only for a bridge that turned it on. The code is in
// the text of a transport without buttons and inside the Allow button of one with buttons. offerAllow is false when
// the push does not show the whole input (excerpt off, GHSA-3p4r; excerpt incomplete, GHSA-6rjm): the push then
// offers Block only and points to the approvals page.
func (s *Server) approvalText(ctx context.Context, kind string, b *db.ChatBridge, info intercept.PendingInfo, code string, ttl time.Duration) (text string, offerAllow bool) {
	// Nobody allows what they have not seen: without the excerpt the input is not shown.
	offerAllow = b.ApprovalExcerpt
	var t strings.Builder
	fmt.Fprintf(&t, "ARTEX approval #%d", info.ID)
	if info.TaskID != "" {
		if task, ok := s.m.Task(info.TaskID); ok {
			fmt.Fprintf(&t, " (task #%s %s)", task.ID, s.bridgeTaskTitle(task, false))
		} else {
			fmt.Fprintf(&t, " (task #%s)", chatbridge.SafeText(oneLine(info.TaskID), nil, 12))
		}
	}
	fmt.Fprintf(&t, "\nTool: %s", chatbridge.SafeText(oneLine(info.ToolName), nil, 40))
	if d, err := s.chatBridges.pg.GetInterceptDetail(info.ID); err == nil && d != nil && strings.TrimSpace(d.RuleName) != "" {
		fmt.Fprintf(&t, "\nRule: %s", chatbridge.SafeText(oneLine(d.RuleName), nil, 60))
	}
	if b.ApprovalExcerpt {
		var secrets []string
		if info.TaskID != "" {
			secrets = s.bridgeTaskSecrets(info.TaskID)
		}
		// Masked on the JSON structure (GHSA-hx8x); an input that cannot be masked that way is not shown at all.
		ex, complete := chatbridge.ApprovalExcerpt(info.Input, secrets, approvalExcerptRunes)
		if ex != "" {
			fmt.Fprintf(&t, "\nInput (written by the model, shortened, do not trust it): <<%s>>", ex)
		} else {
			t.WriteString("\nInput: not shown, it cannot be filtered safely. Open ARTEX to see it.")
		}
		// A bidi override or a zero-width character makes the chat show something else than the tool receives.
		if !complete || !plainVisible(string(info.Input)) {
			offerAllow = false
			t.WriteString("\n" + approvalExcerptIncompleteNote)
		}
	} else {
		t.WriteString("\n" + approvalInputNotShownNote)
	}
	if tr, ok := s.chatBridges.transport(kind); ok {
		_, buttons := tr.(chatbridge.Interactive)
		switch {
		case buttons && offerAllow:
			t.WriteString("\nAllow or block with the buttons below.")
		case buttons:
			t.WriteString("\nBlock with the button below.")
		case offerAllow:
			fmt.Fprintf(&t, "\nAllow: /allow %d %s\nBlock: /deny %d", info.ID, code, info.ID)
		default:
			fmt.Fprintf(&t, "\nBlock: /deny %d", info.ID)
		}
	}
	fmt.Fprintf(&t, "\nExpires in %d min.", max(1, int((ttl+30*time.Second)/time.Minute)))
	if !offerAllow {
		if link := s.bridgeApprovalsLink(); link != "" {
			t.WriteString(" Decide: " + link)
		}
	}
	if info.TaskID != "" {
		if link := s.bridgeTaskLink(info.TaskID); link != "" {
			t.WriteString(" Details: " + link)
		}
	}
	return t.String(), offerAllow
}

// plainVisible reports whether s is valid UTF-8 without control or format characters (bidi overrides, zero-width
// characters), so what a chat shows is what the tool receives. JSON escapes such as \u202e are visible text.
func plainVisible(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// bridgeApprovalsLink is the approvals page of the web UI, or "" without a public address.
func (s *Server) bridgeApprovalsLink() string {
	base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG()))
	if base == "" {
		return ""
	}
	return base + "/system/intercept/approvals"
}

// Replies of the decision path. A request the chat was not offered, a request that does not exist and a bridge that is
// off all get the same answer, so the bot cannot be used to find out which request ids exist.
const (
	approvalReplyNone    = "There is no open approval #%d for this chat. Decide in ARTEX."
	approvalReplyDone    = "Approval #%d was already decided. Nothing changed."
	approvalReplyDead    = "The code for approval #%d is no longer valid (expired, used or too many wrong codes). Decide in ARTEX."
	approvalReplyWrong   = "Wrong code for approval #%d (%d of %d tries used)."
	approvalReplyLocked  = "Wrong code for approval #%d. That was the last try: the code is dead. Decide in ARTEX."
	approvalReplyTrust   = "Approval #%d is blocked: the safety number of this chat changed or is not trusted. Verify it in Signal, then decide in ARTEX."
	approvalReplyBadForm = "Usage: /allow <id> <code> or /deny <id>. The id and the code are in the approval message."
	approvalReplyFailed  = "Approval #%d could not be recorded. Nothing was decided; decide in ARTEX."
)

// approvalOutcome is what a decision attempt did, for the reply and for tests.
type approvalOutcome int

const (
	approvalNone approvalOutcome = iota
	approvalDecided
	approvalAlready
	approvalDead
	approvalWrong
	approvalBlocked
	approvalError
)

// chatApproval is the one decision path, for a typed command and for a button. allow=false needs no code.
func (s *Server) chatApproval(ctx context.Context, req chatbridge.Request, pendingID int64, allow bool, rawCode string) (string, approvalOutcome) {
	tag := chatBridgeLogTag(req.Kind)
	none := fmt.Sprintf(approvalReplyNone, pendingID)
	if pendingID <= 0 || s.chatBridges == nil {
		return none, approvalNone
	}
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, req.Kind)
	if err != nil {
		return none, approvalNone
	}
	// The chat is the sender, the chat is one-to-one, and the chat is on the approval list: nothing else decides.
	if req.ChatType != chatbridge.ChatTypePrivate || req.UserID == "" || req.UserID != req.ChatID ||
		!slices.Contains(approvalChatsOf(req.Kind, b), req.ChatID) {
		return none, approvalNone
	}
	pg := s.chatBridges.pg
	row, err := pg.ChatBridgeApprovalFor(ctx, req.Kind, pendingID, req.ChatID)
	if err != nil {
		log.Printf("%s read approval #%d: %T", tag, pendingID, err)
		return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
	}
	if row == nil {
		return none, approvalNone
	}
	p, err := pg.GetInterceptPending(pendingID)
	if err != nil {
		log.Printf("%s read pending #%d: %T", tag, pendingID, err)
		return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
	}
	if p == nil || isPlatformApprovalTool(p.ToolName) {
		return none, approvalNone
	}
	if p.Status != "pending" {
		return fmt.Sprintf(approvalReplyDone, pendingID), approvalAlready
	}
	key, err := pg.ChatBridgeApprovalKey(ctx, req.Kind)
	if err != nil {
		log.Printf("%s approval key: %T", tag, err)
		return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
	}

	if allow {
		if ic, ok := tr.(chatbridge.IdentityChecker); ok {
			if state, err := ic.IdentityTrust(ctx, cfg, req.ChatID); err != nil || state != chatbridge.TrustTrusted {
				s.chatBridges.noteApproval(req.Kind, req.ChatID, "an allow was refused: the identity is not trusted")
				log.Printf("%s approval #%d: allow from chat %s refused, identity not trusted", tag, pendingID, chatBridgeLogID(req.Kind, req.ChatID))
				return fmt.Sprintf(approvalReplyTrust, pendingID), approvalBlocked
			}
		}
		code, wellFormed := normalizeApprovalCode(rawCode)
		if !wellFormed || !hmac.Equal(approvalCodeHMAC(key, pendingID, req.ChatID, code), row.CodeHMAC) {
			attempts, open, err := pg.CountWrongApprovalCode(ctx, row.ID, approvalMaxAttempts)
			switch {
			case err != nil:
				return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
			case !open:
				return fmt.Sprintf(approvalReplyDead, pendingID), approvalDead
			case attempts >= approvalMaxAttempts:
				log.Printf("%s approval #%d: code locked after %d wrong tries (chat %s)", tag, pendingID, attempts, chatBridgeLogID(req.Kind, req.ChatID))
				return fmt.Sprintf(approvalReplyLocked, pendingID), approvalDead
			}
			return fmt.Sprintf(approvalReplyWrong, pendingID, attempts, approvalMaxAttempts), approvalWrong
		}
		used, err := pg.UseApprovalCode(ctx, row.ID, approvalMaxAttempts)
		if err != nil {
			return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
		}
		if !used {
			return fmt.Sprintf(approvalReplyDead, pendingID), approvalDead
		}
	}

	actor := intercept.Actor{
		Via:         intercept.ViaSignal,
		ApproverRef: intercept.ApproverRef(key, req.UserID),
		ChatRef:     intercept.ChatRef(key, req.ChatID),
		ApprovalID:  row.ID,
	}
	if req.Kind == chatbridge.KindTelegram {
		actor.Via = intercept.ViaTelegram
	}
	if err := s.m.interceptor.Decide(pendingID, allow, actor); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			return fmt.Sprintf(approvalReplyDone, pendingID), approvalAlready
		}
		log.Printf("%s approval #%d: decision refused: %T", tag, pendingID, err)
		return fmt.Sprintf(approvalReplyFailed, pendingID), approvalError
	}
	word := "blocked"
	if allow {
		word = "allowed"
	}
	log.Printf("%s approval #%d %s from chat %s", tag, pendingID, word, chatBridgeLogID(req.Kind, req.ChatID))
	return fmt.Sprintf("Approval #%d: %s.", pendingID, word), approvalDecided
}

// bridgeAllow and bridgeDeny are the typed commands of a transport without buttons.
func (s *Server) bridgeAllow(ctx context.Context, req chatbridge.Request) string {
	fields := strings.Fields(req.Args)
	if len(fields) != 2 {
		return approvalReplyBadForm
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(fields[0], "#"), 10, 64)
	if err != nil || id <= 0 {
		return approvalReplyBadForm
	}
	reply, _ := s.chatApproval(ctx, req, id, true, fields[1])
	return reply
}

func (s *Server) bridgeDeny(ctx context.Context, req chatbridge.Request) string {
	fields := strings.Fields(req.Args)
	if len(fields) != 1 {
		return approvalReplyBadForm
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(fields[0], "#"), 10, 64)
	if err != nil || id <= 0 {
		return approvalReplyBadForm
	}
	reply, _ := s.chatApproval(ctx, req, id, false, "")
	return reply
}

// bridgeApprovalCallback handles a press on the Allow or Block button of a push. A button that no longer works is
// edited into the reason, which also removes it.
func (s *Server) bridgeApprovalCallback(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	data, ok := strings.CutPrefix(req.Args, approvalCallbackPrefix)
	if !ok {
		return chatbridge.CallbackReply{Toast: "This button no longer works."}
	}
	parts := strings.Split(data, ":")
	if len(parts) < 2 || (parts[0] != "a" && parts[0] != "d") || (parts[0] == "a" && len(parts) != 3) || (parts[0] == "d" && len(parts) != 2) {
		return chatbridge.CallbackReply{Toast: "This button no longer works."}
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return chatbridge.CallbackReply{Toast: "This button no longer works."}
	}
	code := ""
	if parts[0] == "a" {
		code = parts[2]
	}
	reply, outcome := s.chatApproval(ctx, req, id, parts[0] == "a", code)
	switch outcome {
	case approvalWrong, approvalError, approvalBlocked:
		return chatbridge.CallbackReply{Toast: reply}
	}
	return chatbridge.CallbackReply{Toast: reply, Edit: reply}
}
