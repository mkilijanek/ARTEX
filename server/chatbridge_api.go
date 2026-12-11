package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
)

// HTTP API of the inbound chat bridges. A bridge is addressed by its transport
// kind; v1 has one bot per deployment, so there is one row per kind.
//
// The routes return a masked bot token and accept a new one, and they decide
// who may drive ARTEX from a chat, so they are administrator routes
// (docs/design-analyst-accounts.md classifies routes later; with one operator
// account today, that is the logged-in operator). Like the Signal routes they
// take the token from the Authorization header only, and every request with a
// body or a POST must be JSON, so a cross-site form cannot reach them.
func (s *Server) chatBridgeRoute(h http.HandlerFunc) http.HandlerFunc {
	return s.requireBearerHeader(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == http.MethodPost || r.Method == http.MethodPut || r.ContentLength != 0) && !jsonMediaType(r) {
			writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		h(w, r)
	})
}

func (s *Server) registerChatBridgeRoutes(rt *router) {
	rt.Route("GET /api/chat-bridges", routeAdmin, s.chatBridgeRoute(s.chatBridgeList))
	rt.Route("PUT /api/chat-bridges/{kind}", routeAdmin, s.chatBridgeRoute(s.chatBridgeSave))
	rt.Route("POST /api/chat-bridges/{kind}/test", routeAdmin, s.chatBridgeRoute(s.chatBridgeTest))
}

// chatBridgeDTO is the external form of a bridge. Config is masked: the bot
// token comes back as a masked hint, and sending that hint back unchanged
// keeps the stored token (same convention as notification channels).
type chatBridgeDTO struct {
	Kind         string           `json:"kind"`
	Configured   bool             `json:"configured"`
	Enabled      bool             `json:"enabled"`
	Config       map[string]any   `json:"config"`
	AllowedChats []string         `json:"allowed_chats"`
	AllowedUsers []string         `json:"allowed_users"`
	ShareText    bool             `json:"share_text"`
	SecretKeys   []string         `json:"secret_keys"`
	Status       chatBridgeStatus `json:"status"`
	// UnknownSenders are the senders a silent bridge (Signal) turned away
	// since it started, newest first, minus those allowed since. The id is the
	// full account UUID so the operator can allow it; the route is
	// administrator-only. Empty for a bridge that answers strangers.
	UnknownSenders []chatbridge.UnknownSender `json:"unknown_senders"`
	// ApprovalChats are the allowed one-to-one chats that get pending approvals and may decide them (off: empty).
	// ApprovalExcerpt adds a filtered excerpt of the tool input to a push; off, a push is fixed wording.
	// ApprovalNotes are the recent reasons a push was withheld (an identity that changed).
	ApprovalChats   []string                 `json:"approval_chats"`
	ApprovalExcerpt bool                     `json:"approval_excerpt"`
	ApprovalNotes   []chatBridgeApprovalNote `json:"approval_notes"`
	// ApprovalMode says how the transport decides: "buttons" or "code".
	ApprovalMode string     `json:"approval_mode"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

type chatBridgeRequest struct {
	Enabled      *bool          `json:"enabled"`
	Config       map[string]any `json:"config"`
	AllowedChats *[]string      `json:"allowed_chats"`
	AllowedUsers *[]string      `json:"allowed_users"`
	ShareText    *bool          `json:"share_text"`
	// ApprovalChats must be a subset of the allowed chats; ApprovalExcerpt is the per-bridge excerpt setting.
	ApprovalChats   *[]string `json:"approval_chats"`
	ApprovalExcerpt *bool     `json:"approval_excerpt"`
}

func (s *Server) chatBridgeDTO(kind string, b *db.ChatBridge) chatBridgeDTO {
	tr, _ := chatbridge.Get(kind)
	out := chatBridgeDTO{
		Kind:         kind,
		Config:       map[string]any{},
		AllowedChats: []string{},
		AllowedUsers: []string{},
		SecretKeys:   tr.SecretKeys(),
		Status:       s.chatBridges.Status(kind),

		UnknownSenders: []chatbridge.UnknownSender{},
		ApprovalChats:  []string{},
		ApprovalNotes:  s.chatBridges.ApprovalNotes(kind),
		ApprovalMode:   "code",
	}
	if _, buttons := tr.(chatbridge.Interactive); buttons {
		out.ApprovalMode = "buttons"
	}
	if out.ApprovalNotes == nil {
		out.ApprovalNotes = []chatBridgeApprovalNote{}
	}
	if b == nil {
		return out
	}
	for _, u := range s.chatBridges.Unknown(kind) {
		if !slices.Contains(b.AllowedChats, u.ID) {
			out.UnknownSenders = append(out.UnknownSenders, u)
		}
	}
	var cfg map[string]any
	_ = json.Unmarshal(b.Config, &cfg)
	out.Configured = true
	out.Enabled = b.Enabled
	out.Config = chatbridge.MaskConfig(kind, cfg)
	out.AllowedChats = b.AllowedChats
	out.AllowedUsers = b.AllowedUsers
	out.ShareText = b.ShareText
	out.ApprovalChats = b.ApprovalChats
	out.ApprovalExcerpt = b.ApprovalExcerpt
	updated := b.UpdatedAt
	out.UpdatedAt = &updated
	return out
}

// chatBridgeKind reads and checks the {kind} path value.
func chatBridgeKind(w http.ResponseWriter, r *http.Request) (chatbridge.Transport, bool) {
	kind := r.PathValue("kind")
	tr, ok := chatbridge.Get(kind)
	if !ok {
		writeErr(w, 404, fmt.Sprintf("unknown chat bridge %q, available: %s", kind, strings.Join(chatbridge.Kinds(), ", ")))
		return nil, false
	}
	return tr, true
}

func (s *Server) chatBridgeList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out := []chatBridgeDTO{}
	for _, kind := range chatbridge.Kinds() {
		b, err := pg.ChatBridgeByKind(r.Context(), kind)
		if err != nil && !errors.Is(err, db.ErrChatBridgeNotFound) {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, s.chatBridgeDTO(kind, b))
	}
	writeJSON(w, 200, out)
}

func (s *Server) chatBridgeSave(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tr, ok := chatBridgeKind(w, r)
	if !ok {
		return
	}
	kind := tr.Kind()
	var req chatBridgeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "request body is not valid JSON: "+err.Error())
		return
	}

	stored, err := pg.ChatBridgeByKind(r.Context(), kind)
	if err != nil && !errors.Is(err, db.ErrChatBridgeNotFound) {
		writeErr(w, 500, err.Error())
		return
	}
	storedCfg := map[string]any{}
	allowed, users := []string{}, []string{}
	enabled, share := false, false
	approval, excerpt := []string{}, false
	if stored != nil {
		approval, excerpt = stored.ApprovalChats, stored.ApprovalExcerpt
		_ = json.Unmarshal(stored.Config, &storedCfg)
		allowed, users = stored.AllowedChats, stored.AllowedUsers
		enabled, share = stored.Enabled, stored.ShareText
	}

	cfg := storedCfg
	if req.Config != nil {
		cfg, err = chatbridge.PrepareConfigUpdate(kind, storedCfg, req.Config)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.AllowedChats != nil {
		allowed, err = chatbridge.NormalizeAllowedChats(tr, *req.AllowedChats)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.AllowedUsers != nil {
		users, err = chatbridge.NormalizeAllowedUsers(tr, *req.AllowedUsers)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.ShareText != nil {
		share = *req.ShareText
	}
	if req.ApprovalExcerpt != nil {
		excerpt = *req.ApprovalExcerpt
	}
	if req.ApprovalChats != nil {
		approval = *req.ApprovalChats
	}
	// The approval list is a subset of the allowed chats and holds one-to-one chats only: a chat that left the allow
	// list leaves the approval list in the same save, and a group can never be put on it.
	approval, err = normalizeApprovalChats(kind, approval, allowed, req.ApprovalChats != nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A disabled bridge may hold a partial configuration (the form is saved
	// before the token is at hand); an enabled one must be complete. A
	// transport with no credential has nothing partial: its settings are
	// checked on every save, so a field meant for another transport is
	// never stored.
	if enabled || cfgHas(cfg, tr.SecretKeys()) || len(tr.SecretKeys()) == 0 {
		if err := tr.Validate(cfg); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Update ids are per bot: a new token makes the old cursor meaningless,
	// so it is cleared in the same statement that stores the token.
	saved, err := pg.SaveChatBridge(r.Context(), &db.ChatBridge{Kind: kind, Enabled: enabled, Config: raw, AllowedChats: allowed, AllowedUsers: users, ShareText: share, ApprovalChats: approval, ApprovalExcerpt: excerpt}, secretsChanged(tr, storedCfg, cfg))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// A chat that left the approval list cannot use a code it already holds.
	if err := pg.RevokeChatBridgeApprovals(r.Context(), kind, approval); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.chatBridges.Reload(kind)
	writeJSON(w, 200, s.chatBridgeDTO(kind, saved))
}

// chatBridgeTest asks the chat app which bot the stored configuration
// belongs to. It checks the token without sending any message.
func (s *Server) chatBridgeTest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tr, ok := chatBridgeKind(w, r)
	if !ok {
		return
	}
	b, err := pg.ChatBridgeByKind(r.Context(), tr.Kind())
	if errors.Is(err, db.ErrChatBridgeNotFound) {
		if tr.Kind() == chatbridge.KindTelegram {
			writeErr(w, 400, "save the bot token first")
		} else {
			writeErr(w, 400, "save the settings first")
		}
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var cfg map[string]any
	_ = json.Unmarshal(b.Config, &cfg)
	if err := tr.Validate(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	start := time.Now()
	me, err := tr.Identity(r.Context(), cfg)
	if err != nil {
		// Transport errors are already free of the token (see chatbridge.telegramTransport.call).
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "bot": me, "latency_ms": time.Since(start).Milliseconds()})
}

func cfgHas(cfg map[string]any, keys []string) bool {
	for _, k := range keys {
		if s, _ := cfg[k].(string); strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

func secretsChanged(tr chatbridge.Transport, before, after map[string]any) bool {
	for _, k := range tr.SecretKeys() {
		if fmt.Sprint(before[k]) != fmt.Sprint(after[k]) {
			return true
		}
	}
	return false
}

// normalizeApprovalChats checks the approval list of a save. When the client sent a list (explicit), an entry outside
// the allowed chats or a group is an error the client can fix. When it did not, entries that are no longer allowed
// are dropped quietly: removing a chat from the allow list also removes it here.
func normalizeApprovalChats(kind string, list, allowed []string, explicit bool) ([]string, error) {
	out := []string{}
	for _, raw := range list {
		id := strings.TrimSpace(raw)
		if id == "" || slices.Contains(out, id) {
			continue
		}
		if !slices.Contains(allowed, id) {
			if explicit {
				return nil, fmt.Errorf("approval chat %q must be one of the allowed chats", id)
			}
			continue
		}
		if !privateChatID(kind, id) {
			return nil, fmt.Errorf("approval chat %q is not a one-to-one chat: approvals from groups are not supported", id)
		}
		out = append(out, id)
	}
	return out, nil
}
