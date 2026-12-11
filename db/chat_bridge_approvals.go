package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Storage of the remote approvals of a chat bridge (migration 5009, ADR 0017 phase S6).
//
// A row says that one pending interception request was offered to one chat, and holds the keyed hash of the one-time
// code that chat needs to allow it. The security-relevant steps (count a wrong code, accept a right one) are single
// statements, so two concurrent guesses cannot get more attempts than the limit and a code cannot be used twice.

// ChatBridgeApproval is one offer of a pending request to a chat.
type ChatBridgeApproval struct {
	ID        int64
	Kind      string
	PendingID int64
	ChatID    string
	// CodeHMAC is the keyed hash of the code; the code itself is never stored.
	CodeHMAC  []byte
	MessageID string
	Attempts  int
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

const approvalKeyBytes = 32

// ChatBridgeApprovalKey returns the key of a bridge for code hashes and approver references, creating it on first use.
// The key is not part of ChatBridge: it is read here and nowhere else. A missing bridge is ErrChatBridgeNotFound.
func (d *DB) ChatBridgeApprovalKey(ctx context.Context, kind string) ([]byte, error) {
	fresh := make([]byte, approvalKeyBytes)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	var key []byte
	err := d.QueryRowContext(ctx, `UPDATE chat_bridges SET approval_key = COALESCE(approval_key, $2)
WHERE kind=$1 RETURNING approval_key`, kind, fresh).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChatBridgeNotFound
	}
	if err != nil {
		return nil, err
	}
	return key, nil
}

// CreateChatBridgeApproval records that a request was offered to a chat. A second offer of the same request to the
// same chat (a repeated push) is refused with created == false and changes nothing, so a code is issued once.
func (d *DB) CreateChatBridgeApproval(ctx context.Context, a *ChatBridgeApproval) (created bool, err error) {
	err = d.QueryRowContext(ctx, `INSERT INTO chat_bridge_approvals(kind, pending_id, chat_id, code_hmac, expires_at)
VALUES($1, $2, $3, $4, $5)
ON CONFLICT (kind, pending_id, chat_id) DO NOTHING
RETURNING id, created_at`, a.Kind, a.PendingID, a.ChatID, a.CodeHMAC, a.ExpiresAt).Scan(&a.ID, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SetChatBridgeApprovalMessage remembers the id of the message that carries the buttons, to edit it later.
func (d *DB) SetChatBridgeApprovalMessage(ctx context.Context, id int64, messageID string) error {
	_, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET message_id=$2 WHERE id=$1`, id, messageID)
	return err
}

// DeleteChatBridgeApproval removes an offer that could not be delivered.
func (d *DB) DeleteChatBridgeApproval(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM chat_bridge_approvals WHERE id=$1`, id)
	return err
}

// ChatBridgeApprovalFor returns the offer of a request to a chat, or nil when that chat was not offered it. The lookup
// is by chat as well as request: a chat can only ever find its own offers.
func (d *DB) ChatBridgeApprovalFor(ctx context.Context, kind string, pendingID int64, chatID string) (*ChatBridgeApproval, error) {
	var a ChatBridgeApproval
	err := d.QueryRowContext(ctx, `SELECT id, kind, pending_id, chat_id, code_hmac, message_id, attempts, created_at, expires_at, used_at
FROM chat_bridge_approvals WHERE kind=$1 AND pending_id=$2 AND chat_id=$3`, kind, pendingID, chatID).Scan(
		&a.ID, &a.Kind, &a.PendingID, &a.ChatID, &a.CodeHMAC, &a.MessageID, &a.Attempts, &a.CreatedAt, &a.ExpiresAt, &a.UsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// CountWrongApprovalCode counts a wrong code against an offer that is still open and returns the attempts used. ok is
// false when the offer cannot take another attempt (used, expired, or already at max): the caller then reports a dead
// code, not a wrong one.
func (d *DB) CountWrongApprovalCode(ctx context.Context, id int64, max int) (attempts int, ok bool, err error) {
	err = d.QueryRowContext(ctx, `UPDATE chat_bridge_approvals SET attempts=attempts+1
WHERE id=$1 AND used_at IS NULL AND attempts<$2 AND expires_at>NOW() RETURNING attempts`, id, max).Scan(&attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return attempts, err == nil, err
}

// UseApprovalCode marks an offer used. It succeeds once: for an offer that is unused, unexpired and below max
// attempts. A false result means the code is dead, whatever it was.
func (d *DB) UseApprovalCode(ctx context.Context, id int64, max int) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET used_at=NOW()
WHERE id=$1 AND used_at IS NULL AND attempts<$2 AND expires_at>NOW()`, id, max)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// RevokeChatBridgeApprovals deletes the offers of a bridge that were not used and whose chat is no longer in keep. It
// runs when the approval list of a bridge changes, so a chat that was removed cannot use a code it already holds.
func (d *DB) RevokeChatBridgeApprovals(ctx context.Context, kind string, keep []string) error {
	if keep == nil {
		keep = []string{}
	}
	raw, err := json.Marshal(keep)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `DELETE FROM chat_bridge_approvals
WHERE kind=$1 AND used_at IS NULL AND chat_id NOT IN (SELECT jsonb_array_elements_text($2::jsonb))`, kind, string(raw))
	return err
}

// PruneChatBridgeApprovals deletes offers that expired more than a day ago.
func (d *DB) PruneChatBridgeApprovals(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `DELETE FROM chat_bridge_approvals WHERE expires_at < NOW() - INTERVAL '1 day'`)
	return err
}
