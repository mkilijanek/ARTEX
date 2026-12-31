package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Task attribution of recorded traffic (GHSA-g4mw-cg56-22h8, #842).
//
// Every exchange carries the task it was recorded for (exchanges.task_id; 0 =
// none). The recording proxy is shared by every task, so the task is named by
// the client: a task's in-process tools reach the proxy through TaskProxyAddr,
// whose userinfo is a marker ("artex-task:<task id>.<mac>") that only this
// process can mint. The marker rides in Proxy-Authorization on the CONNECT (or
// on a plain-HTTP request), is never forwarded or stored (stripForwardHeaders,
// sanitizeRequestHead), and binds the client connection, so every request
// inside an intercepted tunnel inherits it. A missing or invalid marker leaves
// the exchange unattributed; it never refuses the request.
//
// Agent reads are scoped by the task their call acts for (SetReadScope): the
// traffic tools see only that task's exchanges and refuse a call that acts for
// no task, and ReadEvidence refuses to copy another task's exchange into a
// finding. Unattributed exchanges (recorded before this change, by a shared
// producer such as the browser MCP, or by the operator) are not visible to
// agents at all: fail closed. The panel reads the whole store as before.

// TaskProxyUser is the proxy username of a task attribution marker.
const TaskProxyUser = "artex-task"

// TaskScope returns the task a call acts for, or 0 when it acts for none.
type TaskScope func(context.Context) int64

type taskScopeKey struct{}

// WithTaskScope marks ctx as acting for taskID in traffic reads, for runs that
// act for a task without being one of its runs (a reporter triggered by one of
// the task's findings).
func WithTaskScope(ctx context.Context, taskID int64) context.Context {
	if taskID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, taskScopeKey{}, taskID)
}

// TaskScopeFrom returns the task set by WithTaskScope, or 0.
func TaskScopeFrom(ctx context.Context) int64 {
	id, _ := ctx.Value(taskScopeKey{}).(int64)
	return id
}

var (
	errTrafficNotInTask = errors.New("traffic record is not available in this task")
	errTrafficNoTask    = errors.New("traffic tools require a task context; no task is attached to this call")
)

// SetReadScope installs the function that names the task an agent call acts
// for. Until it is set every agent tool call is refused.
func (t *Traffic) SetReadScope(scope TaskScope) {
	if scope == nil {
		t.readScope.Store(nil)
		return
	}
	t.readScope.Store(&scope)
}

// readTask returns the task ctx acts for, or 0.
func (t *Traffic) readTask(ctx context.Context) int64 {
	p := t.readScope.Load()
	if p == nil || *p == nil {
		return 0
	}
	if id := (*p)(ctx); id > 0 {
		return id
	}
	return 0
}

// toolTask is readTask for an agent tool call, which must act for a task.
func (t *Traffic) toolTask(ctx context.Context) (int64, error) {
	if id := t.readTask(ctx); id > 0 {
		return id, nil
	}
	return 0, errTrafficNoTask
}

// exchangeInTask reports whether exchange id was recorded for taskID.
func (t *Traffic) exchangeInTask(id string, taskID int64) error {
	var owner int64
	err := t.db.QueryRow(`SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return errTrafficNotInTask
	}
	if err != nil {
		return err
	}
	if taskID <= 0 || owner != taskID {
		return errTrafficNotInTask
	}
	return nil
}

// blobInTask reports whether a blob is a body of an exchange of taskID.
func (t *Traffic) blobInTask(hash string, taskID int64) error {
	var one int
	err := t.db.QueryRow(`SELECT 1 FROM blob_refs r JOIN exchanges e ON e.id=r.exchange_id WHERE r.hash=? AND e.task_id=? AND e.task_id>0 LIMIT 1`, hash, taskID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errTrafficNotInTask
	}
	return err
}

// TaskProxyAddr is ProxyAddr carrying the attribution marker of taskID, for the
// in-process tools of that task. taskID <= 0, or a store opened without a key,
// returns ProxyAddr unchanged. The result holds a credential of this process:
// it must not be logged or shown to a model (RedactProxyAddr).
func (t *Traffic) TaskProxyAddr(taskID int64) string {
	addr := t.ProxyAddr()
	if taskID <= 0 || len(t.taskKey) == 0 {
		return addr
	}
	u, err := url.Parse(addr)
	if err != nil {
		return addr
	}
	id := strconv.FormatInt(taskID, 10)
	u.User = url.UserPassword(TaskProxyUser, id+"."+t.taskMAC(id))
	return u.String()
}

// RedactProxyAddr drops the userinfo of a proxy URL for display.
func RedactProxyAddr(addr string) string {
	u, err := url.Parse(addr)
	if err != nil || u.User == nil {
		return addr
	}
	u.User = nil
	return u.String()
}

func (t *Traffic) taskMAC(id string) string {
	m := hmac.New(sha256.New, t.taskKey)
	m.Write([]byte("artex-traffic-task:" + id))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// markerTask returns the task named by a valid attribution marker in a
// Proxy-Authorization value, or 0.
func (t *Traffic) markerTask(proxyAuthorization string) int64 {
	if len(t.taskKey) == 0 {
		return 0
	}
	scheme, cred, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return 0
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return 0
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || user != TaskProxyUser {
		return 0
	}
	id, mac, ok := strings.Cut(pass, ".")
	if !ok {
		return 0
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		return 0
	}
	if subtle.ConstantTimeCompare([]byte(mac), []byte(t.taskMAC(id))) != 1 {
		return 0
	}
	return n
}

// flowTask returns the task an observed request is recorded for. A CONNECT
// binds its marker to the client connection (and an unmarked CONNECT clears
// it); a request inside an intercepted tunnel inherits the connection's task
// and a Proxy-Authorization header inside the tunnel is ignored (it was sent to
// the target, not to the proxy); a plain-HTTP proxy request names its own.
func (t *Traffic) flowTask(f *mproxy.Flow) int64 {
	marker := t.markerTask(f.Request.Header.Get("Proxy-Authorization"))
	var conn *mproxy.ClientConn
	if f.ConnContext != nil {
		conn = f.ConnContext.ClientConn
	}
	if f.Request.Method == "CONNECT" {
		if conn != nil {
			if marker > 0 {
				t.connTask.Store(conn.Id, marker)
			} else {
				t.connTask.Delete(conn.Id)
			}
		}
		return marker
	}
	if conn != nil && conn.Tls {
		if v, ok := t.connTask.Load(conn.Id); ok {
			return v.(int64)
		}
		return 0
	}
	return marker
}

// ensureExchangeTaskID adds exchanges.task_id to an index created before task
// attribution, and its index. The change is additive and detected from the
// table itself, so it needs no version number: rows that predate it read 0
// (unattributed, hidden from agents), and a build without the column ignores
// it, since every statement names its columns (its new rows default to 0).
func ensureExchangeTaskID(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "task_id" {
			has = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !has {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchanges ADD COLUMN task_id INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	_, err = conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_task ON exchanges(task_id, ts)`)
	return err
}
