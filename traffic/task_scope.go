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
	"slices"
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

// TaskScope returns the tasks a call acts for, and whether it is scoped at all.
// A scoped call with no task reads nothing (fail closed); an unscoped call is
// the panel or an operator conversation.
type TaskScope func(context.Context) (tasks []int64, scoped bool)

type taskScopeKey struct{}

// WithTaskScope marks ctx as acting for tasks in traffic reads (none: scoped to
// nothing). For callers without a server-side scope, such as tests.
func WithTaskScope(ctx context.Context, tasks ...int64) context.Context {
	return context.WithValue(ctx, taskScopeKey{}, append([]int64{}, tasks...))
}

// TaskScopeFrom returns the tasks set by WithTaskScope and whether it was set.
func TaskScopeFrom(ctx context.Context) ([]int64, bool) {
	ids, ok := ctx.Value(taskScopeKey{}).([]int64)
	return ids, ok
}

var (
	errTrafficNotInTask = errors.New("traffic record is not available in this task")
	errTrafficNoTask    = errors.New("traffic tools require a task context; no task is attached to this call")
)

// SetReadScope installs the function that names the tasks an agent call acts
// for. Until it is set every agent tool call is refused.
func (t *Traffic) SetReadScope(scope TaskScope) {
	if scope == nil {
		t.readScope.Store(nil)
		return
	}
	t.readScope.Store(&scope)
}

// readTasks returns the positive task ids ctx acts for and whether it is scoped.
// Without a read scope installed nothing is scoped: the agent tools refuse
// every call (toolTasks) and evidence reads are the panel's.
func (t *Traffic) readTasks(ctx context.Context) ([]int64, bool) {
	p := t.readScope.Load()
	if p == nil || *p == nil {
		return nil, false
	}
	ids, scoped := (*p)(ctx)
	if !scoped {
		return nil, false
	}
	var out []int64
	for _, id := range ids {
		if id > 0 && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, true
}

// toolTasks is readTasks for an agent tool call, which must act for a task.
func (t *Traffic) toolTasks(ctx context.Context) ([]int64, error) {
	if ids, scoped := t.readTasks(ctx); scoped && len(ids) > 0 {
		return ids, nil
	}
	return nil, errTrafficNoTask
}

// taskIn is the SQL condition "<col> is one of tasks" and its arguments.
func taskIn(col string, tasks []int64) (string, []any) {
	args := make([]any, len(tasks))
	for i, id := range tasks {
		args[i] = id
	}
	return col + ` IN (` + strings.TrimSuffix(strings.Repeat("?,", len(tasks)), ",") + `)`, args
}

// exchangeInTask reports whether exchange id was recorded for one of tasks.
func (t *Traffic) exchangeInTask(id string, tasks []int64) error {
	var owner int64
	err := t.db.QueryRow(`SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return errTrafficNotInTask
	}
	if err != nil {
		return err
	}
	if owner <= 0 || !slices.Contains(tasks, owner) {
		return errTrafficNotInTask
	}
	return nil
}

// blobInTask reports whether a blob is a body of an exchange of one of tasks.
func (t *Traffic) blobInTask(hash string, tasks []int64) error {
	if len(tasks) == 0 {
		return errTrafficNotInTask
	}
	cond, args := taskIn("e.task_id", tasks)
	var one int
	err := t.db.QueryRow(`SELECT 1 FROM blob_refs r JOIN exchanges e ON e.id=r.exchange_id WHERE r.hash=? AND e.task_id>0 AND `+cond+` LIMIT 1`, append([]any{hash}, args...)...).Scan(&one)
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

// callProxyAddr is ProxyAddr carrying the marker of one custom-tool call of taskID
// (0 = no task): "<task id>.<mac>.<call>", the mac covering both. The recorder
// protects the exchanges of that connection (redact.go). "" when the store has no key.
func (t *Traffic) callProxyAddr(taskID int64, call string) string {
	if len(t.taskKey) == 0 {
		return ""
	}
	u, err := url.Parse(t.ProxyAddr())
	if err != nil {
		return ""
	}
	if taskID < 0 {
		taskID = 0
	}
	id := strconv.FormatInt(taskID, 10)
	u.User = url.UserPassword(TaskProxyUser, id+"."+t.callMAC(id, call)+"."+call)
	return u.String()
}

func (t *Traffic) callMAC(id, call string) string {
	m := hmac.New(sha256.New, t.taskKey)
	m.Write([]byte("artex-traffic-call:" + id + ":" + call))
	return hex.EncodeToString(m.Sum(nil)[:16])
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

// mark is what an attribution marker names: the task (0 = none) and the custom-tool
// call (redact.go; "" = none) of the connection.
type mark struct {
	task int64
	call string
}

// markerTask returns the task named by a valid attribution marker in a
// Proxy-Authorization value, or 0.
func (t *Traffic) markerTask(proxyAuthorization string) int64 {
	return t.parseMark(proxyAuthorization).task
}

// parseMark returns what a valid attribution marker in a Proxy-Authorization
// value names, or the zero mark.
func (t *Traffic) parseMark(proxyAuthorization string) mark {
	if len(t.taskKey) == 0 {
		return mark{}
	}
	scheme, cred, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return mark{}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return mark{}
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || user != TaskProxyUser {
		return mark{}
	}
	parts := strings.Split(pass, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return mark{}
	}
	id, mac := parts[0], parts[1]
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != id {
		return mark{}
	}
	if len(parts) == 2 {
		if n == 0 || subtle.ConstantTimeCompare([]byte(mac), []byte(t.taskMAC(id))) != 1 {
			return mark{}
		}
		return mark{task: n}
	}
	call := parts[2]
	if !validCallID(call) || subtle.ConstantTimeCompare([]byte(mac), []byte(t.callMAC(id, call))) != 1 {
		return mark{}
	}
	return mark{task: n, call: call}
}

// flowTask returns the task an observed request is recorded for. A CONNECT
// binds its marker to the client connection (and an unmarked CONNECT clears
// it); a request inside an intercepted tunnel inherits the connection's task
// and a Proxy-Authorization header inside the tunnel is ignored (it was sent to
// the target, not to the proxy); a plain-HTTP proxy request names its own.
func (t *Traffic) flowTask(f *mproxy.Flow) mark {
	marker := t.parseMark(f.Request.Header.Get("Proxy-Authorization"))
	var conn *mproxy.ClientConn
	if f.ConnContext != nil {
		conn = f.ConnContext.ClientConn
	}
	if f.Request.Method == "CONNECT" {
		if conn != nil {
			if marker != (mark{}) {
				t.connTask.Store(conn.Id, marker)
			} else {
				t.connTask.Delete(conn.Id)
			}
		}
		return marker
	}
	if conn != nil && conn.Tls {
		if v, ok := t.connTask.Load(conn.Id); ok {
			return v.(mark)
		}
		return mark{}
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
