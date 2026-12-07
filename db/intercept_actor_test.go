package db

import (
	"database/sql"
	"strings"
	"testing"
)

// ADR 0017 phase A0: a human decision records its channel and approver reference in the same statement that settles it.
func TestInterceptDecisionActorIsRecorded(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	create := func(t *testing.T, audit *InterceptAudit) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, "actor-test", "test", "Write", []byte(`{}`), "[Model] confirm", audit)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	columns := func(t *testing.T, id int64) (via, ref sql.NullString) {
		t.Helper()
		if err := d.QueryRow(`SELECT decided_via, approver_ref FROM intercept_pending WHERE id=$1`, id).Scan(&via, &ref); err != nil {
			t.Fatal(err)
		}
		return via, ref
	}
	const ref = "0123456789abcdef0123456789abcdef"

	t.Run("chat decision lands in the columns and the audit", func(t *testing.T) {
		id := create(t, &InterceptAudit{Correlation: "exact", InitialAction: "ask", ExecutionStatus: "not_started"})
		ok, err := d.ResolveInterceptBy(id, "allowed", "allow", "approved from chat", InterceptActor{Via: "chat:signal", ApproverRef: ref})
		if err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		via, got := columns(t, id)
		if via.String != "chat:signal" || got.String != ref {
			t.Fatalf("columns = %q %q", via.String, got.String)
		}
		detail, err := d.GetInterceptDetail(id)
		if err != nil || detail == nil || detail.Audit == nil {
			t.Fatalf("detail: %+v %v", detail, err)
		}
		if detail.Audit.DecidedVia != "chat:signal" || detail.Audit.ApproverRef != ref || detail.Audit.EffectiveAction != "allow" {
			t.Fatalf("audit = %+v", detail.Audit)
		}
		// decision_source keeps its meaning: the approvals list filters on it.
		if detail.DecisionSource == "chat:signal" {
			t.Fatal("decision_source was overwritten")
		}
	})
	t.Run("row without an audit still records the actor", func(t *testing.T) {
		id := create(t, nil)
		if ok, err := d.ResolveInterceptBy(id, "denied", "deny", "denied from chat", InterceptActor{Via: "chat:signal-group", ApproverRef: ref}); err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		if via, got := columns(t, id); via.String != "chat:signal-group" || got.String != ref {
			t.Fatalf("columns = %q %q", via.String, got.String)
		}
	})
	t.Run("web has a channel and no approver", func(t *testing.T) {
		id := create(t, nil)
		if ok, err := d.ResolveInterceptBy(id, "allowed", "allow", "web", InterceptActor{Via: "web"}); err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		if via, got := columns(t, id); via.String != "web" || got.Valid {
			t.Fatalf("columns = %+v %+v", via, got)
		}
	})
	t.Run("timeouts and the plain call record nobody", func(t *testing.T) {
		id := create(t, nil)
		if ok, err := d.ResolveIntercept(id, "timeout", "deny", "timed out"); err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		if via, got := columns(t, id); via.Valid || got.Valid {
			t.Fatalf("columns = %+v %+v", via, got)
		}
	})
	t.Run("a second decision cannot rewrite the actor", func(t *testing.T) {
		id := create(t, nil)
		if ok, err := d.ResolveInterceptBy(id, "allowed", "allow", "first", InterceptActor{Via: "chat:signal", ApproverRef: ref}); err != nil || !ok {
			t.Fatalf("first: %v %v", ok, err)
		}
		if ok, err := d.ResolveInterceptBy(id, "denied", "deny", "second", InterceptActor{Via: "web"}); err != nil || ok {
			t.Fatalf("second: %v %v", ok, err)
		}
		if via, got := columns(t, id); via.String != "chat:signal" || got.String != ref {
			t.Fatalf("columns = %q %q", via.String, got.String)
		}
	})
	t.Run("oversized actor is refused and the request stays pending", func(t *testing.T) {
		id := create(t, nil)
		if _, err := d.ResolveInterceptBy(id, "allowed", "allow", "x", InterceptActor{Via: strings.Repeat("v", 33)}); err == nil {
			t.Fatal("long channel accepted")
		}
		if _, err := d.ResolveInterceptBy(id, "allowed", "allow", "x", InterceptActor{Via: "web", ApproverRef: strings.Repeat("a", 129)}); err == nil {
			t.Fatal("long reference accepted")
		}
		var status string
		if err := d.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, id).Scan(&status); err != nil || status != "pending" {
			t.Fatalf("status = %q %v", status, err)
		}
	})
}
