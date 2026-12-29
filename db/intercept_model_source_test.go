package db

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
)

// #768: the model judge writes reasons starting with ModelReasonPrefix ("[model]"), while the classifier
// looked for "[Model]", so every judge decision was stored as decision_source 'unknown'.

func TestInterceptSourceClassifiesTheModelPrefixInAnyCase(t *testing.T) {
	for _, tc := range []struct {
		rule   int64
		reason string
		want   string
	}{
		{0, ModelReasonPrefix + " deny", "model"},
		{0, "[Model] legacy prefix", "model"},
		{0, "[MODEL] shouted", "model"},
		{0, "[model]", "model"},
		{0, "[model", "unknown"},
		{0, "model said no", "unknown"},
		{0, " [model] leading space", "unknown"},
		{0, "", "unknown"},
		{7, ModelReasonPrefix + " a rule row is a rule row", "rule"},
		{7, "rule message", "rule"},
	} {
		if got := interceptSource(tc.rule, tc.reason); got != tc.want {
			t.Errorf("interceptSource(%d, %q) = %q, want %q", tc.rule, tc.reason, got, tc.want)
		}
	}
}

type sourceFixture struct {
	d     *DB
	scope string
	rule  int64
}

func newSourceFixture(t *testing.T) *sourceFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	f := &sourceFixture{d: d, scope: "model-source-" + t.Name()}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, f.scope) })
	rule, err := d.CreateInterceptRule("model source fixture", "tool_name", "string", "Bash", "deny", "fixture", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	f.rule = rule.ID
	return f
}

// add inserts a decided row; stored, when not "-", overwrites decision_source afterwards (a row written
// before #768, or before the column existed).
func (f *sourceFixture) add(t *testing.T, withRule bool, reason, stored string) int64 {
	t.Helper()
	var rule int64
	if withRule {
		rule = f.rule
	}
	id, err := f.d.CreateDecidedIntercept(rule, 0, f.scope, "test", "Bash", []byte(`{}`), "denied", reason)
	if err != nil {
		t.Fatal(err)
	}
	if stored != "-" {
		if _, err := f.d.Exec(`UPDATE intercept_pending SET decision_source=$2 WHERE id=$1`, id, stored); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func (f *sourceFixture) stored(t *testing.T, id int64) string {
	t.Helper()
	var s string
	if err := f.d.QueryRow(`SELECT decision_source FROM intercept_pending WHERE id=$1`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// listed returns id -> listed decision source for every row of the scope, and the ids each filter value
// returns, with the total the filter reports.
func (f *sourceFixture) check(t *testing.T, want map[int64]string) {
	t.Helper()
	rows, total, err := f.d.ListTaskInterceptsPage(f.scope, 1, 100, InterceptApprovalFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, r := range rows {
		got[r.ID] = r.DecisionSource
	}
	if total != len(want) || !maps.Equal(got, want) {
		t.Fatalf("listed sources %v (total %d), want %v", got, total, want)
	}
	for _, source := range []string{"model", "rule", "unknown"} {
		rows, total, err := f.d.ListTaskInterceptsPage(f.scope, 1, 100, InterceptApprovalFilter{DecisionSource: source})
		if err != nil {
			t.Fatal(err)
		}
		var ids, wantIDs []int64
		for _, r := range rows {
			ids = append(ids, r.ID)
			if r.DecisionSource != source {
				t.Fatalf("filter %s returned row %d listed as %s", source, r.ID, r.DecisionSource)
			}
		}
		for id, s := range want {
			if s == source {
				wantIDs = append(wantIDs, id)
			}
		}
		slices.Sort(ids)
		slices.Sort(wantIDs)
		if total != len(wantIDs) || !slices.Equal(ids, wantIDs) {
			t.Fatalf("filter %s: ids %v total %d, want %v", source, ids, total, wantIDs)
		}
	}
}

// The write path stores 'model' for the judge's reason, in any case; rule and other rows keep their source.
func TestInterceptModelSourceWritePath(t *testing.T) {
	f := newSourceFixture(t)
	for _, tc := range []struct {
		rule   bool
		reason string
		want   string
	}{
		{false, ModelReasonPrefix + " deny: fixture", "model"},
		{false, "[Model] fixture", "model"},
		{false, "legacy reason", "unknown"},
		{true, ModelReasonPrefix + " looks like a model reason", "rule"},
	} {
		id := f.add(t, tc.rule, tc.reason, "-")
		if got := f.stored(t, id); got != tc.want {
			t.Errorf("reason %q rule %v: stored %q, want %q", tc.reason, tc.rule, got, tc.want)
		}
	}
}

// Rows stored before #768 as 'unknown' list and filter as 'model' when they have no rule and a model reason;
// a rule row and a non-model reason stay what they are; nothing is rewritten.
func TestInterceptModelSourceReadPathCoversLegacyRows(t *testing.T) {
	f := newSourceFixture(t)
	want := map[int64]string{
		f.add(t, false, ModelReasonPrefix+" deny: misfiled before #768", "unknown"): "model",
		f.add(t, false, "[Model] capital prefix", "unknown"):                        "model",
		f.add(t, false, "[MODEL] shouted", "unknown"):                               "model",
		f.add(t, false, ModelReasonPrefix+" legacy row without a source", ""):       "model",
		f.add(t, false, "legacy reason", "unknown"):                                 "unknown",
		f.add(t, false, "model said no", "unknown"):                                 "unknown",
		f.add(t, false, "legacy reason without a source", ""):                       "unknown",
		f.add(t, true, ModelReasonPrefix+" rule row", "-"):                          "rule",
		f.add(t, true, ModelReasonPrefix+" rule row stored as unknown", "unknown"):  "unknown",
		f.add(t, true, "rule row without a source", ""):                             "rule",
		f.add(t, false, "stored model stays model", "model"):                        "model",
		f.add(t, false, ModelReasonPrefix+" stored rule stays rule", "rule"):        "rule",
	}
	before := map[int64]string{}
	for id := range want {
		before[id] = f.stored(t, id)
	}
	f.check(t, want)
	for id, s := range before {
		if got := f.stored(t, id); got != s {
			t.Fatalf("row %d: stored source changed from %q to %q by a read", id, s, got)
		}
	}
	// The unpaged history list uses the same expression.
	all, err := f.d.ListAllIntercepts(500)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range all {
		if w, ok := want[r.ID]; ok {
			seen++
			if r.DecisionSource != w {
				t.Fatalf("ListAllIntercepts row %d: %s, want %s", r.ID, r.DecisionSource, w)
			}
		}
	}
	if seen != len(want) {
		t.Fatalf("ListAllIntercepts saw %d of %d fixture rows", seen, len(want))
	}
}

// Archive restore: a row archived without decision_source is classified like the write path (case-insensitive),
// and a row archived as 'unknown' is restored unchanged and reads as 'model'.
func TestInterceptModelSourceArchiveRestore(t *testing.T) {
	f := newSourceFixture(t)
	legacy := f.add(t, false, ModelReasonPrefix+" archived before the column existed", "")
	misfiled := f.add(t, false, ModelReasonPrefix+" archived as unknown", "unknown")
	plain := f.add(t, false, "archived plain reason", "")
	ruled := f.add(t, true, ModelReasonPrefix+" archived rule row", "")
	var raw string
	if err := f.d.QueryRow(`SELECT json_agg(ip ORDER BY ip.id) FROM intercept_pending ip WHERE ip.id = ANY($1)`,
		fmt.Sprintf("{%d,%d,%d,%d}", legacy, misfiled, plain, ruled)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	// Archives predating the column have no key at all.
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if s, _ := r["decision_source"].(string); s == "" {
			delete(r, "decision_source")
		}
	}
	archived, _ := json.Marshal(rows)
	if _, err := f.d.Exec(`DELETE FROM intercept_pending WHERE id = ANY($1)`, fmt.Sprintf("{%d,%d,%d,%d}", legacy, misfiled, plain, ruled)); err != nil {
		t.Fatal(err)
	}
	tx, err := f.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreInterceptRows(tx, archived); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for id, w := range map[int64]string{legacy: "model", misfiled: "unknown", plain: "unknown", ruled: "rule"} {
		if got := f.stored(t, id); got != w {
			t.Fatalf("restored row %d stored %q, want %q", id, got, w)
		}
	}
	f.check(t, map[int64]string{legacy: "model", misfiled: "model", plain: "unknown", ruled: "rule"})
}
