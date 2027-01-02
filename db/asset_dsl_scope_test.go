package db

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// GHSA-fjhc-prxm-c237 (#842): a DSL with a top-level OR compiled to "(a) OR (b)",
// and the callers appended " AND type = …", " AND $n = ANY(task_ids)" and
// " AND id IN (SELECT id FROM target)". AND binds tighter than OR, so the scope
// filters only applied to the last OR branch and list_assets returned assets
// outside the task scope. The compiled clause must be one parenthesised
// expression, and every caller must keep its filters outside it.

// outerParenthesised reports whether s is "(" … ")" with the first parenthesis
// closing at the very end, i.e. nothing appended after it can bind into it.
func outerParenthesised(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

// dslScopeCases is the bypass class: every top-level shape a DSL can take.
var dslScopeCases = []string{
	`domain==a.invalid`,
	`domain==a.invalid OR domain==b.invalid`,
	`domain==a.invalid or domain==b.invalid`,
	`domain==a.invalid AND domain==b.invalid OR domain==c.invalid`,
	`domain==a.invalid OR domain==b.invalid AND domain==c.invalid`,
	`(domain==a.invalid OR domain==b.invalid)`,
	`(domain==a.invalid) OR (domain==b.invalid)`,
	`domain==a.invalid OR (domain==b.invalid AND port>1)`,
	`marker OR domain==b.invalid`,
	`marker`,
	`technology!=x OR port>=1`,
	`task_id==1 OR task_id==2`,
	`company_id==1 OR domain!=a.invalid`,
}

// TestDSLWhereIsOneParenthesisedExpression pins the compiler contract (no PG).
func TestDSLWhereIsOneParenthesisedExpression(t *testing.T) {
	for _, dsl := range dslScopeCases {
		for _, base := range []int{0, 1} {
			node, err := ParseDSL(dsl)
			if err != nil {
				t.Fatalf("%q: %v", dsl, err)
			}
			where, _, err := buildDSLWhereBase(node, base)
			if err != nil {
				t.Fatalf("%q: %v", dsl, err)
			}
			if !outerParenthesised(where) {
				t.Errorf("%q (base %d) compiled to %q: not one parenthesised expression", dsl, base, where)
			}
		}
	}
}

// randomDSL builds a random AND/OR tree over the given leaves.
func randomDSL(r *rand.Rand, leaves []string, depth int) string {
	if depth == 0 || r.Intn(3) == 0 {
		return leaves[r.Intn(len(leaves))]
	}
	n := 2 + r.Intn(2)
	op := []string{" AND ", " OR ", " or ", " and "}[r.Intn(4)]
	parts := make([]string, n)
	for i := range parts {
		parts[i] = randomDSL(r, leaves, depth-1)
		if r.Intn(2) == 0 {
			parts[i] = "(" + parts[i] + ")"
		}
	}
	return strings.Join(parts, op)
}

func TestDSLWhereRandomTreesParenthesised(t *testing.T) {
	r := rand.New(rand.NewSource(842))
	leaves := []string{`domain==a.invalid`, `port>1`, `marker`, `technology=x`, `title!=y`, `task_id==3`}
	for i := 0; i < 500; i++ {
		dsl := randomDSL(r, leaves, 3)
		node, err := ParseDSL(dsl)
		if err != nil {
			t.Fatalf("%q: %v", dsl, err)
		}
		where, _, err := buildDSLWhereBase(node, r.Intn(2))
		if err != nil {
			t.Fatalf("%q: %v", dsl, err)
		}
		if !outerParenthesised(where) {
			t.Fatalf("%q compiled to %q", dsl, where)
		}
	}
}

// scopeFixture: task T scopes root R; rows under R and under an unrelated root O,
// each produced by T or by another task.
type scopeFixture struct {
	d                 *DB
	assets            *AssetStore
	task, other       int64
	root, out, marker string
	inScope           map[int64]bool // under R (task scope)
	tagged            map[int64]bool // task_ids contains T
	services          map[int64]bool // type=service
	all               map[int64]bool
	byDomain          map[string]int64
}

func newScopeFixture(t *testing.T) *scopeFixture {
	t.Helper()
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("dsl scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("dsl scope other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	f := &scopeFixture{d: d, assets: assets, task: task.ID, other: other.ID,
		root: fmt.Sprintf("fj%d.invalid", stamp), out: fmt.Sprintf("fjout%d.invalid", stamp), marker: fmt.Sprintf("fjmk%d", stamp),
		inScope: map[int64]bool{}, tagged: map[int64]bool{}, services: map[int64]bool{}, all: map[int64]bool{}, byDomain: map[string]int64{}}
	// "manual": the scope is the operator's, the only way a root domain admits assets the
	// task did not insert itself (an 'auto' row, the default here, is exact-asset only).
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: f.root, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	// The other task scopes O, so its rows are "another task's assets".
	if err := assets.upsertTaskScope(TaskScope{TaskID: other.ID, Kind: "root_domain", Domain: f.out, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	// Negative case: the task also holds an 'auto' row for O, as an agent records it. It
	// must not bring any asset under O into the scoped reads, for any DSL shape.
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: f.out}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		typ, host, root string
		producer        int64
	}{
		{"subdomain", "a." + f.root, f.root, task.ID},
		{"service", "b." + f.root, f.root, other.ID},
		{"subdomain", "c." + f.out, f.out, task.ID},
		{"service", "d." + f.out, f.out, other.ID},
		{"subdomain", "e." + f.out, f.out, other.ID},
	} {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,page_title,task_ids,last_seen)
			VALUES ($1,$2,$3,$4,ARRAY[$5]::bigint[],now()) RETURNING id`,
			r.typ, r.host, r.root, f.marker, r.producer).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", r.host, err)
		}
		f.all[id] = true
		f.byDomain[r.host] = id
		if r.root == f.root {
			f.inScope[id] = true
		}
		if r.producer == task.ID {
			f.tagged[id] = true
		}
		if r.typ == "service" {
			f.services[id] = true
		}
	}
	t.Cleanup(func() {
		ids := make([]int64, 0, len(f.all))
		for id := range f.all {
			ids = append(ids, id)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, ids); err != nil {
			t.Errorf("cleanup assets: %v", err)
		}
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
	})
	return f
}

func idSet(as []*Asset) map[int64]bool {
	m := map[int64]bool{}
	for _, a := range as {
		m[a.ID] = true
	}
	return m
}

func sortedIDs(m map[int64]bool) []int64 {
	out := make([]int64, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// check runs one DSL through every composition site and compares each result
// against the oracle: the unscoped result restricted by the filter in Go.
func (f *scopeFixture) check(t *testing.T, dsl string) {
	t.Helper()
	global, err := f.assets.QueryDSL(dsl, "", 0, 500, 0)
	if err != nil {
		t.Fatalf("%q global: %v", dsl, err)
	}
	match := map[int64]bool{}
	for id := range idSet(global) {
		if f.all[id] {
			match[id] = true
		}
	}
	want := func(keep func(int64) bool) []int64 {
		w := map[int64]bool{}
		for id := range match {
			if keep(id) {
				w[id] = true
			}
		}
		return sortedIDs(w)
	}
	only := func(got []*Asset) []int64 {
		g := map[int64]bool{}
		for id := range idSet(got) {
			if f.all[id] {
				g[id] = true
			}
		}
		return sortedIDs(g)
	}

	scoped, err := f.assets.QueryDSLInScope(dsl, "", f.task, 500, 0)
	if err != nil {
		t.Fatalf("%q in scope: %v", dsl, err)
	}
	for _, a := range scoped {
		if !f.inScope[a.ID] {
			t.Errorf("%q: QueryDSLInScope returned out-of-scope asset %d (%s)", dsl, a.ID, a.Domain)
		}
	}
	if got, w := only(scoped), want(func(id int64) bool { return f.inScope[id] }); !slices.Equal(got, w) {
		t.Errorf("%q: QueryDSLInScope = %v, want %v", dsl, got, w)
	}

	scopedSvc, err := f.assets.QueryDSLInScope(dsl, "service", f.task, 500, 0)
	if err != nil {
		t.Fatalf("%q in scope typed: %v", dsl, err)
	}
	for _, a := range scopedSvc {
		if !f.inScope[a.ID] || a.Type != "service" {
			t.Errorf("%q: QueryDSLInScope(type=service) returned %d type=%s", dsl, a.ID, a.Type)
		}
	}

	byTask, err := f.assets.QueryDSL(dsl, "", f.task, 500, 0)
	if err != nil {
		t.Fatalf("%q by task: %v", dsl, err)
	}
	for _, a := range byTask {
		if !slices.Contains(a.TaskIDs, f.task) {
			t.Errorf("%q: QueryDSL(task) returned asset %d not attached to the task", dsl, a.ID)
		}
	}
	if got, w := only(byTask), want(func(id int64) bool { return f.tagged[id] }); !slices.Equal(got, w) {
		t.Errorf("%q: QueryDSL(task) = %v, want %v", dsl, got, w)
	}

	typed, err := f.assets.QueryDSL(dsl, "service", 0, 500, 0)
	if err != nil {
		t.Fatalf("%q typed: %v", dsl, err)
	}
	for _, a := range typed {
		if a.Type != "service" {
			t.Errorf("%q: QueryDSL(type=service) returned %d type=%s", dsl, a.ID, a.Type)
		}
	}

	n, err := f.assets.CountDSL(dsl, "", f.task)
	if err != nil {
		t.Fatalf("%q count: %v", dsl, err)
	}
	// Every fixture row is unique to this test, and rows outside the fixture
	// never carry this task id, so the count must equal the tagged matches.
	if w := len(want(func(id int64) bool { return f.tagged[id] })); n != w {
		t.Errorf("%q: CountDSL(task) = %d, want %d", dsl, n, w)
	}
	nSvc, err := f.assets.CountDSL(dsl, "service", f.task)
	if err != nil {
		t.Fatalf("%q count typed: %v", dsl, err)
	}
	if w := len(want(func(id int64) bool { return f.tagged[id] && f.services[id] })); nSvc != w {
		t.Errorf("%q: CountDSL(service, task) = %d, want %d", dsl, nSvc, w)
	}
}

func (f *scopeFixture) leaves() []string {
	return []string{
		"domain==a." + f.root,
		"domain==b." + f.root,
		"domain==c." + f.out,
		"domain==d." + f.out,
		"domain==e." + f.out,
		"root_domain==" + f.root,
		"root_domain==" + f.out,
		f.marker,
		"title=" + f.marker,
	}
}

// TestAssetDSLScopeWithOr is the regression: OR/AND combinations must never widen
// any scope filter, and another task's assets never come back in scope.
func TestAssetDSLScopeWithOr(t *testing.T) {
	f := newScopeFixture(t)
	out, outOther := "domain==c."+f.out, "domain==d."+f.out
	in := "domain==a." + f.root
	for _, dsl := range []string{
		in + " OR " + out,
		out + " OR " + in,
		out + " OR " + outOther,
		out + " OR " + in + " AND " + f.marker,
		in + " AND " + f.marker + " OR " + outOther,
		"(" + out + ") OR (" + outOther + ")",
		"root_domain==" + f.out + " OR root_domain==" + f.root,
		f.marker + " OR " + out,
		"(" + in + " OR " + out + ") AND " + f.marker,
		in,
		f.marker,
	} {
		f.check(t, dsl)
	}
	// Explicitly: the other task's rows are unreachable through list_assets.
	got, err := f.assets.QueryDSLInScope("domain==d."+f.out+" OR domain==e."+f.out+" OR domain==a."+f.root, "", f.task, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ids := idSet(got); ids[f.byDomain["d."+f.out]] || ids[f.byDomain["e."+f.out]] || !ids[f.byDomain["a."+f.root]] {
		t.Fatalf("scoped OR query returned %v", sortedIDs(ids))
	}
}

// TestAssetDSLScopeRandomTrees: property test over random DSL trees — every
// composition site's result equals the oracle and stays within its filter.
func TestAssetDSLScopeRandomTrees(t *testing.T) {
	f := newScopeFixture(t)
	r := rand.New(rand.NewSource(0xf1c))
	leaves := f.leaves()
	for i := 0; i < 60; i++ {
		f.check(t, randomDSL(r, leaves, 3))
		if t.Failed() {
			return
		}
	}
}
