package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// A28 / A10 (issue 422, gap G1 of the lifecycle acceptance of issue 325): two native runs, no imported specification.
// Run 1 is the baseline: every revision is no_baseline with no change. What run 2 adds (a new endpoint, a new response
// field) is recorded as added_to_source against what the scan source observed in earlier runs and is served by the
// changes route as "recorded"; an unchanged endpoint records nothing; an endpoint that stopped answering records no
// removal and stays in the inventory; an identical third run records nothing.
// This stands in for the run-2 change expectations of TestASMAcceptanceLifecycleTwoNativeRuns (PR 421) until it merges.
func TestASMAcceptanceNativeRunsRecordPositiveChanges(t *testing.T) {
	x := newASMFXFixture(t)
	pg, sid := x.s.m.pg, x.sched.ID
	if err := seedTestAdmin(pg); err != nil { // TestMain seeds it only when the package database already exists
		t.Fatal(err)
	}
	org, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("api"), BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	src := "scan-" + org.ID
	api := "http://" + asmFXHost("api") + ":80 GET "
	calls := [][2]string{asmFXRecord("api"), asmFXFingerprint("api", "http", 0),
		x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/private"), x.pathCheck("api", "/v1/orders")}

	type change struct {
		Kind, Entity, ID, ParentID string
	}
	type changesPage struct {
		Items []struct {
			Kind     string `json:"kind"`
			Entity   string `json:"entity"`
			ID       string `json:"id"`
			ParentID string `json:"parent_id"`
		} `json:"items"`
		Truncated     bool                    `json:"truncated"`
		ChangesStatus string                  `json:"changes_status"`
		Revision      db.APISourceRevisionRow `json:"revision"`
	}
	changes := func(rev string) changesPage {
		t.Helper()
		path := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory/sources/" + src + "/revisions/" + rev + "/changes"
		w := x.request(http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		var p changesPage
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Truncated {
			t.Fatalf("GET %s: %v truncated=%v", path, err, p.Truncated)
		}
		return p
	}
	// opOf maps each revision of a run to the single operation it observed (a scan writes one revision per operation).
	opOf := func(run int64) map[string]string {
		t.Helper()
		rows, err := pg.Query(`SELECT r.revision_id, o.operation_id FROM asm_api_source_revisions r
JOIN asm_api_operation_observations o ON o.schedule_id = r.schedule_id AND o.source_id = r.source_id AND o.revision_id = r.revision_id
WHERE r.schedule_id = $1 AND r.source_id = $2 AND r.run_id = $3`, sid, src, run)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var rev, op string
			if err := rows.Scan(&rev, &op); err != nil {
				t.Fatal(err)
			}
			if _, dup := out[rev]; dup {
				t.Fatalf("revision %s observed more than one operation", rev)
			}
			out[rev] = op
		}
		return out
	}
	paramIDs := func(op string) []string {
		t.Helper()
		ps, next, err := pg.ListAPIParameters(context.Background(), sid, op, "", db.APIListMax)
		if err != nil || next != "" {
			t.Fatalf("parameters: %v (next %q)", err, next)
		}
		var out []string
		for _, p := range ps {
			out = append(out, p.ID)
		}
		slices.Sort(out)
		return out
	}

	_, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv1 := asmFXInventory(t, x)
	if got := asmFXKeys(inv1); !slices.Equal(got, []string{api + "/", api + "/v1/items", api + "/v1/private"}) {
		t.Fatalf("run 1 operations %v", got)
	}
	rootParams1 := paramIDs(inv1[api+"/"].ID)
	revs1, _, err := pg.ListAPISourceRevisions(context.Background(), sid, src, 0, db.APIListMax)
	if err != nil || len(revs1) != 3 {
		t.Fatalf("run 1 ledger: %d revisions (%v)", len(revs1), err)
	}
	// The first run of the source is the baseline: every revision is no_baseline with no change.
	for _, r := range revs1 {
		if p := changes(r.RevisionID); p.ChangesStatus != "no_baseline" || len(p.Items) != 0 {
			t.Errorf("run 1 revision %s: %q %+v, want no_baseline and no change", r.RevisionID, p.ChangesStatus, p.Items)
		}
	}

	x.advance(10 * time.Minute)
	x.app.setV2(true)
	run2, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	inv2 := asmFXInventory(t, x)
	if got := asmFXKeys(inv2); !slices.Equal(got, []string{api + "/", api + "/v1/items", api + "/v1/orders", api + "/v1/private"}) {
		t.Fatalf("run 2 operations %v (the missed /v1/items must stay)", got)
	}
	byOp := map[string]string{}
	for rev, op := range opOf(run2.ID) {
		byOp[op] = rev
	}
	if len(byOp) != 3 {
		t.Fatalf("run 2 wrote %d revisions, want 3 (/, /v1/private, /v1/orders)", len(byOp))
	}
	if _, ok := byOp[inv2[api+"/v1/items"].ID]; ok {
		t.Error("the missing /v1/items observation wrote a revision")
	}

	// The root gained exactly one field, "region".
	var region []string
	for _, id := range paramIDs(inv2[api+"/"].ID) {
		if !slices.Contains(rootParams1, id) {
			region = append(region, id)
		}
	}
	if len(region) != 1 {
		t.Fatalf("run 2 added %d root parameters, want 1", len(region))
	}
	want := map[string][]change{
		api + "/":           {{"added_to_source", "parameter", region[0], inv2[api+"/"].ID}},
		api + "/v1/private": nil,
	}
	orders := inv2[api+"/v1/orders"].ID
	want[api+"/v1/orders"] = []change{{"added_to_source", "operation", orders, ""}}
	for _, id := range paramIDs(orders) {
		want[api+"/v1/orders"] = append(want[api+"/v1/orders"], change{"added_to_source", "parameter", id, orders})
	}
	if len(want[api+"/v1/orders"]) < 2 {
		t.Fatal("the new endpoint has no parameters")
	}
	for key, w := range want {
		rev, ok := byOp[inv2[key].ID]
		if !ok {
			t.Fatalf("run 2 has no revision for %s", key)
		}
		p := changes(rev)
		var got []change
		for _, it := range p.Items {
			got = append(got, change{it.Kind, it.Entity, it.ID, it.ParentID})
		}
		sortChanges := func(c []change) {
			slices.SortFunc(c, func(a, b change) int { return cmp.Or(strings.Compare(a.Entity, b.Entity), strings.Compare(a.ID, b.ID)) })
		}
		sortChanges(got)
		sortChanges(w)
		if !slices.Equal(got, w) {
			t.Errorf("%s (revision %s): changes %+v, want %+v", key, rev, got, w)
		}
		if p.ChangesStatus != "recorded" || p.Revision.Comparison != "compared" || p.Revision.BaselineID == "" || p.Revision.BaselineCoverage != "partial" {
			t.Errorf("%s: status %q, revision %+v, want recorded against a partial baseline", key, p.ChangesStatus, p.Revision)
		}
	}
	asmFXNoRemoval(t, x)

	// An identical third run records nothing.
	x.advance(10 * time.Minute)
	run3, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	revs3 := opOf(run3.ID)
	if len(revs3) != 3 {
		t.Fatalf("run 3 wrote %d revisions, want 3", len(revs3))
	}
	for rev := range revs3 {
		if p := changes(rev); p.ChangesStatus != "recorded" || len(p.Items) != 0 {
			t.Errorf("identical run 3 revision %s: %q %+v", rev, p.ChangesStatus, p.Items)
		}
	}
	if got := asmFXKeys(asmFXInventory(t, x)); !slices.Equal(got, asmFXKeys(inv2)) {
		t.Errorf("run 3 changed the operations: %v", got)
	}
}
