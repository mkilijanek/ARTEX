package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #314 A27 (issue 325, gap M2): viewing and exporting the inventory reads the store only. After the lifecycle scenario
// (two native runs and an offline import, asm_acceptance_lifecycle_test.go), every read route and every export of the
// schedule, of each service and of each operation, and the run and artifact routes, are answered while the fixture
// records what reaches the network side: the requests of the application and denied listeners, the dials of the run
// runtime, the resolver and the passive lookups. None of them may grow. Needs PostgreSQL (ARTEX_PG_DSN).

// asmVXNet is what the fixture's network side has recorded so far.
type asmVXNet struct {
	app, denied     int
	dials, resolves []string
	lookups         []string
}

func asmVXSnapshot(x *asmFXFixture) asmVXNet {
	return asmVXNet{app: len(x.app.requests()), denied: len(x.denied.requests()), dials: x.nf.addrs(),
		resolves: x.resolverCalls(), lookups: x.lookupCalls()}
}

func TestASMAcceptanceExportsAndReadsSendNoTargetRequest(t *testing.T) {
	sc := newASMLCScenario(t)
	x, sid := sc.x, sc.x.sched.ID
	before := asmVXSnapshot(x)
	if before.app == 0 || len(before.dials) == 0 {
		t.Fatalf("the scenario reached no listener (%d requests, dials %v): the counters would prove nothing", before.app, before.dials)
	}

	answered := 0
	get := func(path string) []byte {
		t.Helper()
		w := x.request(http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		answered++
		return w.Body.Bytes()
	}
	items := func(path string, v any) {
		t.Helper()
		var p struct {
			Items     json.RawMessage `json:"items"`
			Truncated bool            `json:"truncated"`
		}
		if err := json.Unmarshal(get(path), &p); err != nil || p.Truncated {
			t.Fatalf("GET %s: %v (truncated %v)", path, err, p.Truncated)
		}
		if err := json.Unmarshal(p.Items, v); err != nil {
			t.Fatalf("GET %s items: %v", path, err)
		}
	}

	// Every read route of slice 1 (lists, operation detail and parameters, revisions, changes, graph JSON per schedule,
	// operation and service).
	answered += len(asmLCRoutes(t, x, sid))

	base := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	var ops []db.APIOperationRow
	var svcs []db.APIServiceRow
	var orgs []db.APIOriginRow
	var srcs []db.APISourceRow
	items(base+"/operations?limit=200", &ops)
	items(base+"/services?limit=200", &svcs)
	items(base+"/origins?limit=200", &orgs)
	items(base+"/sources?limit=200", &srcs)
	if len(ops) < 3 || len(svcs) == 0 || len(orgs) == 0 || len(srcs) < 2 {
		t.Fatalf("scenario inventory: %d operations, %d services, %d origins, %d sources", len(ops), len(svcs), len(orgs), len(srcs))
	}

	// The per-operation routes of #486: schema, claim changes, the evidence of every parameter; and the claim changes of
	// every revision.
	params := 0
	for _, o := range ops {
		ob := base + "/operations/" + o.ID
		get(ob + "/schema?limit=200")
		get(ob + "/claim-changes?limit=200")
		var ps []db.APIParameterRow
		items(ob+"/parameters?limit=200", &ps)
		for _, p := range ps {
			get(ob + "/parameters/" + p.ID + "/evidence?limit=200")
			params++
		}
	}
	if params == 0 {
		t.Fatal("the scenario has no parameter: the evidence route was not exercised")
	}
	for _, s := range srcs {
		var revs []db.APISourceRevisionRow
		items(base+"/sources/"+s.ID+"/revisions?limit=200", &revs)
		for _, r := range revs {
			get(base + "/sources/" + s.ID + "/revisions/" + r.RevisionID + "/claim-changes?limit=200")
		}
	}

	// Every export: the whole schedule, each service and each operation.
	exports := []string{"/api_inventory.json", "/graph.json", "/graph.svg", "/api_operations.csv", "/api_parameters.csv"}
	for _, e := range exports {
		get(base + e)
		for _, s := range svcs {
			get(base + e + "?service=" + url.QueryEscape(s.ID))
		}
		for _, o := range ops {
			get(base + e + "?operation=" + o.ID)
		}
	}
	// OpenAPI: one document per origin of the schedule, and of each service and each operation (the scenario's
	// operations all have the api origin, so a selection has exactly one).
	for _, o := range orgs {
		get(base + "/openapi.json?origin=" + o.ID)
	}
	for _, s := range svcs {
		get(base + "/openapi.json?service=" + url.QueryEscape(s.ID))
	}
	for _, o := range ops {
		get(base + "/openapi.json?operation=" + o.ID)
	}

	// The run views: list, detail, artifacts, each artifact, the ZIP and the baseline view.
	get("/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/runs")
	for _, run := range []*db.ASMRun{sc.run1, sc.run2} {
		rb := "/api/asm/runs/" + strconv.FormatInt(run.ID, 10)
		get(rb)
		var arts []db.ASMArtifact
		if err := json.Unmarshal(get(rb+"/artifacts"), &arts); err != nil || len(arts) == 0 {
			t.Fatalf("GET %s/artifacts: %v (%d)", rb, err, len(arts))
		}
		for _, a := range arts {
			get(rb + "/artifacts/" + a.Name)
		}
		get(rb + "/artifacts.zip")
		get(rb + "/artifacts/baseline.json")
	}

	after := asmVXSnapshot(x)
	if after.app != before.app {
		t.Errorf("the application listener received %d requests during view and export: %+v", after.app-before.app, x.app.requests()[before.app:])
	}
	if after.denied != before.denied {
		t.Errorf("the denied listener received %d requests during view and export", after.denied-before.denied)
	}
	if !slices.Equal(after.dials, before.dials) {
		t.Errorf("dials during view and export: %v", after.dials[min(len(before.dials), len(after.dials)):])
	}
	if !slices.Equal(after.resolves, before.resolves) {
		t.Errorf("name resolutions during view and export: %v", after.resolves[min(len(before.resolves), len(after.resolves)):])
	}
	if !slices.Equal(after.lookups, before.lookups) {
		t.Errorf("passive lookups during view and export: %v", after.lookups[min(len(before.lookups), len(after.lookups)):])
	}
	t.Logf("%d answers, %d operations, %d parameters, %d services, %d origins; network side at %d requests, %d dials",
		answered, len(ops), params, len(svcs), len(orgs), after.app, len(after.dials))
}
