package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// #314 A14 (issue 325, gap M4): a wrong company, a wrong evidence id and a wrong parameter id on the read routes are a
// bare 404 that shows nothing. The company is an attribute of a schedule (asm_schedules.company_id, set by the schedule
// API); the inventory routes are administrator-only and carry no company of their own, so "another company" is reached
// only through another company's schedule. These cases put the ids of a schedule of company Y on the routes of a
// schedule of company X (and back), on the slice 1 routes, the per-operation routes of #486 and every export. They need
// PostgreSQL (ARTEX_PG_DSN).

// apiIsoIDs are the ids one schedule's routes are asked with.
type apiIsoIDs struct {
	op, param, source, revision, service, origin string
}

// apiIsoPaths are the routes of schedule sid that name ids: own is an operation of sid itself (so a foreign parameter or
// revision is asked under an operation that exists), ids are those put on the routes.
func (f *apiInvFixture) apiIsoPaths(sid int64, own string, ids apiIsoIDs) []string {
	b := f.base(sid)
	paths := []string{
		b + "/operations/" + ids.op,
		b + "/operations/" + ids.op + "/parameters",
		b + "/operations/" + ids.op + "/schema",
		b + "/operations/" + ids.op + "/claim-changes",
		b + "/operations/" + ids.op + "/parameters/" + ids.param + "/evidence",
		b + "/operations/" + own + "/parameters/" + ids.param + "/evidence",
		b + "/operations/" + own + "/claim-changes?source=" + url.QueryEscape(ids.source) + "&revision=" + url.QueryEscape(ids.revision),
		b + "/sources/" + ids.source + "/revisions",
		b + "/sources/" + ids.source + "/revisions/" + ids.revision + "/changes",
		b + "/sources/" + ids.source + "/revisions/" + ids.revision + "/claim-changes",
		b + "/graph.json?operation=" + ids.op,
		b + "/graph.json?service=" + url.QueryEscape(ids.service),
		b + "/openapi.json?origin=" + ids.origin,
	}
	for _, e := range f.exportPaths(sid) {
		paths = append(paths, e+"?operation="+ids.op, e+"?service="+url.QueryEscape(ids.service))
	}
	return paths
}

func apiIsoQueryParam(t *testing.T, sid int64, op, name string) string {
	t.Helper()
	k, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "request", Location: "query", Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestASMAPIInventoryWrongCompanyEvidenceAndParameterAreNotFound(t *testing.T) {
	f := newAPIInvFixture(t)
	d := apiReadSetup(t, f)
	pg := f.s.m.pg

	// Two companies; schedule a belongs to X, the claims schedule (d.sid) and schedule b to Y.
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	company := map[string]int64{}
	for _, n := range []string{"X", "Y"} {
		id, _, _, _, _, err := pg.Companies().CreateCompanyWithScope("asm-apiinv-co"+n+"-"+stamp, "", nil, "test")
		if err != nil {
			t.Fatal(err)
		}
		company[n] = id
		t.Cleanup(func() { _ = pg.Companies().DeleteCompany(id) })
	}
	for sid, n := range map[int64]string{f.a: "X", d.sid: "Y", f.b: "Y"} {
		w := f.request(http.MethodPatch, "/api/asm/schedules/"+strconv.FormatInt(sid, 10), fmt.Sprintf(`{"company_id":%d}`, company[n]))
		if w.Code != http.StatusOK {
			t.Fatalf("PATCH company of %d = %d %s", sid, w.Code, w.Body)
		}
		if s, err := pg.GetASMSchedule(t.Context(), sid); err != nil || s.CompanyID == nil || *s.CompanyID != company[n] {
			t.Fatalf("schedule %d is not of company %s: %+v %v", sid, n, s, err)
		}
	}

	// The ids of each company's schedule. None is shared textually with the other schedule (spec1/r1 of a and
	// import-o1/r1 of d.sid share only the revision name, under different sources).
	x := apiIsoIDs{op: f.aOps[0], param: apiIsoQueryParam(t, f.a, f.aOps[0], "q"), source: "spec1", revision: "r2", service: "svc1",
		origin: apiInvFixtureOrigin(t, f.a)}
	y := apiIsoIDs{op: d.op1, param: d.q1, source: "import-o1", revision: "r2", service: "svcR", origin: apiInvFixtureOrigin(t, d.sid)}

	// Control: with its own ids every route of each schedule answers 200, so the 404s below are about the ids alone.
	for _, c := range []struct {
		sid int64
		ids apiIsoIDs
	}{{f.a, x}, {d.sid, y}} {
		for _, path := range f.apiIsoPaths(c.sid, c.ids.op, c.ids) {
			if w := f.get(t, path); w.Code != http.StatusOK {
				t.Errorf("own ids: GET %s = %d %s", path, w.Code, w.Body)
			}
		}
	}

	// Company X's schedule asked with company Y's ids, and the reverse.
	var cross []string
	cross = append(cross, f.apiIsoPaths(f.a, x.op, y)...)
	cross = append(cross, f.apiIsoPaths(d.sid, y.op, x)...)
	// Schedule b (company Y) asked with the ids of company X, under its own operation.
	cross = append(cross, f.apiIsoPaths(f.b, f.bOp, x)...)
	for _, path := range cross {
		w := f.get(t, path)
		if w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
			t.Errorf("GET %s = %d %s, want a bare 404", path, w.Code, w.Body)
		}
	}

	// A wrong evidence position: the cursor of company Y's evidence list (it names Y's source and revision) on company
	// X's evidence route is refused as a cursor (400), never read as a position, and the answer carries no data.
	yEv := f.base(d.sid) + "/operations/" + y.op + "/parameters/" + y.param + "/evidence?limit=1"
	p := apiReadDecode(t, yEv, f.get(t, yEv))
	if p.NextCursor == "" || len(p.Items) != 1 {
		t.Fatalf("GET %s: want one item and a cursor: %+v", yEv, p)
	}
	xEv := f.base(f.a) + "/operations/" + x.op + "/parameters/" + x.param + "/evidence?cursor=" + url.QueryEscape(p.NextCursor)
	w := f.get(t, xEv)
	if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != `{"error":"invalid cursor"}` {
		t.Errorf("GET %s = %d %s, want a bare 400 invalid cursor", xEv, w.Code, w.Body)
	}

	// No whole-schedule answer of one company's schedule names the other company's records.
	for _, c := range []struct {
		sid     int64
		foreign apiIsoIDs
	}{{f.a, y}, {d.sid, x}} {
		b := f.base(c.sid)
		paths := append([]string{b + "/origins?limit=200", b + "/services?limit=200", b + "/operations?limit=200", b + "/sources?limit=200",
			b + "/graph.json"}, f.exportPaths(c.sid)...)
		for _, path := range paths {
			body := f.get(t, path).Body.String()
			for _, id := range []string{c.foreign.op, c.foreign.param, c.foreign.source, c.foreign.service, c.foreign.origin} {
				if strings.Contains(body, id) {
					t.Errorf("GET %s names %s of the other company's schedule", path, id)
				}
			}
		}
	}
}
