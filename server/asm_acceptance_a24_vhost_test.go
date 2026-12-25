package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #314 A24, virtual-host part (issue 325): two names served by one listener on one address and port (one IP:port, the
// answer chosen by the Host header) are two origins. A real authorized run with no imported specification, through the
// same tools and pipeline as TestASMAcceptanceA21ObservedInventory, fingerprints and path-checks the same paths on both
// names. Each name keeps its own origin, operations and response fields, its own durable http observation (the endpoint
// carries the virtual host) and its own http in assets.json; the read routes and every export keep them apart. Proxy or
// backend separation is not covered here: the model has no notion of it (owner question on #325).

// asmA24Names are the two virtual hosts; both resolve to asmA24Addr only.
var asmA24Names = [2]string{asmFXHost("vhone"), asmFXHost("vhtwo")}

const asmA24Addr = "192.0.2.17"

// asmA24Field is the top-level JSON field only the answer of one virtual host carries: a value-free field path of that
// origin's operations and never of the other's.
func asmA24Field(host string) string {
	if host == asmA24Names[0] {
		return "vhone_items"
	}
	return "vhtwo_items"
}

// asmA24App answers by Host on one listener: the same paths, a different JSON document per name.
func asmA24App(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if i := strings.LastIndexByte(host, ':'); i > 0 {
			host = host[:i]
		}
		if !slices.Contains(asmA24Names[:], host) {
			t.Errorf("a request for an unexpected host on the shared listener: %q %s", r.Host, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		switch r.URL.EscapedPath() {
		case "/", "/v1/items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"` + asmA24Field(host) + `":[{"id":1}],"count":1}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func TestASMAcceptanceA24VirtualHostsStayDistinct(t *testing.T) {
	x := newASMFXFixture(t)
	asmLCAdmin(t, x.s.m.pg)
	x.res.mu.Lock()
	for _, n := range asmA24Names {
		x.res.names[n] = []string{asmA24Addr}
	}
	x.res.mu.Unlock()
	plain := httptest.NewServer(asmA24App(t))
	t.Cleanup(plain.Close)
	x.nf.route(asmA24Addr+":80", plain) // one listener, one address and port, for both names

	var calls [][2]string
	for _, label := range []string{"vhone", "vhtwo"} {
		calls = append(calls, asmFXRecord(label), asmFXFingerprint(label, "http", 0), x.pathCheck(label, "/v1/items"))
	}
	run, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run %+v", run)
	}
	for _, d := range x.nf.addrs() {
		if strings.HasPrefix(d, "192.0.2.") && !strings.HasPrefix(d, asmA24Addr+":") {
			t.Errorf("a dial to another fixture address: %s", d)
		}
	}

	// The native API inventory: one origin per name, the same two paths on each, distinct ids, each with only its own
	// response fields.
	inv := asmFXInventory(t, x)
	o1, o2 := "http://"+asmA24Names[0]+":80", "http://"+asmA24Names[1]+":80"
	want := []string{o1 + " GET /", o1 + " GET /v1/items", o2 + " GET /", o2 + " GET /v1/items"}
	slices.Sort(want)
	if got := asmFXKeys(inv); !slices.Equal(got, want) {
		t.Fatalf("operations\n got %v\nwant %v", got, want)
	}
	for _, p := range []string{"/", "/v1/items"} {
		a, b := inv[o1+" GET "+p], inv[o2+" GET "+p]
		if a.OriginID == b.OriginID || a.ID == b.ID || a.ServiceID == b.ServiceID {
			t.Errorf("GET %s: the two virtual hosts share an origin, operation or service: %+v %+v", p, a.APIOperationRow, b.APIOperationRow)
		}
	}
	root1 := strings.Join(asmFXParams(t, x, inv[o1+" GET /"].ID), "\n")
	root2 := strings.Join(asmFXParams(t, x, inv[o2+" GET /"].ID), "\n")
	if !strings.Contains(root1, asmA24Field(asmA24Names[0])) || strings.Contains(root1, asmA24Field(asmA24Names[1])) {
		t.Errorf("%s root fields are not its own:\n%s", asmA24Names[0], root1)
	}
	if !strings.Contains(root2, asmA24Field(asmA24Names[1])) || strings.Contains(root2, asmA24Field(asmA24Names[0])) {
		t.Errorf("%s root fields are not its own:\n%s", asmA24Names[1], root2)
	}

	// The durable inventory: one http observation per name on the shared address and port, the endpoint carrying the
	// virtual host, and each name's http in assets.json.
	rows, err := x.s.m.pg.Query(`SELECT a.host, o.endpoint_key, host(e.ip), e.port, COALESCE(e.vhost, '')
FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 AND o.run_id = $2 AND o.kind = 'http'`, x.sched.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	byEndpoint := map[string]string{}
	for rows.Next() {
		var host, key, ip, vhost string
		var port int
		if err := rows.Scan(&host, &key, &ip, &port, &vhost); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if ip != asmA24Addr || port != 80 || vhost != host {
			t.Errorf("http observation of %s on %s:%d vhost %q, want %s:80 vhost %s", host, ip, port, vhost, asmA24Addr, host)
		}
		if prev, dup := byEndpoint[key]; dup {
			t.Errorf("one endpoint key for %s and %s: %s", prev, host, key)
		}
		byEndpoint[key] = host
	}
	rows.Close()
	if len(byEndpoint) != 2 {
		t.Errorf("http observations by endpoint %v, want one per virtual host", byEndpoint)
	}
	snap, err := asm.ParseSnapshot([]byte(x.artifact(run, "assets.json")), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range asmA24Names {
		if a, ok := asmSwitchFind(snap.Assets, n); !ok || a.HTTP == nil || a.HTTP.Status != 200 {
			t.Errorf("assets.json entry of %s: %+v (found %v)", n, a.HTTP, ok)
		}
	}

	// The read routes and the exports keep them apart.
	base := "/api/asm/schedules/" + strconv.FormatInt(x.sched.ID, 10) + "/api-inventory"
	get := func(path string) string {
		t.Helper()
		w := x.request(http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	var origins struct {
		Items []db.APIOriginRow `json:"items"`
	}
	if err := json.Unmarshal([]byte(get(base+"/origins?limit=200")), &origins); err != nil {
		t.Fatal(err)
	}
	byHost := map[string]db.APIOriginRow{}
	for _, o := range origins.Items {
		byHost[o.Host] = o
	}
	if len(origins.Items) != 2 || byHost[asmA24Names[0]].ID == "" || byHost[asmA24Names[1]].ID == "" {
		t.Fatalf("origins route: %+v", origins.Items)
	}
	for i, n := range asmA24Names {
		own, other := asmA24Field(n), asmA24Field(asmA24Names[1-i])
		doc := get(base + "/openapi.json?origin=" + url.QueryEscape(byHost[n].ID))
		var d struct {
			Servers []struct {
				URL string `json:"url"`
			} `json:"servers"`
			Paths map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal([]byte(doc), &d); err != nil {
			t.Fatalf("openapi.json of %s: %v", n, err)
		}
		if len(d.Servers) != 1 || !strings.Contains(d.Servers[0].URL, "//"+n) {
			t.Errorf("openapi.json of %s: servers %+v", n, d.Servers)
		}
		if got := asmFXKeys(d.Paths); !slices.Equal(got, []string{"/", "/v1/items"}) {
			t.Errorf("openapi.json of %s: paths %v", n, got)
		}
		if !strings.Contains(doc, own) || strings.Contains(doc, other) || strings.Contains(doc, asmA24Names[1-i]) {
			t.Errorf("openapi.json of %s mixes in the other virtual host:\n%s", n, doc)
		}
	}
	ops := get(base + "/api_operations.csv") // one row per operation, keyed by origin_id
	if byHost[asmA24Names[0]].ID == byHost[asmA24Names[1]].ID {
		t.Fatalf("the origins route gives both virtual hosts one origin id: %+v", origins.Items)
	}
	for _, n := range asmA24Names {
		rows := 0
		for _, l := range strings.Split(ops, "\n") {
			if f := strings.Split(l, ","); len(f) > 2 && f[2] == byHost[n].ID { // origin_id
				rows++
			}
		}
		if rows != 2 {
			t.Errorf("api_operations.csv has %d rows of %s, want 2:\n%s", rows, n, ops)
		}
	}
	for _, e := range []string{"/api_inventory.json", "/graph.json"} {
		body := get(base + e)
		for _, n := range asmA24Names {
			if !strings.Contains(body, n) {
				t.Errorf("%s lacks %s", e, n)
			}
		}
	}
	x.assertOnlyInScope(t)
}
