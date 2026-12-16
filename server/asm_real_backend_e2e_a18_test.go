package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Real-backend fixtures of #314 A18 (hostile names stay inert text in the UI and in the CSV/SVG downloads) and A19 (opening
// the UI, reading and exporting send no request to a target), for web/e2e-real/asm-a18-a19-hostile.spec.ts. A schedule of
// its own ("e") is created through the schedule API with a name carrying markup, a right-to-left override and a control
// character; its inventory upload is named with a formula; its runs are stored with db.CreateASMRun and
// db.PutASMRunArtifact (a stop reason with markup, a script URL, the override and a very long tail); its API inventory is
// stored through db.IngestAPIRevision with operation paths, parameter names and body-path segments carrying markup, script
// URLs, template syntax, formula prefixes (= + - @) and very long text.
//
// The identity rules refuse bidi and control characters in operation paths, parameter names and body-path segments
// (asm.apiSafeText): the fixture asserts that refusal and lists the refused spellings in the manifest, so the spec knows
// those characters can only reach the UI through the schedule name and the stop reason.
//
// Every origin of the schedule is the fixture's target HTTP server on another loopback port: it logs every request it
// receives to a file the spec reads. One probe request at setup proves the log works, so "only the probe" is not vacuous.
//
// Before the browser runs, every CSV and SVG export of the schedule (whole schedule, each service, each operation) is
// checked with the server tests' own definitions of inert (apiCSVParse, assertInertSVG; the JSON exports as in
// TestASMAPIInventorySVGExportIsInert) and its SHA-256 is written to the manifest: the spec compares the bytes the browser
// saved with them.

const (
	rbeHImg         = `<img src=x onerror="window.__artexXSS=1;alert(1)">`
	rbeHScript      = `<script>window.__artexXSS=2;alert(2)</script>`
	rbeHSVG         = `<svg onload="window.__artexXSS=3;alert(3)">`
	rbeHJS          = `javascript:window.__artexXSS=4;alert(4)`
	rbeHTemplate    = `{{constructor.constructor('window.__artexXSS=5')()}}`
	rbeHTemplateLit = "${window.__artexXSS=6}"
	rbeHFormula     = `=HYPERLINK("javascript:alert(7)","x")`
	rbeHRTL         = "invoice‮txt.exe"
	rbeHBell        = "bell\u0007"
)

type rbeHostileOrigin struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

type rbeHostileOp struct {
	ID       string `json:"id"`
	Service  string `json:"service"`
	Origin   string `json:"origin"` // key of Origins
	Method   string `json:"method"`
	SafePath string `json:"safe_path"`
}

type rbeHostileParam struct {
	ID        string   `json:"id"`
	Operation string   `json:"operation"`
	Location  string   `json:"location"`
	Name      string   `json:"name"`
	BodyPath  []string `json:"body_path"`
}

type rbeHostileTarget struct {
	URL   string `json:"url"`
	Log   string `json:"log"`
	Probe string `json:"probe"` // the one line the setup probe wrote
}

type rbeHostileFixture struct {
	Schedule      int64                       `json:"schedule"`
	Name          string                      `json:"name"`
	InventoryName string                      `json:"inventory_name"`
	StopReason    string                      `json:"stop_reason"`
	Runs          map[string]int64            `json:"runs"`
	Services      []string                    `json:"services"`
	Origins       map[string]rbeHostileOrigin `json:"origins"`
	Ops           []rbeHostileOp              `json:"ops"`
	Params        []rbeHostileParam           `json:"params"`
	Values        map[string]string           `json:"values"` // the hostile spellings, by role
	Formulas      []string                    `json:"formulas"`
	Refused       []string                    `json:"refused"` // spellings the identity rules refused
	Target        rbeHostileTarget            `json:"target"`
	// Inert: export path (with query, under /api/) -> SHA-256 of the body that passed the server tests' inert checks.
	Inert map[string]string `json:"inert"`
	// CSVColumns: the header each CSV export must have (apiCSVOperationColumns, apiCSVParameterColumns).
	CSVColumns map[string][]string `json:"csv_columns"`
}

// rbeTargetServer starts the target HTTP server: every request is appended to logPath as "METHOD HOST REQUEST-URI".
func rbeTargetServer(t *testing.T, logPath string) (string, func() []string) {
	t.Helper()
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		_, _ = fmt.Fprintf(f, "%s %s %s\n", r.Method, r.Host, r.URL.RequestURI())
		_ = f.Sync()
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = f.Close() })
	read := func() []string {
		mu.Lock()
		defer mu.Unlock()
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		return lines
	}
	return "http://" + ln.Addr().String(), read
}

func rbeSeedHostile(t *testing.T, ctx context.Context, pg *db.DB, request func(string, string, string) *httptest.ResponseRecorder,
	dir string) *rbeHostileFixture {
	t.Helper()
	fx := &rbeHostileFixture{Runs: map[string]int64{}, Origins: map[string]rbeHostileOrigin{}, Inert: map[string]string{},
		Formulas:   append([]string(nil), apiCSVFormulaSentinels...),
		CSVColumns: map[string][]string{"api_operations.csv": apiCSVOperationColumns, "api_parameters.csv": apiCSVParameterColumns},
		Values: map[string]string{"img": rbeHImg, "script": rbeHScript, "svg": rbeHSVG, "js": rbeHJS, "template": rbeHTemplate,
			"template_literal": rbeHTemplateLit, "formula": rbeHFormula, "rtl": rbeHRTL, "bell": rbeHBell}}

	// The target server, with its positive control.
	target, readLog := rbeTargetServer(t, filepath.Join(dir, "target-requests.log"))
	fx.Target = rbeHostileTarget{URL: target, Log: filepath.Join(dir, "target-requests.log")}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(target + "/__rbe_probe")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	tu, _ := url.Parse(target)
	fx.Target.Probe = "GET " + tu.Host + " /__rbe_probe"
	if got := readLog(); len(got) != 1 || got[0] != fx.Target.Probe {
		t.Fatalf("the target log does not record the probe: %q", got)
	}
	host, portS, _ := net.SplitHostPort(tu.Host)
	port, _ := strconv.Atoi(portS)

	// The schedule, through the API: markup, a control character and a right-to-left override in its name.
	fx.Name = "rbe-e " + rbeHImg + " " + rbeHBell + " " + rbeHRTL
	body, _ := json.Marshal(map[string]any{"name": fx.Name, "cron": "0 5 * * *", "timezone": "UTC", "window_start": "01:00",
		"window_end": "05:00", "scope": map[string]any{"seed_domains": []string{"rbe-e.example"}},
		"limits": map[string]any{"user_agent": "ASM-agent/1.0 (+mailto:soc@rbe-e.example)"}})
	w := request(http.MethodPost, "/api/asm/schedules", string(body))
	if w.Code != 201 {
		t.Fatalf("create the hostile schedule = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	if sched.Name != fx.Name {
		t.Fatalf("the schedule name was stored as %q", sched.Name)
	}
	sid := sched.ID
	fx.Schedule = sid

	// The inventory upload, named with a formula.
	fx.InventoryName = rbeHFormula + ".csv"
	body, _ = json.Marshal(map[string]string{"name": fx.InventoryName, "csv": "host\nx.rbe-e.example\n"})
	if w := request(http.MethodPut, "/api/asm/schedules/"+strconv.FormatInt(sid, 10)+"/inventory", string(body)); w.Code != 200 {
		t.Fatalf("inventory = %d %s", w.Code, w.Body)
	} else if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil || sched.InventoryName != fx.InventoryName {
		t.Fatalf("inventory name stored as %q (%v)", sched.InventoryName, err)
	}

	// Runs: a complete baseline, then a partial run with a hostile stop reason and a finding titled with markup.
	at := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	asset := rbeAsset("x.rbe-e.example", at)
	base := asm.Diff(asm.Snapshot{}, asm.Snapshot{Assets: []asm.Asset{asset}}, asm.DiffOptions{Complete: true, Now: at})
	fx.Runs["baseline"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunComplete, complete: true, started: at, result: &base})
	fx.StopReason = rbeHScript + " " + rbeHJS + " " + rbeHRTL + " " + rbeHBell + " long-" + strings.Repeat("x", 600) + "-end"
	f := rbeFinding("f-hostile", "x.rbe-e.example")
	f.Title = rbeHImg + " " + rbeHFormula
	at2 := at.Add(24 * time.Hour)
	part := asm.Diff(asm.Snapshot{Assets: base.Assets}, asm.Snapshot{Assets: base.Assets, Findings: []asm.Finding{f}},
		asm.DiffOptions{Complete: false, Now: at2})
	fx.Runs["partial"] = rbeStore(t, ctx, pg, sid, rbeRun{status: db.ASMRunPartial, stop: fx.StopReason, started: at2, result: &part})

	// The identity rules refuse bidi and control characters in the names the inventory keys.
	for _, bad := range []string{rbeHRTL, rbeHBell} {
		if _, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "rbe-e", Method: "GET",
			Kind: asm.APIDeclaredTemplate, SafePath: "/v1/" + bad}); err == nil {
			t.Fatalf("an operation path with %q was keyed", bad)
		}
		op := strings.Repeat("a", 64)
		if _, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "request",
			Location: "query", Name: bad}); err == nil {
			t.Fatalf("a parameter name %q was keyed", bad)
		}
		if _, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "response",
			ResponseSelector: "200", Location: "body", MediaType: "application/json",
			BodyPath: []asm.APIPathSegment{{Kind: "property", Name: bad}}}); err == nil {
			t.Fatalf("a body path segment %q was keyed", bad)
		}
		fx.Refused = append(fx.Refused, bad)
	}

	// Origins: both on the target server (a request to either is logged).
	origins := map[string]*asm.APIOriginIdentity{
		"t1": {ScheduleID: sid, Scheme: "http", Host: host, Port: port, BasePath: "/"},
		"t2": {ScheduleID: sid, Scheme: "http", Host: host, Port: port, BasePath: "/v2"},
	}
	for k, o := range origins {
		org, err := asm.NewAPIOrigin(*o)
		if err != nil {
			t.Fatal(err)
		}
		fx.Origins[k] = rbeHostileOrigin{ID: org.ID, URL: org.URL}
	}

	svcA, svcB := "-rbe-e-svc", "rbe-e-svc2"
	fx.Services = []string{svcA, svcB}
	long := "/long-" + strings.Repeat("x", 1800) + "-end"
	opDefs := []struct{ svc, origin, path string }{
		{svcA, "t1", "/v1/<script>window.__artexXSS=2;alert(2)</script>"},
		{svcA, "t1", `/v1/"><img/src=x/onerror=window.__artexXSS=1>`},
		{svcA, "t2", "/" + rbeHJS},
		{svcB, "t2", "/v1/" + rbeHTemplateLit + "/" + rbeHTemplate},
		{svcB, "t2", "/v1/" + rbeHFormula},
		{svcB, "t1", long},
	}
	idents := make([]asm.APIOperationIdentity, len(opDefs))
	for i, d := range opDefs {
		idents[i] = asm.APIOperationIdentity{ScheduleID: sid, ServiceID: d.svc, Method: http.MethodGet, Kind: asm.APIDeclaredTemplate, SafePath: d.path}
		key, err := asm.APIOperationKey(idents[i])
		if err != nil {
			t.Fatalf("%s: %v", d.path, err)
		}
		fx.Ops = append(fx.Ops, rbeHostileOp{ID: key, Service: d.svc, Origin: d.origin, Method: http.MethodGet, SafePath: d.path})
	}
	claim := func(v string) []db.APIIngestClaim {
		return []db.APIIngestClaim{{Kind: asm.APISchemaKindType, Value: v, Confidence: "medium"}}
	}
	param := func(op, name string, claims []db.APIIngestClaim) db.APIIngestParameter {
		id := asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "request", Location: "query", Name: name}
		k, err := asm.APIParameterKey(id)
		if err != nil {
			t.Fatalf("parameter %q: %v", name, err)
		}
		fx.Params = append(fx.Params, rbeHostileParam{ID: k, Operation: op, Location: "query", Name: name, BodyPath: []string{}})
		return db.APIIngestParameter{Identity: id, EvidenceRef: "ev-rbe-e", Claims: claims}
	}
	bodyParam := func(op, seg string) db.APIIngestParameter {
		id := asm.APIParameterIdentity{ScheduleID: sid, OperationID: op, Direction: "response", ResponseSelector: "200",
			Location: "body", MediaType: "application/json", BodyPath: []asm.APIPathSegment{{Kind: "property", Name: seg}}}
		k, err := asm.APIParameterKey(id)
		if err != nil {
			t.Fatalf("body %q: %v", seg, err)
		}
		fx.Params = append(fx.Params, rbeHostileParam{ID: k, Operation: op, Location: "body", BodyPath: []string{seg}})
		return db.APIIngestParameter{Identity: id, EvidenceRef: "ev-rbe-e", Claims: claim("string")}
	}
	longName := "long-" + strings.Repeat("x", 247) + "-end" // 256 bytes, the bound of a name
	revision := func(rev string, at time.Time, imgType string) db.APIRevisionInput {
		fx.Params = fx.Params[:0]
		in := db.APIRevisionInput{ScheduleID: sid, SourceID: "spec-rbe-e", SourceKind: "specification", RevisionID: rev,
			ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "complete", ObservedAt: at}
		for i, id := range idents {
			in.Operations = append(in.Operations, db.APIIngestOperation{Identity: id, Origin: origins[opDefs[i].origin], EvidenceRef: "ev-rbe-e"})
		}
		op0 := fx.Ops[0].ID
		in.Parameters = append(in.Parameters, param(op0, rbeHImg, claim(imgType)), param(op0, rbeHScript, nil),
			param(op0, rbeHTemplate, nil), param(op0, rbeHTemplateLit, nil), param(op0, longName, nil))
		for _, s := range apiCSVFormulaSentinels {
			in.Parameters = append(in.Parameters, param(op0, s, nil))
		}
		in.Parameters = append(in.Parameters, bodyParam(op0, rbeHSVG), bodyParam(op0, rbeHFormula))
		for _, o := range fx.Ops[1:] {
			in.Parameters = append(in.Parameters, param(o.ID, rbeHJS, nil))
		}
		return in
	}
	t0 := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	for _, in := range []db.APIRevisionInput{revision("rbe-e-r1", t0, "string"), revision("rbe-e-r2", t0.Add(time.Hour), "integer")} {
		if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
			t.Fatalf("ingest %s: %v", in.RevisionID, err)
		}
	}

	// Every CSV and SVG export of every selection, and the JSON exports, pass the server tests' inert checks; the CSV and SVG
	// bytes are recorded for the spec.
	apiBase := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	get := func(p string) []byte {
		t.Helper()
		w := request(http.MethodGet, p, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
		}
		if again := request(http.MethodGet, p, ""); again.Body.String() != w.Body.String() {
			t.Fatalf("GET %s is not deterministic", p)
		}
		return w.Body.Bytes()
	}
	sels := []string{""}
	for _, s := range fx.Services {
		sels = append(sels, "?service="+url.QueryEscape(s))
	}
	for _, o := range fx.Ops {
		sels = append(sels, "?operation="+o.ID)
	}
	for _, sel := range sels {
		p := apiBase + "/graph.svg" + sel
		b := get(p)
		assertInertSVG(t, b)
		fx.Inert[p] = rbeSHA(b)
		for file, cols := range map[string][]string{"api_operations.csv": apiCSVOperationColumns, "api_parameters.csv": apiCSVParameterColumns} {
			p := apiBase + "/" + file + sel
			b := get(p)
			apiCSVParse(t, string(b), cols)
			fx.Inert[p] = rbeSHA(b)
		}
		for _, file := range []string{"api_inventory.json", "graph.json"} {
			if b := request(http.MethodGet, apiBase+"/"+file+sel, "").Body.Bytes(); !json.Valid(b) || strings.ContainsAny(string(b), "<>") {
				t.Fatalf("%s%s is not inert JSON: %s", file, sel, b)
			}
		}
	}
	for _, o := range fx.Origins {
		if b := get(apiBase + "/openapi.json?origin=" + o.ID); !json.Valid(b) || strings.ContainsAny(string(b), "<>") {
			t.Fatalf("openapi of %s is not inert JSON", o.URL)
		}
	}
	// The whole-schedule tables hold every formula sentinel guarded, and the drawing the escaped markup.
	params := string(get(apiBase + "/api_parameters.csv"))
	for _, s := range apiCSVFormulaSentinels {
		if !strings.Contains(params, "'"+strings.ReplaceAll(s, `"`, `""`)) {
			t.Fatalf("the parameters CSV lacks the guarded %q", s)
		}
	}
	if svg := string(get(apiBase + "/graph.svg")); !strings.Contains(svg, "&lt;script&gt;window.__artexXSS=2") {
		t.Fatal("the SVG lacks the escaped operation path")
	}
	if got := readLog(); len(got) != 1 {
		t.Fatalf("seeding and exporting reached the target: %q", got)
	}
	return fx
}

func rbeSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
