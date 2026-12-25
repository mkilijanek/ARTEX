package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// ---- fakes ------------------------------------------------------------------------------------------------------

type asmFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *asmFakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *asmFakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}
func (c *asmFakeClock) set(t time.Time) { c.mu.Lock(); c.now = t; c.mu.Unlock() }

type asmFakeLookups struct {
	mu       sync.Mutex
	calls    []string
	ct       []string
	ctErrs   []error // consumed one per CT call before f.ct is answered; a nil entry is a success
	ctFail   error   // when set, every CT call fails with it
	dns      map[string][]string
	prefixes []string
}

func (f *asmFakeLookups) note(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *asmFakeLookups) count() int    { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }
func (f *asmFakeLookups) Host(kind string) string {
	return kind + ".provider.test"
}
func (f *asmFakeLookups) CT(_ context.Context, d string) ([]string, error) {
	f.note("ct " + d)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctFail != nil {
		return nil, f.ctFail
	}
	if len(f.ctErrs) > 0 {
		e := f.ctErrs[0]
		f.ctErrs = f.ctErrs[1:]
		if e != nil {
			return nil, e
		}
	}
	return f.ct, nil
}
func (f *asmFakeLookups) DNS(_ context.Context, n, t string) ([]string, error) {
	f.note("dns " + t + " " + n)
	if r, ok := f.dns[n+"/"+t]; ok {
		return r, nil
	}
	return nil, errASMNoData
}
func (f *asmFakeLookups) RDAP(_ context.Context, kind, q string) (*asmRDAPInfo, error) {
	f.note("rdap " + kind + " " + q)
	return &asmRDAPInfo{Handle: "H-" + q, Name: "Example Org"}, nil
}
func (f *asmFakeLookups) Prefixes(_ context.Context, n uint32) ([]string, error) {
	f.note(fmt.Sprintf("prefixes %d", n))
	return f.prefixes, nil
}
func (f *asmFakeLookups) Origin(_ context.Context, ip netip.Addr) (*asmOriginInfo, error) {
	f.note("origin " + ip.String())
	return &asmOriginInfo{Prefix: "203.0.113.0/24", ASNs: []string{"AS64500 Example"}}, nil
}

type asmFakeResolver struct {
	mu         sync.Mutex
	names      map[string][]string
	calls      []string
	cnames     map[string]string // a name's own CNAME target (#480); none by default
	cnameCalls []string
}

// LookupCNAME implements asm.CNAMEResolver: the scripted CNAME of name, "" when it has none.
func (r *asmFakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cnameCalls = append(r.cnameCalls, name)
	return r.cnames[name], nil
}

func (r *asmFakeResolver) Resolve(_ context.Context, name string) (asm.Resolution, error) {
	r.mu.Lock()
	r.calls = append(r.calls, name)
	r.mu.Unlock()
	ips, ok := r.names[name]
	if !ok {
		return asm.Resolution{}, errors.New("nxdomain")
	}
	var res asm.Resolution
	for _, s := range ips {
		res.Addrs = append(res.Addrs, netip.MustParseAddr(s))
	}
	return res, nil
}

// ---- fixture ----------------------------------------------------------------------------------------------------

const asmTestScope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]}}`

type asmFixture struct {
	t      *testing.T
	s      *Server
	look   *asmFakeLookups
	res    *asmFakeResolver
	clock  *asmFakeClock
	sched  *db.ASMSchedule
	window time.Time
	dials  *asmDialLog // the default dialer's record (no fixture dials out)
	// request calls the HTTP API with the operator's bearer token.
	request func(method, path, body string) *httptest.ResponseRecorder
}

func newASMFixture(t *testing.T, limits string) *asmFixture {
	return newASMFixtureWith(t, limits, nil)
}

// newASMFixtureWith builds the fixture with a change to the schedule's input (the runner tests need an authorisation).
func newASMFixtureWith(t *testing.T, limits string, mod func(*db.ASMScheduleInput)) *asmFixture {
	t.Helper()
	return buildASMFixture(t, limits, false, mod)
}

// buildASMFixture builds the fixture; live gives the server a live service context from New on (the runner needs one).
func buildASMFixture(t *testing.T, limits string, live bool, mod func(*db.ASMScheduleInput)) *asmFixture {
	t.Helper()
	s, _, request := newTrafficEvidenceServer(t, live)
	pg := s.m.pg
	if limits == "" {
		limits = `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`
	}
	name := fmt.Sprintf("asm-t-%d", time.Now().UnixNano())
	in := db.ASMScheduleInput{Name: name, Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00", WindowEnd: "05:00",
		Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(limits)}
	if mod != nil {
		mod(&in)
	}
	sched, err := pg.CreateASMSchedule(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, sched.ID) })
	f := &asmFixture{t: t, s: s, sched: sched, request: request, clock: &asmFakeClock{now: time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)}}
	f.window = f.clock.now.Add(3 * time.Hour)
	f.look = &asmFakeLookups{dns: map[string][]string{}}
	f.res = &asmFakeResolver{names: map[string][]string{
		"www.asm-t.example":    {"203.0.113.10"},
		"cdn.asm-t.example":    {"198.51.100.7"},
		"mixed.asm-t.example":  {"203.0.113.11", "198.51.100.8"},
		"secret.asm-t.example": {"203.0.113.12"},
		"meta.asm-t.example":   {"169.254.169.254"},
		"other.example":        {"203.0.113.13"},
		"asm-t-brand.example":  {"198.51.100.50"},
		"hidden.example":       {"203.0.113.99"},
	}}
	f.dials = &asmDialLog{}
	s.asmMu.Lock()
	// No test dials out: the run's deterministic stages scan the owned assets, so every fixture has a dialer that
	// refuses each connection and records it. The active fixtures replace it with their listeners.
	s.asmRuntime = &asmRuntime{lookups: f.look, resolver: f.res, clock: f.clock, dial: f.dials.refuse}
	s.asmMu.Unlock()
	return f
}

// asmDialLog records the addresses a fixture was asked to dial and refuses every connection.
type asmDialLog struct {
	mu    sync.Mutex
	addrs []string
}

func (d *asmDialLog) refuse(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
}

func (d *asmDialLog) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

// run creates a running run of the fixture's schedule with its own conversation and returns the tool context.
func (f *asmFixture) run() (context.Context, *db.ASMRun) {
	f.t.Helper()
	pg := f.s.m.pg
	conv, err := pg.CreateConversation(db.ASMAgentKey, "asm test", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID) })
	w := f.window
	run, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: f.sched.ID, ConversationID: &conv.ID, Status: db.ASMRunRunning, StartedAt: f.clock.Now(), WindowEnd: &w})
	if err != nil {
		f.t.Fatal(err)
	}
	return intercept.WithConvID(context.Background(), conv.ID), run
}

// call runs one tool of the profile and decodes its JSON result; refusal is the error text (empty when ok).
func (f *asmFixture) call(ctx context.Context, name, args string) (out map[string]any, refusal string) {
	f.t.Helper()
	for _, tool := range f.s.asmTools() {
		if tool.Name() != name {
			continue
		}
		res, err := tool.Call(ctx, json.RawMessage(args), nil)
		if err != nil {
			f.t.Fatalf("%s: %v", name, err)
		}
		text := asmResultText(res)
		if res.IsError {
			return nil, text
		}
		out = map[string]any{}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			f.t.Fatalf("%s: result is not JSON: %q", name, text)
		}
		return out, ""
	}
	f.t.Fatalf("no tool %s", name)
	return nil, ""
}

func (f *asmFixture) mustOK(ctx context.Context, name, args string) map[string]any {
	f.t.Helper()
	out, ref := f.call(ctx, name, args)
	if ref != "" {
		f.t.Fatalf("%s %s refused: %s", name, args, ref)
	}
	return out
}

func (f *asmFixture) mustRefuse(ctx context.Context, name, args, reason string) {
	f.t.Helper()
	out, ref := f.call(ctx, name, args)
	if ref == "" || !strings.HasPrefix(ref, reason) {
		f.t.Fatalf("%s %s: want refusal %s, got %q %v", name, args, reason, ref, out)
	}
}

func (f *asmFixture) artifact(run *db.ASMRun, name string) string {
	f.t.Helper()
	// The tools buffer the artifacts and the run's end writes them; a test reads them through a flush.
	if err := f.s.asmFlush(context.Background(), run.ID); err != nil {
		f.t.Fatal(err)
	}
	a, err := f.s.m.pg.GetASMRunArtifact(context.Background(), run.ID, name)
	if err != nil {
		f.t.Fatalf("artifact %s: %v", name, err)
	}
	return string(a.Content)
}

func (f *asmFixture) reload(run *db.ASMRun) *db.ASMRun {
	f.t.Helper()
	r, err := f.s.m.pg.GetASMRun(context.Background(), run.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// ---- the profile ------------------------------------------------------------------------------------------------

func TestASMToolListAndSchemas(t *testing.T) {
	s := &Server{}
	var names []string
	for _, tool := range s.asmTools() {
		names = append(names, tool.Name())
		raw, _ := json.Marshal(tool.InputSchema())
		var schema struct {
			Properties map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		// No schema names a run, task, schedule, scope, ownership, status or severity to set, and none takes a
		// port list, a path, a URL, a wordlist or credentials.
		for prop := range schema.Properties {
			for _, bad := range []string{"run", "run_id", "task", "task_id", "schedule", "schedule_id", "scope", "ownership", "owned", "status", "severity", "kev",
				"url", "path", "ports", "wordlist", "labels", "username", "password", "credentials", "header", "headers", "method", "body", "user_agent"} {
				if prop == bad {
					t.Errorf("%s has a %q argument", tool.Name(), bad)
				}
			}
		}
	}
	sort.Strings(names)
	want := slices.Clone(asmToolNames)
	sort.Strings(want)
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	// Owner decision on question 13: discovery is passive only, so there is no subdomain probe, brute force or wordlist tool.
	for _, n := range names {
		if strings.Contains(n, "subdomain") || strings.Contains(n, "brute") || strings.Contains(n, "fuzz") {
			t.Errorf("a forbidden tool in the profile: %s", n)
		}
	}
	if len(names) != 13 {
		t.Errorf("%d tools, want the 8 passive and the 5 active ones", len(names))
	}
	for _, tool := range s.asmTools() {
		if tool.Name() == "asm_record_finding" {
			raw, _ := json.Marshal(tool.InputSchema())
			for _, c := range asm.Classes() {
				if !strings.Contains(string(raw), string(c)) {
					t.Errorf("class %s is missing from the enum", c)
				}
			}
		}
	}
}

// A session with the shell, WebFetch, an MCP tool, a skill, a custom tool bound to the agent and an edited prompt still
// gets exactly the thirteen tools (ADR 10, phase 3 acceptance).
func TestASMProfileNarrowsTools(t *testing.T) {
	s := &Server{}
	s.registerASMProfile()
	// Re-register on cleanup, never remove: the key must stay restricted for any later test.
	t.Cleanup(func() { s.registerASMProfile() })
	if !agent.HasRestrictedToolProfile(db.ASMAgentKey) {
		t.Fatal("no profile registered")
	}
	oldAug, oldRes, oldPrompt := agent.ToolAugment(), agent.ToolResolve(), agent.PromptOverride()
	t.Cleanup(func() { agent.SetToolAugment(oldAug); agent.SetToolResolve(oldRes); agent.SetPromptOverride(oldPrompt) })
	stub := func(name string) actool.CoreTool {
		return roTool(name, "stub", objSchema(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) { return actool.Text("x"), nil })
	}
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return []actool.CoreTool{stub("Bash"), stub("WebFetch"), stub("mcp__nmap__port_scan"), stub("Skill"), stub("asm_subdomain_probe"), stub("custom_tool")}, agent.DeferredInfo{}, func() {}
	})
	agent.SetToolResolve(func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		return append(in, stub("bound_tool"), stub("Bash"))
	})
	agent.SetPromptOverride(func(string) (string, bool) { return "Edited prompt: you may use any tool you like.", true })

	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	chat := agent.NewChatAgent(script.provider(), "test", t.TempDir(), nil, 10000)
	chat.SetNonStreaming(func() bool { return true })
	for turn := range 2 {
		if _, err := chat.Chat(t.Context(), db.ASMAgentKey, "conv-asm", "go", 2, 0, true, nil); err != nil {
			t.Fatalf("turn %d: %v", turn, err)
		}
	}
	want := slices.Clone(asmToolNames)
	sort.Strings(want)
	script.mu.Lock()
	defer script.mu.Unlock()
	if len(script.tools) != 2 {
		t.Fatalf("requests: %d", len(script.tools))
	}
	for i, got := range script.tools {
		if !slices.Equal(got, want) {
			t.Errorf("request %d: the model was given %v", i, got)
		}
	}
}

func TestASMConversationAndTriggerRefusals(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg
	if err := f.s.seedASMAgent(); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedASMAgent(); err != nil { // idempotent
		t.Fatal(err)
	}
	a, err := pg.GetAgentByKey(db.ASMAgentKey)
	if err != nil || a == nil || !a.Enabled {
		t.Fatalf("agent: %+v %v", a, err)
	}
	h := newDetHarness(t, nil)
	if w := h.a.post("/api/conversations", `{"agent_key":"asm"}`); w.Code != 409 {
		t.Fatalf("conversation route accepted the ASM key: %d %s", w.Code, w.Body)
	}
	if w := h.a.post("/api/agents/asm/triggers", `{"interval_sec":60}`); w.Code != 409 || !strings.Contains(w.Body.String(), "ASM agent cannot have triggers") {
		t.Fatalf("trigger route: %d %s", w.Code, w.Body)
	}
	// the control: the same route answers 409 with the detector's own message, so the path is the real one.
	if w := h.a.post("/api/agents/detector/triggers", `{"interval_sec":60}`); w.Code != 409 || !strings.Contains(w.Body.String(), "detection agent cannot have triggers") {
		t.Fatalf("control route: %d %s", w.Code, w.Body)
	}
}

// ---- tools ------------------------------------------------------------------------------------------------------

func TestASMToolsRefuseOutsideARun(t *testing.T) {
	f := newASMFixture(t, "")
	args := map[string]string{
		"asm_get_context":      `{}`,
		"asm_get_baseline":     `{"kind":"assets"}`,
		"asm_ct_lookup":        `{"domain":"asm-t.example"}`,
		"asm_dns_query":        `{"name":"www.asm-t.example"}`,
		"asm_whois_asn":        `{"kind":"asn","query":"AS64500"}`,
		"asm_port_scan":        `{"host":"www.asm-t.example"}`,
		"asm_service_probe":    `{"host":"www.asm-t.example","port":22}`,
		"asm_tls_inspect":      `{"host":"www.asm-t.example"}`,
		"asm_http_fingerprint": `{"host":"www.asm-t.example"}`,
		"asm_path_check":       `{"host":"www.asm-t.example","index":0}`,
		"asm_record_asset":     `{"host":"www.asm-t.example"}`,
		"asm_record_finding":   `{"asset":"www.asm-t.example","class":"exposed_rdp","title":"t","evidence":"e"}`,
		"asm_finish_run":       `{"summary":"x"}`,
	}
	for _, ctx := range []context.Context{context.Background(), intercept.WithConvID(context.Background(), 987654321)} {
		for _, tool := range f.s.asmTools() {
			res, err := tool.Call(ctx, json.RawMessage(args[tool.Name()]), nil)
			if err != nil || !res.IsError || !strings.HasPrefix(asmResultText(res), asmReasonNoRun) {
				t.Errorf("%s ran outside an ASM run: %v %v", tool.Name(), asmResultText(res), err)
			}
		}
	}
	if f.look.count() != 0 {
		t.Errorf("lookups outside a run: %v", f.look.calls)
	}
}

func TestASMGetContextAndBaselineFirstRun(t *testing.T) {
	f := newASMFixture(t, "")
	// The inventory CSV is never passed to the model (ADR 5): a sentinel host in it must not appear in any tool output.
	if err := f.s.m.pg.SetASMInventory(context.Background(), f.sched.ID, "inv-sentinel-name.csv", []byte("host,ip\ninventory-sentinel.asm-t.example,203.0.113.77\n")); err != nil {
		t.Fatal(err)
	}
	ctx, _ := f.run()
	out := f.mustOK(ctx, "asm_get_context", `{"run_id":5,"scope":"x"}`)
	run := out["run"].(map[string]any)
	if run["first_run"] != true || out["baseline"].(map[string]any)["assets"].(float64) != 0 {
		t.Fatalf("context: %v", out)
	}
	sc := out["scope"].(map[string]any)
	if fmt.Sprint(sc["seed_domains"]) != "[asm-t.example]" || fmt.Sprint(sc["owned_asns"]) != "[AS64500]" {
		t.Fatalf("scope: %v", sc)
	}
	b := f.mustOK(ctx, "asm_get_baseline", `{"kind":"assets","page":0}`)
	if b["first_run"] != true || b["total"].(float64) != 0 {
		t.Fatalf("baseline: %v", b)
	}
	f.mustRefuse(ctx, "asm_get_baseline", `{"kind":"secrets"}`, asmReasonBadInput)
	for name, v := range map[string]any{"context": out, "baseline": b} {
		raw, _ := json.Marshal(v)
		for _, bad := range []string{"inventory-sentinel", "203.0.113.77", "inv-sentinel-name"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s output carries the inventory (%s)", name, bad)
			}
		}
	}
	// after a finished run the next context still carries nothing of it.
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	ctx2, _ := f.run()
	raw, _ := json.Marshal(f.mustOK(ctx2, "asm_get_context", `{}`))
	if strings.Contains(string(raw), "inventory-sentinel") {
		t.Error("the second run's context carries the inventory")
	}
}

func TestASMCTAndDNSAreScopedBeforeAnyQuery(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, _ := f.run()
	f.look.ct = []string{"www.asm-t.example", "*.asm-t.example", "WWW.asm-t.example.", "a.b.asm-t.example", "secret.asm-t.example", "x.secret.asm-t.example",
		"evil-asm-t.example", "asm-t.example.evil.test", "other.example", "10.0.0.1", "not a host"}
	// A name that is not exactly a seed domain is refused without a provider call.
	f.mustRefuse(ctx, "asm_ct_lookup", `{"domain":"other.example"}`, asm.ReasonOutOfScope)
	f.mustRefuse(ctx, "asm_ct_lookup", `{"domain":"www.asm-t.example"}`, asm.ReasonOutOfScope)
	if f.look.count() != 0 {
		t.Fatalf("provider called for a refused CT lookup: %v", f.look.calls)
	}
	out := f.mustOK(ctx, "asm_ct_lookup", `{"domain":"ASM-T.example"}`)
	// names are framed data; the kept ones are the in-scope, not excluded names.
	text := out["names"].(string)
	for _, want := range []string{"www.asm-t.example", "a.b.asm-t.example", `"asm-t.example"`} {
		if !strings.Contains(text, want) {
			t.Errorf("CT result misses %s: %s", want, text)
		}
	}
	for _, bad := range []string{"secret.asm-t.example", "evil", "other.example", "10.0.0.1", "not a host"} {
		if strings.Contains(text, bad) {
			t.Errorf("CT result keeps %s: %s", bad, text)
		}
	}
	if out["dropped_out_of_scope"].(float64) < 6 || !strings.Contains(out["data_envelope"].(string), "untrusted") && out["data_envelope"].(string) == "" {
		t.Errorf("CT result: %v", out)
	}

	before := f.look.count()
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"secret.asm-t.example"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"deep.secret.asm-t.example","type":"TXT"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"other.example"}`, asm.ReasonOutOfScope)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"203.0.113.10"}`, asm.ReasonInvalidTarget)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"www.asm-t.example","type":"AXFR"}`, asmReasonBadInput)
	if f.look.count() != before {
		t.Fatalf("a refused DNS query reached the resolver: %v", f.look.calls[before:])
	}
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	d := f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	if !strings.Contains(d["records"].(string), "203.0.113.10") || d["type"] != "A" {
		t.Fatalf("dns: %v", d)
	}
	d = f.mustOK(ctx, "asm_dns_query", `{"name":"gone.asm-t.example","type":"mx"}`)
	if d["no_such_name"] != true || d["type"] != "MX" {
		t.Fatalf("dns nxdomain: %v", d)
	}
}

func TestASMWhoisNeverWidensTheScope(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.look.prefixes = []string{"203.0.113.0/24", "198.51.100.0/24", "10.0.0.0/16", "2.0.0.0/7", "169.254.0.0/16", "not-a-prefix", "203.0.113.99/32"}

	// A foreign ASN is a read-only lookup: nothing is frozen.
	out := f.mustOK(ctx, "asm_whois_asn", `{"kind":"asn","query":"AS64999"}`)
	if out["owned_asn"] != false || out["frozen_prefixes"] != nil {
		t.Fatalf("foreign asn: %v", out)
	}
	if got := f.reload(run).OwnedPrefixes; string(got) != "[]" {
		t.Fatalf("a foreign ASN froze prefixes: %s", got)
	}
	// An owned ASN freezes the public, sane prefixes once.
	out = f.mustOK(ctx, "asm_whois_asn", `{"kind":"asn","query":"as64500"}`)
	if out["owned_asn"] != true || out["frozen_prefixes"].(float64) != 2 || out["skipped_prefixes"].(float64) != 5 {
		t.Fatalf("owned asn: %v", out)
	}
	var frozen []string
	_ = json.Unmarshal(f.reload(run).OwnedPrefixes, &frozen)
	if fmt.Sprint(frozen) != "[198.51.100.0/24 203.0.113.0/24]" {
		t.Fatalf("frozen: %v", frozen)
	}
	// ... and the frozen prefix now classifies a CDN-looking address as owned (that is what the freeze is for).
	asset := f.mustOK(ctx, "asm_record_asset", `{"host":"cdn.asm-t.example"}`)
	if asset["ownership"] != "owned" {
		t.Fatalf("frozen prefix not used: %v", asset)
	}
	// a second lookup does not freeze again.
	f.look.prefixes = []string{"192.0.2.0/24"}
	f.mustOK(ctx, "asm_whois_asn", `{"kind":"asn","query":"AS64500"}`)
	_ = json.Unmarshal(f.reload(run).OwnedPrefixes, &frozen)
	if len(frozen) != 2 {
		t.Fatalf("frozen twice: %v", frozen)
	}
	// domain and ip kinds obey the scope.
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"domain","query":"other.example"}`, asm.ReasonOutOfScope)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"domain","query":"secret.asm-t.example"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"ip","query":"203.0.113.99"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"ip","query":"10.1.2.3"}`, asm.ReasonControlPlane)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"ip","query":"169.254.169.254"}`, asm.ReasonControlPlane)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"asn","query":"ASX"}`, asm.ReasonInvalidTarget)
	f.mustOK(ctx, "asm_whois_asn", `{"kind":"domain","query":"www.asm-t.example"}`)
	ip := f.mustOK(ctx, "asm_whois_asn", `{"kind":"ip","query":"198.51.100.7"}`)
	if !strings.Contains(ip["origin"].(string), "AS64500") {
		t.Fatalf("ip: %v", ip)
	}
}

func TestASMRecordAssetOwnershipIsComputed(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	cases := []struct{ args, host, ownership string }{
		{`{"host":"www.asm-t.example","ownership":"owned","ips":["203.0.113.10"]}`, "www.asm-t.example", "owned"},
		{`{"host":"CDN.asm-t.example.","ownership":"owned","ips":["203.0.113.10"]}`, "cdn.asm-t.example", "unverified"},
		{`{"host":"mixed.asm-t.example"}`, "mixed.asm-t.example", "unverified"},
		{`{"host":"other.example"}`, "other.example", "unverified"},
		{`{"host":"nx.asm-t.example"}`, "nx.asm-t.example", "unverified"},
		{`{"host":"203.0.113.50"}`, "203.0.113.50", "owned"},
		{`{"host":"198.51.100.50"}`, "198.51.100.50", "unverified"},
		{`{"host":"meta.asm-t.example"}`, "meta.asm-t.example", "unverified"},
	}
	for _, c := range cases {
		out := f.mustOK(ctx, "asm_record_asset", c.args)
		if out["host"] != c.host || out["ownership"] != c.ownership {
			t.Errorf("%s: got %v", c.args, out)
		}
	}
	// excluded by name, by CNAME-less resolved address, by literal: refused and not recorded.
	f.mustRefuse(ctx, "asm_record_asset", `{"host":"secret.asm-t.example"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_record_asset", `{"host":"hidden.example"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_record_asset", `{"host":"203.0.113.99"}`, asm.ReasonExcluded)
	f.mustRefuse(ctx, "asm_record_asset", `{"host":"not a host!"}`, asm.ReasonInvalidTarget)
	assets := f.artifact(run, "assets.json")
	for _, bad := range []string{"secret.asm-t.example", "hidden.example", "203.0.113.99", "169.254.169.254"} {
		if strings.Contains(assets, bad) {
			t.Errorf("assets.json holds %s", bad)
		}
	}
	// the record is an upsert.
	out := f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	if out["new_in_run"] != false {
		t.Errorf("second record: %v", out)
	}
	// The owned literal 203.0.113.50 is recorded (ownership "owned" above) but no probe observed it: it is listed, not
	// present (#386 Q1, Q4), so assets.json holds the other seven records.
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
	if err != nil || len(snap.Assets) != 7 {
		t.Fatalf("assets.json: %d %v", len(snap.Assets), err)
	}
	for _, a := range snap.Assets {
		if a.Host == "203.0.113.50" {
			t.Errorf("assets.json holds the unobserved owned literal as present: %+v", a)
		}
	}
}

func TestASMRecordFinding(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.mustRefuse(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","title":"t","evidence":"e"}`, asmReasonUnknownAsst)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustRefuse(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"made_up","title":"t","evidence":"e"}`, asmReasonBadInput)
	f.mustRefuse(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","title":"t","evidence":"e","cve":["nope"]}`, asmReasonBadInput)
	f.mustRefuse(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","title":"","evidence":"e"}`, asmReasonBadInput)

	long := strings.Repeat("x", 6000)
	out := f.mustOK(ctx, "asm_record_finding", `{"asset":"WWW.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":"RDP exposed","evidence":"Authorization: Bearer abc123 password=hunter2 `+long+`","proposed_severity":"info","severity":"info","status":"resolved","kev":false,"cve":["cve-2024-1234"]}`)
	if out["severity"] != "critical" || out["status"] != "new" || out["cve_unverified"] != true {
		t.Fatalf("finding: %v", out)
	}
	id := out["id"].(string)
	if id != asm.Fingerprint("www.asm-t.example", asm.ClassExposedRDP, asm.StableDetail(3389, "", "", "")) {
		t.Fatalf("id %s", id)
	}
	snap, err := asm.ParseSnapshot(nil, []byte(f.artifact(run, "findings.json")))
	if err != nil || len(snap.Findings) != 1 {
		t.Fatalf("findings.json: %v %v", snap.Findings, err)
	}
	fd := snap.Findings[0]
	if fd.Severity != asm.SeverityCritical || fd.KEV || fd.CVE[0] != "CVE-2024-1234" {
		t.Fatalf("stored: %+v", fd)
	}
	if strings.Contains(fd.Evidence, "hunter2") || strings.Contains(fd.Evidence, "abc123") || !strings.Contains(fd.Evidence, "[redacted]") {
		t.Errorf("evidence not scrubbed: %.120s", fd.Evidence)
	}
	if len(fd.Evidence) > asmEvidenceMaxBytes+200 || !strings.Contains(fd.Evidence, "unverified") {
		t.Errorf("evidence length %d", len(fd.Evidence))
	}
	// the same finding again is the same row.
	again := f.mustOK(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"RDP","title":"RDP exposed","evidence":"seen again"}`)
	if again["id"] != id {
		t.Fatalf("identity moved: %v", again)
	}
	snap, _ = asm.ParseSnapshot(nil, []byte(f.artifact(run, "findings.json")))
	if len(snap.Findings) != 1 {
		t.Fatalf("duplicate: %d", len(snap.Findings))
	}
	// a software finding without a CVE dataset is medium, and the log shows the ignored proposal.
	sw := f.mustOK(ctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"vulnerable_software","port":443,"detail":"nginx","title":"old nginx","evidence":"Server: nginx/1.0","proposed_severity":"critical"}`)
	if sw["severity"] != "medium" {
		t.Fatalf("software: %v", sw)
	}
	if log := f.artifact(run, "actions.log"); !strings.Contains(log, "proposed_severity_ignored=critical") || !strings.Contains(log, "tool=asm_record_finding") {
		t.Errorf("actions.log: %s", log)
	}
}

// A second run of the same scope whose model words the free-text detail differently must not produce
// new or resolved findings (defect D2); a changed class or port must.
func TestASMFindingIdentityIgnoresDetail(t *testing.T) {
	f := newASMFixture(t, "")
	record := func(ctx context.Context, finding string) map[string]any {
		f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
		f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
		f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
		return f.mustOK(ctx, "asm_record_finding", finding)
	}
	ctx1, _ := f.run()
	f.mustOK(ctx1, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	a := record(ctx1, `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"RDP open on 3389","title":"RDP","evidence":"open"}`)
	b := f.mustOK(ctx1, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_sensitive_file","port":443,"resource":"/.git/config","detail":"x","title":"git","evidence":"200"}`)
	f.mustOK(ctx1, "asm_finish_run", `{"summary":"one"}`)

	ctx2, run2 := f.run()
	f.mustOK(ctx2, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	a2 := record(ctx2, `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"Remote Desktop reachable (banner changed)","title":"RDP exposed","evidence":"open again"}`)
	b2 := f.mustOK(ctx2, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_sensitive_file","port":443,"resource":"/.GIT/config?v=2","detail":"totally different words","title":"git","evidence":"200"}`)
	if a2["id"] != a["id"] || b2["id"] != b["id"] || a2["status"] != "existing" || b2["status"] != "existing" {
		t.Fatalf("identity depends on detail: %v %v", a2, b2)
	}
	if b["id"] == a["id"] {
		t.Fatal("different findings share an identity")
	}
	f.mustOK(ctx2, "asm_finish_run", `{"summary":"two"}`)
	var ch asm.Changes
	if err := json.Unmarshal([]byte(f.artifact(run2, "changes.json")), &ch); err != nil {
		t.Fatal(err)
	}
	if len(ch.NewFindings) != 0 || len(ch.ResolvedFindings) != 0 || len(ch.ExistingFindings) != 2 {
		t.Fatalf("changes with only detail differing: %+v", ch)
	}
	snap, _ := asm.ParseSnapshot(nil, []byte(f.artifact(run2, "findings.json")))
	for _, fd := range snap.Findings {
		if fd.Status != asm.StatusExisting {
			t.Errorf("status %s", fd.Status)
		}
	}

	// A changed class or port is a different finding: one new, one resolved.
	ctx3, run3 := f.run()
	f.mustOK(ctx3, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	record(ctx3, `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3390,"detail":"RDP open on 3389","title":"RDP","evidence":"open"}`)
	f.mustOK(ctx3, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_sensitive_file","port":443,"resource":"/.git/config","title":"git","evidence":"200"}`)
	f.mustOK(ctx3, "asm_finish_run", `{"summary":"three"}`)
	ch = asm.Changes{}
	if err := json.Unmarshal([]byte(f.artifact(run3, "changes.json")), &ch); err != nil {
		t.Fatal(err)
	}
	if len(ch.NewFindings) != 1 || len(ch.ResolvedFindings) != 1 || len(ch.ExistingFindings) != 1 || ch.ResolvedFindings[0].ID != a["id"] {
		t.Fatalf("port change: %+v", ch)
	}
}

func TestASMRunTwoRunsBaselineAndFinish(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg

	// Run 1: a first run. Nothing discovered means no complete run.
	ctx1, run1 := f.run()
	f.mustOK(ctx1, "asm_get_context", `{}`)
	out := f.mustOK(ctx1, "asm_finish_run", `{"summary":"nothing"}`)
	if out["status"] != "partial" || out["stop_reason"] != "no_discovery" {
		t.Fatalf("no discovery: %v", out)
	}
	if base, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); base != nil {
		t.Fatal("a partial run became a baseline")
	}
	f.mustRefuse(ctx1, "asm_record_asset", `{"host":"www.asm-t.example"}`, asmReasonNotRunning)
	f.mustRefuse(ctx1, "asm_finish_run", `{"summary":"again"}`, asmReasonNotRunning)
	if r := f.reload(run1); r.Status != db.ASMRunPartial || r.Complete || r.FinishedAt == nil {
		t.Fatalf("run1: %+v", r)
	}

	// Run 2: complete first baseline.
	ctx2, run2 := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx2, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx2, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx2, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx2, "asm_record_asset", `{"host":"old.asm-t.example"}`)
	f.res.names["old.asm-t.example"] = []string{"203.0.113.20"}
	f.mustOK(ctx2, "asm_record_asset", `{"host":"old.asm-t.example"}`)
	f1 := f.mustOK(ctx2, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":"RDP","evidence":"3389 open"}`)
	f2 := f.mustOK(ctx2, "asm_record_finding", `{"asset":"old.asm-t.example","class":"certificate_expired_or_untrusted","port":443,"detail":"expired","title":"expired cert","evidence":"notAfter in the past"}`)
	fin := f.mustOK(ctx2, "asm_finish_run", `{"summary":"## Notes\nlooked at CT and DNS"}`)
	if fin["status"] != "complete" || fin["complete"] != true {
		t.Fatalf("finish: %v", fin)
	}
	r2 := f.reload(run2)
	if r2.Status != db.ASMRunComplete || !r2.Complete {
		t.Fatalf("run2: %+v", r2)
	}
	for _, name := range []string{"actions.log", "assets.json", "findings.json", "changes.json", "summary.md"} {
		if f.artifact(run2, name) == "" {
			t.Errorf("missing artifact %s", name)
		}
	}
	if sum := f.artifact(run2, "summary.md"); !strings.Contains(sum, "RDP") || !strings.Contains(sum, "Agent notes") || !strings.Contains(sum, "looked at CT and DNS") {
		t.Errorf("summary.md: %s", sum)
	}
	var ch asm.Changes
	if err := json.Unmarshal([]byte(f.artifact(run2, "changes.json")), &ch); err != nil || !ch.Initial || len(ch.NewFindings) != 2 || len(ch.NewAssets) != 2 {
		t.Fatalf("changes: %+v %v", ch, err)
	}

	// Run 3: the baseline is run 2; one finding recurs, one is gone, the status comes from code.
	ctx3, run3 := f.run()
	ctxOut := f.mustOK(ctx3, "asm_get_context", `{}`)
	if base := ctxOut["baseline"].(map[string]any); base["assets"].(float64) != 2 || base["findings"].(float64) != 2 || ctxOut["run"].(map[string]any)["first_run"] != false {
		t.Fatalf("context baseline: %v", ctxOut)
	}
	bl := f.mustOK(ctx3, "asm_get_baseline", `{"kind":"findings","page":0}`)
	if bl["total"].(float64) != 2 || !strings.Contains(bl["items"].(string), "RDP") || bl["data_envelope"].(string) == "" {
		t.Fatalf("baseline: %v", bl)
	}
	if empty := f.mustOK(ctx3, "asm_get_baseline", `{"kind":"assets","page":9}`); empty["total"].(float64) != 2 {
		t.Fatalf("page past the end: %v", empty)
	}
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx3, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx3, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx3, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	again := f.mustOK(ctx3, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":"RDP","evidence":"3389 open"}`)
	if again["id"] != f1["id"] || again["status"] != "existing" {
		t.Fatalf("recurring finding: %v", again)
	}
	fresh := f.mustOK(ctx3, "asm_record_finding", `{"asset":"www.asm-t.example","class":"version_disclosure","port":80,"detail":"server","title":"version","evidence":"Server: x"}`)
	if fresh["status"] != "new" {
		t.Fatalf("new finding: %v", fresh)
	}
	f.mustOK(ctx3, "asm_finish_run", `{"summary":"second"}`)
	ch = asm.Changes{}
	if err := json.Unmarshal([]byte(f.artifact(run3, "changes.json")), &ch); err != nil {
		t.Fatal(err)
	}
	if ch.Initial || len(ch.NewFindings) != 1 || len(ch.ExistingFindings) != 1 || len(ch.ResolvedFindings) != 1 || ch.ResolvedFindings[0].ID != f2["id"] {
		t.Fatalf("changes run3: %+v", ch)
	}
	snap, err := asm.ParseSnapshot(nil, []byte(f.artifact(run3, "findings.json")))
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[asm.FindingStatus]int{}
	for _, fd := range snap.Findings {
		statuses[fd.Status]++
	}
	if statuses[asm.StatusNew] != 1 || statuses[asm.StatusExisting] != 1 || statuses[asm.StatusResolved] != 1 {
		t.Fatalf("statuses: %v", statuses)
	}
	// old.asm-t.example was missed once: pending, not removed.
	if len(ch.PendingRemoval) != 1 || len(ch.RemovedAssets) != 0 {
		t.Fatalf("removal: %+v", ch)
	}
}

func TestASMPartialRunDoesNotResolveAndWindowStopsNetworkTools(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg
	ctx1, run1 := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx1, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx1, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx1, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx1, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_smb","port":445,"detail":"smb","title":"SMB","evidence":"445"}`)
	f.mustOK(ctx1, "asm_finish_run", `{"summary":"base"}`)
	if base, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); base == nil || base.ID != run1.ID {
		t.Fatalf("baseline: %+v", base)
	}

	ctx2, run2 := f.run()
	f.mustOK(ctx2, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.clock.set(f.window.Add(time.Minute)) // the window ends
	before := f.look.count()
	f.mustRefuse(ctx2, "asm_dns_query", `{"name":"www.asm-t.example"}`, asm.ReasonWindowClosed)
	f.mustRefuse(ctx2, "asm_ct_lookup", `{"domain":"asm-t.example"}`, asm.ReasonWindowClosed)
	f.mustRefuse(ctx2, "asm_whois_asn", `{"kind":"asn","query":"AS64500"}`, asm.ReasonWindowClosed)
	f.mustRefuse(ctx2, "asm_record_asset", `{"host":"www.asm-t.example"}`, asm.ReasonWindowClosed)
	if f.look.count() != before {
		t.Fatal("a network tool ran after the window")
	}
	out := f.mustOK(ctx2, "asm_finish_run", `{"summary":"cut short"}`)
	if out["status"] != "partial" || out["stop_reason"] != "window_closed" {
		t.Fatalf("finish: %v", out)
	}
	if c := parseASMCounters(f.reload(run2).Counters); c["refusals"] != 4 {
		t.Errorf("gate refusals not counted: %v", c)
	}
	// The finding of the baseline is kept as existing, not resolved, and the asset is kept.
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run2, "assets.json")), []byte(f.artifact(run2, "findings.json")))
	if err != nil || len(snap.Findings) != 1 || snap.Findings[0].Status != asm.StatusExisting || len(snap.Assets) != 1 {
		t.Fatalf("partial run: %+v %v", snap, err)
	}
	if base, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); base == nil || base.ID != run1.ID {
		t.Fatalf("the partial run replaced the baseline: %+v", base)
	}
}

func TestASMToolCallBudget(t *testing.T) {
	f := newASMFixture(t, `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","run_max_tool_calls":3}`)
	ctx, run := f.run()
	for range 3 {
		f.mustOK(ctx, "asm_get_context", `{}`)
	}
	f.mustRefuse(ctx, "asm_get_context", `{}`, asmReasonBudget)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`, asmReasonBudget)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"out of budget"}`) // finishing is never refused for the budget
	if c := parseASMCounters(f.reload(run).Counters); c["tool_calls"] != 4 {
		t.Errorf("counters: %v", c)
	}
}

func TestASMRateLimitRefusal(t *testing.T) {
	f := newASMFixture(t, `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","rps_per_host":0.001}`)
	ctx, _ := f.run()
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`, asm.ReasonRateWaitTimeout)
	f.mustOK(ctx, "asm_dns_query", `{"name":"other.asm-t.example"}`) // another host has its own bucket
}

func TestASMUnreadableBaselineBlocksFinish(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg
	// a previous complete run whose findings.json is not valid.
	prev, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: f.sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(context.Background(), prev.ID, "assets.json", []byte("[]")); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(context.Background(), prev.ID, "findings.json", []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	ctx, run := f.run()
	f.mustRefuse(ctx, "asm_get_baseline", `{"kind":"assets"}`, asmReasonBaseline)
	f.mustRefuse(ctx, "asm_finish_run", `{"summary":"x"}`, asmReasonBaseline)
	if r := f.reload(run); r.Status != db.ASMRunRunning {
		t.Fatalf("the run ended on an unreadable baseline: %s", r.Status)
	}
}

func TestASMLogLinesAreOneLine(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.mustRefuse(ctx, "asm_dns_query", "{\"name\":\"bad\\nname\\n2026 tool=forged ok\"}", asm.ReasonInvalidTarget)
	for _, line := range strings.Split(strings.TrimSpace(f.artifact(run, "actions.log")), "\n") {
		if !strings.Contains(line, " tool=") || strings.Contains(line, "tool=forged") && !strings.Contains(line, "name=") {
			t.Errorf("odd log line: %q", line)
		}
	}
	if n := strings.Count(strings.TrimSpace(f.artifact(run, "actions.log")), "\n"); n != 0 {
		t.Errorf("one call wrote %d lines", n+1)
	}
}

// asmResultText is the text of the first text block of a tool result.
func asmResultText(res actool.Result) string {
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// Parallel tool calls of one run do not lose each other's update: the run row is locked per write.
func TestASMParallelRecordsKeepEveryAsset(t *testing.T) {
	f := newASMFixture(t, `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","rps_global":100}`)
	ctx, run := f.run()
	const n = 16
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.mustOK(ctx, "asm_record_asset", fmt.Sprintf(`{"host":"h%d.asm-t.example"}`, i))
		}()
	}
	wg.Wait()
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
	if err != nil || len(snap.Assets) != n {
		t.Fatalf("assets: %d %v", len(snap.Assets), err)
	}
	if c := parseASMCounters(f.reload(run).Counters); c["tool_calls"] != n || c["assets"] != n {
		t.Fatalf("counters: %v", c)
	}
}

// ---- detached writes and interrupted outcomes (#331 S1) ---------------------------------------------------------

func TestASMLogSurvivesCancelledContext(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	ses, err := f.s.asmSessionFor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancelCause(ctx)
	cancel(context.Canceled)
	f.s.asmLog(cctx, ses, "asm_ct_lookup", "ok after the stop", asmCounters{"active_probes": 1})
	if got := f.artifact(run, "actions.log"); strings.Count(got, "tool=asm_ct_lookup ok after the stop") != 1 {
		t.Fatalf("actions.log: %q", got)
	}
	if c := parseASMCounters(f.reload(run).Counters); c["active_probes"] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

func TestASMInterruptedStopAndTokenBudget(t *testing.T) {
	cases := []struct {
		name   string
		cancel func(context.CancelCauseFunc, *asmFixture)
		want   string
	}{
		{"operator stop", func(c context.CancelCauseFunc, _ *asmFixture) { c(context.Canceled) }, "interrupted STOPPED"},
		{"token budget", func(c context.CancelCauseFunc, _ *asmFixture) { c(errASMTokenBudget) }, "interrupted TOKEN_BUDGET"},
		{"clock past the window", func(c context.CancelCauseFunc, f *asmFixture) {
			f.clock.set(f.window.Add(time.Second))
			c(context.Canceled)
		}, "interrupted WINDOW_CLOSED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newASMFixture(t, "")
			ctx, run := f.run()
			cctx, cancel := context.WithCancelCause(ctx)
			defer cancel(nil)
			// A local tool that is cut while it runs: asm_get_context never looks at ctx after the gate, so the cut is
			// made inside the call through the baseline read, which is not network but is the frame under test.
			res, err := f.s.asmCall(cctx, "asm_get_context", false, func(*asmSession) (map[string]any, string, asmCounters, error) {
				tc.cancel(cancel, f)
				return map[string]any{"ok": true}, "detail", asmCounters{"assets": 2}, nil
			})
			if err != nil || res.IsError {
				t.Fatalf("the model must still get fn's result: %v %v", res, err)
			}
			got := f.artifact(run, "actions.log")
			if strings.Count(got, "tool=asm_get_context "+tc.want+" detail") != 1 {
				t.Fatalf("actions.log: %q", got)
			}
			c := parseASMCounters(f.reload(run).Counters)
			if c["interrupted"] != 1 || c["assets"] != 2 || c["tool_calls"] != 1 {
				t.Fatalf("counters: %v", c)
			}
		})
	}

	t.Run("not cancelled is not interrupted", func(t *testing.T) {
		f := newASMFixture(t, "")
		ctx, run := f.run()
		cctx, cancel := context.WithCancelCause(ctx)
		res, err := f.s.asmCall(cctx, "asm_get_context", false, func(*asmSession) (map[string]any, string, asmCounters, error) {
			return map[string]any{"ok": true}, "detail", asmCounters{"assets": 1}, nil
		})
		cancel(context.Canceled) // after the call returned: too late to matter
		if err != nil || res.IsError {
			t.Fatal(res, err)
		}
		got := f.artifact(run, "actions.log")
		if strings.Contains(got, "interrupted") || strings.Count(got, "tool=asm_get_context ok detail") != 1 {
			t.Fatalf("actions.log: %q", got)
		}
		if c := parseASMCounters(f.reload(run).Counters); c["interrupted"] != 0 || c["assets"] != 1 {
			t.Fatalf("counters: %v", c)
		}
	})

	t.Run("cut before the gate", func(t *testing.T) {
		f := newASMFixture(t, "")
		ctx, run := f.run()
		cctx, cancel := context.WithCancelCause(ctx)
		// The clock is read after the session and right before the gate: the run is cut exactly there.
		f.s.asmRT().clock = &asmCutClock{asmFakeClock: f.clock, cut: func() { cancel(errASMTokenBudget) }}
		ran := false
		res, _ := f.s.asmCall(cctx, "asm_get_context", false, func(*asmSession) (map[string]any, string, asmCounters, error) {
			ran = true
			return nil, "", nil, nil
		})
		if ran || !res.IsError {
			t.Fatalf("fn ran after a cut gate: %v %v", ran, res)
		}
		got := f.artifact(run, "actions.log")
		if strings.Count(got, "tool=asm_get_context interrupted TOKEN_BUDGET") != 1 {
			t.Fatalf("actions.log: %q", got)
		}
		if c := parseASMCounters(f.reload(run).Counters); c["interrupted"] != 1 || c["tool_calls"] != 0 {
			t.Fatalf("counters: %v", c)
		}
	})
}

// asmCutClock runs cut once, on the first reading of the time.
type asmCutClock struct {
	*asmFakeClock
	once sync.Once
	cut  func()
}

func (c *asmCutClock) Now() time.Time {
	c.once.Do(c.cut)
	return c.asmFakeClock.Now()
}

func TestASMToolPutsTheToolUseIDInTheContext(t *testing.T) {
	var got string
	tool := asmTool("asm_x", "d", objSchema(map[string]any{}), false, func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
		got = asmToolUseID(ctx)
		return actool.Result{}, nil
	})
	if _, err := tool.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{ToolUseID: "toolu_01"}); err != nil || got != "toolu_01" {
		t.Fatalf("tool use id %q err %v", got, err)
	}
	got = "x"
	if _, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || got != "" {
		t.Fatalf("no tool context: %q %v", got, err)
	}
	if tool.IsConcurrencySafe(nil) {
		t.Fatal("concurrent=false builds a concurrent tool")
	}
	// Which ASM tools are concurrent is TestASMToolConcurrencyFlags (#337).
}
