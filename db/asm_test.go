package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const asmTestScope = `{"seed_domains":["Asm-Test.Example"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],
"exclusions":{"domains":["skip.asm-test.example"]},"custom_ports":[8443]}`
const asmTestLimits = `{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-test.example)"}`

func asmTestInput(name string) ASMScheduleInput {
	return ASMScheduleInput{
		Name: name, Cron: "0 2 * * 1", Timezone: "Europe/Warsaw", WindowStart: "01:00", WindowEnd: "05:00",
		Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(asmTestLimits),
	}
}

func asmTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func asmCreate(t *testing.T, d *DB, in ASMScheduleInput) *ASMSchedule {
	t.Helper()
	s, err := d.CreateASMSchedule(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM asm_schedules WHERE id=$1`, s.ID) })
	return s
}

func TestASMScheduleCreateIsDisabledValidatedAndNormalised(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-create"))
	if s.Enabled {
		t.Error("a new schedule is enabled")
	}
	if s.RetentionRuns != 10 || s.ActionsLogRuns != 3 || s.SummaryLanguage != "en" {
		t.Errorf("defaults: retention %d, actions log %d, language %q; want 10, 3, en", s.RetentionRuns, s.ActionsLogRuns, s.SummaryLanguage)
	}
	// Scope is stored normalised (lower-case domain, AS form), limits with the defaults filled and no wordlist_max.
	var sc map[string]any
	if err := json.Unmarshal(s.Scope, &sc); err != nil {
		t.Fatal(err)
	}
	if got := sc["seed_domains"].([]any)[0]; got != "asm-test.example" {
		t.Errorf("seed domain stored as %v", got)
	}
	if _, has := sc["wordlist"]; has {
		t.Error("the stored scope has a wordlist")
	}
	var lim map[string]any
	if err := json.Unmarshal(s.Limits, &lim); err != nil {
		t.Fatal(err)
	}
	if _, has := lim["wordlist_max"]; has {
		t.Error("the stored limits have wordlist_max")
	}
	if lim["rps_per_host"] != float64(2) || lim["run_max_tool_calls"] != float64(3000) {
		t.Errorf("limits defaults not filled: %v", lim)
	}
	// The stored documents parse back with the same options.
	if _, _, err := s.Parse(); err != nil {
		t.Errorf("Parse of the stored schedule: %v", err)
	}
	got, err := d.GetASMSchedule(ctx, s.ID)
	if err != nil || got.Name != "asm-create" || got.Timezone != "Europe/Warsaw" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if _, err := d.CreateASMSchedule(ctx, asmTestInput("asm-create")); !errors.Is(err, ErrASMNameTaken) {
		t.Errorf("duplicate name: %v, want ErrASMNameTaken", err)
	}
	in := asmTestInput("asm-company")
	bad := int64(-5)
	in.CompanyID = &bad
	if _, err := d.CreateASMSchedule(ctx, in); !errors.Is(err, ErrASMCompanyNotFound) {
		t.Errorf("unknown company: %v, want ErrASMCompanyNotFound", err)
	}
}

func TestASMScheduleValidationRefusals(t *testing.T) {
	d := asmTestDB(t)
	cases := map[string]func(*ASMScheduleInput){
		"empty name":          func(in *ASMScheduleInput) { in.Name = " " },
		"bad cron":            func(in *ASMScheduleInput) { in.Cron = "61 * * * *" },
		"bad timezone":        func(in *ASMScheduleInput) { in.Timezone = "Nowhere/Land" },
		"equal window":        func(in *ASMScheduleInput) { in.WindowEnd = in.WindowStart },
		"bad window":          func(in *ASMScheduleInput) { in.WindowStart = "25:00" },
		"empty scope":         func(in *ASMScheduleInput) { in.Scope = json.RawMessage(`{}`) },
		"scope unknown key":   func(in *ASMScheduleInput) { in.Scope = json.RawMessage(`{"seed_domains":["a.example"],"x":1}`) },
		"loopback owned cidr": func(in *ASMScheduleInput) { in.Scope = json.RawMessage(`{"owned_cidrs":["127.0.0.0/8"]}`) },
		"private without ok":  func(in *ASMScheduleInput) { in.Scope = json.RawMessage(`{"owned_cidrs":["10.0.0.0/8"]}`) },
		"wordlist in scope": func(in *ASMScheduleInput) {
			in.Scope = json.RawMessage(`{"seed_domains":["a.example"],"wordlist":["www"]}`)
		},
		"no limits":             func(in *ASMScheduleInput) { in.Limits = nil },
		"no user agent":         func(in *ASMScheduleInput) { in.Limits = json.RawMessage(`{}`) },
		"user agent no contact": func(in *ASMScheduleInput) { in.Limits = json.RawMessage(`{"user_agent":"scanner"}`) },
		"rate over ceiling": func(in *ASMScheduleInput) {
			in.Limits = json.RawMessage(`{"user_agent":"a@b.example","rps_per_host":50,"rps_global":90}`)
		},
		"limits unknown key": func(in *ASMScheduleInput) { in.Limits = json.RawMessage(`{"user_agent":"a@b.example","evil":1}`) },
		"wordlist_max": func(in *ASMScheduleInput) {
			in.Limits = json.RawMessage(`{"user_agent":"a@b.example","wordlist_max":10}`)
		},
		"retention too big":  func(in *ASMScheduleInput) { in.RetentionRuns = 100000 },
		"log runs over keep": func(in *ASMScheduleInput) { n := 11; in.ActionsLogRuns = &n },
		"bad language":       func(in *ASMScheduleInput) { in.SummaryLanguage = "not a language" },
		"huge prompt":        func(in *ASMScheduleInput) { in.Prompt = strings.Repeat("x", ASMPromptMaxBytes+1) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			in := asmTestInput("asm-refuse")
			mut(&in)
			_, err := d.CreateASMSchedule(context.Background(), in)
			var verr *ASMValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("err = %v, want *ASMValidationError", err)
			}
		})
	}
	// Private ranges are accepted with the operator's confirmation.
	in := asmTestInput("asm-private")
	in.Scope = json.RawMessage(`{"owned_cidrs":["10.20.0.0/16"]}`)
	in.ScopeAllowPrivate = true
	s := asmCreate(t, d, in)
	if _, _, err := s.Parse(); err != nil {
		t.Errorf("a confirmed private scope does not parse back: %v", err)
	}
	// Scope can also arrive as scope.yaml text.
	y := asmTestInput("asm-yaml")
	y.Scope = json.RawMessage("seed_domains:\n  - yaml.example\n")
	asmCreate(t, d, y)
}

func TestASMScheduleUpdateInventoryDelete(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-update"))

	in := asmTestInput("asm-update-renamed")
	in.Cron = "30 3 * * *"
	until := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	in.RoeID, in.RoeApprover, in.RoeValidUntil = "RoE-1", "approver", &until
	n := 5
	in.RetentionRuns, in.ActionsLogRuns = 20, &n
	u, err := d.UpdateASMSchedule(ctx, s.ID, in, false)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "asm-update-renamed" || u.Cron != "30 3 * * *" || u.RoeID != "RoE-1" || u.RoeValidUntil == nil || !u.RoeValidUntil.Equal(until) ||
		u.RetentionRuns != 20 || u.ActionsLogRuns != 5 || !u.UpdatedAt.After(s.UpdatedAt) {
		t.Errorf("update = %+v", u)
	}
	bad := asmTestInput("x")
	bad.Cron = "nope"
	if _, err := d.UpdateASMSchedule(ctx, s.ID, bad, false); err == nil {
		t.Error("an invalid update was stored")
	}
	if _, err := d.UpdateASMSchedule(ctx, -1, asmTestInput("none"), false); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("update of a missing schedule: %v", err)
	}

	// Inventory: size cap, set, read back, clear. The listing never carries the bytes.
	if err := d.SetASMInventory(ctx, s.ID, "inv.csv", bytes.Repeat([]byte("a"), ASMInventoryMaxBytes+1)); err == nil {
		t.Error("an inventory over the cap was stored")
	}
	if err := d.SetASMInventory(ctx, s.ID, "inv.csv", []byte("host,ip\na.example,1.2.3.4\n")); err != nil {
		t.Fatal(err)
	}
	name, body, err := d.ASMScheduleInventory(ctx, s.ID)
	if err != nil || name != "inv.csv" || !strings.HasPrefix(string(body), "host,ip") {
		t.Errorf("inventory = %q %q %v", name, body, err)
	}
	got, _ := d.GetASMSchedule(ctx, s.ID)
	if got.InventorySize != len(body) || got.InventoryName != "inv.csv" {
		t.Errorf("schedule inventory info = %d %q", got.InventorySize, got.InventoryName)
	}
	if err := d.SetASMInventory(ctx, s.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = d.GetASMSchedule(ctx, s.ID); got.InventorySize != 0 || got.InventoryName != "" {
		t.Errorf("inventory not cleared: %+v", got)
	}

	if err := d.SetASMScheduleEnabled(ctx, s.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ = d.GetASMSchedule(ctx, s.ID); !got.Enabled {
		t.Error("SetASMScheduleEnabled did not enable")
	}
	// An active run blocks the delete and is returned; an ended one does not.
	run, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	if act, err := d.DeleteASMSchedule(ctx, s.ID); !errors.Is(err, ErrASMRunActive) || act == nil || act.ID != run.ID {
		t.Fatalf("delete with an active run: %v %+v", err, act)
	}
	if _, err := d.GetASMSchedule(ctx, s.ID); err != nil {
		t.Fatalf("the schedule is gone after a refused delete: %v", err)
	}
	if _, err := d.Exec(`UPDATE asm_runs SET status='complete' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteASMSchedule(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetASMRun(ctx, run.ID); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("the run survived the delete: %v", err)
	}
	if _, err := d.DeleteASMSchedule(ctx, s.ID); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestASMRunsAndArtifacts(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-runs"))

	if _, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: s.ID, Status: "bogus"}); err == nil {
		t.Error("a run with an unknown status was stored")
	}
	if _, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: -1, Status: ASMRunQueued}); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("run of a missing schedule: %v", err)
	}
	r1, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: s.ID, Status: ASMRunComplete, Complete: true, Counters: json.RawMessage(`{"assets":3}`)})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: s.ID, Status: ASMRunSkippedWindow})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := d.ListASMRuns(ctx, s.ID, 0)
	if err != nil || len(runs) != 2 || runs[0].ID != r2.ID || runs[1].ID != r1.ID {
		t.Fatalf("runs = %v, %v", runs, err)
	}
	if runs[1].Counters == nil || string(runs[1].Counters) != `{"assets": 3}` {
		t.Errorf("counters = %s", runs[1].Counters)
	}
	if runs[0].OutOfWindow || runs[0].Complete {
		t.Errorf("run defaults: %+v", runs[0])
	}

	// Artifacts: names are fixed, content is hashed, caps truncate and flag.
	if _, err := d.PutASMRunArtifact(ctx, r1.ID, "../etc/passwd", []byte("x")); err == nil {
		t.Error("an artifact with a free name was stored")
	}
	if _, err := d.PutASMRunArtifact(ctx, r1.ID, "baseline.json", []byte("x")); err == nil {
		t.Error("baseline.json is a view and must not be stored")
	}
	a, err := d.PutASMRunArtifact(ctx, r1.ID, "assets.json", []byte(`[]`))
	if err != nil || a.Size != 2 || a.Truncated || len(a.SHA256) != 64 {
		t.Fatalf("put = %+v, %v", a, err)
	}
	if _, err := d.PutASMRunArtifact(ctx, r1.ID, "assets.json", []byte(`[{}]`)); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetASMRunArtifact(ctx, r1.ID, "assets.json")
	if err != nil || string(got.Content) != `[{}]` || got.Size != 4 {
		t.Errorf("replace = %+v, %v", got, err)
	}
	big := bytes.Repeat([]byte("L"), ASMActionsLogMaxBytes+100)
	log, err := d.PutASMRunArtifact(ctx, r1.ID, "actions.log", big)
	if err != nil || !log.Truncated || log.Size != ASMActionsLogMaxBytes {
		t.Fatalf("actions.log over the cap: %+v, %v", log, err)
	}
	stored, _ := d.GetASMRunArtifact(ctx, r1.ID, "actions.log")
	if len(stored.Content) != ASMActionsLogMaxBytes || !stored.Truncated {
		t.Errorf("stored actions.log: %d bytes, truncated %v", len(stored.Content), stored.Truncated)
	}
	if _, err := d.PutASMRunArtifact(ctx, 0, "summary.md", []byte("x")); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("artifact of a missing run: %v", err)
	}
	list, err := d.ListASMRunArtifacts(ctx, r1.ID)
	if err != nil || len(list) != 2 || list[0].Name != "actions.log" || list[1].Name != "assets.json" {
		t.Errorf("list = %v, %v", list, err)
	}
	if _, err := d.GetASMRunArtifact(ctx, r1.ID, "summary.md"); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("missing artifact: %v", err)
	}

	// Deleting the schedule removes its runs and their artifacts.
	if _, err := d.DeleteASMSchedule(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM asm_runs WHERE schedule_id=$1) + (SELECT count(*) FROM asm_run_artifacts WHERE run_id=$2)`, s.ID, r1.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows left after the schedule delete: %d, %v", n, err)
	}
}

// #462: api_doc_paths is validated when a schedule is saved (an invalid value is a validation problem, never trimmed),
// and the stored canonical scope keeps an absent key, an explicit empty list (disabled) and a custom order apart.
func TestASMScheduleValidateAPIDocPaths(t *testing.T) {
	for name, scope := range map[string]string{
		"nine entries":  `{"seed_domains":["a.example"],"api_doc_paths":["/1","/2","/3","/4","/5","/6","/7","/8","/9"]}`,
		"host":          `{"seed_domains":["a.example"],"api_doc_paths":["//evil.example/openapi.json"]}`,
		"scheme":        `{"seed_domains":["a.example"],"api_doc_paths":["https://a.example/openapi.json"]}`,
		"query":         `{"seed_domains":["a.example"],"api_doc_paths":["/openapi.json?x=1"]}`,
		"dot-dot":       `{"seed_domains":["a.example"],"api_doc_paths":["/a/../openapi.json"]}`,
		"encoded slash": `{"seed_domains":["a.example"],"api_doc_paths":["/a%2Fb"]}`,
		"duplicate":     `{"seed_domains":["a.example"],"api_doc_paths":["/a.json","/a.json"]}`,
	} {
		in := asmTestInput("asm-doc-paths")
		in.Scope = json.RawMessage(scope)
		_, err := in.Validate()
		var verr *ASMValidationError
		if !errors.As(err, &verr) || !strings.Contains(err.Error(), "api_doc_paths") {
			t.Errorf("%s: err = %v, want an *ASMValidationError naming api_doc_paths", name, err)
		}
	}
	// A value of the wrong type is refused by the strict decoder (its error names the type, not the key).
	in := asmTestInput("asm-doc-paths")
	in.Scope = json.RawMessage(`{"seed_domains":["a.example"],"api_doc_paths":"/openapi.json"}`)
	if _, err := in.Validate(); !errors.As(err, new(*ASMValidationError)) {
		t.Errorf("not a list: err = %v, want an *ASMValidationError", err)
	}
	for _, tc := range []struct {
		scope, stored string // stored: the api_doc_paths member of the stored scope, or "" when absent
		effective     []string
	}{
		{`{"seed_domains":["a.example"]}`, "", []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/openapi.yaml"}},
		{`{"seed_domains":["a.example"],"api_doc_paths":[]}`, `"api_doc_paths":[]`, []string{}},
		{`{"seed_domains":["a.example"],"api_doc_paths":["/b.json","/a.json"]}`, `"api_doc_paths":["/b.json","/a.json"]`, []string{"/b.json", "/a.json"}},
	} {
		in := asmTestInput("asm-doc-paths")
		in.Scope = json.RawMessage(tc.scope)
		s, err := in.Validate()
		if err != nil {
			t.Fatalf("%s: %v", tc.scope, err)
		}
		if tc.stored == "" && bytes.Contains(s.Scope, []byte("api_doc_paths")) || tc.stored != "" && !bytes.Contains(s.Scope, []byte(tc.stored)) {
			t.Errorf("%s: stored scope %s, want api_doc_paths %q", tc.scope, s.Scope, tc.stored)
		}
		sc, _, err := s.Parse()
		if err != nil {
			t.Fatalf("%s: the stored scope does not parse back: %v", tc.scope, err)
		}
		if got := sc.EffectiveAPIDocPaths(); strings.Join(got, ",") != strings.Join(tc.effective, ",") {
			t.Errorf("%s: effective %v, want %v", tc.scope, got, tc.effective)
		}
	}
}
