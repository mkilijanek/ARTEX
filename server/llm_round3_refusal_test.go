package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// Second review round of #1024: every exit after a selection changes, and every explicit selection that cannot be
// read or used, refuses instead of using something else.

// breakSettingRead makes reads of one setting fail; every other setting stays readable.
func (f *nokeyFix) breakSettingRead(key string) {
	f.exec(`ALTER TABLE settings RENAME TO settings_real`)
	f.exec(`CREATE VIEW settings AS SELECT key, CASE WHEN key='` + key + `' THEN (length(value)/0)::text ELSE value END AS value FROM settings_real`)
}

// Once POST /api/llm has stored the selection, an error exit stops the previous engine and reports why.
func TestSetLLMErrorAfterSaveStopsThePreviousEngine(t *testing.T) {
	for _, mode := range []string{"stored_unusable", "activation_fails"} {
		t.Run(mode, func(t *testing.T) {
			f := newNokeyFix(t, "set"+mode[:4])
			good, goodEP := f.profile("default", "k-good")
			f.activate(good)
			f.start(true)
			f.sendGlobal()
			if goodEP.hits.Load() != 1 {
				t.Fatalf("control: the active profile got %d requests", goodEP.hits.Load())
			}
			goodEP.hits.Store(0)
			other := newLLMEP(t)
			if mode == "stored_unusable" { // the stored row differs from what was sent: it has no key
				f.exec(`CREATE FUNCTION blank_key() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.api_key := ''; RETURN NEW; END $$`)
				f.exec(`CREATE TRIGGER blank_key BEFORE INSERT OR UPDATE ON llm_profiles FOR EACH ROW EXECUTE FUNCTION blank_key()`)
			} else { // the profile is rewritten, then activating it fails
				f.exec(`CREATE FUNCTION no_activate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'activation refused'; END $$`)
				f.exec(`CREATE TRIGGER no_activate BEFORE UPDATE ON llm_profiles FOR EACH ROW WHEN (NEW.is_default AND NOT OLD.is_default) EXECUTE FUNCTION no_activate()`)
			}
			w := serverPOST(t, f.s, "POST", "/api/llm", fmt.Sprintf(`{"provider":"openai","model":"m2","base_url":%q,"api_key":"typed"}`, other.url))
			if w.Code < 400 {
				t.Errorf("save: %d %s, want an error", w.Code, w.Body)
			}
			f.sendGlobal()
			f.noRequests(map[string]*llmEP{"previous": goodEP, "environment": f.env})
			if mode == "stored_unusable" {
				f.noRequests(map[string]*llmEP{"new": other})
				f.idle("no API key")
			}
		})
	}
}

// Turning the failover pool on starts the engine of a keyless active profile on the usable members.
func TestEnablingThePoolStartsAKeylessActiveProfile(t *testing.T) {
	f := newNokeyFix(t, "poolon")
	head, headEP := f.profile("keyless", "")
	_, nextEP := f.profile("next", "k-next")
	f.activate(head)
	f.start(true)
	f.idle("no API key")
	if w := serverPOST(t, f.s, "PUT", "/api/settings", `{"llm_pool_enabled":true}`); w.Code != 200 {
		t.Fatalf("enable the pool: %d %s", w.Code, w.Body)
	}
	f.sendGlobal()
	if nextEP.hits.Load() != 1 {
		t.Errorf("the usable member got %d requests, want 1", nextEP.hits.Load())
	}
	f.noRequests(map[string]*llmEP{"keyless head": headEP, "environment": f.env})
}

// Turning it off again stops that engine and succeeds: the setting is saved, so it is no server error.
func TestDisablingThePoolStopsAKeylessActiveProfile(t *testing.T) {
	f := newNokeyFix(t, "pooloff")
	head, headEP := f.profile("keyless", "")
	_, nextEP := f.profile("next", "k-next")
	f.activate(head)
	if err := f.m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	f.start(true)
	f.sendGlobal()
	if nextEP.hits.Load() != 1 {
		t.Fatalf("control: the usable member got %d requests", nextEP.hits.Load())
	}
	nextEP.hits.Store(0)
	if w := serverPOST(t, f.s, "PUT", "/api/settings", `{"llm_pool_enabled":false}`); w.Code != 200 {
		t.Errorf("disable the pool: %d %s, want 200", w.Code, w.Body)
	}
	f.sendGlobal()
	f.noRequests(map[string]*llmEP{"keyless head": headEP, "member": nextEP, "environment": f.env})
	f.idle("no API key")
}

// An agent-path detection start is refused when either pool setting cannot be read: the routes are then unknown.
func TestDetectionStartRefusesUnreadablePoolSettings(t *testing.T) {
	const recording = "127.0.0.1:39999"
	for _, setting := range []string{"llm_pool_enabled", "llm_pool_bind_fallback"} {
		t.Run(setting, func(t *testing.T) {
			f := newNokeyFix(t, "dp"+setting[len(setting)-7:])
			save := func(name, proxy string) int64 {
				id, err := f.m.pg.SaveProfile(&db.LLMProfile{Name: name, Format: "ollama", Model: "m", BaseURL: "http://127.0.0.1:1", Proxy: proxy})
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			f.activate(save("active", ""))
			save("member", "http://"+recording)
			if err := f.m.SetLLMPoolEnabled(true); err != nil {
				t.Fatal(err)
			}
			s := f.start(false) // seeds the detector agent
			f.exec(`UPDATE agents SET enabled=true WHERE key=$1`, db.FindingDetectionAgentKey)
			if setting == "llm_pool_bind_fallback" { // a bound detector takes the pool only with binding fall-back
				f.bind(db.FindingDetectionAgentKey, save("bound", ""))
				if a, err := f.m.pg.GetAgentByKey(db.FindingDetectionAgentKey); err != nil || a.LLMProfileID == nil {
					t.Fatalf("control: the detector is not bound (%v)", err)
				}
				if err := f.m.SetLLMPoolBindFallback(true); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			s.ctx = ctx
			s.recordingProxyAddr = recording
			s.det.enabled = true
			task, err := f.m.CreateTask("detect", "detect", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			tid, err := parseTaskID(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			finding, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{TaskID: tid, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST", Summary: "s", Name: "n", Severity: "low"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := func() (int, string) {
				w := serverPOST(t, s, "POST", fmt.Sprintf("/api/exploration/findings/%d/detections", finding.FindingID), `{"path":"agent"}`)
				return w.Code, w.Body.String()
			}
			if code, body := start(); code != 409 {
				t.Fatalf("control: a member on the recording proxy gave %d %s", code, body)
			}
			f.breakSettingRead(setting)
			if code, body := start(); code != 503 {
				t.Errorf("unreadable %s: %d %s, want 503", setting, code, body)
			}
		})
	}
}

// A detection_llm_profile_id that is not a profile id never means "take the next profile".
func TestDetectionProfileSettingThatIsNotAnIDIsRefused(t *testing.T) {
	f := newNokeyFix(t, "detid")
	active, activeEP := f.profile("active", "k-active")
	f.activate(active)
	e := newDetectionEngine(f.start(false))
	for value, want := range map[string]int64{"7x": 0, "-3": 0, "1.5": 0, "": active, "0": active, " 0 ": active} {
		if err := f.m.pg.SetSetting("detection_llm_profile_id", value); err != nil {
			t.Fatal(err)
		}
		id, err := e.defaultProfile(nil)
		if id != want || (err != nil) != (want == 0) {
			t.Errorf("setting %q: id=%d err=%v, want id %d", value, id, err, want)
		}
	}
	f.noRequests(map[string]*llmEP{"active": activeEP})
}

// A judge profile that is selected but missing, keyless or on an unusable proxy: no model is asked, the deny or ask
// policy applies, and allow becomes ask.
func TestUnusableSelectedJudgeProfileNeverAllows(t *testing.T) {
	f := newNokeyFix(t, "judgeuse")
	active, activeEP := f.profile("active", "k-active")
	f.activate(active)
	keyless, keylessEP := f.profile("keyless", "")
	badProxy, badEP := f.profile("badproxy", "k-bad")
	f.exec(`UPDATE llm_profiles SET proxy='proxy-without-scheme:8080' WHERE id=$1`, badProxy)
	usable, usableEP := f.profile("usable", "k-usable")
	s := f.start(false)
	if err := f.m.pg.SetBool("llm_judge_enabled", true); err != nil {
		t.Fatal(err)
	}
	judge := func(profile int64, failAction string) string {
		for key, value := range map[string]string{"llm_judge_profile_id": fmt.Sprint(profile), "llm_judge_fail_action": failAction} {
			if err := f.m.pg.SetSetting(key, value); err != nil {
				t.Fatal(err)
			}
		}
		dec, judged := s.m.interceptor.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"id"}`))
		if !judged {
			t.Fatal("the judge did not run")
		}
		return dec.Action
	}
	for name, id := range map[string]int64{"keyless": keyless, "missing": 999999, "unusable proxy": badProxy} {
		for failAction, want := range map[string]string{"allow": "ask", "ask": "ask", "deny": "deny"} {
			if got := judge(id, failAction); got != want {
				t.Errorf("%s judge, policy %s: %q, want %q", name, failAction, got, want)
			}
		}
	}
	f.noRequests(map[string]*llmEP{"active": activeEP, "keyless": keylessEP, "bad proxy": badEP, "usable": usableEP})
	judge(usable, "allow") // control: a usable selection is asked; its error leaves the policy as configured
	if usableEP.hits.Load() != 1 {
		t.Errorf("the usable judge got %d requests, want 1", usableEP.hits.Load())
	}
}

// The judge API says that the selection cannot be read, and saving the form does not overwrite it with "follow the
// active profile".
func TestUnreadableJudgeSelectionIsShownAndNotOverwritten(t *testing.T) {
	f := newNokeyFix(t, "judgeapi")
	s := f.start(false)
	stored := func() string {
		v, _, err := f.m.pg.GetSetting("llm_judge_profile_id")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := f.m.pg.SetSetting("llm_judge_profile_id", "7x"); err != nil {
		t.Fatal(err)
	}
	got := serverGET(t, s, "/api/intercept/judge")
	if got["profile_unreadable"] != true {
		t.Errorf("GET: %v, want profile_unreadable", got)
	}
	body := func(id int) string {
		return fmt.Sprintf(`{"enabled":true,"profile_id":%d,"prompt":"","timeout_seconds":5,"fail_action":"deny","ask_timeout_seconds":5,"ask_timeout_action":"deny"}`, id)
	}
	if w := serverPOST(t, s, "PUT", "/api/intercept/judge", body(0)); w.Code != 200 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	if v := stored(); v != "7x" {
		t.Errorf("stored selection became %q", v)
	}
	if w := serverPOST(t, s, "PUT", "/api/intercept/judge", body(4)); w.Code != 200 || stored() != "4" {
		t.Errorf("a chosen profile must replace it: %d, stored %q", w.Code, stored())
	}
	if got := serverGET(t, s, "/api/intercept/judge"); got["profile_unreadable"] == true {
		t.Errorf("GET after the repair: %v", got)
	}
}

// spawn_task refuses a parent it cannot inherit from, instead of running the subtask on the global profile.
func TestSpawnTaskRefusesAParentItCannotInheritFrom(t *testing.T) {
	f := newNokeyFix(t, "spawnpar")
	pid, _ := f.profile("pinned", "k-pinned")
	f.start(false)
	parent := func(name string, ids []int64) *Task {
		task, err := f.m.CreateTaskWithOptions(name, name, db.TaskCreateOptions{LLMProfileIDs: ids})
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	pinned, plain, exhausted := parent("pinned", []int64{pid}), parent("plain", nil), parent("exhausted", []int64{pid})
	exhausted.llmMu.Lock()
	exhausted.ActiveLLMProfileID = nil
	exhausted.llmMu.Unlock()
	spawn := func(in map[string]any) (string, bool, int) {
		var before, after int
		count := func(n *int) {
			if err := f.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(n); err != nil {
				t.Fatal(err)
			}
		}
		count(&before)
		in["description"], in["goal"] = "child", "child"
		out, isErr := delegateScopeCall(t, context.Background(), f.s.toolSpawnTask(), in)
		count(&after)
		return out, isErr, after - before
	}
	for name, in := range map[string]map[string]any{
		"unknown parent":                   {"parent_ref": "999999"},
		"unknown parent, explicit profile": {"parent_ref": "999999", "llm_profile_id": pid},
		"exhausted parent":                 {"parent_ref": exhausted.ID},
	} {
		if out, isErr, created := spawn(in); !isErr || created != 0 {
			t.Errorf("%s: error=%v created=%d out=%s", name, isErr, created, out)
		}
	}
	for _, c := range []struct {
		parent *Task
		want   string
	}{{pinned, fmt.Sprint(pid)}, {plain, ""}} {
		out, isErr, created := spawn(map[string]any{"parent_ref": c.parent.ID})
		if isErr || created != 1 {
			t.Fatalf("%s: error=%v created=%d out=%s", c.parent.Description, isErr, created, out)
		}
		child, ok := f.m.Task(strings.TrimSpace(out[strings.LastIndex(out, " ")+1:]))
		if !ok {
			t.Fatalf("no child in %q", out)
		}
		got := ""
		if p := child.llmStateSnapshot().ProfileID; p != nil {
			got = fmt.Sprint(*p)
		}
		if got != c.want {
			t.Errorf("child of %s: profile %q, want %q", c.parent.Description, got, c.want)
		}
	}
}
