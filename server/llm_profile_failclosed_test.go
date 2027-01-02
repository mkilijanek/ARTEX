package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// #1024 / Q-LLM-NOKEY A: an explicitly chosen LLM profile never silently changes the endpoint,
// credentials or proxy. Each endpoint below counts the requests that reach it.

type llmEP struct {
	url  string
	hits atomic.Int64
}

func newLLMEP(t *testing.T) *llmEP {
	t.Helper()
	ep := &llmEP{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ep.hits.Add(1)
		w.WriteHeader(http.StatusBadRequest) // 400: neither the SDK nor the pool retries it
	}))
	t.Cleanup(srv.Close)
	ep.url = srv.URL
	return ep
}

type nokeyFix struct {
	t   *testing.T
	m   *Manager
	env *llmEP // the environment config's endpoint
	s   *Server
}

func newNokeyFix(t *testing.T, label string) *nokeyFix {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "nk"+label)
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return &nokeyFix{t: t, m: m, env: newLLMEP(t)}
}

// start builds the server, with or without an environment LLM config.
func (f *nokeyFix) start(envOK bool) *Server {
	f.t.Helper()
	var cfg agent.Config
	if envOK {
		cfg = agent.ConfigFromEndpoint("openai", "env-m", f.env.url, "env-key", "", "")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, f.m, f.t.TempDir(), f.t.TempDir(), f.t.TempDir(), WithEnvLLM(cfg, envOK))
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	f.s = s
	return s
}

// profile stores a profile on its own endpoint; key "" on the openai format is the unusable case.
func (f *nokeyFix) profile(name, key string) (int64, *llmEP) {
	f.t.Helper()
	ep := newLLMEP(f.t)
	id, err := f.m.pg.SaveProfile(&db.LLMProfile{Name: name, Format: "openai", Model: name + "-m", BaseURL: ep.url, APIKey: key})
	if err != nil {
		f.t.Fatal(err)
	}
	return id, ep
}

func (f *nokeyFix) activate(id int64) {
	f.t.Helper()
	if err := f.m.pg.SetActiveProfile(id); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nokeyFix) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.m.pg.Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *nokeyFix) bind(agentKey string, id int64) {
	f.exec(`UPDATE agents SET llm_profile_id=$1 WHERE key=$2`, id, agentKey)
}

// breakProfileReads makes every later llm_profiles read fail.
func (f *nokeyFix) breakProfileReads() {
	f.exec(`ALTER TABLE llm_profiles RENAME COLUMN user_agent TO user_agent_gone`)
}

func send(prov llm.Provider) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = streamCollectText(ctx, prov, "s", "u")
}

// sendGlobal sends one request through the global engine, if it runs.
func (f *nokeyFix) sendGlobal() {
	if prov, _, ok := f.s.globalProvider(); ok {
		send(prov)
	}
}

// sendChat sends one turn through the chat agent the conversation resolves to, if any.
func (f *nokeyFix) sendChat(agentKey string, pin *int64) bool {
	ca := f.s.resolveChatAgent(&db.Conversation{AgentKey: agentKey, LLMProfileID: pin})
	if ca == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = ca.Chat(ctx, agentKey, "nokey", "hello", 1, 20*time.Second, false, func(db.Activity) {})
	return true
}

func (f *nokeyFix) noRequests(eps map[string]*llmEP) {
	f.t.Helper()
	for name, ep := range eps {
		if n := ep.hits.Load(); n != 0 {
			f.t.Errorf("%d requests reached the %s endpoint", n, name)
		}
	}
}

func (f *nokeyFix) idle(wantText string) {
	f.t.Helper()
	st := serverGET(f.t, f.s, "/api/llm")
	if st["configured"] != false || !strings.Contains(loadError(st), wantText) {
		f.t.Errorf("status: configured=%v load_error=%q, want idle with %q", st["configured"], loadError(st), wantText)
	}
}

func TestStartupWithAKeylessActiveProfileDoesNotUseTheEnvironment(t *testing.T) {
	f := newNokeyFix(t, "start")
	id, ep := f.profile("keyless", "")
	f.activate(id)
	f.start(true)
	f.sendGlobal()
	f.sendChat("mainagent", nil)
	f.noRequests(map[string]*llmEP{"environment": f.env, "keyless profile": ep})
	f.idle("no API key")
}

func TestReapplyStopsTheEngine(t *testing.T) {
	for _, mode := range []string{"keyless", "readfail"} {
		t.Run(mode, func(t *testing.T) {
			f := newNokeyFix(t, "re"+mode)
			good, goodEP := f.profile("good", "k-good")
			f.activate(good)
			f.start(true)
			f.sendGlobal()
			if goodEP.hits.Load() != 1 {
				t.Fatalf("control: the active profile got %d requests", goodEP.hits.Load())
			}
			goodEP.hits.Store(0)
			eps := map[string]*llmEP{"previous": goodEP, "environment": f.env}
			want := "could not be read"
			if mode == "keyless" {
				id, ep := f.profile("keyless", "")
				f.activate(id)
				eps["keyless profile"], want = ep, "no API key"
			} else {
				f.breakProfileReads()
			}
			f.s.reapplyActiveProfile()
			f.sendGlobal()
			f.sendChat("mainagent", nil)
			// a settings save rebuilds the engine from what it holds: it must not bring the old one back
			if w := serverPOST(t, f.s, "PUT", "/api/agents/worker/config", `{"max_turns":3}`); w.Code != 200 {
				t.Fatalf("save agent: %d %s", w.Code, w.Body)
			}
			f.sendGlobal()
			f.noRequests(eps)
			f.idle(want)
		})
	}
}

// A role bound to a profile, and a conversation or task pinned to one, get an error and no other provider.
func TestBoundAndPinnedProfilesNeverFallBack(t *testing.T) {
	for _, mode := range []string{"keyless", "readfail", "bindingread"} {
		t.Run(mode, func(t *testing.T) {
			f := newNokeyFix(t, "bd"+mode)
			good, goodEP := f.profile("good", "k-good")
			f.activate(good)
			key := "k-bound"
			if mode == "keyless" {
				key = ""
			}
			bound, boundEP := f.profile("bound", key)
			f.bind("worker", bound)
			f.bind("mainagent", bound)
			f.start(true)
			task, err := f.m.CreateTask("bound", "bound", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "readfail":
				f.breakProfileReads()
			case "bindingread":
				f.exec(`ALTER TABLE agents RENAME COLUMN llm_profile_id TO llm_profile_id_gone`)
			}
			eps := map[string]*llmEP{"global": goodEP, "environment": f.env}
			if mode == "keyless" {
				eps["keyless profile"] = boundEP
			}

			// bound agent, chat
			if f.sendChat("mainagent", nil) {
				t.Error("chat: the bound agent resolved a chat agent")
			}
			// bound agent, task runtime
			if sel, err := (&taskLLMRuntime{s: f.s, taskID: task.ID, agentKey: "worker"}).current(); err == nil {
				t.Error("task: the bound role resolved a provider")
				send(sel.provider)
			}
			if f.s.taskRuntimeAvailable(task, "worker") {
				t.Error("task admission: the bound role is reported runnable")
			}
			// pinned conversation of an unbound agent; with a failed binding read the binding is unknown
			if f.sendChat("planner", &bound) {
				t.Error("chat: the pinned conversation resolved a chat agent")
			}
			f.noRequests(eps)
			if mode == "keyless" {
				got, err := f.s.resolveTaskRoleLLM(task, "worker")
				if err != nil || got.Source != "agent_binding" || got.Available {
					t.Errorf("view: %+v %v", got, err)
				}
			}
		})
	}
}

func TestKeylessActiveProfileWithTheFailoverPool(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool=%v", on), func(t *testing.T) {
			f := newNokeyFix(t, fmt.Sprintf("pool%v", on))
			head, headEP := f.profile("keyless", "")
			_, nextEP := f.profile("next", "k-next")
			f.activate(head)
			if err := f.m.SetLLMPoolEnabled(on); err != nil {
				t.Fatal(err)
			}
			f.start(true)
			want := int64(0)
			if on {
				want = 1
			}
			f.sendGlobal()
			f.s.reapplyActiveProfile()
			nextEP.hits.Store(0)
			// like an unusable proxy: a task that depends on the keyless profile is not started, pool or not
			task, err := f.m.CreateTask("pool", "pool", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if f.s.taskRuntimeAvailable(task, "worker") {
				t.Error("task admission: a task on the keyless active profile is reported runnable")
			}
			f.sendGlobal()
			if got := nextEP.hits.Load(); got != want {
				t.Errorf("the next pool member got %d requests, want %d", got, want)
			}
			f.noRequests(map[string]*llmEP{"environment": f.env, "keyless profile": headEP})
			if !on {
				f.idle("no API key")
			}
		})
	}
}

// With failover and binding fall-back both on, a keyless bound profile moves on to the chain, as before
// for any other unusable member.
func TestKeylessBoundProfileWithBindingFallback(t *testing.T) {
	f := newNokeyFix(t, "bindfb")
	next, nextEP := f.profile("next", "k-next")
	f.activate(next)
	bound, boundEP := f.profile("bound", "")
	f.bind("mainagent", bound)
	if err := f.m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetLLMPoolBindFallback(true); err != nil {
		t.Fatal(err)
	}
	f.start(true)
	if !f.sendChat("mainagent", nil) || nextEP.hits.Load() != 1 {
		t.Errorf("the chain did not serve the turn: next got %d", nextEP.hits.Load())
	}
	// through the pool, not a silent fall-back to the active profile: only the chain head records a failure
	if f.s.llmHealth.Snapshot()[bound].Fails == 0 {
		t.Error("the turn did not go through the bound profile's failover chain")
	}
	f.noRequests(map[string]*llmEP{"environment": f.env, "keyless profile": boundEP})
}

func TestKeylessOllamaAndEnvironmentOnlyStillWork(t *testing.T) {
	t.Run("ollama", func(t *testing.T) {
		f := newNokeyFix(t, "ollama")
		ep := newLLMEP(t)
		id, err := f.m.pg.SaveProfile(&db.LLMProfile{Name: "o", Format: "ollama", Model: "m", BaseURL: ep.url})
		if err != nil {
			t.Fatal(err)
		}
		f.activate(id)
		f.bind("mainagent", id)
		f.start(true)
		f.sendGlobal()
		f.sendChat("mainagent", nil)
		f.sendChat("planner", nil)
		if ep.hits.Load() != 3 {
			t.Errorf("ollama got %d requests, want 3", ep.hits.Load())
		}
		f.noRequests(map[string]*llmEP{"environment": f.env})
	})
	t.Run("noprofile", func(t *testing.T) {
		f := newNokeyFix(t, "noprof")
		f.start(true)
		f.sendGlobal()
		f.profile("inactive", "k") // saving a profile without activating it keeps the environment engine
		f.s.reapplyActiveProfile()
		f.sendGlobal()
		f.sendChat("mainagent", nil)
		if f.env.hits.Load() != 3 {
			t.Errorf("environment got %d requests, want 3", f.env.hits.Load())
		}
	})
}

// A triggered run of an agent bound to a usable profile still starts while the global engine is stopped.
func TestTriggeredRunOfABoundAgentWithoutAGlobalEngine(t *testing.T) {
	f := newNokeyFix(t, "trigger")
	keyless, keylessEP := f.profile("keyless", "")
	f.activate(keyless)
	bound, boundEP := f.profile("bound", "k-bound")
	f.bind("mainagent", bound)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := f.start(false) // no environment engine: only the binding can serve the run
	s.ctx = ctx
	s.StartTriggeredRun("mainagent", "t", "hello", 0, false, "", "")
	deadline := time.Now().Add(10 * time.Second)
	for boundEP.hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if boundEP.hits.Load() == 0 {
		t.Error("the bound agent's triggered run did not reach its own profile")
	}
	f.noRequests(map[string]*llmEP{"environment": f.env, "keyless profile": keylessEP})
}

// #1024 (a): the guard against a model route through the recording proxy refuses when a profile read fails,
// and covers the environment engine and the pool members.
func TestDetectionStartRefusesWhenTheModelRouteIsUnknownOrRecorded(t *testing.T) {
	const recording = "127.0.0.1:39999"
	for _, mode := range []string{"clean", "control", "activeread", "boundread", "poolmember", "environment"} {
		t.Run(mode, func(t *testing.T) {
			f := newNokeyFix(t, "det"+mode)
			proxy := "http://" + recording
			if mode == "clean" {
				proxy = ""
			}
			f.exec(`UPDATE agents SET enabled=true WHERE key=$1`, db.FindingDetectionAgentKey)
			save := func(name, px string) int64 {
				id, err := f.m.pg.SaveProfile(&db.LLMProfile{Name: name, Format: "ollama", Model: "m", BaseURL: "http://127.0.0.1:1", Proxy: px})
				if err != nil {
					t.Fatal(err)
				}
				return id
			}
			var recorded int64
			switch mode {
			case "environment":
			case "poolmember":
				f.activate(save("active", ""))
				save("member", proxy)
				if err := f.m.SetLLMPoolEnabled(true); err != nil {
					t.Fatal(err)
				}
			default:
				recorded = save("recorded", proxy)
				f.activate(recorded)
			}
			s := f.start(false)
			if mode == "environment" {
				if err := s.applyLLM(agent.ConfigFromEndpoint("ollama", "m", "http://127.0.0.1:1", "", proxy, "")); err != nil {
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
			tid, _ := parseTaskID(task.ID)
			finding, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{TaskID: tid, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST", Summary: "s", Name: "n", Severity: "low"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "boundread" {
				f.bind(db.FindingDetectionAgentKey, recorded)
			}
			if mode == "activeread" || mode == "boundread" {
				f.breakProfileReads()
			}
			w := serverPOST(t, s, "POST", fmt.Sprintf("/api/exploration/findings/%d/detections", finding.FindingID), `{"path":"agent"}`)
			// the refusal must come from the route check (or the unreadable profile), not from another precondition
			want, code, wantRuns := "recording proxy", http.StatusConflict, 0
			switch mode {
			case "clean":
				want, code, wantRuns = "", http.StatusAccepted, 1
			case "activeread", "boundread":
				// the provider is still cached from before the reads broke, so the route check is what refuses
				want, code = "could not be checked", http.StatusServiceUnavailable
			}
			if w.Code != code || !strings.Contains(w.Body.String(), want) {
				t.Errorf("start: %d %s, want %d %q", w.Code, w.Body, code, want)
			}
			var runs int
			if err := f.m.pg.QueryRow(`SELECT count(*) FROM finding_detections`).Scan(&runs); err != nil || runs != wantRuns {
				t.Errorf("%d runs were created (%v)", runs, err)
			}
		})
	}
}

// The detection engine's own selection: a selected profile that cannot be used fails the run, no other one is taken.
func TestDetectionEngineProfileSelectionNeverFallsBack(t *testing.T) {
	f := newNokeyFix(t, "deteng")
	good, _ := f.profile("good", "k-good")
	f.activate(good)
	keyless, _ := f.profile("keyless", "")
	s := f.start(false)
	e := newDetectionEngine(s)
	task, err := f.m.CreateTaskWithOptions("d", "g", db.TaskCreateOptions{LLMProfileIDs: []int64{keyless}})
	if err != nil {
		t.Fatal(err)
	}
	tid, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := e.defaultProfile(&tid); err == nil {
		t.Errorf("task pin: profile %d taken instead of the keyless pinned one", id)
	}
	if err := f.m.pg.SetSetting("detection_llm_profile_id", fmt.Sprint(keyless)); err != nil {
		t.Fatal(err)
	}
	if id, err := e.defaultProfile(nil); err == nil {
		t.Errorf("setting: profile %d taken instead of the selected keyless one", id)
	}
	if err := f.m.pg.SetSetting("detection_llm_profile_id", ""); err != nil {
		t.Fatal(err)
	}
	if id, err := e.defaultProfile(nil); err != nil || id != good {
		t.Errorf("control: %d %v", id, err)
	}
}

// Test connection and model listing for a stored profile that cannot be read send nothing: the form's values
// would go out without the profile's proxy.
func TestStoredProfileActionsRefuseWhenTheProfileCannotBeRead(t *testing.T) {
	f := newNokeyFix(t, "forms")
	id, ep := f.profile("stored", "k")
	f.start(false)
	f.breakProfileReads()
	body := fmt.Sprintf(`{"profile_id":%d,"provider":"openai","model":"m","base_url":%q,"api_key":"typed"}`, id, ep.url)
	for _, path := range []string{"/api/llm/test", "/api/llm/models"} {
		w := serverPOST(t, f.s, "POST", path, body)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "could not be read; nothing was sent") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	f.noRequests(map[string]*llmEP{"form": ep})
}

// An engine built from a profile that is no longer marked active (a database edit or restore) is not kept.
func TestReapplyWithoutAnActiveProfileDoesNotKeepThePreviousOne(t *testing.T) {
	for _, envOK := range []bool{false, true} {
		t.Run(fmt.Sprintf("env=%v", envOK), func(t *testing.T) {
			f := newNokeyFix(t, fmt.Sprintf("noact%v", envOK))
			good, goodEP := f.profile("good", "k-good")
			f.activate(good)
			f.start(envOK)
			f.exec(`UPDATE llm_profiles SET is_default=false`)
			f.s.reapplyActiveProfile()
			f.sendGlobal()
			f.sendChat("mainagent", nil)
			f.noRequests(map[string]*llmEP{"previous": goodEP})
			want := int64(0)
			if envOK {
				want = 2
			}
			if got := f.env.hits.Load(); got != want {
				t.Errorf("environment got %d requests, want %d", got, want)
			}
		})
	}
}

// Concurrent rebuilds must leave the engine stopped once the active profile is unusable.
func TestConcurrentReapplyKeepsTheEngineStopped(t *testing.T) {
	f := newNokeyFix(t, "conc")
	good, goodEP := f.profile("good", "k-good")
	f.activate(good)
	f.start(true)
	keyless, ep := f.profile("keyless", "")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if i == 3 {
				f.activate(keyless)
			}
			f.s.reapplyActiveProfile()
		}(i)
		go func() {
			defer wg.Done()
			_ = f.s.resolveChatAgent(&db.Conversation{AgentKey: "mainagent"})
			_, _, _ = f.s.globalProvider()
		}()
	}
	wg.Wait()
	f.s.reapplyActiveProfile()
	f.sendGlobal()
	f.sendChat("mainagent", nil)
	f.noRequests(map[string]*llmEP{"previous": goodEP, "environment": f.env, "keyless profile": ep})
}

// Reintroduction guard: the environment config is installed by one function only, and no caller can drop
// the reason a stored profile could not be used.
func TestEnvironmentLLMConfigHasOneEntryPoint(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var uses []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "applyLLM(s.envLLM)") {
			uses = append(uses, name)
		}
		for _, banned := range []string{"cfg, ok := s.envLLM", "func (s *Server) loadLLMConfig(", "cfg, ok := s.loadProfileConfig("} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s: %q drops why the stored profile is not used", name, banned)
			}
		}
	}
	if len(uses) != 1 {
		t.Errorf("applyLLM(s.envLLM) in %v, want exactly one place", uses)
	}
}

// serverPOST sends a JSON request to s as its administrator.
func serverPOST(t *testing.T, s *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	if err := seedTestAdmin(s.m.pg); err != nil {
		t.Fatal(err)
	}
	token, err := signAdminJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
