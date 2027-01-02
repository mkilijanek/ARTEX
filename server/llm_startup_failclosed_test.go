package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// A failed read of the active profile at start-up is not "no profile": the environment config
// would send prompts without the stored profile's proxy.
func TestStartupWithAnUnreadableActiveProfileLeavesTheEngineIdle(t *testing.T) {
	var direct, proxied atomic.Int64
	envEP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { direct.Add(1); w.WriteHeader(500) }))
	t.Cleanup(envEP.Close)
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { proxied.Add(1); w.WriteHeader(500) }))
	t.Cleanup(px.Close)
	envCfg := agent.ConfigFromEndpoint("ollama", "env-m", envEP.URL, "", "", "")

	for _, mode := range []string{"ok", "readfail", "noprofile"} {
		tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "lls"+mode)
		m, err := NewManager(t.TempDir(), "", tmp.DSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "stored", Format: "ollama", BaseURL: envEP.URL, Proxy: px.URL, Model: "db-m"})
		if err != nil {
			t.Fatal(err)
		}
		if mode != "noprofile" {
			if err := m.pg.SetActiveProfile(id); err != nil {
				t.Fatal(err)
			}
		}
		rename := func(from, to string) {
			if _, err := m.pg.Exec(`ALTER TABLE llm_profiles RENAME COLUMN ` + from + ` TO ` + to); err != nil {
				t.Fatal(err)
			}
		}
		if mode == "readfail" {
			rename("user_agent", "user_agent_gone")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithEnvLLM(envCfg, true))
		s.archiveWG.Wait()
		<-s.side.done
		s.startWG.Wait()

		status := serverGET(t, s, "/api/llm")
		// use sends one request through whatever the engine runs, and counts where it went.
		use := func() (model string, ok bool) {
			direct.Store(0)
			proxied.Store(0)
			_, cfg, ok := s.globalProvider()
			if ok {
				_, _, _ = agent.TestConnection(context.Background(), cfg)
			}
			return cfg.Model, ok
		}
		model, ok := use()
		switch mode {
		case "ok":
			if !ok || model != "db-m" || proxied.Load() == 0 || direct.Load() != 0 || loadError(status) != "" {
				t.Errorf("ok: engine %v %q, direct %d, proxied %d, error %q", ok, model, direct.Load(), proxied.Load(), status["load_error"])
			}
		case "noprofile":
			if !ok || model != "env-m" || direct.Load() == 0 || loadError(status) != "" {
				t.Errorf("noprofile: engine %v %q, direct %d, error %q", ok, model, direct.Load(), status["load_error"])
			}
		case "readfail":
			if ok || direct.Load() != 0 || proxied.Load() != 0 {
				t.Errorf("readfail: engine %v %q, direct %d, proxied %d", ok, model, direct.Load(), proxied.Load())
			}
			if msg, _ := status["load_error"].(string); msg == "" || status["configured"] != false {
				t.Errorf("readfail: status shows configured=%v error %q", status["configured"], status["load_error"])
			}
			rename("user_agent_gone", "user_agent")
			s.reapplyActiveProfile()
			model, ok = use()
			if !ok || model != "db-m" || proxied.Load() == 0 || direct.Load() != 0 || loadError(serverGET(t, s, "/api/llm")) != "" {
				t.Errorf("recovery: engine %v %q, direct %d, proxied %d", ok, model, direct.Load(), proxied.Load())
			}
		}
	}
}

// serverGET reads a JSON route of s as its administrator.
func serverGET(t *testing.T, s *Server, path string) map[string]any {
	t.Helper()
	if err := seedTestAdmin(s.m.pg); err != nil {
		t.Fatal(err)
	}
	token, err := signAdminJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	return out
}

func loadError(status map[string]any) string {
	v, _ := status["load_error"].(string)
	return v
}
