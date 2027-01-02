package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// A profile whose stored proxy cannot be used fails closed on that profile: a role bound to it is
// not served by another, and activating it does not leave the previous provider running.
func TestUnusableProfileProxyNeverFallsBackToAnotherProvider(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	var reached atomic.Int64
	endpoint := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	t.Cleanup(endpoint.Close)
	for i, stored := range []string{"http://synthuser:1234/x@proxy.example", "proxy.internal:3128", "http://proxy.example:3128/p"} {
		name := string(rune('a' + i))
		pid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "unusable-bound" + name, Format: "ollama", BaseURL: endpoint.URL, Proxy: stored, Model: "bound-m"})
		if err != nil {
			t.Fatal(err)
		}
		aid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "unusable-active" + name, Format: "ollama", BaseURL: endpoint.URL, Model: "global-m"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = s.m.pg.Exec(`UPDATE agents SET llm_profile_id=NULL WHERE key='worker'`)
			_, _ = s.m.pg.Exec(`DELETE FROM llm_profiles WHERE id IN ($1,$2)`, pid, aid)
		})
		if err := s.m.pg.SetActiveProfile(aid); err != nil {
			t.Fatal(err)
		}
		s.reapplyActiveProfile()
		if _, err := s.m.pg.Exec(`UPDATE agents SET llm_profile_id=$1 WHERE key='worker'`, pid); err != nil {
			t.Fatal(err)
		}
		_, cfg, ok, _ := s.agentBindingProvider("worker")
		if !ok || cfg.Model != "bound-m" || cfg.Proxy != stored {
			t.Errorf("%q: the bound role is not on its own profile: ok=%v model=%q", stored, ok, cfg.Model)
		} else if _, _, err := agent.TestConnection(context.Background(), cfg); err == nil {
			t.Errorf("%q: a request through the bound profile succeeded", stored)
		}
		if err := s.m.pg.SetActiveProfile(pid); err != nil {
			t.Fatal(err)
		}
		s.reapplyActiveProfile()
		if _, gcfg, gok := s.globalProvider(); !gok || gcfg.Model != "bound-m" {
			t.Errorf("%q: after activation the engine runs model %q (ok=%v)", stored, gcfg.Model, gok)
		}
		if reached.Load() != 0 {
			t.Fatalf("%q: %d requests left without the proxy", stored, reached.Load())
		}
	}
}
