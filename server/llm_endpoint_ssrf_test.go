//go:build unix

package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// GHSA-7w8h-wjpx-rxc7, GHSA-39w9-f8jh-f7q7, GHSA-pm4x-324j-fwfj (#842): LLM endpoint and proxy
// URLs from a form or a saved profile never reach an ARTEX control-plane address or a metadata
// service, and the body of whatever answered is never reflected. Loopback canaries only: the
// canary stands in for an ARTEX control-plane port by being registered as the listen address.

const ssrfMarker = "synthetic-internal-body-41e7"

// ssrfCanary counts requests and answers status with a body carrying the marker.
func ssrfCanary(t *testing.T, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"message":"` + ssrfMarker + `"},"data":[{"id":"` + ssrfMarker + `"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// ssrfServer is a Server whose control plane lists cp as its listen address, built the way main
// builds it (captured database endpoints).
func ssrfServer(t *testing.T, listen string) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	eps, err := agent.DatabaseEndpoint(testDSN())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithDatabaseEndpoints(eps), WithControlPlane(listen, ""))
	t.Cleanup(func() {
		agent.SetTargetPolicy(nil, agent.ControlPlane{}, false)
		// back to the registration of TestMain (the test database only)
		agent.SetLLMEgressPolicy(agent.ControlPlane{DBEndpoints: eps, DBCaptured: true}, nil)
	})
	s.cfgMu.Lock()
	s.llmCfg = agent.Config{}
	s.cfgMu.Unlock()
	return s, m
}

func hostPort(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return strings.TrimPrefix(srv.URL, "http://")
}

func respError(rec *httptest.ResponseRecorder) string { return rec.Body.String() }

// POST /api/llm/test: neither base_url nor proxy reaches a control-plane port.
func TestLLMTestRefusesControlPlaneEndpoint(t *testing.T) {
	cp, cpHits := ssrfCanary(t, http.StatusOK)
	s, _ := ssrfServer(t, hostPort(t, cp))
	for _, body := range []map[string]any{
		{"provider": "openai", "model": "m", "base_url": cp.URL + "/v1", "api_key": "k", "streaming": false},
		{"provider": "ollama", "model": "m", "base_url": cp.URL + "/v1", "streaming": false},
		{"provider": "anthropic", "model": "m", "base_url": "http://[::1]:" + cp.URL[strings.LastIndex(cp.URL, ":")+1:], "api_key": "k", "streaming": false},
		{"provider": "openai", "model": "m", "base_url": "http://llm.invalid/v1", "proxy": cp.URL, "api_key": "k", "streaming": false},
	} {
		rec := postHandler(t, s.testLLM, "/api/llm/test", body)
		if !strings.Contains(respError(rec), `"ok":false`) || strings.Contains(respError(rec), ssrfMarker) {
			t.Fatalf("%v: not refused: %s", body, respError(rec))
		}
	}
	if n := cpHits.Load(); n != 0 {
		t.Fatalf("control-plane canary reached %d times", n)
	}
}

// POST /api/llm/models: same for the model listing.
func TestLLMModelsRefusesControlPlaneEndpoint(t *testing.T) {
	cp, cpHits := ssrfCanary(t, http.StatusOK)
	s, _ := ssrfServer(t, hostPort(t, cp))
	for _, body := range []map[string]any{
		{"provider": "ollama", "base_url": cp.URL},
		{"provider": "openai", "base_url": cp.URL + "/v1", "api_key": "k"},
		{"provider": "ollama", "base_url": "http://llm.invalid", "proxy": cp.URL},
	} {
		rec := postHandler(t, s.pgListModels, "/api/llm/models", body)
		if !strings.Contains(respError(rec), `"ok":false`) || strings.Contains(respError(rec), ssrfMarker) {
			t.Fatalf("%v: not refused: %s", body, respError(rec))
		}
	}
	if n := cpHits.Load(); n != 0 {
		t.Fatalf("control-plane canary reached %d times", n)
	}
}

// An allowed endpoint that answers with an error: only a status summary comes back.
func TestLLMEndpointErrorBodyNotReflected(t *testing.T) {
	cp, _ := ssrfCanary(t, http.StatusOK)
	s, _ := ssrfServer(t, hostPort(t, cp))
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError} {
		other, hits := ssrfCanary(t, status)
		rec := postHandler(t, s.pgListModels, "/api/llm/models", map[string]any{"provider": "ollama", "base_url": other.URL})
		if hits.Load() == 0 {
			t.Fatalf("models %d: allowed loopback endpoint was not contacted: %s", status, respError(rec))
		}
		if strings.Contains(respError(rec), ssrfMarker) {
			t.Fatalf("models %d: body reflected: %s", status, respError(rec))
		}
		rec = postHandler(t, s.testLLM, "/api/llm/test", map[string]any{"provider": "openai", "model": "m", "base_url": other.URL + "/v1", "api_key": "k", "streaming": false})
		if strings.Contains(respError(rec), ssrfMarker) || !strings.Contains(respError(rec), `"ok":false`) {
			t.Fatalf("test %d: body reflected: %s", status, respError(rec))
		}
	}
}

// Saving a profile (POST /api/llm/profiles, POST /api/llm) for a control-plane endpoint or proxy
// is refused; the runtime provider of a profile already stored with one never dials it.
func TestLLMProfileControlPlaneRefusedOnSaveAndRuntime(t *testing.T) {
	cp, cpHits := ssrfCanary(t, http.StatusOK)
	s, m := ssrfServer(t, hostPort(t, cp))

	for _, body := range []map[string]any{
		{"name": uniq("ssrf-prof"), "format": "openai", "model": "m", "base_url": cp.URL + "/v1", "api_key": "k"},
		{"name": uniq("ssrf-prof"), "format": "openai", "model": "m", "base_url": "https://llm.invalid/v1", "proxy": cp.URL, "api_key": "k"},
	} {
		if rec := postHandler(t, s.pgSaveProfile, "/api/llm/profiles", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("profile save %v: status %d %s", body, rec.Code, rec.Body.String())
		}
	}
	if rec := postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "ollama", "model": "m", "base_url": cp.URL + "/v1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy save: status %d %s", rec.Code, rec.Body.String())
	}

	// a row that holds such an endpoint already (written before this fix, or directly)
	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniq("ssrf-stored"), Format: "openai", Model: "m", BaseURL: cp.URL + "/v1", APIKey: "stored-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM llm_profiles WHERE id=$1", pid) })
	prov, _, ok := s.providerForProfile(pid)
	if ok && prov != nil {
		_, _, _, _ = prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("ping")}}}})
	}
	if n := cpHits.Load(); n != 0 {
		t.Fatalf("control-plane canary reached %d times", n)
	}
}

// Legitimate local endpoints keep working: a loopback port that is not an ARTEX port (the
// documented Ollama default shape) is contacted and its models listed.
func TestLLMLocalEndpointStillAllowed(t *testing.T) {
	cp, cpHits := ssrfCanary(t, http.StatusOK)
	s, _ := ssrfServer(t, hostPort(t, cp))
	var hits atomic.Int32
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"llama3"}]}`))
	}))
	t.Cleanup(ollama.Close)
	rec := postHandler(t, s.pgListModels, "/api/llm/models", map[string]any{"provider": "ollama", "base_url": ollama.URL})
	if !strings.Contains(rec.Body.String(), `"llama3"`) || hits.Load() == 0 {
		t.Fatalf("local ollama: %s", rec.Body.String())
	}
	// "localhost" spelling of the same allowed port
	_, port, _ := net.SplitHostPort(hostPort(t, ollama))
	rec = postHandler(t, s.pgListModels, "/api/llm/models", map[string]any{"provider": "ollama", "base_url": "http://localhost:" + port})
	if !strings.Contains(rec.Body.String(), `"llama3"`) {
		t.Fatalf("localhost ollama: %s", rec.Body.String())
	}
	okName := uniq("ssrf-ok")
	t.Cleanup(func() { _, _ = s.m.pg.Exec("DELETE FROM llm_profiles WHERE name=$1", okName) })
	if rec := postHandler(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{"name": okName, "format": "ollama", "model": "llama3", "base_url": ollama.URL + "/v1"}); rec.Code != http.StatusOK {
		t.Fatalf("save local ollama profile: %d %s", rec.Code, rec.Body.String())
	}
	if cpHits.Load() != 0 {
		t.Fatal("control-plane canary reached")
	}
}
