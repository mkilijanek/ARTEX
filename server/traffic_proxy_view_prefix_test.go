package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// GHSA-vh6w-8q8w-qc48 (#842): GET /api/traffic (any account) must never return the
// credentials of the operator's global proxy, which GET /api/settings masks.

func trafficStatusAs(t *testing.T, s *Server, role string) (map[string]any, string) {
	t.Helper()
	r := httptest.NewRequest("GET", "/api/traffic", nil)
	if role != "" {
		r = r.WithContext(withPrincipal(r.Context(), &Principal{ID: 7, Username: "u-" + role, Role: role}))
	}
	w := httptest.NewRecorder()
	s.getTraffic(w, r)
	if w.Code != 200 {
		t.Fatalf("%s: status %d: %s", role, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, w.Body.String()
}

func trafficProxyServer(t *testing.T) *Server {
	t.Helper()
	m := egressManager(t)
	var err error
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), "127.0.0.1:18789")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.traffic.Close() })
	if err := m.SetGlobalProxy(canaryProxy); err != nil {
		t.Fatal(err)
	}
	return &Server{m: m, ctx: context.Background()}
}

func TestTrafficStatusNeverReturnsProxyCredentials(t *testing.T) {
	s := trafficProxyServer(t)
	for _, on := range []bool{false, true} {
		if err := s.m.SetTrafficEnabled(on); err != nil {
			t.Fatal(err)
		}
		for _, role := range []string{db.RoleAdmin, db.RoleAnalyst, ""} {
			_, raw := trafficStatusAs(t, s, role)
			for _, secret := range []string{"canarypw", "canaryuser"} {
				if strings.Contains(raw, secret) {
					t.Errorf("capture=%v role=%q: GET /api/traffic returned the global proxy credential %q: %s", on, role, secret, raw)
				}
			}
		}
	}
}

func TestProxyValidationErrorsDoNotQuoteTheURL(t *testing.T) {
	for _, raw := range []string{
		"http://canaryuser:canarypw@",
		"canaryuser:canarypw@proxy.canary.example:3128",
		"ftp://canaryuser:canarypw@proxy.canary.example",
		"http://canaryuser:canarypw@proxy.canary.example:%zz",
		"http://canaryuser:canarypw@[::1",
	} {
		_, err := traffic.ValidateProxyURL(raw)
		if err == nil {
			t.Errorf("%q: accepted", raw)
			continue
		}
		if strings.Contains(err.Error(), "canarypw") || strings.Contains(err.Error(), "canaryuser") {
			t.Errorf("validation error quotes the submitted credentials: %v", err)
		}
	}
}
