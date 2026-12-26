//go:build unix

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// The fail-closed rule of #673 (owner decision Q5) at the API, with a real isolation activated from a synthetic
// platform: the status the route gate reads is the one sandbox.Activate computed, not a test override.

// labPlatform is a host that cannot drop and whose operator declared the trusted administrator LAB mode.
type labPlatform struct{ platform }

func (labPlatform) Getenv(k string) string {
	if k == sandbox.EnvAdminLab {
		return "1"
	}
	return ""
}

func activateWith(t *testing.T, probe sandbox.Probe) *sandbox.Isolation {
	t.Helper()
	root := t.TempDir()
	l := sandbox.DefaultLayout()
	l.Artex, l.ShimDir, l.ProcRoot = filepath.Join(root, "app", "artex"), filepath.Join(root, "shims"), filepath.Join(root, "proc")
	l.PrivateDir, l.VarsDir, l.ServerTmp = filepath.Join(root, "p"), filepath.Join(root, "p", "v"), filepath.Join(root, "t")
	data := filepath.Join(root, "app", "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	iso, err := sandbox.Activate(t.Context(), sandbox.Config{Layout: l, DataDir: data, KeyDir: filepath.Dir(l.Artex), Probe: probe, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Set(iso)
	t.Cleanup(func() { sandbox.Set(nil) })
	// From here on the route gate reads the activated status (makeTestAnalyst set enforced for the account set-up).
	old := isolationStatus
	isolationStatus = func() sandbox.Status { return sandbox.Current().View().Status }
	t.Cleanup(func() { isolationStatus = old })
	return iso
}

type statsIsolation struct {
	ToolIsolation struct {
		Status             string `json:"status"`
		Deployment         string `json:"deployment"`
		MultiUserSupported bool   `json:"multi_user_supported"`
		LabMode            bool   `json:"lab_mode"`
	} `json:"tool_isolation"`
}

func (g *acctRig) isolationStats() statsIsolation {
	g.t.Helper()
	s := &Server{m: g.s.m, engine: NewEngine(g.s.m)}
	w := httptest.NewRecorder()
	s.stats(w, httptest.NewRequest("GET", "/api/stats", nil))
	var out statsIsolation
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		g.t.Fatal(err)
	}
	return out
}

// An analyst's write is refused, typed and audited when isolation is unavailable, with or without the LAB mode;
// reads keep working; the administrator is not affected; with isolation enforced the same write works as before.
func TestAnalystIsReadOnlyWithoutVerifiedIsolation(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("q5-ana")

	// Enforced: unchanged.
	if w := g.call("POST", "/api/task-categories", tok, `{"name":"q5 enforced"}`); w.Code != 201 {
		t.Fatalf("enforced: analyst write %d %s", w.Code, w.Body.String())
	}

	for name, probe := range map[string]sandbox.Probe{"unavailable": platform{}, "unavailable+lab": labPlatform{}} {
		activateWith(t, probe)
		for _, c := range []struct{ method, path, body string }{
			{"POST", "/api/tasks", `{"name":"q5","target":"example.test"}`},
			{"POST", "/api/conversations", `{}`},
			{"POST", "/api/task-categories", `{"name":"q5 ` + name + `"}`},
			{"POST", "/api/workspace/write", `{}`},
		} {
			before := g.logs.String()
			w := g.call(c.method, c.path, tok, c.body)
			if w.Code != 403 || decodeBody(t, w)["code"] != codeIsolationNotActive {
				t.Errorf("%s: analyst %s %s = %d %s, want 403 %s", name, c.method, c.path, w.Code, w.Body.String(), codeIsolationNotActive)
			}
			line := strings.TrimPrefix(g.logs.String(), before)
			if !strings.Contains(line, "[authz] denied") || !strings.Contains(line, "user=q5-ana") ||
				!strings.Contains(line, "reason=isolation_not_enforced isolation=unavailable") {
				t.Errorf("%s: %s %s not audited: %q", name, c.method, c.path, line)
			}
		}
		if w := g.call("GET", "/api/tasks", tok, nil); w.Code != 200 {
			t.Errorf("%s: analyst read %d", name, w.Code)
		}
		if w := g.call("POST", "/api/task-categories", g.adminTok, fmt.Sprintf(`{"name":"q5 admin %s"}`, name)); w.Code != 201 {
			t.Errorf("%s: admin write %d %s", name, w.Code, w.Body.String())
		}
	}
	_, _ = g.s.m.pg.Exec(`DELETE FROM task_categories WHERE name LIKE 'q5 %'`)
}

// /api/stats says what the deployment is; only enforced is a supported multi-user deployment, and the LAB mode is
// named. /api/health, which anyone can call, still says nothing (AC22).
func TestStatsReportsTheDeploymentMode(t *testing.T) {
	g := newAcctRig(t)
	activateWith(t, platform{})
	if got := g.isolationStats().ToolIsolation; got.Deployment != "restricted" || got.MultiUserSupported || got.LabMode {
		t.Errorf("unavailable: %+v", got)
	}
	activateWith(t, labPlatform{})
	if got := g.isolationStats().ToolIsolation; got.Deployment != "admin_lab" || got.MultiUserSupported || !got.LabMode {
		t.Errorf("lab: %+v", got)
	}
	hw := httptest.NewRecorder()
	(&Server{}).health(hw, httptest.NewRequest("GET", "/api/health", nil))
	if b := strings.ToLower(hw.Body.String()); strings.Contains(b, "lab_mode") || strings.Contains(b, "deployment") || strings.Contains(b, "isolation") {
		t.Errorf("health: %s", hw.Body.String())
	}
}

// The custom tool test and the stdio MCP spawn go through the same check as a session (#673): under unavailable
// isolation they are refused without the LAB mode, and with it for anything but an administrator's own request.
func TestExecutionPathsOutsideSessionsUseTheSameCheck(t *testing.T) {
	for name, c := range map[string]struct {
		probe sandbox.Probe
		who   sandbox.Initiator
		allow bool
	}{
		"no LAB, admin":  {platform{}, sandbox.InitiatorAdmin, false},
		"LAB, analyst":   {labPlatform{}, sandbox.InitiatorAnalyst, false},
		"LAB, automatic": {labPlatform{}, sandbox.InitiatorNone, false},
		"LAB, admin":     {labPlatform{}, sandbox.InitiatorAdmin, true},
	} {
		activateWith(t, c.probe)
		ctx := sandbox.WithInitiator(t.Context(), c.who)
		_, err := connectStdioMCP(ctx, stdioRow("gate", "true", map[string]string{"FOO": "1"}))
		if refused := errors.Is(err, sandbox.ErrExecutionNotIsolated); refused == c.allow {
			t.Errorf("%s: MCP spawn err %v, want allowed=%v", name, err, c.allow)
		}
		if c.allow {
			continue
		}
		w := httptest.NewRecorder()
		(&Server{}).pgTestCustomTool(w, httptest.NewRequest("POST", "/api/tools/custom/test", strings.NewReader(`{}`)).WithContext(ctx))
		if w.Code != 403 || !strings.Contains(w.Body.String(), "execution_not_isolated") {
			t.Errorf("%s: custom tool test %d %s", name, w.Code, w.Body.String())
		}
	}
}
