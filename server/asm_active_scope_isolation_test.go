//go:build unix

package server

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/sandbox"
)

// The ASM tools run in every tool-isolation state (they are server-native: no process, no file access). Their scope
// and exclusion checks must therefore hold on their own, whatever the isolation status says. These tests pin that for
// the five active probes, which dial from the server's network position.
//
// Isolation states exercised, each installed for real with sandbox.Activate / sandbox.Set:
//   - inactive: no isolation installed (sandbox.Current() falls back to an inactive one);
//   - unavailable: a host that cannot drop privileges;
//   - disabled: the same host with ARTEX_TOOL_ISOLATION=off.
//
// Degraded is NOT exercised. A real degraded activation needs a drop-capable host, and Activate then rewrites TMPDIR
// and PATH of the test process; main has no seam for it. The "degraded-seam" case only sets the isolationStatus seam
// (read by the route rules, not by ASM) to degraded while the installed isolation stays unavailable, so it is a second
// unavailable run that shows the seam changes nothing. That degraded cannot differ rests on the static pin
// TestASMToolCodeDoesNotConsultIsolation: the ASM code reads no isolation status at all.

// asmActiveToolOrder is the five active tools of asmActiveCalls in a fixed order (port scan first).
var asmActiveToolOrder = []string{"asm_port_scan", "asm_service_probe", "asm_tls_inspect", "asm_http_fingerprint", "asm_path_check"}

// asmScopeIsoOffProbe is the unavailable host of platform with the operator's ARTEX_TOOL_ISOLATION=off: disabled.
type asmScopeIsoOffProbe struct{ platform }

func (asmScopeIsoOffProbe) Getenv(key string) string {
	if key == sandbox.EnvIsolation {
		return "off"
	}
	return ""
}

// asmScopeActivate installs a real isolation activated with probe for the rest of the test.
func asmScopeActivate(t *testing.T, probe func(sandbox.Layout) sandbox.Probe) {
	t.Helper()
	root := t.TempDir()
	l := sandbox.DefaultLayout()
	l.Artex, l.ShimDir, l.ProcRoot = filepath.Join(root, "app", "artex"), filepath.Join(root, "shims"), filepath.Join(root, "proc")
	l.PrivateDir, l.VarsDir, l.ServerTmp = filepath.Join(root, "p"), filepath.Join(root, "p", "v"), filepath.Join(root, "t")
	data := filepath.Join(root, "app", "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	iso, err := sandbox.Activate(t.Context(), sandbox.Config{Layout: l, DataDir: data, KeyDir: filepath.Dir(l.Artex), Probe: probe(l), Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Set(iso)
	t.Cleanup(func() { sandbox.Set(nil) })
}

// N2 of the #674 delta review: with tool isolation not enforced, every active probe (port scan, service probe, TLS,
// HTTP fingerprint, path check) refuses an out-of-scope and an excluded target before any connection: the injected
// dialer is never asked, and the out-of-scope fixture server sees no request. In the same state an owned, recorded
// host is probed (the control: the dialer is live, so a zero count means "refused", not "could not dial").
func TestASMActiveScopeHoldsWithoutEnforcedIsolation(t *testing.T) {
	states := []struct {
		name    string
		install func(t *testing.T)
		want    sandbox.Status // the status sandbox.Current() reports after install
		seam    sandbox.Status // non-empty: isolationStatus reports this instead
	}{
		{"inactive", func(t *testing.T) { sandbox.Set(nil) }, sandbox.Inactive, ""},
		{"unavailable", func(t *testing.T) {
			asmScopeActivate(t, func(l sandbox.Layout) sandbox.Probe { return platform{l} })
		}, sandbox.Unavailable, ""},
		{"disabled", func(t *testing.T) {
			asmScopeActivate(t, func(l sandbox.Layout) sandbox.Probe { return asmScopeIsoOffProbe{platform{l}} })
		}, sandbox.Disabled, ""},
		{"degraded-seam", func(t *testing.T) {
			asmScopeActivate(t, func(l sandbox.Layout) sandbox.Probe { return platform{l} })
		}, sandbox.Unavailable, sandbox.Degraded},
	}
	// Out of scope: a recorded name under a seed domain that resolves outside the owned CIDR, a recorded foreign IP
	// literal, and a name outside every seed domain (it resolves into the CIDR). Excluded: an excluded name, a name that
	// resolves to the excluded address, and the excluded address literal.
	targets := map[string]string{
		"cdn.asm-t.example":    asm.ReasonOutOfScope,
		"198.51.100.7":         asm.ReasonOutOfScope,
		"other.example":        asm.ReasonOutOfScope,
		"secret.asm-t.example": asm.ReasonExcluded,
		"hidden.example":       asm.ReasonExcluded,
		"203.0.113.99":         asm.ReasonExcluded,
	}
	if got := slices.Sorted(maps.Keys(asmActiveCalls("x"))); !slices.Equal(got, slices.Sorted(slices.Values(asmActiveToolOrder))) {
		t.Fatalf("asmActiveCalls has the tools %v; asmActiveToolOrder must list each of them", got)
	}
	for _, st := range states {
		t.Run(st.name, func(t *testing.T) {
			st.install(t)
			if st.seam != "" {
				old := isolationStatus
				isolationStatus = func() sandbox.Status { return st.seam }
				t.Cleanup(func() { isolationStatus = old })
			}
			if got := sandbox.Current().Status(); got != st.want {
				t.Fatalf("installed isolation reports %q, want %q", got, st.want)
			}
			if got := isolationStatus(); got == sandbox.Enforced {
				t.Fatal("isolation status is enforced; this test is about the other states")
			}

			a := newASMActive(t, "")
			a.record("www.asm-t.example")
			a.record("cdn.asm-t.example") // a candidate: recorded, but its address is not owned
			a.record("198.51.100.7")      // a candidate foreign IP literal
			webBefore := a.web.hits.Load()

			for _, host := range slices.Sorted(maps.Keys(targets)) {
				reason, calls := targets[host], asmActiveCalls(host)
				for _, tool := range asmActiveToolOrder {
					args := calls[tool]
					a.mustRefuse(a.ctx, tool, args, reason)
					if n := a.nf.count(); n != 0 {
						t.Fatalf("%s %s (%s): %d dials for a refused target: %v", tool, host, reason, n, a.nf.addrs())
					}
				}
			}
			if h := a.cdn.hits.Load(); h != 0 {
				t.Fatalf("the out-of-scope fixture got %d requests", h)
			}
			if h := a.web.hits.Load(); h != webBefore {
				t.Fatalf("the owned fixture got %d requests while only refused targets were probed", h-webBefore)
			}
			if d := a.dials.list(); len(d) != 0 {
				t.Fatalf("the fixture's default dialer was used: %v", d)
			}
			lg := a.log()
			if !strings.Contains(lg, "refused OUT_OF_SCOPE") || !strings.Contains(lg, "refused EXCLUDED") {
				t.Fatalf("the refusals are not in actions.log:\n%s", lg)
			}

			// Control: in the same state every active probe reaches the owned host through the same dialer.
			// Fixed order: asm_service_probe needs the port found open by asm_port_scan earlier in the run.
			owned := asmActiveCalls("www.asm-t.example")
			for _, tool := range asmActiveToolOrder {
				args := owned[tool]
				before := a.nf.count()
				a.mustOK(a.ctx, tool, args)
				if a.nf.count() == before {
					t.Fatalf("%s on the owned host dialled nothing: the control does not exercise the dialer", tool)
				}
				for _, d := range a.nf.addrs()[before:] {
					if !strings.HasPrefix(d, "203.0.113.10:") {
						t.Fatalf("%s on the owned host dialled %s", tool, d)
					}
				}
			}
			if h := a.cdn.hits.Load(); h != 0 {
				t.Fatalf("the out-of-scope fixture got %d requests during the control", h)
			}
		})
	}
}

// The test above holds for every isolation state only because the ASM code never reads the isolation status: scope,
// exclusions and the control-plane guard are the same code path in every state. Pin that: no non-test file of the ASM
// tools (server/asm_*.go) or of the asm package refers to the sandbox package or the isolationStatus seam. A change
// that makes ASM behaviour depend on the isolation status must revisit TestASMActiveScopeHoldsWithoutEnforcedIsolation
// (and the server-native exception of #674) before it changes this test.
func TestASMToolCodeDoesNotConsultIsolation(t *testing.T) {
	var files []string
	for _, pat := range []string{"asm_*.go", filepath.Join("..", "asm", "*.go")} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		s := string(src)
		for _, needle := range []string{`"github.com/mkilijanek/artex/sandbox"`, "sandbox.", "isolationStatus"} {
			if strings.Contains(s, needle) {
				t.Errorf("%s refers to %s: ASM scope enforcement must not depend on the tool-isolation status", f, needle)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d ASM source files found; the glob no longer matches the layout", checked)
	}
}
