package agent

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-x658-jhf8-jxvx, panel side: loopback, the panel's own subnets and their gateways are
// never dialled by a panel tool, in every mode and whatever the scope or the allow rules.

var panelNeverDestinations = []string{
	"http://127.0.0.1:9999/",
	"http://127.1.2.3:9999/",
	"http://[::1]:9999/",
	"http://[::ffff:127.0.0.1]:9999/", // v4-mapped loopback
	"http://[64:ff9b::7f00:1]:9999/",  // NAT64 form of 127.0.0.1
	"http://[2002:7f00:1::1]:9999/",   // 6to4 form
	"http://0.0.0.0:9999/",
	"http://10.77.0.77:9999/", // an address of the panel's own subnet
	"http://10.77.0.1:9999/",  // its gateway
	"http://169.254.169.254/",
	"http://localhost:9999/", // a name the resolver answers with 127.0.0.1
}

func checkPanelDest(t *testing.T, ctx context.Context, dest string) error {
	t.Helper()
	u, err := url.Parse(dest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewTargetGuard("", false).Check(ctx, u)
	return err
}

func requirePanelNever(t *testing.T, ctx context.Context, dest string) {
	t.Helper()
	var te *TargetError
	if err := checkPanelDest(t, ctx, dest); !asTargetError(err, &te) || te.Code != TargetControlPlane {
		t.Errorf("%s: want %s, got %v", dest, TargetControlPlane, err)
	}
}

// Every mode: a chat session (no task, no scope), a task-bound run under a scope that covers the
// destination, and a task whose allow rules name it.
func TestPanelNeverListHoldsInEveryModeAndUnderAnyScope(t *testing.T) {
	wide := []string{"0.0.0.0/0", "::/0", "127.0.0.0/8", "10.0.0.0/8", "::1/128"}
	allow := []db.AssetInterceptRule{rule("cidr", "127.0.0.0/8"), rule("cidr", "10.77.0.0/24"), rule("exact_ip", "127.0.0.1"), rule("domain_suffix", "localhost")}
	setTestTargetPolicy(t, staticRules(nil, allow), testControlPlane("1", nil), false)
	withScope(t, []string{"localhost"}, wide, nil)

	for name, ctx := range map[string]context.Context{
		"chat session": chatCtx(),
		"task":         taskCtx(),
		"retest":       retestCtx(),
	} {
		t.Run(name, func(t *testing.T) {
			for _, d := range panelNeverDestinations {
				requirePanelNever(t, ctx, d)
			}
		})
	}
}

// Allowed use: destinations that are not local are unaffected, and the configured recording,
// global and environment proxies may be loopback (they are ARTEX's own, dialled as given).
func TestPanelNeverListLeavesPublicDestinationsAndConfiguredProxies(t *testing.T) {
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	for _, d := range []string{"http://203.0.113.5/", "https://198.51.100.7:8443/", "http://192.0.2.10:8080/"} {
		if err := checkPanelDest(t, chatCtx(), d); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	// The configured proxy is on loopback: the guard dials its key without the denylist.
	g := NewTargetGuard("http://127.0.0.1:8899", false)
	u, _ := url.Parse("http://203.0.113.5/")
	ctx, err := g.Check(chatCtx(), u)
	if err != nil {
		t.Fatalf("public destination through a loopback proxy: %v", err)
	}
	if st := stateFrom(ctx); st == nil || g.proxyKey != "127.0.0.1:8899" {
		t.Fatalf("proxy key %q", g.proxyKey)
	}
	// A proxy a tool supplies is a destination like any other: a loopback one is refused.
	cg := NewCheckedProxyTargetGuard("http://127.0.0.1:8899")
	var te *TargetError
	if _, err := cg.Check(chatCtx(), u); !asTargetError(err, &te) || te.Code != TargetControlPlane {
		t.Fatalf("a tool's loopback proxy: want %s, got %v", TargetControlPlane, err)
	}
}

// Fail closed: when the panel's interfaces cannot be read, nothing is fetched.
func TestPanelNeverListFailsClosedWhenInterfacesUnreadable(t *testing.T) {
	cp := testControlPlane("1", nil)
	cp.InterfacePrefixes = func() ([]netip.Prefix, error) { return nil, errors.New("no netlink") }
	setTestTargetPolicy(t, staticRules(nil, nil), cp, false)
	var te *TargetError
	if err := checkPanelDest(t, chatCtx(), "http://203.0.113.5/"); !asTargetError(err, &te) || te.Code != TargetUnavailable {
		t.Fatalf("want %s, got %v", TargetUnavailable, err)
	}
}

// The test allowance is one exact address and port: the same host on another port stays refused,
// and the metadata and link-local part of the list cannot be exempted at all.
func TestPanelNeverAllowanceIsExactAndNarrow(t *testing.T) {
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	ap := netip.MustParseAddrPort("127.0.0.1:43111")
	requirePanelNever(t, chatCtx(), "http://127.0.0.1:43111/")
	t.Run("allowed", func(t *testing.T) {
		AllowLocalForTest(t, ap)
		if err := checkPanelDest(t, chatCtx(), "http://127.0.0.1:43111/"); err != nil {
			t.Fatalf("the named listener: %v", err)
		}
		requirePanelNever(t, chatCtx(), "http://127.0.0.1:43112/")         // another port
		requirePanelNever(t, chatCtx(), "http://127.0.0.2:43111/")         // another address
		requirePanelNever(t, chatCtx(), "http://[64:ff9b::7f00:1]:43111/") // a translated spelling
		AllowLocalForTest(t, netip.MustParseAddrPort("169.254.169.254:80"))
		requirePanelNever(t, chatCtx(), "http://169.254.169.254/") // metadata is never exempt
	})
	requirePanelNever(t, chatCtx(), "http://127.0.0.1:43111/") // the allowance ended with its test
}

// Reintroduction guard: the test allowance is referenced by test files only. A production file
// that names it, or a setting or environment variable that turns the never-list off, fails here.
func TestNeverTestHookIsTestOnly(t *testing.T) {
	root := ".."
	var bad []string
	_ = filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() && (e.Name() == ".git" || e.Name() == "node_modules") {
			if e != nil && e.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || filepath.Base(p) == "never_testhook.go" {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if s := string(b); strings.Contains(s, "AllowLocalForTest") || strings.Contains(s, "AllowLocalURLForTest") {
			bad = append(bad, p)
		}
		return nil
	})
	if len(bad) > 0 {
		t.Fatalf("production files reference the test-only never-list allowance: %v", bad)
	}
}

// WebFetch and the custom http tools judge a host in the reading they dial: "010.0.0.1" is
// 8.0.0.1, so an allow rule for 10.0.0.0/8 or 10.0.0.1 does not admit it (and a rule for
// 8.0.0.1 is what names it).
func TestWebFetchAllowRuleJudgesTheDialledReading(t *testing.T) {
	allow := []db.AssetInterceptRule{rule("cidr", "10.0.0.0/8"), rule("exact_ip", "10.0.0.1"), rule("fuzzy_ip", "10.0")}
	setTestTargetPolicy(t, staticRules(nil, allow), testControlPlane("1", nil), false)
	var te *TargetError
	if err := checkPanelDest(t, taskCtx(), "http://010.0.0.1/"); !asTargetError(err, &te) || te.Code != db.EgressNotAllowed {
		t.Errorf("010.0.0.1: want %s, got %v", db.EgressNotAllowed, err)
	}
	// Spellings that really are 10.0.0.1 to the resolver are judged as that address.
	for _, h := range []string{"0x0a.0.0.1", "167772161", "10.0.0.1"} {
		if err := checkPanelDest(t, taskCtx(), "http://"+h+"/"); err != nil {
			t.Errorf("%s dials 10.0.0.1, which the rules allow: %v", h, err)
		}
	}
}
