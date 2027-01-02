package server

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

func TestDBEgressNeverResolvesNames(t *testing.T) {
	n := newDBEgressNever([]agent.DBEndpoint{{Host: "db.internal", Port: 5432}, {Host: "db.internal", Port: 5433}, {Host: "/run/pg", Port: 5432}, {Host: "@pg", Port: 5432}})
	var mu sync.Mutex
	answers := []string{"10.0.0.2", "10.0.0.1", "fd00::5", "::ffff:10.0.0.3"}
	var lookupErr error
	n.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if host != "db.internal" {
			t.Errorf("looked up %q", host)
		}
		if lookupErr != nil {
			return nil, lookupErr
		}
		var out []netip.Addr
		for _, a := range answers {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	set := func(err error, a ...string) {
		mu.Lock()
		defer mu.Unlock()
		lookupErr, answers = err, a
	}
	want := []string{"!exact_domain=db.internal", "!exact_ip=10.0.0.1", "!exact_ip=10.0.0.2", "!exact_ip=10.0.0.3", "!exact_ip=fd00%3A%3A5"}
	got, err := n.entries()
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("entries=%v err=%v, want %v", got, err, want)
	}
	// A failed lookup, and an empty answer, keep the known addresses.
	set(errors.New("lookup failed"))
	if got, err = n.entries(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("after a failed lookup: %v %v", got, err)
	}
	set(nil)
	if got, err = n.entries(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("after an empty answer: %v %v", got, err)
	}
	// A new address is added; the old ones stay.
	set(nil, "10.0.0.4")
	got, err = n.entries()
	if err != nil || len(got) != len(want)+1 || !slices.Contains(got, "!exact_ip=10.0.0.4") || !slices.Contains(got, "!exact_ip=10.0.0.1") {
		t.Fatalf("after a failover: %v %v", got, err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = n.entries() }()
	}
	wg.Wait()
}

// A database name that has never resolved leaves the scope unresolved (fail closed), and the error, which the model
// sees, names no host.
func TestSandboxScopeUnresolvedDatabaseFailsClosed(t *testing.T) {
	pg := openScopePG(t)
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{allowRule("cidr", "198.51.100.0/24")})
	n := newDBEgressNever([]agent.DBEndpoint{{Host: "secretdb.internal", Port: 5432}})
	n.resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	dbEgressNevers.Store(pg, n)
	info := taskSandboxRunInfo(pg, t.TempDir(), tid)
	if info.ScopeErr == nil || len(info.ScopeCIDRs) != 0 || len(info.ScopeDomains) != 0 {
		t.Fatalf("scope %v %v err %v, want unresolved", info.ScopeDomains, info.ScopeCIDRs, info.ScopeErr)
	}
	if strings.Contains(info.ScopeErr.Error(), "secretdb") {
		t.Fatalf("the error names the database host: %v", info.ScopeErr)
	}
}
