package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// The panel's own database is never reachable through a task's egress scope (#1017 C1): a scope CIDR or domain
// that admits the DSN's host would otherwise let a worker or an executing retest open it through the task's egress
// proxy, past the platform tools' approval. The endpoints become block entries of every task scope
// (taskSandboxRunInfo), which the policy checks before the scope. Block entries carry no port, so the whole host
// is blocked.

// dbResolveTimeout bounds one lookup of a database host name during a scope read.
const dbResolveTimeout = 2 * time.Second

// dbEgressNever is the never-list of one database handle.
type dbEgressNever struct {
	literals []netip.Addr
	names    []string
	resolve  func(ctx context.Context, host string) ([]netip.Addr, error)

	mu sync.Mutex
	// seen holds every address each name has resolved to since start. It only grows: an address stays blocked
	// when a lookup fails, returns another subset of the records or the database fails over.
	seen map[string]map[netip.Addr]bool
}

// dbEgressNevers maps a *db.DB to the never-list of the database it connects to.
var dbEgressNevers sync.Map

func newDBEgressNever(eps []agent.DBEndpoint) *dbEgressNever {
	n := &dbEgressNever{seen: map[string]map[netip.Addr]bool{}, resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}
	for _, e := range eps {
		h := strings.TrimSpace(e.Host)
		if h == "" || strings.HasPrefix(h, "/") || strings.HasPrefix(h, "@") {
			continue // a unix socket has no network endpoint
		}
		if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			n.literals = append(n.literals, a.WithZone("").Unmap())
		} else if !slices.Contains(n.names, h) {
			n.names = append(n.names, h)
		}
	}
	return n
}

// entries returns the block entries for the database's hosts: every literal address, every name, and every address
// the names resolve to. It fails, so that the task's scope stays unresolved, when a name has never resolved. The
// error names no part of the DSN: it reaches the model in the refusal of a tool call.
func (n *dbEgressNever) entries() ([]string, error) {
	var out []string
	addAddr := func(a netip.Addr) {
		out = append(out, sandbox.DenyRuleEntries("exact_ip", a.String())...)
	}
	for _, a := range n.literals {
		addAddr(a)
	}
	for _, name := range n.names {
		e := sandbox.DenyRuleEntries("exact_domain", name)
		if len(e) == 0 {
			return nil, errors.New("the database host cannot be written as a block entry")
		}
		out = append(out, e...)
		ctx, cancel := context.WithTimeout(context.Background(), dbResolveTimeout)
		addrs, err := n.resolve(ctx, name)
		cancel()

		n.mu.Lock()
		set := n.seen[name]
		if err == nil {
			for _, a := range addrs {
				if set == nil {
					set = map[netip.Addr]bool{}
					n.seen[name] = set
				}
				set[a.WithZone("").Unmap()] = true
			}
		}
		known := make([]netip.Addr, 0, len(set))
		for a := range set {
			known = append(known, a)
		}
		n.mu.Unlock()

		if len(known) == 0 {
			return nil, errors.New("the database host name does not resolve, so its addresses cannot be blocked")
		}
		slices.SortFunc(known, netip.Addr.Compare) // a stable order keeps the scope fingerprint stable
		for _, a := range known {
			addAddr(a)
		}
	}
	return out, nil
}

// installDBEgressNever registers the never-list of pg's endpoints.
func installDBEgressNever(pg *db.DB, eps []agent.DBEndpoint) {
	if pg != nil {
		dbEgressNevers.Store(pg, newDBEgressNever(eps))
	}
}

// dbEgressNeverEntries returns the block entries for the database pg connects to; none when no endpoints were
// captured for it.
func dbEgressNeverEntries(pg *db.DB) ([]string, error) {
	v, ok := dbEgressNevers.Load(pg)
	if !ok {
		return nil, nil
	}
	return v.(*dbEgressNever).entries()
}
