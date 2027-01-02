package server

import (
	"context"
	"errors"
	"log"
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

const (
	// dbResolveTimeout bounds one lookup of a database host name; it is also the longest start-up waits for them.
	dbResolveTimeout = 2 * time.Second
	// dbResolveWait is the longest one scope read waits for all lookups together. A slower lookup goes on in the
	// background and its addresses are in the next read; this one uses those already recorded.
	dbResolveWait = 500 * time.Millisecond
)

// dbEgressNever is the never-list of one database handle.
type dbEgressNever struct {
	literals []netip.Addr
	names    []dbHostName
	hosts    int // the DSN's network hosts, literals and names
	resolve  func(ctx context.Context, host string) ([]netip.Addr, error)

	mu sync.Mutex
	// seen holds every address each name has resolved to since start. It only grows: an address stays blocked
	// when a lookup fails, returns another subset of the records or the database fails over.
	seen     map[string]map[netip.Addr]bool
	inflight map[string]chan struct{} // closed when the running lookup of the name ends
	lastErr  map[string]error
}

type dbHostName struct {
	name string
	pos  int // 1-based position among the DSN's network hosts, for the operator log, which names no host
}

// dbEgressNevers maps a *db.DB to the never-list of the database it connects to.
var dbEgressNevers sync.Map

func newDBEgressNever(eps []agent.DBEndpoint) *dbEgressNever {
	n := &dbEgressNever{seen: map[string]map[netip.Addr]bool{}, inflight: map[string]chan struct{}{}, lastErr: map[string]error{}, resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}
	for _, e := range eps {
		h := strings.TrimSpace(e.Host)
		if h == "" || strings.HasPrefix(h, "/") || strings.HasPrefix(h, "@") {
			continue // a unix socket has no network endpoint
		}
		if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			if a = a.WithZone("").Unmap(); !slices.Contains(n.literals, a) {
				n.literals = append(n.literals, a)
				n.hosts++
			}
		} else if !slices.ContainsFunc(n.names, func(x dbHostName) bool { return x.name == h }) {
			n.hosts++
			n.names = append(n.names, dbHostName{h, n.hosts})
		}
	}
	return n
}

// lookup starts a lookup of name, or joins the running one. The returned channel closes when its addresses are
// recorded.
func (n *dbEgressNever) lookup(name string) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if done := n.inflight[name]; done != nil {
		return done
	}
	done, resolve := make(chan struct{}), n.resolve
	n.inflight[name] = done
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), dbResolveTimeout)
		defer cancel()
		addrs, err := resolve(ctx, name)
		n.mu.Lock()
		defer n.mu.Unlock()
		n.lastErr[name] = err
		if err == nil {
			for _, a := range addrs {
				if n.seen[name] == nil {
					n.seen[name] = map[netip.Addr]bool{}
				}
				n.seen[name][a.WithZone("").Unmap()] = true
			}
		}
		delete(n.inflight, name)
		close(done)
	}()
	return done
}

// refresh looks every name up and waits at most wait for all of them together.
func (n *dbEgressNever) refresh(wait time.Duration) {
	pending := make([]<-chan struct{}, 0, len(n.names))
	for _, h := range n.names {
		pending = append(pending, n.lookup(h.name))
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for _, done := range pending {
		select {
		case <-done:
		case <-deadline.C:
			return
		}
	}
}

// addresses returns the recorded addresses of name, in a stable order (the scope fingerprint depends on it).
func (n *dbEgressNever) addresses(name string) []netip.Addr {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]netip.Addr, 0, len(n.seen[name]))
	for a := range n.seen[name] {
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// prime records the names' addresses at start-up and tells the operator, once, about a name that has none.
func (n *dbEgressNever) prime(wait time.Duration) {
	n.refresh(wait)
	for _, h := range n.names {
		if len(n.addresses(h.name)) > 0 {
			continue
		}
		log.Printf("[sandbox] database host %d of %d in the DSN does not resolve (%s): egress of every task is refused until it does, because its addresses cannot be blocked. Fix its DNS record or remove the host from the DSN.",
			h.pos, n.hosts, n.lookupFailure(h.name))
	}
}

// lookupFailure says why a lookup gave nothing, without the resolver's text, which names the host.
func (n *dbEgressNever) lookupFailure(name string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var dnsErr *net.DNSError
	switch err := n.lastErr[name]; {
	case n.inflight[name] != nil, errors.Is(err, context.DeadlineExceeded), errors.As(err, &dnsErr) && dnsErr.IsTimeout:
		return "the lookup timed out"
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "no such host"
	case err != nil:
		return "the lookup failed"
	default:
		return "the lookup returned no address"
	}
}

// entries returns the block entries for the database's hosts: every literal address, every name, and every address
// the names have resolved to. It fails, so that the task's scope stays unresolved, when a name has never resolved.
// The error names no part of the DSN: it reaches the model in the refusal of a tool call.
func (n *dbEgressNever) entries() ([]string, error) {
	var out []string
	addAddr := func(a netip.Addr) {
		out = append(out, sandbox.DenyRuleEntries("exact_ip", a.String())...)
	}
	for _, a := range n.literals {
		addAddr(a)
	}
	n.refresh(dbResolveWait)
	for _, h := range n.names {
		e := sandbox.DenyRuleEntries("exact_domain", h.name)
		if len(e) == 0 {
			return nil, errors.New("the database host cannot be written as a block entry")
		}
		out = append(out, e...)
		known := n.addresses(h.name)
		if len(known) == 0 {
			return nil, errors.New("the database host name does not resolve, so its addresses cannot be blocked")
		}
		for _, a := range known {
			addAddr(a)
		}
	}
	return out, nil
}

// installDBEgressNever registers the never-list of pg's endpoints and records their addresses.
func installDBEgressNever(pg *db.DB, eps []agent.DBEndpoint) {
	if pg != nil {
		n := newDBEgressNever(eps)
		n.prime(dbResolveTimeout)
		dbEgressNevers.Store(pg, n)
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
