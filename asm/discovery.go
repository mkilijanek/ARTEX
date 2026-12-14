package asm

import (
	"container/heap"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Deterministic discovery work model (issue #387, #246 step 5, ADR 0022): discovery as a bounded, deduplicated queue
// of typed work items derived from the scope, so that what a run covers does not depend on the order in which a model
// happens to ask for things. Pure: no network access, no clock, no randomness. The queue never decides scope; the
// caller passes a classifier (the run's Guard) and every item is checked by it before it is accepted.

// WorkKind is the type of a discovery work item.
type WorkKind string

const (
	WorkSeedDomain    WorkKind = "seed_domain"    // a seed domain of the scope; target: the domain
	WorkCTNames       WorkKind = "ct_names"       // certificate transparency names of a seed domain; target: the seed domain
	WorkDNSResolve    WorkKind = "dns_resolve"    // DNS resolution of a name; target: the domain
	WorkRDAPASN       WorkKind = "rdap_asn"       // RDAP lookup of an autonomous system; target: "AS<number>"
	WorkEndpointProbe WorkKind = "endpoint_probe" // probe of one endpoint; target: "host:port" (net.JoinHostPort)
)

func (k WorkKind) valid() bool {
	switch k {
	case WorkSeedDomain, WorkCTNames, WorkDNSResolve, WorkRDAPASN, WorkEndpointProbe:
		return true
	}
	return false
}

// Depth limits of a discovery queue. Depth 0 is a seed item; an item produced from an item of depth d has depth d+1.
// MaxDiscoveryDepth is a hard ceiling in code, like the ceilings of Limits.
const (
	DefaultDiscoveryDepth = 3
	MaxDiscoveryDepth     = 8
)

// Refusal reasons of Push besides ReasonOutOfScope (the classifier refused the target) and ReasonInvalidTarget (the
// target is not in the form of its kind).
const (
	PushDuplicate   = "DUPLICATE"    // the (kind, target) pair was already accepted
	PushDepthLimit  = "DEPTH_LIMIT"  // the depth is negative or above the queue's limit
	PushCTNotSeed   = "CT_NOT_SEED"  // a ct_names item for a target that is not a seed domain (as asm_ct_lookup)
	PushTruncated   = "TRUNCATED"    // the queue had accepted its cap of items: counted in Truncated
	PushUnknownKind = "UNKNOWN_KIND" // not one of the five WorkKind values
)

// maxDiscoveryRefusals bounds the refused (kind, target) pairs a queue remembers (so that a re-push is answered
// without asking the classifier again and a dropped item is counted once). Beyond it a refusal is not remembered: the
// classifier is asked again and a re-pushed dropped item is counted again, so dropped stays an upper bound and is
// never silent.
const maxDiscoveryRefusals = 4 * MaxToolCalls

// WorkItem is one unit of discovery work. Origin is the Key of the item that produced it (empty for a seed item).
type WorkItem struct {
	Kind   WorkKind
	Target string
	Origin string
	Depth  int
}

// Key is the identity of the item: kind and canonical target. Two items with the same key are duplicates.
func (w WorkItem) Key() string { return string(w.Kind) + ":" + w.Target }

func (w WorkItem) String() string {
	return fmt.Sprintf("%s@%d<-%s", w.Key(), w.Depth, w.Origin)
}

// normalizeWorkTarget returns the canonical target of an item of kind k, or false when t is not in the form of k.
func normalizeWorkTarget(k WorkKind, t string) (string, bool) {
	switch k {
	case WorkSeedDomain, WorkCTNames, WorkDNSResolve:
		if strings.Contains(t, "%") {
			return "", false
		}
		h, ip, ok := NormalizeHost(t)
		if !ok || ip.IsValid() {
			return "", false
		}
		return h, true
	case WorkRDAPASN:
		n, err := ParseASN(t)
		if err != nil {
			return "", false
		}
		return "AS" + strconv.FormatUint(uint64(n), 10), true
	case WorkEndpointProbe:
		host, port, err := net.SplitHostPort(t)
		if err != nil || strings.Contains(host, "%") {
			return "", false
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return "", false
		}
		h, _, ok := NormalizeHost(host)
		if !ok {
			return "", false
		}
		return net.JoinHostPort(h, strconv.FormatUint(p, 10)), true
	}
	return "", false
}

// workLess is the order of Next: depth, then kind, then target.
func workLess(a, b WorkItem) bool {
	if a.Depth != b.Depth {
		return a.Depth < b.Depth
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.Target < b.Target
}

type workHeap []WorkItem

func (h workHeap) Len() int           { return len(h) }
func (h workHeap) Less(i, j int) bool { return workLess(h[i], h[j]) }
func (h workHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *workHeap) Push(x any)        { *h = append(*h, x.(WorkItem)) }
func (h *workHeap) Pop() any {
	old := *h
	it := old[len(old)-1]
	*h = old[:len(old)-1]
	return it
}

// DiscoveryOptions configure a DiscoveryQueue.
type DiscoveryOptions struct {
	// Limits gives the cap: at most RunMaxToolCalls items are ever accepted (each item is at least one tool call, so
	// more could never run). Unset (<= 0) takes the default of DefaultLimits; never above MaxToolCalls.
	Limits Limits
	// MaxDepth is the deepest accepted item. Unset (<= 0) takes DefaultDiscoveryDepth; never above MaxDiscoveryDepth.
	MaxDepth int
	// SeedDomains are the seed domains of the scope: a ct_names item is accepted only for one of them (exactly, after
	// NormalizeHost), as asm_ct_lookup accepts only a seed domain. Data, not a scope decision.
	SeedDomains []string
	// InScope is the caller's scope decision for a canonical target (a domain, "AS<number>" or "host:port"); the
	// caller passes the run's Guard. Required. Called at most once per accepted or remembered (kind, target).
	InScope func(target string) bool
}

// DiscoveryQueue is a bounded, deduplicated queue of work items. Not safe for concurrent use.
type DiscoveryQueue struct {
	inScope  func(string) bool
	seeds    map[string]bool
	cap      int
	maxDepth int

	accepted int
	dropped  int
	refused  int
	seen     map[string]string // key -> "" (accepted) or the remembered refusal reason
	pending  workHeap
}

// NewDiscoveryQueue returns an empty queue. An InScope classifier is required: the queue never decides scope itself.
func NewDiscoveryQueue(o DiscoveryOptions) (*DiscoveryQueue, error) {
	if o.InScope == nil {
		return nil, errors.New("asm: a discovery queue needs the caller's scope classifier")
	}
	c := o.Limits.RunMaxToolCalls
	if c <= 0 {
		c = DefaultLimits("").RunMaxToolCalls
	}
	if c > MaxToolCalls {
		c = MaxToolCalls
	}
	d := o.MaxDepth
	if d <= 0 {
		d = DefaultDiscoveryDepth
	}
	if d > MaxDiscoveryDepth {
		d = MaxDiscoveryDepth
	}
	q := &DiscoveryQueue{inScope: o.InScope, seeds: map[string]bool{}, cap: c, maxDepth: d, seen: map[string]string{}}
	for _, s := range o.SeedDomains {
		if h, ok := normalizeWorkTarget(WorkSeedDomain, s); ok {
			q.seeds[h] = true
		}
	}
	return q, nil
}

// Cap is the most items the queue ever accepts.
func (q *DiscoveryQueue) Cap() int { return q.cap }

// MaxDepth is the deepest item the queue accepts.
func (q *DiscoveryQueue) MaxDepth() int { return q.maxDepth }

// Len is the number of pending items.
func (q *DiscoveryQueue) Len() int { return len(q.pending) }

// Push offers an item. It is refused, with a reason, when its kind is unknown or its target malformed, when its
// (kind, canonical target) was offered before (PushDuplicate, or the reason it was refused then), when its depth is
// outside the limit, when it is a ct_names item for a target that is not a seed domain, when the classifier refuses
// its target (ReasonOutOfScope), or when the queue already accepted Cap items (PushTruncated, counted in Truncated).
// An accepted item is stored with its canonical target.
func (q *DiscoveryQueue) Push(it WorkItem) (accepted bool, reason string) {
	if !it.Kind.valid() {
		return false, PushUnknownKind
	}
	t, ok := normalizeWorkTarget(it.Kind, it.Target)
	if !ok {
		return false, ReasonInvalidTarget
	}
	it.Target = t
	k := it.Key()
	if r, seen := q.seen[k]; seen {
		if r == "" {
			return false, PushDuplicate
		}
		return false, r
	}
	// Depth and the CT restriction are properties of this offer, not of the target: not remembered, so the same target
	// may still be accepted at an allowed depth.
	if it.Depth < 0 || it.Depth > q.maxDepth {
		return false, PushDepthLimit
	}
	if it.Kind == WorkCTNames && !q.seeds[t] {
		return false, PushCTNotSeed
	}
	if !q.inScope(t) {
		q.remember(k, ReasonOutOfScope)
		return false, ReasonOutOfScope
	}
	if q.accepted >= q.cap {
		q.dropped++
		q.remember(k, PushTruncated)
		return false, PushTruncated
	}
	q.seen[k] = ""
	q.accepted++
	heap.Push(&q.pending, it)
	return true, ""
}

func (q *DiscoveryQueue) remember(k, reason string) {
	if q.refused < maxDiscoveryRefusals {
		q.seen[k] = reason
		q.refused++
	}
}

// Next removes and returns the pending item of the lowest depth, then kind, then target; false when none is pending.
func (q *DiscoveryQueue) Next() (WorkItem, bool) {
	if len(q.pending) == 0 {
		return WorkItem{}, false
	}
	return heap.Pop(&q.pending).(WorkItem), true
}

// Truncated reports whether an item was dropped because the queue was full, and how many distinct items were.
func (q *DiscoveryQueue) Truncated() (bool, int) { return q.dropped > 0, q.dropped }

// SeedDiscovery returns the seed work items of a scope, in the order of Next: a seed_domain item for every seed domain
// and an rdap_asn item for every owned ASN (depth 0), and for every seed domain its ct_names and dns_resolve items
// (depth 1, origin the seed_domain item). The result depends only on the scope's sets, not on their order. The items
// are not checked against the scope here: the caller pushes them through a DiscoveryQueue, whose classifier decides.
func SeedDiscovery(scope *Scope) []WorkItem {
	if scope == nil {
		return nil
	}
	var out []WorkItem
	seen := map[string]bool{}
	add := func(it WorkItem) {
		t, ok := normalizeWorkTarget(it.Kind, it.Target)
		if !ok {
			return
		}
		it.Target = t
		if seen[it.Key()] {
			return
		}
		seen[it.Key()] = true
		out = append(out, it)
	}
	for _, d := range scope.SeedDomains {
		root := WorkItem{Kind: WorkSeedDomain, Target: d}
		add(root)
		if t, ok := normalizeWorkTarget(WorkSeedDomain, d); ok {
			origin := WorkItem{Kind: WorkSeedDomain, Target: t}.Key()
			add(WorkItem{Kind: WorkCTNames, Target: t, Origin: origin, Depth: 1})
			add(WorkItem{Kind: WorkDNSResolve, Target: t, Origin: origin, Depth: 1})
		}
	}
	for _, n := range scope.OwnedASNs {
		add(WorkItem{Kind: WorkRDAPASN, Target: "AS" + strconv.FormatUint(uint64(n), 10)})
	}
	sort.Slice(out, func(i, j int) bool { return workLess(out[i], out[j]) })
	return out
}
