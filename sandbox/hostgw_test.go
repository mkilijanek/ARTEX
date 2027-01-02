package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func netList(t *testing.T, raw string) dockerNetworkList {
	t.Helper()
	var l dockerNetworkList
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestGatewayEntries(t *testing.T) {
	got, err := gatewayEntries(netList(t, `[
	 {"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}},
	 {"Name":"host","Driver":"host","IPAM":{"Config":[]}},
	 {"Name":"none","Driver":"null","IPAM":{"Config":[]}},
	 {"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.19.0.0/16"}]}},
	 {"Name":"v6","Driver":"bridge","IPAM":{"Config":[{"Subnet":"fd00:1::/64","Gateway":"fd00:1::1"},{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"!cidr=172.17.0.1%2F32", "!cidr=172.19.0.1%2F32", "!cidr=fd00%3A1%3A%3A1%2F128"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v want %v", got, want)
	}
	// Every entry is one the proxy itself understands.
	if _, err := NewEgressPolicy("t", nil, got, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`[{"Name":"x","Driver":"bridge","IPAM":{"Config":[{"Gateway":"not-an-ip"}]}}]`,
		`[{"Name":"x","Driver":"bridge","IPAM":{"Config":[{"Subnet":"nope"}]}}]`,
	} {
		if _, err := gatewayEntries(netList(t, bad)); err == nil {
			t.Errorf("%s: want an error, got none", bad)
		}
	}
}

// A scope that covers the Docker host's gateway grants nothing there, and the rest of the scope stands.
func TestHostGatewayEntriesBeatTheScope(t *testing.T) {
	entries, err := gatewayEntries(netList(t, `[{"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}}]`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewEgressPolicy("t", nil, append([]string{"172.17.0.0/16"}, entries...), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"172.17.0.1", "::ffff:172.17.0.1", "64:ff9b::ac11:1"} {
		if _, err := pol.ResolveAndCheck(context.Background(), host); err == nil {
			t.Errorf("%s: the host's gateway address was admitted", host)
		}
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "172.17.0.5"); err != nil {
		t.Errorf("another address of the scope: %v", err)
	}
}

// engineWithNetworks is a minimal engine for ensureTask: networks exist, containers are created
// and started, the list of networks is the test's.
type engineWithNetworks struct {
	mu       sync.Mutex
	listCode int
	list     string
	creates  map[string][]string // container name -> Env of its create
	removes  []string
	rmCode   int
}

func (e *engineWithNetworks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		if e.listCode != 0 {
			w.WriteHeader(e.listCode)
			return
		}
		_, _ = w.Write([]byte(e.list))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		name := strings.TrimPrefix(p, "/networks/")
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": strings.HasPrefix(name, DefaultTaskNetPrefix),
			"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(name, DefaultTaskNetPrefix)}})
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct{ Env []string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		name := r.URL.Query().Get("name")
		e.mu.Lock()
		e.creates[name] = spec.Env
		e.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": name + "-id"})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		e.mu.Lock()
		e.removes = append(e.removes, strings.TrimPrefix(p, "/containers/"))
		code := e.rmCode
		e.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func newEngineBackend(t *testing.T, e *engineWithNetworks) *DockerBackend {
	t.Helper()
	e.creates = map[string][]string{}
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: e}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	ws, au := t.TempDir(), t.TempDir()
	return NewDockerBackend(DockerConfig{SocketPath: sock, WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au})
}

func proxyEnv(t *testing.T, e *engineWithNetworks, key string) string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, kv := range e.creates["artex-egress-"+key] {
		if v, ok := strings.CutPrefix(kv, "ARTEX_SCOPE_CIDRS="); ok {
			return v
		}
	}
	t.Fatalf("no proxy create with a scope for task %s: %v", key, e.creates)
	return ""
}

const bridgeList = `[{"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}}]`

func TestEnsureTaskProxyGetsTheHostGateways(t *testing.T) {
	e := &engineWithNetworks{list: bridgeList}
	b := newEngineBackend(t, e)
	tc := &taskContainers{taskID: "t1"}
	b.tasks["t1"] = tc
	if _, err := b.ensureTask(context.Background(), tc, 0, []string{"x.example"}, []string{"172.17.0.0/16"}, "", 0); err != nil {
		t.Fatal(err)
	}
	got := proxyEnv(t, e, "t1")
	if got != "172.17.0.0/16,!cidr=172.17.0.1%2F32" {
		t.Fatalf("ARTEX_SCOPE_CIDRS=%q", got)
	}
}

// The list cannot be read: no proxy is created, so the worker has no egress (never an empty list).
func TestEnsureTaskFailsClosedWhenHostAddressesUnknown(t *testing.T) {
	for name, e := range map[string]*engineWithNetworks{
		"engine error": {listCode: http.StatusInternalServerError},
		"unreadable":   {list: "not json"},
		"bad gateway":  {list: `[{"Name":"x","Driver":"bridge","IPAM":{"Config":[{"Gateway":"zzz"}]}}]`},
		"empty body":   {list: ""},
		"unauthorised": {listCode: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			b := newEngineBackend(t, e)
			tc := &taskContainers{taskID: "t2"}
			b.tasks["t2"] = tc
			if _, err := b.ensureTask(context.Background(), tc, 0, nil, []string{"192.0.2.0/24"}, "", 0); err == nil {
				t.Fatal("ensureTask succeeded without the host's addresses")
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			if _, made := e.creates["artex-egress-t2"]; made {
				t.Fatal("a proxy was created without the host's addresses")
			}
		})
	}
}

// A proxy that cannot be removed keeps the old rules: the exec fails, it does not reuse it.
func TestEnsureTaskFailsWhenTheOldProxyCannotBeReplaced(t *testing.T) {
	e := &engineWithNetworks{list: bridgeList}
	b := newEngineBackend(t, e)
	tc := &taskContainers{taskID: "t3"}
	b.tasks["t3"] = tc
	if _, err := b.ensureTask(context.Background(), tc, 0, nil, []string{"192.0.2.0/24"}, "", 0); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.rmCode = http.StatusInternalServerError
	e.mu.Unlock()
	if _, err := b.ensureTask(context.Background(), tc, 0, nil, []string{"192.0.2.0/24", "!exact_domain=bad.example"}, "", 0); err == nil {
		t.Fatal("a new scope was accepted while the old proxy could not be removed")
	}
}

// Scope reads are ordered: a request that read the rules before a change and reaches the runner after
// a request that read them after it must not bring the old proxy back.
func TestEnsureTaskNeverDowngradesToAnOlderScopeRead(t *testing.T) {
	e := &engineWithNetworks{list: bridgeList}
	b := newEngineBackend(t, e)
	tc := &taskContainers{taskID: "t4"}
	b.tasks["t4"] = tc
	oldScope := []string{"192.0.2.0/24"}
	newScope := []string{"192.0.2.0/24", "!exact_domain=bad.example"}
	ctx := context.Background()
	if _, err := b.ensureTask(ctx, tc, 0, nil, newScope, "e1", 200); err != nil { // the newer read arrives first
		t.Fatal(err)
	}
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "e1", 100); err != nil { // the older one arrives late
		t.Fatal(err)
	}
	if tc.scopeHash != scopeFingerprint(nil, newScope) {
		t.Fatalf("the proxy went back to the older read: %q", tc.scopeHash)
	}
	e.mu.Lock()
	n := 0
	for _, r := range e.removes {
		if r == "artex-egress-t4" {
			n++
		}
	}
	e.mu.Unlock()
	// The proxy is removed once, before its first create (a name that may not exist), and not again for the older read.
	if n != 1 {
		t.Fatalf("proxy removals: %d", n)
	}
	// A later read (or an unstamped one from an older panel) does apply.
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "e1", 300); err != nil {
		t.Fatal(err)
	}
	if tc.scopeHash != scopeFingerprint(nil, oldScope) {
		t.Fatalf("a newer read was not applied: %q", tc.scopeHash)
	}
}

// The newest read is remembered even when its proxy could not be created: an older read of the same
// epoch that arrives afterwards runs under the newest rules (or fails with them), never its own.
func TestEnsureTaskOlderReadNeverRevivesOldRulesAfterAFailedRecreate(t *testing.T) {
	e := &engineWithNetworks{list: bridgeList}
	b := newEngineBackend(t, e)
	tc := &taskContainers{taskID: "t5"}
	b.tasks["t5"] = tc
	ctx := context.Background()
	oldScope := []string{"192.0.2.0/24"}
	newScope := []string{"192.0.2.0/24", "!exact_domain=bad.example"}
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "e1", 100); err != nil {
		t.Fatal(err)
	}
	// The newer read removes the proxy, then its recreation fails (the network list is unreadable).
	e.mu.Lock()
	e.listCode = http.StatusInternalServerError
	e.mu.Unlock()
	if _, err := b.ensureTask(ctx, tc, 0, nil, newScope, "e1", 200); err == nil {
		t.Fatal("the recreate was expected to fail")
	}
	e.mu.Lock()
	e.listCode = 0
	delete(e.creates, "artex-egress-t5")
	e.mu.Unlock()
	// A late request with the old read and the old hash arrives: it must get the NEWEST rules.
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "e1", 100); err != nil {
		t.Fatal(err)
	}
	if got := proxyEnv(t, e, "t5"); !strings.Contains(got, "!exact_domain=bad.example") {
		t.Fatalf("the proxy was recreated from the older read: %q", got)
	}
	// Another epoch (a restarted panel) is newer by arrival and applies whatever its counter says.
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "e2", 1); err != nil {
		t.Fatal(err)
	}
	if tc.scopeHash != scopeFingerprint(nil, oldScope) {
		t.Fatalf("a read of a new epoch was ignored: %q", tc.scopeHash)
	}
}

// After a panel restart (a new epoch) a straggler of the old process must not bring its older rules
// back, whatever its counter says.
func TestEnsureTaskStragglerOfASupersededEpochNeverRevivesOlderRules(t *testing.T) {
	e := &engineWithNetworks{list: bridgeList}
	b := newEngineBackend(t, e)
	tc := &taskContainers{taskID: "t6"}
	b.tasks["t6"] = tc
	ctx := context.Background()
	oldScope := []string{"192.0.2.0/24"}
	newScope := []string{"192.0.2.0/24", "!exact_domain=bad.example"}
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "old", 50); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ensureTask(ctx, tc, 0, nil, newScope, "new", 1); err != nil { // the restarted panel
		t.Fatal(err)
	}
	if _, err := b.ensureTask(ctx, tc, 0, nil, oldScope, "old", 999); err != nil { // a straggler with a huge counter
		t.Fatal(err)
	}
	if tc.scopeHash != scopeFingerprint(nil, newScope) {
		t.Fatalf("a straggler of a superseded epoch changed the proxy: %q", tc.scopeHash)
	}
}
