package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// #1017 C1: the panel's database is never reachable through a task's egress scope, whatever the scope admits. The
// endpoints here are stand-ins handed over as main hands the DSN's (WithDatabaseEndpoints); the store itself stays
// the test database.

// dbNeverTask creates a task with the given allow rules and operator scope CIDRs.
func dbNeverTask(t *testing.T, pg *db.DB, rules []db.TaskInterceptRuleInput) string {
	t.Helper()
	task, err := pg.CreateTaskWithOptions("db-never-"+strconv.FormatInt(time.Now().UnixNano(), 36), "goal", db.TaskCreateOptions{InterceptRules: rules})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	return strconv.FormatInt(task.ID, 10)
}

func allowRule(kind, pattern string) db.TaskInterceptRuleInput {
	return db.TaskInterceptRuleInput{Action: "allow", Kind: kind, Pattern: pattern, Enabled: true}
}

func scopePolicy(t *testing.T, domains, cidrs []string) *sandbox.EgressPolicy {
	t.Helper()
	pol, err := sandbox.NewEgressPolicy("t", domains, cidrs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy(%v, %v): %v", domains, cidrs, err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return nil, net.UnknownNetworkError("no lookups in this test")
	}
	return pol
}

func dbNeverPolicy(t *testing.T, pg *db.DB, tid string) *sandbox.EgressPolicy {
	t.Helper()
	info := taskSandboxRunInfo(pg, t.TempDir(), tid)
	if info.ScopeErr != nil {
		t.Fatalf("scope: %v", info.ScopeErr)
	}
	return scopePolicy(t, info.ScopeDomains, info.ScopeCIDRs)
}

func wantReach(t *testing.T, pol *sandbox.EgressPolicy, want map[string]bool) {
	t.Helper()
	for host, ok := range want {
		_, err := pol.AllowedAddrs(host, nil)
		if got := err == nil; got != ok {
			t.Errorf("AllowedAddrs(%q) allowed=%v, want %v (err %v)", host, got, ok, err)
		}
	}
}

func installEndpoints(t *testing.T, pg *db.DB, eps ...agent.DBEndpoint) {
	t.Helper()
	WithDatabaseEndpoints(eps)(&Server{m: &Manager{pg: pg}})
}

// A scope CIDR that covers the database admits its neighbours, not the database, in any spelling; IPv6 and every
// host of a multi-host DSN too.
func TestSandboxScopeNeverAdmitsTheDatabaseByCIDR(t *testing.T) {
	pg := openScopePG(t)
	installEndpoints(t, pg, agent.DBEndpoint{Host: "198.51.100.77", Port: 5432}, agent.DBEndpoint{Host: "203.0.113.5", Port: 5433},
		agent.DBEndpoint{Host: "2001:db8:1::5", Port: 5432})
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{
		allowRule("cidr", "198.51.100.0/24"), allowRule("exact_ip", "203.0.113.5"), allowRule("exact_ip", "203.0.113.6"),
		allowRule("cidr", "2001:db8:1::/48"),
	})
	pol := dbNeverPolicy(t, pg, tid)
	wantReach(t, pol, map[string]bool{
		"198.51.100.77":        false,
		"::ffff:198.51.100.77": false,
		"64:ff9b::c633:644d":   false, // NAT64 spelling of the database address
		"198.51.100.78":        true,
		"203.0.113.5":          false, // allowed by name in an allow rule, second DSN host
		"203.0.113.6":          true,
		"2001:db8:1::5":        false,
		"2001:db8:1::6":        true,
	})
	if err := pol.CheckURL(context.Background(), "http://198.51.100.77:8080/"); err == nil {
		t.Error("another port of the database host admitted")
	}
}

// A scope domain that names the database, or that resolves to it, does not admit it.
func TestSandboxScopeNeverAdmitsTheDatabaseByDomain(t *testing.T) {
	pg := openScopePG(t)
	installEndpoints(t, pg, agent.DBEndpoint{Host: "localhost", Port: 5432}, agent.DBEndpoint{Host: "198.51.100.77", Port: 5432})
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{
		allowRule("exact_domain", "localhost"), allowRule("exact_ip", "127.0.0.1"),
	})
	if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','never.example.test','manual')`, tid); err != nil {
		t.Fatal(err)
	}
	pol := dbNeverPolicy(t, pg, tid)
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "db.never.example.test" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.77")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}
	ctx := context.Background()
	for _, host := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "db.never.example.test"} {
		if _, err := pol.ResolveAndCheck(ctx, host); err == nil {
			t.Errorf("ResolveAndCheck(%q) admitted the database", host)
		}
		if err := pol.CheckURL(ctx, "http://"+host+"/"); err == nil {
			t.Errorf("CheckURL(%q) admitted the database", host)
		}
	}
	if _, err := pol.ResolveAndCheck(ctx, "ok.never.example.test"); err != nil {
		t.Errorf("neighbour name refused: %v", err)
	}
}

// A socket-only DSN has no network endpoint: nothing is added to the scope.
func TestSandboxScopeSocketDSNAddsNothing(t *testing.T) {
	pg := openScopePG(t)
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{allowRule("cidr", "198.51.100.0/24")})
	before := taskSandboxRunInfo(pg, t.TempDir(), tid)
	eps, err := agent.DatabaseEndpoint("host=/var/run/postgresql user=artex dbname=artex")
	if err != nil || len(eps) == 0 {
		t.Fatalf("DatabaseEndpoint: %v %v", eps, err)
	}
	installEndpoints(t, pg, eps...)
	after := taskSandboxRunInfo(pg, t.TempDir(), tid)
	if after.ScopeErr != nil || strings.Join(before.ScopeCIDRs, ",") != strings.Join(after.ScopeCIDRs, ",") {
		t.Fatalf("socket DSN changed the scope: %v -> %v (%v)", before.ScopeCIDRs, after.ScopeCIDRs, after.ScopeErr)
	}
}

// The DSN's password reaches neither the scope, the log nor a refusal.
func TestSandboxScopeDatabaseNeverListCarriesNoPassword(t *testing.T) {
	const sentinel = "pwSENTINEL1017c1"
	pg := openScopePG(t)
	eps, err := agent.DatabaseEndpoint("postgres://artex:" + sentinel + "@198.51.100.77:5432,localhost:5433/artex?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{allowRule("cidr", "198.51.100.0/24")})
	var info agent.SandboxRunInfo
	logs := captureLog(t, func() {
		installEndpoints(t, pg, eps...)
		info = taskSandboxRunInfo(pg, t.TempDir(), tid)
	})
	if info.ScopeErr != nil {
		t.Fatal(info.ScopeErr)
	}
	_, refusal := scopePolicy(t, info.ScopeDomains, info.ScopeCIDRs).AllowedAddrs("198.51.100.77", nil)
	if refusal == nil {
		t.Fatal("database address admitted")
	}
	all := strings.Join(info.ScopeDomains, ",") + strings.Join(info.ScopeCIDRs, ",") + refusal.Error() + logs
	if strings.Contains(all, sentinel) {
		t.Fatalf("password leaked: %s", all)
	}
}

// A database address reaches no refusal and no log line, whatever the caller asked for: an in-scope name that
// resolves to it, another spelling of it, or the database's own name.
func TestSandboxScopeDatabaseAddressIsNeverPrinted(t *testing.T) {
	const sentinel, sentinel6 = "203.0.113.213", "2001:db8:213::213"
	pg := openScopePG(t)
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{allowRule("cidr", "203.0.113.0/24"), allowRule("cidr", "2001:db8:213::/48"),
		allowRule("exact_domain", "localhost")})
	if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','sentinel.example.test','manual')`, tid); err != nil {
		t.Fatal(err)
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		a := sentinel
		if host == "six.sentinel.example.test" {
			a = sentinel6
		}
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	var refusals []string
	var egressLog bytes.Buffer
	logs := captureLog(t, func() {
		installEndpoints(t, pg, agent.DBEndpoint{Host: sentinel, Port: 5432}, agent.DBEndpoint{Host: sentinel6, Port: 5432},
			agent.DBEndpoint{Host: "localhost", Port: 5432})
		pol := dbNeverPolicy(t, pg, tid)
		pol.Resolver = resolve
		pol.Logger = sandbox.NewEgressLogger("t", "", &egressLog)
		refused := func(what string, err error) {
			if err == nil {
				t.Errorf("%s admitted", what)
				return
			}
			refusals = append(refusals, err.Error())
		}
		ctx := context.Background()
		for _, host := range []string{"a.sentinel.example.test", "six.sentinel.example.test", "localhost", "64:ff9b::cb00:71d5"} {
			_, err := pol.ResolveAndCheck(ctx, host)
			refused("ResolveAndCheck "+host, err)
			ips, _ := resolve(ctx, host)
			_, err = pol.AllowedAddrs(host, ips)
			refused("AllowedAddrs "+host, err)
			u := "http://" + net.JoinHostPort(host, "5432") + "/"
			refused("CheckURL "+host, pol.CheckURL(ctx, u))
			_, _, err = pol.DialPinned(ctx, host, 5432, "socks5")
			refused("DialPinned "+host, err)
			w := httptest.NewRecorder()
			sandbox.NewEgressProxy(pol).ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
			if w.Code != http.StatusForbidden {
				t.Errorf("proxy %s: status %d", host, w.Code)
			}
			refusals = append(refusals, w.Body.String())
		}
	})
	all := strings.Join(refusals, "\n") + logs + egressLog.String()
	for _, s := range []string{sentinel, sentinel6, "::ffff:" + sentinel} {
		if strings.Contains(all, s) {
			t.Errorf("database address %s printed:\n%s", s, all)
		}
	}
}

// A scope widened while an intent runs reaches the next exec's proxy with the database still blocked, whether the
// widening comes from the context's Rescope or from a new context.
func TestSandboxRescopeKeepsTheDatabaseBlocked(t *testing.T) {
	pg := openScopePG(t)
	installEndpoints(t, pg, agent.DBEndpoint{Host: "198.51.100.77", Port: 5432})
	tid := dbNeverTask(t, pg, nil)
	client, eng := newFakeRunner(t)
	e := &Engine{m: &Manager{pg: pg}}
	e.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })

	ctx := e.withTaskSandbox(context.Background(), tid)
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 5000, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,net,value,source) VALUES($1,'cidr','198.51.100.0/24','198.51.100.0/24','manual')`, tid); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 5000, nil); err != nil {
		t.Fatal(err)
	}
	proxy, ok := eng.proxyScope(tid)
	if !ok || !strings.Contains(proxy, "198.51.100.0/24") {
		t.Fatalf("the widened scope did not reach the proxy: %q", proxy)
	}
	wantReach(t, scopePolicy(t, nil, sandbox.ParseCSV(proxy)), map[string]bool{"198.51.100.77": false, "198.51.100.78": true})
	if err := agent.SandboxEgressPolicy(ctx).CheckURL(ctx, "http://198.51.100.77/"); err == nil {
		t.Error("the panel-side policy of the running intent admits the database")
	}
}

// An executing retest runs under its finding's task scope, database block included.
func TestRetestSandboxInheritsTheDatabaseBlock(t *testing.T) {
	s, fid := newRetestServer(t)
	WithDatabaseEndpoints([]agent.DBEndpoint{{Host: "198.51.100.77", Port: 5432}})(s)
	taskID, _ := retestTask(t, s, fid)
	if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id,kind,net,value,source) VALUES($1,'cidr','198.51.100.0/24','198.51.100.0/24','manual')`, taskID); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var admitsDB, admitsNeighbour bool
	stub := &stubSandboxClient{execFn: func(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		d := agent.SandboxEgressPolicy(ctx).CheckURL(ctx, "http://198.51.100.77/") == nil
		n := agent.SandboxEgressPolicy(ctx).CheckURL(ctx, "http://198.51.100.78/") == nil
		mu.Lock()
		admitsDB, admitsNeighbour = d, n
		mu.Unlock()
		return sandbox.ExecResponse{Stdout: "ok"}, nil
	}}
	installRunner(t, s, stub)
	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}}, nil, &transcript, &mu)
	startRetestRun(t, s, fid)
	waitRetestIdle(t, s)

	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.execs) != 1 {
		t.Fatalf("execs=%d: %s", len(stub.execs), transcript)
	}
	wantReach(t, scopePolicy(t, stub.execs[0].ScopeDomains, stub.execs[0].ScopeCIDRs), map[string]bool{"198.51.100.77": false, "198.51.100.78": true})
	mu.Lock()
	defer mu.Unlock()
	if admitsDB || !admitsNeighbour {
		t.Fatalf("retest panel-side policy: database=%v neighbour=%v", admitsDB, admitsNeighbour)
	}
}

// A database address that changes while a retest runs changes the task's scope, so the retest's next command is
// refused: the proxy it started with would not block the new address.
func TestRetestSandboxIsRefusedWhenTheDatabaseAddressChanges(t *testing.T) {
	s, fid := newRetestServer(t)
	var addr atomic.Value
	addr.Store("198.51.100.77")
	n := newDBEgressNever([]agent.DBEndpoint{{Host: "db.never.example.test", Port: 5432}})
	n.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(addr.Load().(string))}, nil
	}
	dbEgressNevers.Store(s.m.pg, n)
	retestTask(t, s, fid)
	var execs atomic.Int32
	stub := &stubSandboxClient{execFn: func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		execs.Add(1)
		return sandbox.ExecResponse{Stdout: "ok"}, nil
	}}
	installRunner(t, s, stub)
	var mu sync.Mutex
	var transcript []byte
	scriptRetest(s, []retestStep{{"Bash", `{"command":"id"}`}, {"Bash", `{"command":"id"}`}, {"record_finding_retest_result", recordInconclusive}},
		map[int]func(){1: func() { addr.Store("198.51.100.88") }}, &transcript, &mu)
	startRetestRun(t, s, fid)
	waitRetestIdle(t, s)

	mu.Lock()
	defer mu.Unlock()
	if got := execs.Load(); got != 1 || !bytes.Contains(transcript, []byte("changed since the retest started")) {
		t.Fatalf("execs=%d, want the second Bash refused: %s", got, transcript)
	}
}

// Through the real egress proxy (HTTP CONNECT, plain HTTP and SOCKS5): a listener stands in for a database that
// the task scope admits by address. It must get no connection.
func TestSandboxEgressProxyNeverDialsTheDatabase(t *testing.T) {
	pg := openScopePG(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	dbPort := ln.Addr().(*net.TCPAddr).Port
	installEndpoints(t, pg, agent.DBEndpoint{Host: "127.0.0.1", Port: uint16(dbPort)})
	tid := dbNeverTask(t, pg, []db.TaskInterceptRuleInput{allowRule("exact_ip", "127.0.0.1")})

	proxy := sandbox.NewEgressProxy(dbNeverPolicy(t, pg, tid))
	hs := httptest.NewServer(proxy)
	t.Cleanup(hs.Close)
	httpAddr := strings.TrimPrefix(hs.URL, "http://")
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = sln.Close() })
	go func() { _ = proxy.ServeSOCKS5(ctx, sln) }()
	socksAddr := sln.Addr().String()
	target := ln.Addr().String()

	for _, req := range []string{
		"CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
		"GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n",
	} {
		c, err := net.DialTimeout("tcp", httpAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%q: status %d, want 403", strings.SplitN(req, " ", 2)[0], resp.StatusCode)
		}
		_ = c.Close()
	}

	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	msg := []byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1}
	msg = binary.BigEndian.AppendUint16(msg, uint16(dbPort))
	if _, err := c.Write(msg[:3]); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(c, greeting); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(msg[3:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 2 { // not allowed by ruleset
		t.Errorf("SOCKS5 reply %d, want 2", reply[1])
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the database listener got %d connections", n)
	}
}
