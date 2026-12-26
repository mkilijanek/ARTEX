# Design #647: a task-bound recording proxy endpoint for panel HTTP clients in `ARTEX_SANDBOX=required`

Issue: #647. Related: #643 and #640 (PR #646, http tool proxy scheme and roots), #640 part 2 (PR #648, CA bundle).
Base: `origin/main` at `1689148b`. Status: **design only, for independent security review. No production code.**

Owner decision (comment on #647, 2026-12-25): option C, subject to security review. That means an explicitly configured, trusted, server-owned recording proxy endpoint with task-bound upstream authorization, under these constraints:
- no general loopback exemption;
- no task-scope expansion;
- the egress guard is not weakened;
- no recording bypass and no silent direct fallback;
- fail-closed stays until both proxy legs enforce the authorization contract;
- validation only with isolated synthetic fixtures.

Conventions in this document:
- File references are `path:line` on `origin/main` at `1689148b`.
- go-mitmproxy references are `go-mitmproxy@v1.9.2/<path>:line`. That is the module version pinned in `go.mod:10`.
- Every name marked **NEW** does not exist yet and is a proposal. Every other symbol exists at the cited line.

---

## 1. Problem

In required mode, the http custom tool (`use_recording_proxy`) and WebFetch run in the panel process, not in a worker. They therefore apply the task's egress policy to every connection they open, including the connection to the proxy:
- http tool: `server/customtool.go:563-572`, `agent.SandboxScopeDialContext` at `agent/sandbox.go:219`;
- WebFetch: `agent.sandboxScopeDialContext` at `agent/sandbox.go:248`, installed by `attachWebFetchPolicy` at `agent/webfetch_policy.go:767`.

The recording proxy listens on loopback:
- `Traffic.ProxyAddr` (`traffic/traffic.go:307`) maps `:8788` to `http://127.0.0.1:8788`;
- the container runs `-proxy :8788` (`Dockerfile:260`).

`127.0.0.0/8` is default-denied (`sandbox/policy.go:27`), so the proxy dial is refused. The operator's only workaround is to add `127.0.0.1/32` to the task scope. That hands the model every loopback service on the panel, which is worse than the defect.

Even if the proxy were reachable, it would not be safe to let it through as things stand:
- **The proxy leg enforces nothing about the target.** Both call sites say so:
  - `server/customtool.go:573-575`: "the proxy resolves the name itself, so DNS rebinding and IP-based allow rules are NOT enforced on the proxy leg (residual)";
  - `agent/webfetch_policy.go:636-639`, the same residual for `TargetGuard.DialContext`.
- **go-mitmproxy dials upstream by name with a bare dialer.** `getUpstreamConn` (`go-mitmproxy@v1.9.2/proxy/proxy.go:122-135`) uses `(&net.Dialer{}).DialContext(ctx, "tcp", address)` at line 132. It has no scope, no pinning and no hook.
- **The listener has no authentication.** `traffic.Open` (`traffic/traffic.go:178-233`) never calls `SetAuthProxy`.
  - Inside the container the proxy binds every interface (`Dockerfile:260`). Compose publishes it on the host loopback (`docker-compose.yml:124`).
  - Anything that can reach it gets an unscoped relay. That is today's behaviour and serves the operator use case, but it cannot be the task path.
- **The recording proxy itself fails open.**
  - A host whose interception fails with a "proxy-caused" error goes into the process-global `pass` set (`traffic/traffic.go:169`, `maybePassthrough` at `:416`).
  - From then on it is tunnelled unrecorded, for every client and every task.

So option C needs two things: a trusted endpoint, and a proxy that enforces the task's authorization on the upstream leg.

## 2. Facts established while preparing this design

Each finding below was checked on `1689148b`, with throwaway probes that were not committed.

| # | Fact | Evidence |
|---|---|---|
| F1 | go-mitmproxy v1.9.2 offers hooks only for: auth on the outer request, intercept yes/no, upstream proxy URL, and addons. There is **no upstream dial hook**. | `go-mitmproxy@v1.9.2/proxy/proxy.go:96-139` |
| F2 | `SetAuthProxy` runs only on the outer CONNECT or absolute-URI request. Requests inside a MITM tunnel go through `attacker.ServeHTTP` and never reach it. | `go-mitmproxy@v1.9.2/proxy/entry.go:187-194`, `attacker.go:141` |
| F3 | The upstream dial goes to the **CONNECT authority**. The upstream TLS SNI is the **client's** SNI. The inner `Host` header is client-controlled and is what gets recorded. | `go-mitmproxy@v1.9.2/proxy/attacker.go:296-300`, `:234`; `traffic/traffic.go:444-450` |
| F4 | A CONNECT payload that is neither TLS nor WebSocket is relayed raw and unrecorded. Passthrough hosts are relayed raw too. | `go-mitmproxy@v1.9.2/proxy/entry.go:240-243`, `:286-310`, `:432` |
| F5 | **A proxy credential sent as `Proxy-Authorization` leaks.** Probe: `traffic.Open` + `Start`, with the client proxy URL `http://grantuser:SECRET123@<addr>` and a plain-HTTP target. Two outcomes: the **target received** `Proxy-Authorization: Basic Z3JhbnR1c2VyOlNFQ1JFVDEyMw==`, and the recorded `req_head` **contains** it. go-mitmproxy does not strip the header, and `requestHeaderLines` (`traffic/traffic.go:661`) stores every header except `Host`. | throwaway test in package `traffic` |
| F6 | An addon can end a tunnelled request before any upstream I/O by setting `f.Response` in `Requestheaders` or `Request`. | `go-mitmproxy@v1.9.2/proxy/attacker.go:520-528`, `:552`; the WebSocket path at `:157` |
| F7 | Upstream TLS is not verified (`SslInsecure: true`). This design does not change that (see §10, Q6). | `traffic/traffic.go:208`, `go-mitmproxy@v1.9.2/proxy/attacker.go:232` |
| F8 | **Adjacent existing defect, outside this design.** In required mode a *direct* http-tool request to an in-scope **domain** fails. `SandboxScopeDialContext` passes the pinned IP to `TargetGuard.DialContext`, but the guard's `checked` map is keyed by host name. Probe raw error: `TARGET_POLICY_UNAVAILABLE: refusing to dial an address the egress policy did not check`. WebFetch's composition, `sandboxScopeDialContext(guard.DialContext)` (`agent/webfetch_policy.go:784`), fails the same way in a second probe at the dialer level. A full Norma WebFetch was not run. If this holds end to end, WebFetch to any in-scope domain fails in required mode, with capture on or off. Fail-closed, so no bypass. The existing tests use IP-literal targets only (`server/customtool_sandbox_egress_test.go:73-163`), which is why they miss it. | throwaway tests in packages `server` and `agent` |
| F9 | `traffic` imports only `db`. `sandbox` imports no ARTEX package. `agent` does not import `traffic` on main. | `go list -deps ./traffic`; grep of the imports |
| F10 | Two task-ID types exist: `agent.RunInfo.TaskID int64` (`agent/runinfo.go:19`) and `agent.SandboxRunInfo.TaskID string` (`agent/sandbox.go:51-61`). The latter is set by `Engine.withTaskSandbox` (`server/engine.go:206-214`) via `taskSandboxRunInfo` (`server/sandbox.go:46`). | source |
| F11 | `httpProxyTransport` (`server/customtool.go:802-827`) **silently goes direct** in two cases with `use_recording_proxy` set: when `ProxyAddr()` is `""` (capture off and no global proxy), and when the proxy URL fails to parse. In both cases it returns `nil`, and `runHTTPTool` then builds a direct transport (`:548-554`). Both paths are still present on the #646 head `67657771`. | source; `git show origin/fix/customtool-recording-proxy-system-roots:server/customtool.go` |
| F12 | WebFetch's `Proxy` is a static string fixed when the tool is built (`agent/webfetch_policy.go:779-786`). The tool serves many tasks, and the dial context carries the request's values (`agent/sandbox.go:244-247`). Norma v0.23.0's `WebFetchConfig` has no per-request proxy-header hook. | source; `Norma@v0.23.0/tool/webfetch.go:23-90` |

F5 and F12 decide how the credential is carried (§4.3). F1, F3 and F4 decide how the upstream leg is enforced (§4.4).

## 3. Threat model

**Assets:**
- the task's scope boundary;
- the panel's loopback and control-plane services (Postgres, runner, the egress forwarder at `traffic.DefaultEgressAddr`, the panel API);
- cloud metadata;
- recording integrity (every task request to a target is recorded and attributed to the task);
- other tasks' authority.

**Trust boundaries:**
- The panel process, which owns the recording proxy, the policy and the registry, is trusted.
- Model-controlled input is untrusted: tool parameters, WebFetch URLs, and anything a target returns (redirects, headers, bodies).
- Other local processes on the host or in the panel container are untrusted. That covers the operator listener's clients, the runner on `runner-net`, and in sandbox-off mode the panel Bash/script tools.
- Worker containers are untrusted. In required mode they sit on an internal per-task network (`sandbox/docker.go:496-538`) and should not reach the panel at all. This design adds no route to them.

| Threat | How it would work | Mitigation in this design |
|---|---|---|
| T1 Malicious or compromised tool process | A process in a worker, or a panel-side process in sandbox-off mode, connects to the task endpoint and uses it as an unscoped relay, or tries to use another task's authority. | The task endpoint is **in-memory**, with no socket (§4.1, recommended). Fallback E-TCP: a grantless connection gets `407` and nothing upstream (§4.3). There is no bearer secret to steal. Workers have no route to the panel (unchanged). |
| T2 Other tasks | Task A's call uses B's scope, or A's grant authorizes an authority only B checked. | A grant is created per tool call from that call's context, bound to one connection, and holds only the authorities *this call's* `TargetGuard` checked (§4.3). Both task IDs must agree. A cross-task test is mandatory (§8). |
| T3 SSRF through the proxy | The model points at loopback, IMDS or RFC1918, directly or via a scoped name that resolves there. | The upstream leg runs the same two layers as a direct dial, `sandbox.EgressPolicy` and `agent.TargetGuard` (§4.4). The proxy **never resolves names**. It dials only IPs the client-side check pinned, re-checked against the scope and the control-plane denylist. |
| T4 Token theft or replay | A header token is copied from logs, the recording DB or the target (F5 proves this happens), then replayed. | No header credential. The grant is a capability attached to the in-memory connection object (or, in E-TCP, to its kernel 4-tuple). It is never serialised, sent upstream or recorded (§4.3). `Proxy-Authorization` and `Proxy-Connection` are stripped on task flows before forwarding and before recording, as defence in depth. |
| T5 Confused deputy | Operator tool config (`spec.Proxy`), a model URL, or an env proxy names the endpoint or the legacy `:8788` listener, to borrow the server's authority. | The exception is keyed on a **server-held handle**, never on an address string from config or the model (§5). `spec.Proxy` stays under the scope check, unchanged (`server/customtool_sandbox_egress_test.go:129`). Grants are minted only by server code from the call's context. |
| T6 DNS rebinding | A scoped name resolves to an in-scope IP for the check and to loopback at proxy dial time. | One resolution, on the client side, by the guard. The pinned IPs travel in the grant. The proxy dials IPs only, never names. With a global upstream proxy the CONNECT carries the **IP** (§4.4). |
| T7 Redirect to out of scope | An in-scope target returns `302 Location: http://169.254.169.254/` or an out-of-scope host. | Client: `CheckRedirect` runs `sbPolicy.CheckURL` and `guard.CheckRedirect` (`server/customtool.go:600-607`), unchanged. Proxy: the new hop's authority must be in the grant's checked set, which only `CheckRedirect` can add to. go-mitmproxy never follows redirects itself (`go-mitmproxy@v1.9.2/proxy/attacker.go:210-213`, `:272-275`). |
| T8 Proxy as open relay | Any reachable client uses the listener for arbitrary egress. | The task endpoint serves grant-bearing connections only. The legacy operator listener is unchanged and out of scope (§10, Q2), but it gives a task no path because the task clients never dial it. |
| T9 Header injection / request smuggling | A CRLF in tool headers, `Proxy-*` headers forwarded upstream, an inner `Host` that differs from the CONNECT authority, or an SNI that differs from it. | Go's `net/http` rejects CR/LF in header values on the client side. Task flows strip `Proxy-*` (an addon, F6). An inner `Host` that differs from the bound authority gets `421`, is not forwarded, and is logged. An SNI mismatch is refused, with a fork hook (§4.4, H4). |
| T10 Recording tampering or bypass | Passthrough (F4), raw tunnels (F4), `Host` mis-attribution (F3), WebSocket upgrades, a failed record that still returns success, or one task flipping a host into the global `pass` set. | On task flows: no passthrough, raw tunnels refused, WebSocket refused, record-or-fail, and task flows neither read nor write `Traffic.pass` (§6). |
| T11 Endpoint squatting | Another process binds the endpoint address and receives the client's requests. | In-memory: there is no address to squat. E-TCP: the client handle exists only after the server's own listener is bound, and the dial compares against that listener's actual `AddrPort`. If the bind fails, there is no handle and every task request fails closed (§7). |
| T12 Downgrade to direct | A fallback path dials the target or the legacy proxy when the endpoint is missing. | The endpoint dialer can reach exactly one thing: the endpoint. Any other address is refused. F11's silent direct paths become explicit errors (§7). WebFetch's direct retry is already off in required mode (`agent/webfetch_policy.go:785`). With this dialer, a retry attempt is refused anyway. |

**Out of scope:**
- the operator listener's open-relay property (pre-existing; Q2);
- upstream TLS verification (F7; Q6);
- worker-side tools (they keep the per-task egress proxy, `sandbox/proxy.go:21`, unchanged);
- the capture-off global-proxy path for panel clients, which stays fail-closed (Q3).

## 4. Architecture (option C)

```
 panel process (trusted)
 ┌───────────────────────────────────────────────────────────────────────────────┐
 │ http tool / WebFetch call  ──ctx: RunInfo, SandboxRunInfo, TargetGuard state──┐ │
 │   client checks (unchanged): CheckURL + TargetGuard.Check + CheckRedirect      │ │
 │   Transport.Proxy = endpoint.URL ; DialContext = TaskProxyDial (NEW)           │ │
 │        │  mints Grant from ctx, opens in-memory conn, attaches Grant           │ │
 │        ▼                                                                       ▼ │
 │   task recording endpoint (NEW; second go-mitmproxy instance, same CA + sink)    │
 │        Requestheaders addon: grant present? authority ∈ grant? Host == authority?│
 │        upstream dial hook (fork H1): grant.Authorize(authority) → pinned IPs     │
 │        → EgressPolicy IP check + control-plane denylist → dial IP:port           │
 │          (via global upstream as CONNECT <IP>:<port> when one is configured)     │
 │        sink.Response → record (task flows: record-or-fail)                       │
 └───────────────────────────────────────────────────────────────────────────────┘
 legacy operator listener (-proxy :8788) — unchanged, never dialled by task clients
```

### 4.1 Endpoint: what it is and how it is identified as trusted

**Recommended (E-MEM): an in-memory endpoint with no socket at all.**
- The server creates a second go-mitmproxy `Proxy` for task traffic. It shares the CA directory and the recording `sink` with the operator proxy (`traffic/traffic.go:206-231`).
- It is served on an in-process `net.Listener` whose `Accept` returns one end of a `net.Pipe`, handed over by the client dialer. Nothing binds a port or a socket path, so:
  - no other process can connect (T1, T8);
  - nothing can be squatted (T11);
  - the "exception" in the egress guard never involves a network address.
- This needs go-mitmproxy to serve an injected listener. Today `entry.start` always calls `net.Listen("tcp", addr)` (`go-mitmproxy@v1.9.2/proxy/entry.go:158`). That is fork hook H2 (§4.4).

**Fallback (E-TCP), if the fork is rejected:**
- A dedicated listener on an **exact, explicitly configured** loopback `AddrPort`: flag `-task-proxy` (**NEW**), default `127.0.0.1:0`. It is validated like `traffic.ParseEgressAddr` (`traffic/forwarder.go:31`), but stricter: a literal loopback IP only, with no `localhost`, no empty host and no `:port` shorthand.
- It is never published in compose and never the legacy `-proxy` address.
- Clients compare the dial address against the **bound** listener's `AddrPort` (after a port-0 bind), not against configuration text.
- E-TCP keeps T1/T8 closed only through grant enforcement (§4.3). It also needs fork hook H1, or the chained upstream described in §4.4 (U2).

Either way, the endpoint is identified as trusted because the server holds the handle, not because of an address. The handle is the in-process value **NEW** `traffic.TaskEndpoint` that `Manager` creates. It is handed to `agent` through a setter (**NEW** `agent.SetTaskRecordingEndpoint`), the same pattern as `agent.SetEgressForwarder` (`agent/worker.go:211`). No tool spec, model input, environment variable or setting can name it.

### 4.2 Which clients use it, and when

- Only in required mode, with capture on, for:
  - the http tool with `use_recording_proxy: true`;
  - WebFetch, when the server has set the recording proxy for agents (`SetProxy` call sites `server/server.go:571`, `:714`, `server/task_llm.go:754`, `:765`, `:781`).
- Sandbox-off behaviour, the operator listener, panel Bash `HTTP_PROXY` (`agent/worker.go` `toolEnv`), and the browser MCP proxy sync (`server/manager.go:680-697`) are all unchanged.

### 4.3 Client leg: the authorization contract

**NEW** `agent.TaskProxyDial` is installed as the transport's `DialContext`, *outermost*, whenever the client uses the endpoint. It enforces:

1. **One destination.** It dials only the endpoint handle. Any other address is refused (`TARGET_POLICY_UNAVAILABLE`, with the fixed reason "only the task recording endpoint may be dialled"). This closes every direct fallback (T12). It never calls the scope dialer or `net.Dialer` for another address.
2. **Context required.** The dial context must carry all of:
   - `SandboxRunInfo` with a non-empty `TaskID` and no `ScopeErr` (`agent/sandbox.go:51-71`);
   - `RunInfo` with `TaskID > 0`;
   - the `TargetGuard` fetch state (`agent/webfetch_policy.go:337`, `stateFrom`).

   If anything is missing, the dial is refused. Chat sessions (task ID 0) are therefore refused, as they are today.
3. **Task identity agrees.** `strconv.FormatInt(RunInfo.TaskID) == SandboxRunInfo.TaskID`, or the dial is refused (F10).
4. **Grant minting.** A grant (**NEW** `sandbox.UpstreamGrant`) is built from the context. It holds:
   - the task IDs;
   - a random 128-bit grant ID, used for logs only and never as a credential;
   - the task's `*sandbox.EgressPolicy`, via `SandboxEgressPolicy(ctx)` (`agent/sandbox.go:206`);
   - an `Authorize(authority) ([]netip.AddrPort, error)` closure over this call's fetch state;
   - a `Done()` channel tied to the call's context.

   `Authorize` returns the addresses the same `TargetGuard` already checked for that canonical `host:port` (`fetchState.checked`, written only by `checkURL` at `agent/webfetch_policy.go:520-584`, during `Check` and `CheckRedirect`). Each address is filtered through the scope and denylist checks of §4.4.
5. **Binding.** E-MEM: the grant is attached to the server end of the pipe before `DialContext` returns. The proxy reads it from the accepted connection, with no lookup by string. E-TCP: registered under the connection's 4-tuple before `DialContext` returns, removed on `Close` and when `Done()` fires.
6. **One authority per connection.** The first CONNECT or absolute-URI authority on a connection is bound to it, and any later request naming another authority is refused. The http tool already disables keep-alives (`server/customtool.go:576`). Norma disables them on transports that carry a `DialContext` (`WebFetchConfig.DialContext` doc, `Norma@v0.23.0/tool/webfetch.go:55-65`). So in practice each connection carries one request.

**Why not a bearer token in `Proxy-Authorization`?**
- F5: go-mitmproxy forwards that header to the target on plain-HTTP proxying, and the recorder stores it.
- F12: WebFetch could not send a per-task header without a Norma API change, because the tool instance is shared and its `Proxy` string is static.
- The connection-bound capability has neither problem. Nothing exists to steal, log or replay, and it works for both clients through the `DialContext` they already expose.

The grant's lifetime is the call (`runCtx` in `runHTTPTool`, `server/customtool.go:532`), so it is short-lived by construction.

### 4.4 Upstream leg: the authorization contract

Every upstream connection the task endpoint opens obeys the following:

1. **Grant present.** No grant means `407` at the outer request. A `Requestheaders` addon does this, ahead of `handleConnect` and `attack` (F2, F6). The task proxy also sets `SetAuthProxy` to the same check, as a second layer.
2. **Authority bound.** The outer authority is canonicalised with the same rules as `canonicalizeURL` (`agent/webfetch_policy.go:485-503`). It must equal the connection's bound authority (§4.3, point 6).
3. **Inner consistency, inside a MITM tunnel.** The inner request's `Host` must equal the bound authority, or the response is `421` and the request is not forwarded (F3, F6). With H4, the client SNI must equal the bound host.
4. **Pinned addresses only.** `grant.Authorize(authority)` returns the checked IPs. Each IP is re-checked twice:
   - against the task scope, by **NEW** `(*sandbox.EgressPolicy).CheckResolved(host, ip)`. This is a behaviour-preserving extraction of the per-address branch of `ResolveAndCheck` (`sandbox/policy.go:256-292`): `ipInScopeCIDR(ip)`, or `domainAllowed(host) && !isDefaultDeniedAddr(ip)`. Host and IP are judged **together**, so F8's composition is not copied;
   - against the control-plane denylist (`denylist.check`, already applied in `TargetGuard.dialPinned`, `agent/webfetch_policy.go:693-713`).

   The proxy **never resolves a name** (T6).
5. **Dial via the hook.**
   - (H1) Fork hook **NEW** `Proxy.SetUpstreamDialer(func(ctx, req, address) (net.Conn, error))`. `getUpstreamConn` (`go-mitmproxy@v1.9.2/proxy/proxy.go:122`) calls it whenever it is set. The task proxy's dialer dials the pinned `IP:port`.
   - If a global upstream is configured (`Traffic.upstream`, `traffic/traffic.go:174`, set by `SetUpstreamProxy` at `:319`), the dialer sends `CONNECT <IP>:<port>` to it, never the name.
   - Required mode already demands a local resolution (`ResolveAndCheck` refuses a lookup failure, `sandbox/policy.go:277-280`), so the IP is always known.
6. **No passthrough, no raw tunnel, no WebSocket.**
   - The task proxy's intercept rule is constantly true: it never consults `Traffic.pass`.
   - Its `RequestError` path never calls `maybePassthrough`.
   - (H3) A fork hook refuses CONNECT payloads that are neither TLS nor HTTP, instead of the raw `transfer` (F4).
   - WebSocket upgrades are refused by the `Requestheaders` addon (`f.Response`, `go-mitmproxy@v1.9.2/proxy/attacker.go:157`).
7. **Refusal reporting.** Each refusal returns a fixed reason code with no destination text, matching the existing `TargetError` codes. It logs one JSONL line through the `EgressLogger` pattern (`sandbox/policy.go:62-121`): task ID, grant ID, decision, port, resolved IP. Hostnames are not logged at info level. (Q5: is the egress-audit JSONL the right sink?)

**Upstream options considered:**

| Option | Summary | Verdict |
|---|---|---|
| U1 fork hooks H1–H4 | A small patch in a pinned `mkilijanek/go-mitmproxy` fork via `replace`, offered upstream. Nil hooks keep today's behaviour, so the operator listener is unaffected. `go.mod` has no `replace` directive today. The only owner-maintained module it depends on is `mkilijanek/Norma` (`go.mod:12`). | **Recommended.** Each hook is about 10 lines. Supply-chain review needed (Q1). |
| U2 chained in-process scope hop | The task proxy's `SetUpstreamProxy` returns, per request, the URL of a server-owned CONNECT forwarder that enforces the grant with `EgressPolicy.DialPinned` (`sandbox/policy.go:295`), in the style of `sandbox.EgressProxy.handleConnect` (`sandbox/proxy.go:61`). | **Fallback.** It needs a second loopback listener and a credential to it. That credential is sent as `Proxy-Authorization` by `helper.GetProxyConn` (`go-mitmproxy@v1.9.2/internal/helper/proxy.go:71`) on a server-to-server hop only. Chaining to the global upstream gets more complex. Raw tunnels (F4) and the SNI check stay residual. |
| U3 check-only in `authProxy` | Run `ResolveAndCheck` on the CONNECT host and let go-mitmproxy dial by name. | **Rejected.** It leaves the rebinding window (T6), the global-proxy name resolution, and the residual comments at `server/customtool.go:573-575` exactly as they are. |
| U4 rewrite `req.URL.Host` to the pinned IP inside the `SetUpstreamProxy` callback | It works only because `getUpstreamConn` reads `req.URL` after calling the callback (`go-mitmproxy@v1.9.2/proxy/proxy.go:123-128`). | **Rejected.** It depends on unexported evaluation order and on mutating a shared request, and it breaks recording on the plain-HTTP path. |

**Fork hooks (U1), minimal set:**
- **H1** `SetUpstreamDialer`;
- **H2** `Serve(net.Listener)`, so an injected listener can be served (needed for E-MEM);
- **H3** a raw-tunnel refusal rule;
- **H4** read access to the client hello's `ServerName` on `ConnContext`. It is used today only inside `serverTlsHandshake` (`go-mitmproxy@v1.9.2/proxy/attacker.go:234`).

## 5. What changes in the egress guard, and why it is not a loopback exemption

**Unchanged:**
- `sandbox.EgressPolicy`: `defaultDeniedPrefixes` keeps `127.0.0.0/8` (`sandbox/policy.go:22-40`);
- `ResolveAndCheck`, `CheckURL` and `DialPinned`;
- `agent.SandboxScopeDialContext` and `agent.sandboxScopeDialContext`;
- `TargetGuard`.

The one addition, refactor only, is `EgressPolicy.CheckResolved`, extracted from `ResolveAndCheck` and covered by `ResolveAndCheck`'s existing tests.

The exception is a separate dialer, `TaskProxyDial`, used *instead of* the scope dialer on transports the **server** configured for the endpoint. Its properties:
- **Exactly one destination**, identified by an in-process handle (E-MEM), or by the bound `AddrPort` of the server's own listener (E-TCP). It is not an address class: `127.0.0.1:<any other port>`, `::1` and `localhost` stay refused by the unchanged scope dialer.
- **Bound to the server-owned process.** The handle is created only by `Manager`, after its listener exists. It is set into `agent` by server code. There is no path from tool spec, model input, env or settings to it. The http tool's operator `spec.Proxy` keeps going through `SandboxScopeDialContext`, even when it names the same address.
- **Granted per call, not per address.** Reaching the endpoint without a grant yields `407` and no upstream I/O. So even a hypothetical second caller of the same address gains nothing.
- **Gated on enforcement.** The handle reports `Enforcing()` (**NEW**). It is true only when the task proxy was built with the grant addon, the upstream dialer (H1, or U2) and passthrough disabled. Clients refuse a handle that is not enforcing. The handle is `nil` until the final slice turns it on (§9). Until then the clients keep today's fail-closed refusal.

## 6. Recording guarantees (task flows only)

1. **Recorded or failed.** A task request reaches a target only through the MITM path, and its exchange is recorded. If `record` fails, the client gets `502`.
   - `record` (`traffic/traffic.go:444`) runs before go-mitmproxy replies, and `sink.Response` (`:400`) can still replace `f.Response`.
   - This requires `record` to return an error. Today it only logs.
2. **No passthrough** (§4.4, point 6). Task flows neither read nor write `Traffic.pass`. One task can therefore no longer flip a host into unrecorded mode for others, through task flows.
3. **No raw tunnel and no WebSocket** (H3, and the addon).
4. **Attribution integrity.** The recorded host is the bound authority, enforced by the `Host` check (and the SNI check with H4).
5. **No credentials in the record.** Task flows carry no proxy credential (§4.3). `Proxy-Authorization` and `Proxy-Connection` are stripped before forwarding and recording anyway (F5).
6. **Task attribution.** Phase 1: a log line ties task ID, grant ID and exchange ID together. Optional later slice: a `task_id` column on `exchanges`, added in `initIndex` (`traffic/traffic.go:251`) with `ALTER TABLE ... ADD COLUMN`. That is SQLite, not a Postgres migration (Q4).
7. **Large bodies.** Above go-mitmproxy's `StreamLargeBodies` (5 MiB default, `go-mitmproxy@v1.9.2/proxy/proxy.go:43-45`), a body is streamed. The exchange is still recorded, but without the full body. This is unchanged and documented as a known limit.

## 7. Failure modes (all fail closed, none falls back to a direct connection)

| Condition | Behaviour |
|---|---|
| Required mode, capture on, endpoint handle `nil` or not enforcing (every slice before the last) | The http tool returns `sandbox http tool blocked: task recording endpoint unavailable (no direct fallback)`. WebFetch fails the same way. No dial happens. |
| `use_recording_proxy` with `ProxyAddr()==""`, or an unparsable proxy URL (F11) | Explicit error in every mode, instead of today's silent direct transport. In required mode with capture off, see Q3. |
| Endpoint listener closed or server shutting down | The dial fails and the request fails. `TaskProxyDial` never tries another address. |
| Context lacks task info, task IDs disagree, or `ScopeErr` set | Dial refused (§4.3). |
| Grant missing or expired at the proxy | `407`, no upstream I/O. |
| Authority not in the grant, `Host` mismatch, out-of-scope or denylisted IP | `403` or `421`. The upstream canary receives nothing. Audit line written. |
| Global upstream configured but unreachable | `502`. Never a direct dial. |
| MITM handshake or protocol failure | The request fails. No passthrough on task flows. |
| Recording write fails | `502` to the client (§6, point 1). |
| E-TCP bind fails at start-up | No handle. Status failure reported like the egress forwarder's `E1` (`server/manager.go:818-848`). Task clients fail closed. |

## 8. Test plan (isolated synthetic fixtures only)

**Fixtures:**
- `canaryServer` on `127.0.0.1` / `127.0.0.2` (`server/customtool_sandbox_egress_test.go:28-48`), each with a hit counter;
- `sandboxRequired` and `sandboxCtx` (`:20`, `:50`);
- scripted resolvers through `sandbox.WithResolver` (`sandbox/policy.go:231`) and `agent.ControlPlane.Resolver` (`agent/webfetch_policy.go:63`);
- `.example` and `.invalid` names only;
- the real `traffic.Open`, `Start` and `PublishCA`, with a test CA;
- a stand-in global upstream proxy that records the CONNECT lines it receives.

No external network. Tests that need the server suite use a throwaway Postgres only. Every negative test asserts **zero hits** on the canary that must not be reached, not just an error.

**Negative cases (required):**
1. **Other loopback ports refused.**
   - With the endpoint enabled, an http tool whose `spec.Proxy` names a loopback canary, or the legacy `-proxy` listener, is refused by the scope dialer: 0 hits.
   - A `TaskProxyDial` asked for any address other than the handle is refused.
   - E-TCP: `spec.Proxy` set to the task endpoint's own address still goes through the scope dialer and is refused.
2. **Another task's credential refused.**
   - A context whose `RunInfo.TaskID` and `SandboxRunInfo.TaskID` disagree: dial refused.
   - Task A's grant on a connection whose request names an authority only task B checked: `403`, 0 hits.
   - E-TCP: a raw `net.Dial` to the endpoint, standing in for "another process", gets `407`: 0 upstream hits.
3. **Out-of-scope upstream refused at the proxy.**
   - Drive the endpoint directly, skipping the client-side check, with a grant whose checked set lacks the target, and with one whose pinned IP is outside the scope or denylisted (DB endpoint pair): `403`, 0 hits.
4. **Proxy unavailable, no direct fallback.** Endpoint closed or handle `nil`: the in-scope target canary gets 0 hits, and the error text is explicit.
5. **Redirect to out of scope refused.**
   - An in-scope canary `302`s to an out-of-scope canary. It is refused at `CheckRedirect` (0 hits outside).
   - Proxy-level: a second CONNECT for the out-of-scope authority on a fresh connection with the same call's grant: `403`.
6. **DNS rebinding.** The scripted resolver answers in-scope first, then `127.0.0.1`. The proxy dials only the pinned IP, its resolver is never called (counter), and the loopback canary gets 0 hits.
7. **Passthrough.**
   - A target that provokes a "malformed" error: the task flow fails, `Traffic.pass` is unchanged, and the next task request is still MITM'd and recorded.
   - The operator listener's behaviour is unchanged (existing `traffic/passthrough_test.go` keeps passing).
8. **Header and attribution.**
   - `Proxy-Authorization` in the tool's `spec.Headers` reaches neither the target nor `req_head`.
   - An inner `Host` that differs from the CONNECT authority: `421`, nothing recorded under the other host.
9. **Record-or-fail.** With an injected `record` error, the client gets `502`.
10. **Global upstream.** The stand-in upstream receives `CONNECT <IP>:<port>`, never a name.
11. **Raw tunnel and WebSocket** (U1): a non-TLS CONNECT payload and an `Upgrade: websocket` are both refused, and nothing is relayed.

**Positive cases:**
- In-scope IP and in-scope domain targets work through the endpoint, and the exchange is recorded with the bound host.
- The domain case is expected to pass through the endpoint even though F8 makes the *direct* path fail. The test documents both.

**Mutation checks (each must be caught):**
- `TaskProxyDial` falls back to the scope dialer;
- the proxy resolves the name instead of using the pin;
- the grant authority check is removed;
- the `Host` check is removed;
- the task proxy consults `Traffic.pass`;
- `Proxy-Authorization` is not stripped;
- the `Enforcing()` gate always returns true.

## 9. Slices (small PRs; each states its dependency)

The guard-side switch (S6/S7) lands last and is gated on `Enforcing()`. Until S8 every client stays fail-closed.

| Slice | Content | Files / symbols touched (existing unless **NEW**) | Depends on |
|---|---|---|---|
| S0 | Characterisation tests only. They pin today's fail-closed refusal for the http tool and WebFetch to the recording proxy in required mode. Separate issue for F8 to be filed (not yet filed). | `server/customtool_sandbox_egress_test.go`; `agent/sandbox_test.go` | #646 merged (otherwise the failure is the double scheme, not the policy) |
| S1 | go-mitmproxy fork with hooks H1–H4. `go.mod` `replace` pinned to a tag. Tests in the fork prove nil hooks are a no-op. | `go.mod:10`; fork repo | owner decision Q1 |
| S2 | `EgressPolicy.CheckResolved` (**NEW**, extracted from `ResolveAndCheck`, `sandbox/policy.go:256`). Grant interface **NEW** `sandbox.UpstreamGrant`. Unit tests. | `sandbox/policy.go` | none |
| S3 | Task endpoint in `traffic`: **NEW** `traffic.TaskEndpoint` (second `mproxy.Proxy`, injected listener, grant addon, `Host` check, `Proxy-*` strip, WebSocket refusal, no passthrough, record-or-fail, upstream dialer through the grant, global upstream via `CONNECT IP`). `record` returns an error. Not wired to any client. | `traffic/traffic.go` (`Open` :178, `record` :444, `sink.Response` :400); **NEW** `traffic/taskendpoint.go` | S1, S2 |
| S4 | `Manager` builds the endpoint (default **off**) and exposes the handle. **NEW** flag/env switch. Start-up failure reported as a status failure. | `server/manager.go` (`NewManager` :376, around `traffic.Open` :408); `cmd/artex/main.go:72` | S3 |
| S5 | Client dialer: **NEW** `agent.TaskProxyDial`, **NEW** `agent.SetTaskRecordingEndpoint`, grant minting from `RunInfo` + `SandboxRunInfo` + `fetchState`, task ID agreement, `Enforcing()` gate. Not installed on any client yet. | **NEW** `agent/taskproxy.go`; reads `agent/webfetch_policy.go:337` (`fetchState`) | S2 |
| S6 | http tool: in required mode with `use_recording_proxy`, use the endpoint, and fix F11 (explicit errors, no silent direct). Remove the residual comment at `:573-575` for this path only. Tests extend `customtool_sandbox_egress_test.go`. | `server/customtool.go` (`runHTTPTool` :515, `httpProxyTransport` :802) | S4, S5, #646 |
| S7 | WebFetch: in required mode with capture on, `Proxy` is the endpoint URL and `DialContext` is `TaskProxyDial`. The server's `SetProxy` wiring passes the endpoint in required mode. | `agent/webfetch_policy.go` (`attachWebFetchPolicy` :767); `server/server.go:571`, `:714`; `server/task_llm.go:754`, `:765`, `:781` | S4, S5 |
| S8 | Turn the endpoint on by default after the security review of S3–S7. Docs (`docs/SANDBOX.md`, `SECURITY.md`) and CHANGELOG. | config default; docs | S6, S7 + review |
| S9 (optional) | `task_id` column on `exchanges` (SQLite) and filtering in `traffic_search`. | `traffic/traffic.go` `indexSchema` :40, `initIndex` :251 | S3; Q4 |

If Q1 rejects the fork: S1 is dropped, S3 uses E-TCP plus U2, and H3/H4 become documented residuals. Each slice keeps its current number.

## 10. Open questions (owner and security reviewer)

- **Q1 Fork go-mitmproxy (U1 + E-MEM) or not (E-TCP + U2)?** The fork adds a supply-chain dependency the project maintains. Without it the design keeps a loopback listener, a server-to-server credential, and residuals for raw tunnels and SNI.
- **Q2 Operator listener.** `-proxy :8788` binds every container interface, is published on the host loopback, and has no auth. This design leaves it alone because the task path no longer uses it. Should it get its own issue (bind to `127.0.0.1` in the container, optional operator auth)? Its consumers are operator tooling on the host, panel Bash in sandbox-off mode, and the browser MCP (`server/manager.go:680-697`).
- **Q3 Capture off in required mode.** `use_recording_proxy` would then reach the global proxy (fail-closed today) or nothing (F11, silent direct today). Proposal: an explicit refusal, "recording is off". Alternative: route through a non-recording variant of the same endpoint with the same upstream contract. That variant is not designed here.
- **Q4 Per-task attribution in the traffic store (S9).** Is a log line enough for phase 1?
- **Q5 Audit sink for proxy-side refusals.** Options: the existing egress-audit JSONL directory, or a panel log line only.
- **Q6 Upstream TLS verification (F7).** Task flows keep `SslInsecure: true`, as the operator listener does. With pinned IPs, the remaining risk is an on-path attacker between the panel and the target. Should task flows verify against system roots, with an opt-out per task?
- **Q7 Grant breadth.** A grant authorizes every authority this call's guard has checked so far, which includes earlier redirect hops. Combined with one authority per connection and keep-alives off, is that narrow enough, or should a grant name exactly one authority? Exactly one would need a per-hop context, which `net/http`'s `CheckRedirect` cannot set.
- **Q8 Passthrough fail-open for task flows** removes a convenience: hosts with HTTP/2 quirks will fail instead of working unrecorded. Accept, or add an explicit per-task "allow unrecorded passthrough" switch? An explicit switch would be a deliberate, visible exception, not a silent bypass.

## 11. Points the security review should challenge

1. Is a connection-bound capability (E-MEM pipe object, or E-TCP 4-tuple) truly unforgeable and unreplayable? For E-TCP consider: the registration-before-return ordering, port reuse after close and TIME_WAIT, and a listener on an interface that is not loopback.
2. Does `TaskProxyDial` leave any path to another address? Check Norma's direct-retry client, net/http's proxy bypass rules (`NO_PROXY`), and `Proxy` returning `nil` for some URLs.
3. Is `Authorize` over `fetchState.checked` the *same* decision the direct path makes? Consider canonicalisation, IDNA, trailing dots, IPv6 literals, ports, and the F8 composition.
4. Can a tunnelled request switch authority? Consider HTTP/1.1 pipelining inside the tunnel, absolute-form URIs inside the tunnel, HTTP/2 `:authority` after ALPN `h2` (`serverTlsHandshake` uses `ForceAttemptHTTP2: true`, `go-mitmproxy@v1.9.2/proxy/attacker.go:269`), and `Host` versus SNI.
5. Is record-or-fail achievable for every response shape: streamed bodies, server-sent events (`go-mitmproxy@v1.9.2/proxy/sse.go`), HEAD, 1xx?
6. Do the fork hooks (Q1) widen any behaviour when they are nil?
7. Can the shared `sink` and CA between the operator listener and the task endpoint leak anything across them?
8. Is the `Enforcing()` gate truly a conjunction of the enforcement components, or just a flag that can be set on its own?
9. Does `Authorize` look up `fetchState.checked` with the same kind of key the guard wrote, a canonical **host name**, and then judge host and IP together? F8 is exactly the mistake of looking up a name-keyed map with an IP. The upstream leg must not repeat it, and S2/S3 must have a domain-target test that would catch it.
