# Remote MCP clients: protocol coverage and compatibility

ARTEX connects to MCP servers over three transports. The code is `mcphttp/` (Streamable HTTP and legacy
SSE) and the Norma SDK `mcp` package (stdio). Only the tools subset is implemented: `initialize` /
`server/discover`, `tools/list` (with paging) and `tools/call`.


## Not available to task runs and retests in v0.9.0m

**Deliberate, temporary restriction (owner decision of 2026-12-29 on #794, option 1; follow-up #805).** A remote MCP
server (`http` or `sse`) makes its own connections, so ARTEX cannot confine what its tools reach to a task's authorised
scope (`task_scope`) or exclusions, in any sandbox mode. An allow-list of trusted servers would confirm trust in the
server, not that its tools respect the scope. Until #805 adds per-server and per-tool declarations, scope enforcement
and per-task authorisation:

- a task's own runs (worker, planner, main agent) and every turn of a finding retest do not connect remote MCP
  servers and do not get their tools, whatever `ARTEX_SANDBOX` says and with or without the administrator LAB mode;
- a call that still reaches such a tool is refused before anything is sent, with a message saying that remote MCP is
  disabled for task runs and retests in v0.9.0m because the task's scope cannot be enforced on it;
- every refusal is written to the server log as an audit line, `[audit] scope-refusal stage=<mcp-connect|assembly|call>
  kind=remote-mcp tool=<server or tool> task=<id> run=<task|retest> session=<id> sandbox=<off|required>`, without the
  call's arguments or results; a refusal in a task's own run is also recorded in the task's audit of blocked calls
  (`GET /api/audit?task=<id>`, in memory), while a retest's record is the log line and its activity trace;
- MCP server configurations are not changed or removed, and conversations that belong to no task use them as before.

## Protocol revisions per transport

| Transport (`mcp_servers.transport`) | Client | Revisions | Era handling |
| - | - | - | - |
| `http` (Streamable HTTP) | `mcphttp.New` | 2026-07-28 (modern); 2025-06-18, 2025-03-26, 2024-11-05 (legacy) | `auto`: probe with `server/discover`, fall back to `initialize` |
| `sse` (legacy GET /sse + POST /message) | `mcphttp.NewSSE` | 2024-11-05 offered; 2025-06-18 / 2025-03-26 accepted if the server selects them | legacy only (the transport is deprecated and does not exist in 2026-07-28) |
| `stdio` | Norma `mcp.NewStdioClient` | 2024-11-05 (the SDK (v0.22.0 and later) also implements 2026-07-28, see "Stdio" below) | legacy only: ARTEX does not pass an era to the SDK |

## Streamable HTTP profiles

`mcphttp.NewWithProfile(..., profile)`; `New` is `auto`.

* `auto` (default): the first request is `server/discover` (no side effect). A result listing 2026-07-28 makes the
  connection modern. A recognised modern JSON-RPC error (-32020, -32021, -32022) identifies a modern server and
  fails with an actionable message, with no fallback. HTTP 400/404/405 without a modern error body, a JSON-RPC
  error such as -32601, or a body that is not a modern JSON-RPC answer identifies a legacy server, and the
  `initialize` handshake follows. Network failures, timeouts and other statuses (401, 403, 5xx) are returned, not
  retried under another protocol.
* `legacy`: `initialize` only.
* `modern`: `server/discover` only; a legacy server is an error.

### Modern (2026-07-28)

* Stateless: no `initialize`, no `notifications/initialized`, no `Mcp-Session-Id`, no session DELETE. Those
  lifecycle steps stay scoped to the legacy era.
* Every request carries `params._meta` with `io.modelcontextprotocol/protocolVersion`, `clientInfo` and
  `clientCapabilities` (always `{}`: ARTEX implements no sampling, elicitation or roots), and mirrors them as
  `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` (`tools/call`) and `Mcp-Param-*` (tool parameters annotated with
  `x-mcp-header`; non-ASCII or padded values use the `=?base64?...?=` form). Configured headers whose name starts
  with `Mcp-` are ignored in this era so the mirrored headers always match the body.
* Tools whose `x-mcp-header` annotations violate the rules are excluded from `tools/list` (with a log line).
* `resultType` other than `complete` is an error: `input_required` (multi round-trip requests) needs a client
  capability ARTEX does not advertise, so the interaction is reported as unsupported and not retried. A
  server-to-client request inside a response stream is likewise reported immediately.
* Pagination: an empty-string `nextCursor` is a valid cursor in this era (only an absent or null one ends the
  list); in the legacy era an empty cursor ends it.
* Caching: a positive `ttlMs` on `tools/list` is honoured: tool metadata (output schemas, header annotations) past
  its ttl is re-listed before the next call. The spec reads a `ttlMs` of 0 or none as "immediately stale", which lets
  the client re-fetch every time; ARTEX does not re-list before every call in that case, and a stale annotation
  surfaces as a `HeaderMismatch` error. `cacheScope: private` is respected by never sharing metadata beyond one
  connection (one credential). `tools/call` is never replayed: a header mismatch, an unsupported-version error, a
  5xx or a dropped connection is returned as is, because the server may have run the tool.

### Legacy

`initialize` offers 2025-06-18; the server's selected version must be 2025-06-18, 2025-03-26 or 2024-11-05 and the
server must advertise the `tools` capability, otherwise the connect fails before `notifications/initialized`. The
negotiated version is sent as `MCP-Protocol-Version` on every later request, including the session DELETE.

## Compatibility matrix (Streamable HTTP)

Executable as `TestCompatibilityMatrix` in `mcphttp/modern_test.go`.

| Server | `auto` | `legacy` | `modern` |
| - | - | - | - |
| modern-only | modern | error (initialize refused) | modern |
| dual-era | modern | legacy | modern |
| legacy-only (404, or 200 JSON-RPC -32601, or 400 non-modern body for the probe) | legacy | legacy | error |

## Stdio

The pinned Norma SDK (v0.22.0, unchanged in v0.23.0) already pages `tools/list` (bounded, repeated cursors detected, but on a later-page
failure it returns the tools read so far together with `ErrIncompleteDiscovery`; ARTEX treats any error as a failed
discovery and ignores those tools), decodes `structuredContent` / `outputSchema` and non-text blocks like
`mcphttp`, and offers the 2026-07-28 profile through `mcp.StdioOptions.Era` (`legacy` default, `modern`, `auto`).
ARTEX does not switch it on: `connectStdioMCP` calls `mcp.NewStdioClient`, and the architecture guard in
`agent/session_guard_arch_test.go` matches that exact selector, so moving to `NewStdioClientWith` also needs the
guard extended. That is an owner decision (see the pull request).

## Not implemented

Resources, prompts, sampling, elicitation, roots, `subscriptions/listen`, tasks and extensions. ARTEX advertises
no client capability. Forcing a profile per server is not exposed in the MCP configuration (no column for it); `auto` is
used for every `http` server.
