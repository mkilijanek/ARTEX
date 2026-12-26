# Operational metrics export (OpenTelemetry)

ARTEX can send a few usage counters to an OpenTelemetry collector that you run. The export is **off** unless you set
`ARTEX_OTLP_ENDPOINT`. Without it nothing is created and no connection is made. There is no default endpoint.

```
ARTEX_OTLP_ENDPOINT=http://127.0.0.1:4318
```

The value is the base URL of an OTLP/HTTP receiver; ARTEX posts protobuf to `<base>/v1/metrics`. Set it in the environment
of the panel process. The compose files do not pass it through yet, so add it to the panel service yourself.

## Where it can connect

- The collector must have a loopback or private address (RFC 1918 or IPv6 `fc00::/7`). A host name is checked on the address
  it resolves to, for every connection. Public and link-local addresses are refused, so a collector on a public IP does not work.
- URLs with credentials, a query or a fragment are refused. A refused value is logged without being repeated, the export
  stays off and the server starts normally.
- Redirects are not followed and `HTTP_PROXY`/`HTTPS_PROXY` are ignored. The endpoint, headers and resource attributes in
  the standard `OTEL_*` variables have no effect.

## What is sent

| Metric | Attributes |
| --- | --- |
| `artex.llm.calls` | `provider`, `purpose`, `status`, `reason`, `usage` |
| `artex.llm.tokens` | `provider`, `purpose`, `type` |
| `artex.telemetry.export_failures` | none |

The only resource attribute is `service.name=artex`. Each attribute has a closed list of values (`telemetry/llm.go`), and
anything else is sent as `other`. Prompts, responses, targets, URLs, findings, tool names, model and profile names, and task
ids are never sent.

- `artex.llm.calls` counts every provider invocation that is offered to the `llm_usage` table, once, including calls without a
  task. The table and the budget ledger remain the authoritative record. The counters start at zero with the process.
- `usage=unknown` marks a call for which the provider reported no token counts. It adds nothing to `artex.llm.tokens`.

## When the collector is down

Counting happens in memory and never waits for the collector. Totals are sent every 30 seconds with a 5 second timeout and no
retry. They are cumulative, so the next successful export makes up for a failed one. Failures are counted in
`artex.telemetry.export_failures`, and the log gets one line when they start and one when they end. A shutdown waits at most
3 seconds for the last export; totals not accepted by then are lost.
