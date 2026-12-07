// Package asm is the pure-Go core of the ASM (attack surface management)
// working mode designed in docs/adr/0018-asm-working-mode.md (issue #220).
//
// Phase 1 scope: no database, no HTTP server wiring, no agent, tool, UI or
// scheduler code. The package holds
//
//   - the scope model and the scope.yaml parser (scope.go),
//   - the per-schedule limits with hard ceilings (limits.go),
//   - the scope guard: owned / candidate / excluded classification, single
//     resolve and pinned dial address, redirect-hop re-check (guard.go),
//   - a token-bucket limiter and a per-host circuit breaker (limiter.go,
//     breaker.go), both on an injected Clock,
//   - the severity floor and KEV/CVE flag model (severity.go),
//   - the JSON shapes of assets.json, findings.json and changes.json
//     (model.go) and asm.Diff (diff.go).
//
// Everything the ADR calls "computed" (ownership, severity, finding status,
// changes.json) is computed here by code, never by the model.
//
// Where the ADR leaves an open question (section 12) this package takes the
// ADR's stated assumption and says so in the doc comment of the code that
// depends on it. Numbers the ADR does not give (hard ceilings in limits.go,
// the latency baseline floor in breaker.go) are this package's own choices
// and are marked as such.
package asm
