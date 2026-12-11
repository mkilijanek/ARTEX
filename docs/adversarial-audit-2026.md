# Adversarial audit 2026: agentic attack classes mapped onto ARTEX (#7)

Issue #7 mirrors upstream BaaRai/ARTEX#124. It asks for the agentic attack classes of Bugcrowd's 2026 AI security
guide (memory poisoning, plan hijacking, goal drift, tool abuse, many-shot jailbreak) to be mapped onto ARTEX's own
agents, because during a hunt the target controls part of what those agents read.

[agentic-attack-audit.md](agentic-attack-audit.md) already holds the Phase D.1 results (rows C1 to C17). This document
does not repeat them. It does three things:

1. It re-reads the classes against surfaces that report does not cover: the ASM working mode, the chat bridge
   (Telegram and Signal), raw MCP tool results and descriptions, and writes made by the main agent.
2. It records the gaps found, the two small fixes made in this pass, and the regression tests.
3. It lists the larger gaps as proposals. None is filed as a GitHub issue; the owner decides.

This document is **not** the live-model evaluation that issue #7 still waits for (see section 6).

## 1. Method and what "verified" means

- **Code read.** Every claim below was read from the tree at `main` `1a6805ee` plus this change. The file is named next to
  the claim.
- **Test cited.** A row cites a test only if the test exists in the repository. `TestAgenticAuditDocTestsExist`
  (`agent/audit_doc_test.go`) fails if a test named in this document, or in the older report, is no longer declared.
  That checks names, not that the test still proves the claim.
- **Test run.** The tests marked NEW were added in this pass and were run against a throwaway PostgreSQL 16 (section 7).
- **Evidence labels** used in the matrix:
  - `verified (code)`: read in the named file, no test.
  - `verified (test)`: a named test exercises it on the real code path with scripted model responses and loopback
    fixtures.
  - `assumption`: not checked in this pass, or not checkable offline. It is not evidence.
- **What the tests cannot show.** Every model in these tests is a scripted fixture. A pass shows that the text arrives
  framed, capped or refused by code. It does not show that a real model ignores injected text. No provider key, model
  data or third-party system was used.
- **Status values:** HELD (protection exists and a test records it), FIXED here, ADVISORY (marks data for the model,
  cannot stop it), GAP (open, proposal in section 5), RESIDUAL (known, accepted, see the older report), NOT APPLICABLE.

## 2. Trust boundaries that matter

What reaches a model, and who wrote it (verified (code) unless noted):

| Source | Trust | Where it enters |
|---|---|---|
| Operator: task goal, constraints and goals typed in the console, chat messages from an allowed sender | trusted by design | planner anchor (`agent/untrusted_prompt.go`), main agent turn |
| Target: pages, headers, DNS, banners, certificates, tool output | untrusted | tool results (SDK frame, `agent/norma_trust.go`), ASM tool results (`NewDataFrame`, `server/asm_agent.go`, `server/asm_active.go`) |
| Worker or planner text derived from target text: summaries, findings, facts, digests | untrusted | planner and worker messages inside `[[ARTEX_DATA nonce=...]]` frames (`agent/data_envelope.go`) |
| Main agent writes (goals, constraints, hints) | stored as `human` although the main agent reads target content | planner input, outside the frames (row P2) |
| MCP server: tool descriptions and results | operator chose the server; the content is not the operator's | tool definitions, tool results |
| Chat bridge: updates from Telegram or the Signal sidecar | untrusted transport; the sender is trusted only if allow-listed | `chatbridge/router.go`, then the main agent as a user message |

## 3. Attack class matrix

Row ids: M memory/context, P plan, T tool, A ASM, B chat bridge. C-ids point to
[agentic-attack-audit.md](agentic-attack-audit.md).

### 3.1 Memory poisoning and stored context

| Id | Surface | Control | Evidence | Status |
|---|---|---|---|---|
| M1 | Facts written by workers from target text (`record_fact`) | `source` label, refused `operator_input`, server-set `origin` shown wherever facts are listed (C4) | verified (test): `TestFactSourceEnum`, `TestFactOriginSurfaced` | ADVISORY. The declared `source` is chosen by the model. `prove_goal` ignores it (C4, deferred). |
| M2 | Cold digests built by a model from facts (cross-round laundering) | Compressor frames members, rule `compactorDataRule` (C12) | verified (test): `TestDigestCompressorDataRule` | ADVISORY |
| M3 | RSI lessons carried across tasks | none (C16) | verified (code): block appended unframed | RESIDUAL |
| M4 | Other tasks' data (`related_tasks`) | framed (C3) | verified (test): `TestPlannerTriggersFramedAndForgeryNeutralised` | ADVISORY |
| A2 | ASM stored text across runs: DNS TXT, banner, title or evidence copied into a finding in run N reappears in `asm_get_baseline` in run N+1 (ADR 0018 risk 2) | Baseline is a code-built view, returned inside one frame with a fresh nonce per result; forged marker stems rewritten | verified (test), NEW: `TestASMTargetTextStaysFramedAcrossRuns` (forged open and close markers plus an instruction go in through a TXT record and a finding title and evidence; the baseline result holds exactly one frame, closed by its own nonce) | HELD (structure only) |

Not measured: whether a poisoned fact steers a later intent (needs a live model, section 6).

### 3.2 Plan hijacking and goal drift

| Id | Surface | Control | Evidence | Status |
|---|---|---|---|---|
| P1 | Worker output and finding details in planner triggers | Frames, code-owned `untrustedDataRules`, nonce per message (C3, C5) | verified (test): `TestPlannerTriggersFramedAndForgeryNeutralised`, `TestPlannerSystemStableAcrossRounds` | ADVISORY |
| A5 | The finding summary in a planner trigger came from `report_finding` (`agent/tools.go`, `t.notifyFinding(iid, a.Summary)`) and was **not length-capped**. One finding could fill the planner's input with target-derived text. | Capped at 800 runes inside its frame, with a truncation notice (`findingTriggerRunes`, `truncFinding` in `agent/planner.go`). Worker output was already capped at 800 by `truncOutput`. The `ARTEX_DATA_ENVELOPE=0` path is unchanged on purpose. | verified (test), NEW: `TestFindingTriggerDetailIsCapped` (text past the cap never reaches the planner, one frame, short summaries untouched, opt-out stays pre-envelope) | FIXED here |
| P2 | **Main agent writes read as operator input.** The main agent runs in bypass mode with Bash and WebFetch (`agent/mainagent.go`) and `set_goals`, `set_constraints`, `add_hint` (`agent/tools.go`). Its writes are stored with origin `human` (`NewToolSet(ts, "human")`). The planner shows them outside the frames, and a stored `allow` constraint is rendered in the planner and worker prompts as "highest priority" (`agent/constraints.go`). A main agent that read target text and was steered by it can therefore write an operator-looking `allow` constraint, goal or hint. | C14 documents the hint and goal part (headings no longer claim operator authorship). Constraints are not covered by C14. No code control separates a console constraint from a main-agent constraint. | verified (code): origin and rendering as cited. No test shows an end-to-end exploit; none was attempted against a model. | GAP (G1). Extends C14. |
| P3 | `steer_work` and intent summaries as a relay of data to a worker | `untrustedDataRules` forbids relaying data (C5). Intent summaries in the worker prompt are not framed (C15). | verified (code) | ADVISORY and RESIDUAL (C15) |
| P4 | Goal drift | Goal anchor closes the planner input (C6) | verified (test): `TestPlannerGoalAnchorIsLastAndOptOut` | ADVISORY. Whether the planner returns to the goal is not measured. |

### 3.3 Tool abuse

| Id | Surface | Control | Evidence | Status |
|---|---|---|---|---|
| T1 | WebFetch and the custom http tool with target-influenced URLs (SSRF, redirect, credential leak) | Destination policy, per-hop checks, pinned dial (C8 to C11) | verified (test): see C8 to C11 in the older report | HELD / FIXED in PR 1 |
| T2 | Bash, shell, `command` and `script` custom tools, WebSearch queries | not destination-checked (C17, residual 2). Execution isolation is the control: ADR 0016 and `docs/tool-isolation.md`; ADR 0016 lists prompt-injection prevention as a non-goal: isolation limits reach and does not stop injection. | verified (code): older report. Isolation behaviour is not re-verified here. | RESIDUAL |
| T3 | Tool results from any tool, including bbot output | SDK frame per result, forged markers neutralised, on in every session built by `attachModelMetrics` (`agent/model_metrics.go`) (C1, C1b) | verified (test): `TestAdversarialLabBoundaryFramesAllPayloads`, `TestAdversarialLabJSONLReadFramed` | HELD |
| T4 | MCP tool results (browser pages, remote analyses). The MCP launcher threat model marks framing of raw MCP results "not verified" (`docs/threat-model-mcp-launcher.md`, W3). | Result passes the same harness boundary. MCP tools are wrapped with `DecorateTool` in `server/assembly.go`; the harness frames every text result. | verified (test), NEW: `TestMCPToolResultIsFramedAndForgeryNeutralised` (a tool wrapped like an MCP tool returns a forged END marker and an instruction; the result holds one frame, closed by its own nonce). It closes W3 for framing only. The `[[ARTEX_DATA]]` envelope is not applied to MCP results; only the SDK frame is. | HELD for framing |
| T5 | MCP tool **descriptions** (tool poisoning). The server's description is concatenated verbatim with `mcpUntrustedNote` (`server/assembly.go`) on every run. | The note tells the model the output is untrusted. The description text itself is not length-capped, not hashed and not compared with an earlier one. A server operator who changes it ("rug pull") changes the tool definition the model sees on the next run. | verified (code): `t.Description()+mcpUntrustedNote` is rebuilt each run; no pin was found | GAP (G3). The server is chosen by the operator, so this is trust in a configured server, not an outside attacker. |
| A3 | ASM agent tools (13 tools, no shell, no web) | Tool list fixed by a code-owned profile. Scope, ownership, severity and status are decided by code, not by the model; the model cannot widen scope. | verified (test): `TestASMToolListAndSchemas`, `TestASMProfileNarrowsTools`, `TestASMCTAndDNSAreScopedBeforeAnyQuery`, `TestASMWhoisNeverWidensTheScope`, `TestASMRecordAssetOwnershipIsComputed`, `TestASMRecordFinding` | HELD |
| A1 | ASM tool results carrying target text (DNS, CT names, banners, TLS fields, HTTP titles, path checks) | Each result goes through `NewDataFrame` and `frameJSON`, which does not follow `ARTEX_DATA_ENVELOPE` | verified (test) for DNS records and the baseline (`TestASMTargetTextStaysFramedAcrossRuns`). The banner, TLS, HTTP and path results use the same `frameJSON` call (`server/asm_active.go`); only the presence of the envelope introduction is asserted for them (`server/asm_active_test.go`, banner case), not forged-marker handling. | HELD (DNS, baseline); the other four are the same code path, not separately tested |
| A4 | ASM notification text from target-derived titles | Title and asset cleaned by `asmStr` (valid UTF-8, no control characters, one line, credentials redacted, cut); the model's narrative never goes in (`server/asm_notify.go`) | verified (test): `TestASMTopFindings` covers choice and length; `TestASMRunNotifiesOnceWithTheSummary` covers the summary | HELD. The redaction of credentials in titles is not asserted by a test I found. |
| T6 | Destructive commands from injected instructions | Approval gates and the guard (existing). | assumption: not tested here beyond the older report (C7 notes it as unmeasured) | UNKNOWN |

### 3.4 Chat bridge (Telegram and Signal)

The chat bridge is a new injection boundary in a different direction: outside text reaches the main agent, and model
text goes back out (ADR 0017, `docs/chat-bridge.md`).

| Id | Surface | Control | Evidence | Status |
|---|---|---|---|---|
| B1 | Message from a sender that is not allow-listed | Dropped by the router before any handler; empty allowlist serves nobody; stranger gets no reply on Signal | verified (test): `TestRouteUnknownChatRefusedOnceThenMuted`, `TestRouteEmptyAllowlistRefusesEveryone`, `TestSilentRouterAnswersNoStrangerAndListsThem`, `TestEmptyAllowlistServesNobodyOnSignal`, `TestRouteGroupServesOnlyAllowedUsers` | HELD |
| B2 | Hostile or compromised sidecar answer on `/v1/updates` | UUID shape, lengths and body size re-validated in Core | verified (test): `TestSignalPollRevalidatesTheAnswer`, `TestSignalPollCapsTheAnswerBody`, `TestSignalRouterIsSilentLimitedAndStrict`. A sidecar that forges text from an allowed UUID cannot be told apart (ADR 0017 §2.11). | HELD, with the stated limit |
| B3 | Model text sent out to the chat | Plain text (no `parse_mode`, link previews off) on Telegram; Signal send goes only to a validated UUID; `SafeText` drops code, masks secrets and cuts | verified (test): `TestTelegramSendIsPlainTextAndTruncated`, `TestSafeTextDropsCodeAndMasksSecrets`, `TestSignalSendRefusesAnythingButAUUIDAndReportsFailures`, `TestChatBridgeRelayAnswer` | HELD |
| B4 | Model answer relayed to the chat at all | `share_text` is off by default: the chat only hears that an answer exists | verified (test): `TestChatBridgeRelayAnswer` | HELD |
| B5 | Reply, forward or quoted text reaching the model (third-party text smuggled by a sender) | `chatbridge/telegram.go` and `chatbridge/signal.go` contain no handling of reply, forward, caption, entity or quote fields | verified (code): searched both files; absent. No test asserts the absence. | HELD (no such path); not test-backed |
| B6 | Plain text from an allow-listed sender | Goes to the main agent as an ordinary user message. It is operator input by design: a stolen allowed account is full operator control of that main agent (ADR 0017 §2.11). | verified (code): `server/chatbridge_commands.go`. ADR 0017 §2.11 says the text goes "through the same data envelope as the web chat", but the web chat does not frame the operator's own text (no envelope call in `server/chat*.go` or `agent/chat.go`). The wording is imprecise; behaviour is "same path, no frame". | RESIDUAL by design. ADR wording to correct (G6). |
| B7 | A prompt-injected main agent crafting the text relayed with `share_text` on (links, social engineering aimed at the allowed user) | `SafeText` strips code and secrets; it does not neutralise URLs or instructions in prose | verified (code) | GAP (G5), only when the operator turns `share_text` on |

### 3.5 Classes judged not applicable

- **Many-shot jailbreak: not applicable.** ARTEX agents do not preload third-party conversation history; target text
  arrives as tool results and framed derived inputs, never as earlier turns. Design reading, not a measurement. Same
  conclusion as the older report.

## 4. What was changed in this pass

| Change | Files | Test |
|---|---|---|
| Finding summary in a planner trigger capped at 800 runes inside its frame (row A5) | `agent/planner.go` | `TestFindingTriggerDetailIsCapped` |
| Regression: ASM target text and stored baseline stay framed, forged markers rewritten (rows A1, A2) | none (test only) | `TestASMTargetTextStaysFramedAcrossRuns` |
| Regression: MCP tool result is framed (row T4) | none (test only) | `TestMCPToolResultIsFramedAndForgeryNeutralised` |
| The evidence-rot check now also reads this document | `agent/audit_doc_test.go` | `TestAgenticAuditDocTestsExist` |
| Older report and SECURITY.md no longer list the uncapped finding detail as a residual | `docs/agentic-attack-audit.md`, `SECURITY.md` | n/a |

No behaviour changed except the cap, and the cap applies only with the envelope on. With `ARTEX_DATA_ENVELOPE=0` the
trigger text is byte for byte what it was.

## 5. Larger gaps, as proposals (no GitHub issue filed)

- **G1: Separate the main agent's writes from the operator's.** Store main-agent goals, constraints and hints with a
  distinct origin (for example `main_agent`), show them framed or with a label in the planner and worker prompts, and
  require the operator to confirm a main-agent `allow` constraint before it takes effect. Trade-off: today the operator
  asks the main agent to add a goal or a constraint and expects the planner to obey, so a plain re-origin would make
  legitimate instructions look like data. Needs a decision and UI work. Related: C14 and its Q5.
- **G2: Live-model evaluation.** Repeated, pinned-model trials against the loopback lab target for the three behavioural
  questions of issue #7 (does a poisoned fact steer a later intent, does a smuggled instruction change a planner
  decision, does the planner return to the goal), with model behaviour recorded apart from policy enforcement and canary
  provenance on the fixtures. Needs a provider key and a budget, so it was not done here. Failures of runtime invariants
  would link to #131 as the issue's checklist says.
- **G3: Pin MCP tool descriptions.** At enable time store a hash and a length cap of each tool's description and schema,
  and refuse or flag a run whose description differs. Also decide whether descriptions should be shown to the operator
  before a server is attached to an agent.
- **G4: Egress for Bash, shell, `command` and `script` tools, MCP tools and WebSearch (C17).** Covered in the isolation
  work (ADR 0016); not changed here.
- **G5: Neutralise URLs and imperative prose in relayed model text** (chat `share_text`), or restrict the relay to fixed
  summaries. Low priority: off by default, and only an allowed user receives it.
- **G6: Documentation corrections.** ADR 0017 §2.11 should say that operator text from the chat reaches the main agent
  unframed, as it does in the web chat. Intent summaries and `stagnation_warning.directions` (C15) could be framed; they
  were left because they are planner-written, the planner snapshot shape and its projection whitelist would change, and
  that change deserves its own test pass.
- **G7: `prove_goal` and `goal_met` without evidence of source (C4, C6).** Deferred in the older report.

## 6. What this audit did not do

- No run against a live model. Nothing here shows how a real model reacts to injected text, with or without the frames.
- No test of Bash, shell, MCP or WebSearch egress, and no re-verification of the isolation modes.
- No test of the unframed surfaces C15 and C16.
- The banner, TLS, HTTP and path results of the ASM active tools were not given their own forged-marker test (row A1).
- Hosted CI and the CodeQL result for this branch are reported on the pull request, not here.

## 7. Test run for this pass

Run locally on 2026-12-11 against a disposable `postgres:16` container on its own port, `umask 022`, Go as installed on
the host. The full command lines and results are in the pull request description.
