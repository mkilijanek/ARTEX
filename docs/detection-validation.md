# Detection validation backend

Issue 90, part of the detection engineering epic (issue 87). This is the server side of `run_detection_query`: it
takes a Sigma rule from the detection engine (raw KQL is refused, see difference 9), checks it against lab telemetry in one Azure Log Analytics
workspace and returns hit counts. The code is the package `detectvalidate`. The engine (issue 94) calls only the
`detectvalidate.Validator` interface. The feature is off by default and ships no Python.

## What the code decides, and what the model cannot

| Concern | Rule |
| --- | --- |
| Workspace | One, from configuration. `QueryClient.Query` takes no workspace argument. |
| Time windows | Computed from the capture times of the finding's bound traffic. The engine passes times it read from the stored snapshot, never a timestamp from a model. The window is sent as the API `timespan` parameter; the query text is not edited to add time predicates. |
| Hosts | `login.microsoftonline.com` and `api.loganalytics.io`, fixed in code. Redirects are not followed. The process proxy variables are not used (they may name the recording proxy); `ARTEX_DETECT_PROXY` is the only proxy. |
| Credentials | Read once at startup, from `ARTEX_DETECT_CREDENTIALS_FILE` (a regular JSON file, mode 0400, preferred) or from the four `ARTEX_DETECT_*` variables; every `ARTEX_DETECT_*` variable is then removed from the environment (`server.ScrubSecretEnv`). Tenant, client and workspace ids must be GUIDs. Never logged or returned (`Credentials` prints as hidden). The token is cached in memory only. |
| Limits | 60 s per query including sign-in; 4 MiB response; 100 rows read; 256 characters per cell, 20 columns, 5 rows per sample; 32 KiB query. |

### Window computation

`traffic_evidence_snapshots.captured_at` is **Unix seconds**: `evidence/store.go` copies `exchanges.ts`, which
`traffic/traffic.go` and `traffic/external.go` set with `time.Now().Unix()`. Attack window =
`[first - 15m, last + 15m]` over the bound traffic. `baseline_1d` and `baseline_7d` are the same span shifted back
1 and 7 days. A span over 6 hours (padding included) is refused: the shift would be arbitrary and the result
meaningless. Traffic bound with the role `baseline` is ignored here (it is a comparison, not part of the attack), and the
same holds for the other-traffic list below: `Request.Traffic` carries `{CapturedAt, Role}` and the code drops the role.

### Ingestion delay

Log Analytics commonly lags by minutes, so a validation started right after a finding would record a false
`telemetry_gap`. Therefore:

1. No query until the last bound traffic is at least `ARTEX_DETECT_INGEST_DELAY` old (default 10 minutes, to be replaced
   by the lab's measured value). Before that the result is `inconclusive` with `deferred: true` and `not_before`;
   the engine retries after that time.
2. An empty attack window shortly after (under twice the delay) is also deferred, not judged, and no baseline or liveness query is made for it.
3. `validation_detail` records `query_ran_at` and `ingestion.age_seconds` (how long after the last bound traffic
   the query ran) so a reader can see the timing.

`telemetry_gap` is only returned when a **liveness query** for the rule's data source (`ARTEX_DETECT_LIVENESS`)
shows the source holds no rows at all in the attack window. Without one, an empty window is `no_hit`: the code does
not guess which table a rule meant.

### Baseline contamination

The baseline may contain ARTEX's own earlier traffic to the same target. The engine passes the bound traffic of the
task's other findings (`Request.OtherTraffic`). Both baselines (1 and 7 days) are counted, only for a rule that hit in
the attack window, and the 7 day window is skipped when the 1 day one already made the rule noisy. Per baseline the
detail has `hits`, `in_known_attack_windows`, `clean` and `contaminated` (some known window overlaps it). Only the
clean count can make a rule `noisy`. Each overlapping known window costs one extra count query (at most 3 per
baseline; windows beyond that count as clean).

This differs from the plan's section 8.7, which would not count a contaminated baseline at all and would report
`inconclusive` when no baseline is clean. Here hits outside the known windows still count, so a contaminated baseline
remains informative. The owner may prefer the plan's stricter rule.

### No bound traffic

`Validate` returns `unvalidated` with the reason "the finding has no bound traffic ..." and makes no query.

### Server-side reject list

`ValidateKQL` runs on every query, after Sigma compilation and again inside the client, on tokens (strings and
comments skipped, bracketed names `['workspace']` unwrapped), so spacing, case and comments do not bypass it. It
refuses:

- cross-resource functions followed by `(`: `workspace()`, `app()`, `resource()`, `cluster()`, `database()`,
  `adx()`, `arg()`;
- `externaldata`, `evaluate` (all plugins, including `sql_request`, `http_request`), `alias`;
- whole-workspace scans: `search`, `find`, and `union` with a wildcard;
- `set` statements, and any statement starting with `.` (management commands).

This is the second bound. The first is owner-side: the service principal must hold only Log Analytics Reader on that
one workspace. The `timespan` parameter is the third; a query that names other times in its own text cannot be
stopped in general. A refused query comes back as `syntax_error` with the construct named, never the query text.

### Query accounting

One `Validate` call makes at most about ten queries (attack, liveness, sample, two baselines with up to three known
windows each). The engine sees all of them: `Request.BeforeQuery(kind)` is called before every query (kinds `attack`,
`baseline_1d`, `baseline_7d`, `liveness`, the names of `detection_query_results.window_kind`), so the engine charges
`db.IncrementDetectionQueries` there and a non-nil error stops the validation without sending that query
(`Result.Err`). `Result.Queries` lists every query with kind, purpose, state (`ok`, `error`, `rejected`) and hits for
`detection_query_results`; it never holds query text. `Result.Detail()` is capped at 56 KiB (below the 64 KiB check of
both tables): samples are dropped first, then the compiled query is truncated or dropped, and the detail says so.

### What is stored

Counts only, by default (the owner's decision of 2026-11-20). `validation_detail` holds windows, timing, counts,
the compiled query and labels. With `ARTEX_DETECT_SAMPLES=on`, up to that many rows (hard cap 5) are
kept after redaction (bearer tokens, JWTs, `password=`-style pairs, cookies, cloud keys, private-key headers,
emails, long hex and base64 runs; whole columns named like password, token, secret, cookie, authorization, api key
are replaced). Rows then travel wherever `validation_detail` does: the database, finding exports, task reports and
task archives. Redaction is best effort; leave samples off unless the lab data is known to be disposable.

## Sigma compilation

ARTEX does not install Python or pySigma into the binary or the image (the script and pins below are ready to install
by hand). `SigmaCompiler` is an interface; the binary can run an operator-provided
executable (`ARTEX_DETECT_SIGMA_COMPILER`, fixed arguments in `ARTEX_DETECT_SIGMA_ARGS`) with this contract: the rule
on stdin, KQL on stdout, exit 0 on success, exit 2 when the rule is invalid (reason on stderr), any other exit for a
tool failure. The process runs with an empty environment, a 20 s limit, 64 KiB in and out, and no shell. It cannot be
stopped from using the network by this code: run it where the host or image forbids that. Compiler messages are
scrubbed of paths and environment assignments before they are shown (`syntax_error`).

Without a compiler, Sigma rules stay `unvalidated` ("Sigma compilation is not available on this server"). Raw KQL is
not accepted at all (difference 9 below).

**The compiler requires tool isolation `enforced`** (owner decision of 2026-12-26 on #556). The compiler runs as the
server's user, and its pinned pySigma pulls in diskcache 5.6.3, which unpickles what it finds in its cache directory
(GHSA-w8v5-vhqr-4h9v). Only with isolation `enforced` do tools run as the tool user (`artex-tool`, uid 30002), so
that they cannot write the server user's files. With `ARTEX_DETECT_SIGMA_COMPILER` set, the server therefore:

- refuses every compile request while tool isolation is anything but `enforced` (`degraded`, `unavailable`,
  `disabled`, or not started). It checks again before every compilation, because the status can change while the
  server runs. The compiler is never run as a fallback. The rule stays `unvalidated` with the reason "the Sigma
  compiler is refused on this server: tool isolation is degraded, not enforced";
- checks once at startup that lower-trust processes cannot change what the compiler runs or reads. None of the
  following may be writable by group or others (a sticky world-writable directory such as `/tmp` counts) or owned by
  the tool user:
  - the executable, both the configured path and the target of its symbolic links, and every directory above each;
  - the venv it belongs to (every file and directory, when the executable is in `bin/` next to `pyvenv.cfg`);
  - the home directory that Python resolves for the server's uid and every directory above it. The compiler gets no
    `HOME`, so `Path.home()` falls back to the password entry, for example `/root` in the image;
  - every entry of the pySigma cache `~/.cache/pysigma` below that home, if it exists;
  - every file named in `ARTEX_DETECT_SIGMA_ARGS` (an absolute path, the value of `--option=path`, or a relative path
    that exists below `/`, where the compiler runs), the target of its symbolic links, and every directory above
    each. An absolute path that does not exist is refused;
  - the directory of every argument that is an existing regular file (and of any `*.py` argument), for the path as
    given and for its link target, with every entry in it. One of them is the script's directory, which Python puts
    first on `sys.path`. The script is not guessed from the argument order, because an interpreter option with a
    separate value (`-X utf8`, `-W ignore`) would be taken for it. A script given as a directory (`python3 <dir>`
    runs `<dir>/__main__.py`, `__main__.pyc` or a `__main__` extension module) is checked the same way: every entry
    of the directory and of its link target, and the target of a `__main__` entry that is a symbolic link. Other
    directories, such as `/dev` for `-X dev`, get only the check of the directories above them.
    Keep the mapping in its own directory (or next to the script), not directly in a shared one such as `/etc`,
    whose every entry would then be checked.

  A failure refuses the compiler until the next start. The server log names the path; the status names none.
- logs the refusal at startup (`[detect] Sigma compiler refused: ...`, or `[detect] Sigma compiler configured, but
  tool isolation is ...`). `GET /api/detection/status` then shows `"sigma_compiler": false` and the reason in
  `validation.sigma_compiler_refused`.

The check does not read ACLs or group membership; any group-write bit is refused.

The server log records every compiler exit code and its meaning: 2 means the rule was refused, 3 means a prohibited
import was refused by the import block, and anything else is a tool failure. It also records every refused compile
request and its reason. The compiler's message is not logged, because it can quote the rule.

### The shipped compiler script and its pinned tooling (not in the image)

`scripts/detect/` has everything the compiler needs, outside the Go binary and outside the Docker image:

- `requirements.txt`: exact versions with every file hash (top level `pysigma-backend-kusto==1.0.1`, which resolves
  `pysigma==1.5.1`), installed with `pip install --require-hashes`. No `latest`. The versions are the ones the offline
  tests ran with, not a lab choice: the owner confirms or changes them in the lab and lists them in the SBOM.
- `sigma_to_kql.py`: implements the contract above (stdin rule, stdout KQL, exit 2 for an invalid rule). It reads
  nothing from the rule except its text: the **table, the column names and an optional fixed predicate come from a
  mapping file the operator owns**, and the query is built by the script as `<Table>` newline `| where <fixed> and
  (<compiled predicate>)`. The rule's logsource must equal one mapping entry, and every field of its detection must
  be listed for that entry; anything else is refused with a short reason (a keyword-only detection, a second rule,
  a field or log source without a mapping, bad YAML, too large). So a rule cannot choose a table, a function, a
  workspace or a time range, and the model never writes KQL. The script uses pySigma's safe loader, disables the
  `socket` module as a second line of defence, sets CPU (10 s), memory (1 GiB) and file descriptor limits, and prints
  no traceback or path. Before pySigma is imported it installs a runtime import block (a `sys.meta_path` finder) that
  refuses `diskcache`, `sigma.data.mitre_*` and `sigma.validators` (the only path from pySigma to them). An attempt,
  even one pySigma catches, or such a module already loaded ends the run with exit 3 and `prohibited import refused:
  <module>` on stderr, and no query (the server shows "the Sigma compiler failed"). **This is defense in depth, not
  remediation** of GHSA-w8v5-vhqr-4h9v (#556): diskcache 5.6.3 is still installed in the compiler venv; the block only
  enforces at run time what the tests below check.
- `mapping.default.json`: the default mapping for the log sources the routing offers (`webserver` to `W3CIISLog`,
  `waf` to `AzureDiagnostics` with a fixed `Category` predicate, `windows/security` to `SecurityEvent`, `linux/auditd`
  to `Syslog`, `firewall` to `CommonSecurityLog`). `authentication` and `database` have no entry, so rules for them
  stay unvalidated. **It was written from public table schemas and has not been checked against any real
  workspace**: acceptance criterion 13 depends on it.

Field names in the mapping use letters, digits, underscore and dot only (`cs_uri_query`, not `cs-uri-query`), because
`detect.CheckSigma` refuses anything else before a rule reaches the compiler; `TestDefaultSigmaMappingIsReachableByRulesTheCheckAccepts`
checks every shipped entry against it without Python. **Known gap:** the model is not told which field names the
mapping offers, so in the lab a rule can fail with "the field ... is not mapped for this log source" (a `syntax_error`)
until the mapped names are given to the engine's prompt or the agent's context. That is a follow-up.

Install and wire it (the paths are examples; no spaces, because `ARTEX_DETECT_SIGMA_ARGS` is split on spaces):

Install as root with `umask 022`: the server refuses a venv with a group- or other-writable entry, and a umask of 002
would create them.

```
umask 022
python3 -m venv /opt/artex-sigma
/opt/artex-sigma/bin/pip install --require-hashes -r scripts/detect/requirements.txt
ARTEX_DETECT_SIGMA_COMPILER=/opt/artex-sigma/bin/python
ARTEX_DETECT_SIGMA_ARGS="/opt/artex/scripts/detect/sigma_to_kql.py --mapping /opt/artex/scripts/detect/mapping.default.json"
```

The script is not a sandbox. The network, filesystem and credential boundary is the place it runs (a container or
host without egress, without the ARTEX data directory and without the `ARTEX_DETECT_*` values); that is the sandbox
work of issue 136.

### diskcache exception (v0.9.0m only) and the compiler's cache directory

`pysigma==1.5.1` declares a mandatory `diskcache==5.6.3`, which unpickles what it reads from its cache directory
(GHSA-w8v5-vhqr-4h9v / CVE-2025-69872, no fixed release; 5.6.4 is the same code with a new version number and is
**not** a fix). The exception covers 5.6.3 only: the security audit reports any other diskcache version as
unreviewed dependency drift until the owner assesses it. The owner approved a release-specific exception on
2026-12-25 (#556): v0.9.0m only, until 2027-01-24 at the latest, never renewed automatically, recorded in `scripts/detect/osv-scanner.toml` and enforced by the security
audit. **The affected artifact is only the venv built from `scripts/detect/requirements.txt` and wired through
`ARTEX_DETECT_SIGMA_COMPILER`** (and the throwaway venv of the CI `sigma-compiler` job). No ARTEX image or release
zip contains diskcache.

`sigma_to_kql.py` never imports diskcache or pySigma's MITRE modules (tested in the required `sigma-compiler` job).
They would open a cache at `Path.home()/.cache/pysigma/mitre_attack` and `.../mitre_d3fend`. `ExecCompiler` starts
the compiler with an empty environment (no `HOME`), so `Path.home()` is the home directory of the **server's own
uid** in the password database, and anyone who can write there can plant a pickle. Verified on 2026-12-25 for the
documented deployments:

- **Docker image (tool isolation enforced):** the server, and so the compiler, runs as root. The compiler's home is
  `/root` (`drwx------ root:root`); model-driven tools run as `artex-tool` (uid 30002), which cannot create, list or
  write anything under `/root` (checked in the panel image with `setpriv --reuid=30002`). `~/.cache/pysigma` does not
  exist and is not created by compiling a rule. Lower-trust processes cannot modify the cache directory.
- **Tool isolation `unavailable` or `disabled`** (the server is not root, for example a bare-metal `start.sh`): tools
  run **as the server user**, which is also the compiler's uid, so a tool could write the compiler's
  `~/.cache/pysigma`. The cache is then **not** protected.

Required operator settings while the exception applies:

1. Configure `ARTEX_DETECT_SIGMA_COMPILER` only on a server whose tool isolation status is `enforced` (the tool
   isolation banner, `GET /api/stats` or the start-up status line; see `docs/tool-isolation.md`). With any other
   status (`degraded`, `unavailable` or `disabled`), leave the compiler unset (Sigma rules stay `unvalidated`). The
   server enforces this itself with #677 (owner decision of 2026-12-26).
2. The compiler uid's home and any existing `~/.cache` and `~/.cache/pysigma` must be owned by that uid and have no
   group or other write permission (`stat -c '%a %U %n' /root /root/.cache /root/.cache/pysigma`). Do not point
   `HOME` or a pySigma cache directory anywhere else.
3. The venv (`/opt/artex-sigma` in the example) and `scripts/detect/` must be owned by root (or the server uid) and not
   writable by group, other or the tool user: write access to them is code execution regardless of the cache.

### Field and table mapping (configuration, not code)

A compiled query only matches when the Sigma `logsource` maps to the workspace's real tables and columns. The mapping
is the JSON file `--mapping` names (default `scripts/detect/mapping.default.json`, see above), one entry per log
source. An example shape for the lab:

| Data source (`detection_rules.data_source`) | Typical table | Notes |
| --- | --- | --- |
| `http_access` | `W3CIISLog`, or `AzureDiagnostics` (App Gateway, Front Door) | map `cs_uri_stem`, `cs_uri_query`, `sc_status`, `c_ip` (underscores: the Sigma check allows no hyphen in a field name) |
| `waf` | `AzureDiagnostics` (`Category == "ApplicationGatewayFirewallLog"`), `CommonSecurityLog` | |
| `windows_security` | `SecurityEvent` | map `EventID` |
| `linux_audit` | `Syslog` | |
| `network` | `CommonSecurityLog`, custom tables | |

Whether the lab's tables and the mapping match decides whether acceptance criterion 13 can pass at all.

## Configuration

| Variable | Meaning |
| --- | --- |
| `ARTEX_DETECT_VALIDATION` | `1` switches validation on (also needs the four values below). Default off. |
| `ARTEX_DETECT_CREDENTIALS_FILE` | JSON file (`tenant_id`, `client_id`, `client_secret`, `workspace_id`), regular file, no group or other permission bits. Wins over the variables below. |
| `ARTEX_DETECT_LA_WORKSPACE_ID`, `ARTEX_DETECT_TENANT_ID`, `ARTEX_DETECT_CLIENT_ID`, `ARTEX_DETECT_CLIENT_SECRET` | The workspace and the service principal. |
| `ARTEX_DETECT_INGEST_DELAY` | Ingestion delay (Go duration, default `10m`). |
| `ARTEX_DETECT_SAMPLES` | `on` keeps up to 5 redacted sample rows per rule; default off. |
| `ARTEX_DETECT_PROXY` | Optional proxy URL for the two fixed hosts; refused when it is the recording proxy. |
| `ARTEX_DETECT_SIGMA_COMPILER`, `ARTEX_DETECT_SIGMA_ARGS` | Optional compiler and fixed arguments. |
| `ARTEX_DETECT_LIVENESS` | JSON object, data source to a KQL query selecting any row of its table. |

Every `ARTEX_DETECT_*` variable is removed from the environment after the single startup read.

## The engine's interface

```go
type Validator interface {
    Enabled() bool
    Validate(ctx context.Context, req Request) Result
}
```

`server.WithDetectionValidator` hands the built validator to the server; `(*Server).DetectionValidator()` returns it
(nil when off). `Result.Validation` is one of the `detection_rules.validation` values; `Result.Detail()` is the
`validation_detail` JSON; `Result.PositiveHits` maps to `positive_hits` and `Result.BaselineHits` (the larger of the baselines) to `baseline_hits`.

## Native rule variants (issue 96)

A Sigma rule can carry native variants for the technology of the finding: `waf_imperva`, `waf_f5`, `suricata`,
`yara`. They are not validated and say so everywhere they are shown.

- **Stored as children.** A variant is a `detection_rules` row with `parent_id` set to a Sigma rule of the same run
  (the composite key of migration 5003 keeps it in the run). It inherits the parent's stage, data source and
  technology, and is always `unvalidated` with no hit counts: no compiler and no workspace query exists for it. The
  Sigma parent keeps its own state, and the run's outcome, stage report and the finding's rule counts are those of the
  Sigma rules only.
- **Which formats.** Only the formats the technology routing lists for the finding's assets and the parent's route
  (`detect.Routing.VariantFormats`); the database checks this again against the run's frozen snapshot. No model-written
  KQL exists (epic decision): `kql` is a routed format, but a KQL variant would be compiled by the server from the Sigma
  text, never written by the model, and neither path writes one today. `yara` is in no route of the specification's
  table, so a `yara` variant is refused until a route lists it.
- **Per format checks** (`detect.CheckVariantBody`, shared by the engine, the agent tool and the database): size cap
  (Suricata 1024 bytes, others 4096), valid UTF-8 without control characters, and a cheap shape check: Suricata is one
  `alert` line with the header, options in parentheses, `msg` and `sid`; YARA has `rule name {`, `condition:` and ends in
  `}`; the WAF formats must not be empty. A variant that fails is refused (agent) or dropped and counted (engine).
- **Engine.** After the validation step, one bounded model step (one call and one re-ask, no tools; logged as
  `synthesise` attempt 3 and 4, because the run log's step names are fixed by migration 5003). Its input is the accepted
  Sigma rules (not the rejected ones) and the parsed reconstruction, each framed as data, and nothing of the finding,
  traffic or trace. Parents are named by labels code assigns. Its two calls are reserved separately from the repair
  budget and only when some route lists a native format; a run without one makes no extra call and logs the step as
  skipped (`no_native_format`). A failure of the step leaves the Sigma rules recorded, without variants.
- **Agent.** `record_detection_rule` takes optional `format` and `parent_rule_id`; the six-tool profile is unchanged. The
  context tool lists `variant_formats` per route. The default prompt of the agent row is seeded once
  (`finding_detector_seed_v1`) and is not changed by an upgrade: the tool descriptions and the context carry the rule.
- **Views, report and exports.** The Detections panel nests variants under their Sigma rule and labels them as not
  validated. Rule text stays untrusted: it is rendered as text, and the report and export code of issue 93 must fence it
  in Markdown and make it formula-safe in CSV when it lands.

## Tested offline, and what needs the owner's lab

Tested with a fake Azure (httptest) and fake compilers: window computation, the reject list, the client (token
caching, timespan, workspace in the path, errors without secrets, timeout, row cap), compiler contract, baseline
labelling, deferral, `telemetry_gap` logic, redaction and caps, and the environment scrub.

The shipped script is tested through `ExecCompiler` with a real pySigma 1.5.1 and Kusto backend 1.0.1 (the
`TestSigmaScript*` tests of `./detectvalidate`). They compile mapped web and WAF rules, check the output against the
reject list, and refuse unmapped fields and log sources, keyword detections, a Python YAML tag, two documents and an
injected value. `TestSigmaScriptNeverLoadsDiskcache` compiles one benign rule with valid MITRE ATT&CK tags for every log
source of the default mapping under an import hook, and fails if the script tries to import `diskcache` or pySigma's
MITRE data modules or has them loaded at exit (the hook refuses the import, so the vulnerable package is never
loaded). `TestSigmaScriptImportGuardCatchesAForbiddenImport` is its positive control: a script that attempts both
imports must be caught. The runtime import block has three more: `TestSigmaScriptImportBlockRefusesEveryProhibitedModule`
(each prohibited module is refused with its name and stays out of `sys.modules`; the modules the compiler needs still
import), `TestSigmaScriptFailsClosedOnAProhibitedImportDuringCompilation` (a simulated pySigma change that imports the
validators, MITRE data or diskcache while compiling, with or without catching the `ImportError`, or diskcache already
loaded: exit 3, no query, a tool failure through `ExecCompiler`), and `TestSigmaScriptKeepsItsIsolationWithTheImportBlock`
(a MITRE-tagged rule compiles through `ExecCompiler`, and the block, the disabled socket, the resource limits and the
empty environment are all in place afterwards).

A plain `go test ./...` skips these tests when `ARTEX_TEST_SIGMA_PYTHON` is unset, so it needs no Python. In CI the
required `sigma-compiler` job runs `scripts/sigma-compiler-gate.sh`: a fresh venv with the runner's Python 3.12,
`pip install --require-hashes --only-binary :all: -r scripts/detect/requirements.txt`, `pip check`, then
`go test -count=1 -v ./detectvalidate -run '^TestSigmaScript'` with `ARTEX_TEST_SIGMA_PYTHON` set to the venv
interpreter and `ARTEX_REQUIRE_SIGMA_COMPILER=1` (a missing interpreter fails instead of skipping). The job fails if
any of these tests is skipped or if fewer passed than `func TestSigmaScript*` are declared. Only the install uses the
network (PyPI, hashes verified); the tests run offline. Reproduce locally with Python 3.12 and Go on `PATH`:

    scripts/sigma-compiler-gate.sh [VENV_DIR]   # VENV_DIR defaults to a temporary directory removed on exit

Not tested, and not claimed: any real Azure call, a compile of a rule from a real finding, the real table mapping, the lab's ingestion
delay, and acceptance criterion 13 (one web finding gives a Sigma rule with a KQL variant, at least one hit in the
attack window and none in the baseline). The owner's run must record the measured ingestion delay and set
`ARTEX_DETECT_INGEST_DELAY` to it.

## Differences from the plan (docs/detector-plan.md section 8), for the owner to decide

1. **Credentials in the environment.** The plan wants no `ARTEX_DETECT_*` variable to hold a secret (file only). Issue
   90 and the task asked for environment variables that are scrubbed like the other startup secrets. Both are
   supported; the file is preferred. The scrub protects against a worker shell reading the environment, not against a
   steered worker reading server secrets by other means (plan 8.2: the platform hardening is a separate item and a
   dependency for relying on this).
2. **Reject list, not a grammar.** The plan (8.3) accepts only `<Table> | where <predicate>` after parsing. This change
   implements the reject list the issue asks for. A deny list is weaker against a compiler output nobody trusts; the
   strict grammar is the recommended follow-up, and the plan's field and table allow-lists need the lab's mapping.
3. **The server does not write the query tail itself in a grammar sense.** It appends `| count` or `| take n` after a
   newline to a query that passed the reject list.
4. **Compiler contract.** Plain text on stdout, a 64 KiB input cap and 20 s timeout, no uid or rlimit sandboxing and
   no process group kill; the plan (8.4) specifies JSON output, 4 KiB input, 10 s and an unprivileged uid with
   rlimits. Those belong with the image change that adds the tooling.
5. **Delay is measured from the last bound traffic**, not from the padded window end.
6. **Baseline handling** as described above.
7. **Names:** `ARTEX_DETECT_INGEST_DELAY`, `ARTEX_DETECT_SAMPLES`, `ARTEX_DETECT_PROXY` follow the plan; the Sigma
   compiler and liveness variables are new.
8. **Wiring (updated):** the `run_detection_query` registration is the detector agent's (issue 89), the engine calls
   the validator (issue 94), and `GET /api/detection/status` has a `validation` block (below). Still not done: the
   dialer-level host pinning (hosts are fixed in code and redirects are refused; the transport is not otherwise
   restricted).
9. **Sigma only, fail closed.** `Validate` refuses format `kql` unless `Options.AllowRawKQL` is set. No production path
   sets it (the config builder does not), and the engine and the agent only ever pass `sigma`. This keeps the epic's
   decision "no model-written KQL" true even if a caller is added later by mistake. The tests set the option to
   exercise the query logic without a compiler.

## The `validation` block of the status route

`GET /api/detection/status` carries `"validation"`: `{"configured": false}` when no workspace is configured, otherwise
`{"configured": true, "sigma_compiler": bool, "ingest_delay_seconds": n, "samples": bool}`. It holds no credential,
workspace id, path or query.
