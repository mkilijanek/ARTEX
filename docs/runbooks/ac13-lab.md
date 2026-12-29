# Runbook: #333 AC13.1/2 lab part (isolated lab, published v0.8.9m)

- **Status:** test infrastructure. No counted run has been made. Every run is **provisional** until the frozen
  `ac13.py` commit and sha256 and the frozen configuration sha256 are committed in `scripts/qua/lab/pins.json`.
  The owner's decisions and the remaining open points are in [section 8](#8-decisions-and-open-points).
- **Not evidence of production isolation.** The lab isolation protects the measurement; a lab result says nothing
  about the isolation of a production deployment (owner, 2026-12-29).
- **Owner decision 2026-12-29 (#333, #559):** AC13.1 and AC13.2 are measured in a controlled, isolated lab, and AC13.3
  and AC13.4 on three real QUA windows. No threshold is lowered and the authorised QUA scope does not grow.
- **What it shows:** the **released** v0.8.9m image overlaps port scans (AC13.1) and reaches at least **94.04 executed
  scans per hour** of run time (AC13.2: 5 × 121 / 386 min × 60). It does so on a synthetic population built like the
  historical baseline. It does **not** show that QUA itself scans in parallel. That gap is stated in #559.
- **Tools:** `scripts/qua/lab/` holds `lab.sh` (harness), `lab_eval.py` (evaluator), `labsrv.py` (synthetic services),
  `curl-in-artex.sh` (collector shim), `manifest.json`, `config.json`, `pins.json` and `selftest-lab.sh`. The workflow is
  `.github/workflows/ac13-lab.yml`. The field tools `ac13.py` and `collect-333.sh` are used **unchanged**.

## 1. Feasibility (spike and smoke, 2026-12-29)

Code reading at the v0.8.9m tag `5f515ca4`, then a local smoke against the published image, found a path that needs
**no binary change**.

- **Discovery from synthetic CT.** The deterministic pipeline seeds discovery only from `seed_domains` (CT names and DNS)
  and owned ASNs (RDAP). The CT provider URL comes from `ARTEX_ASM_CT_URL`, and it must be HTTPS with a public-looking
  address. `owned_cidrs` alone plans nothing. The lab therefore runs:
  - a synthetic CT service on `203.0.113.10` (RFC 5737);
  - with a lab CA, trusted through `SSL_CERT_FILE` in the ARTEX container.
- **Names and ownership.** Names resolve through `/etc/hosts` entries (`extra_hosts`). The target guard passes them, and
  an address inside `owned_cidrs` (RFC 5737 `198.51.100.0/25`) makes the asset owned. Owned assets go to
  `asm_port_scan`.
- **RoE gate.** A synthetic RoE (id, approver, valid-until) passes the gate that enables the schedule.

Smoke results (manual runs, local host, all `ac13lab-*` resources removed afterwards):

| Point | Result |
|---|---|
| `extra_hosts` names pass the guard | PASS: names recorded `owned`, and the outside name `unverified` |
| CT → discovery → `asm_port_scan` | PASS: open hosts `scanned=128/128 open=3`, filtered hosts `scanned=16/128 stopped=FILTERED` |
| Synthetic RoE passes the enable gate | PASS |

A first filtered-host attempt used a blackhole route. That route answered `EHOSTUNREACH`, so the scan never stopped
`FILTERED`. The harness therefore uses a return route to a non-existent gateway instead (section 3). The population
check in section 5 catches that failure mode.

## 2. Isolation and data

- **Networks.** Every network is Docker `--internal`:
  - `ac13lab-lab`: 198.51.100.0/24;
  - `ac13lab-prov`: 203.0.113.0/24;
  - `ac13lab-ctl`: the database.

  Nothing is published on the host. ARTEX has no default route. `lab/isolation.json` records this from the kernel route
  tables in the container's `/proc/net/route` and `/proc/net/ipv6_route`, because the image has no `ip` tool. The
  kernel's own IPv6 reject route on `lo` is not a default route. Tables that cannot be read are INCONCLUSIVE, never
  PASS. No outbound probe is made.
- **DNS.** Docker's embedded DNS forwarded external queries even from `--internal` networks before 26.0.0
  (CVE-2024-29018). The `isolation` condition therefore requires Docker 26.0.0 or later on the host; an older or
  unknown version is INCONCLUSIVE.
- **Gateway.** The lab network's gateway address is `198.51.100.1`. If the host holds that address on its bridge, ARTEX
  could reach host services through it. The harness records `host_holds_gateway` from `ip -4 addr` on the host, and the
  `isolation` condition needs it to be `false` (true or unknown: INCONCLUSIVE). The address is also in the scope's IP
  exclusions.
- **Images.** All are pulled by digest before any lab network exists:
  - artex `ghcr.io/mkilijanek/artex@sha256:9f061db6…`, the published v0.8.9m index (the amd64 manifest is `3bcdfc61…`);
  - `postgres:16-alpine@sha256:e7642ac3…`;
  - `alpine:3@sha256:deacde40…`.

  `lab/images.json` records the reference, image ID and repo digests of each.
- **Data.** Only RFC 5737 addresses and the reserved `.example` and `.test` names are used. Every credential is
  generated per run: the database password, the admin password and the API token. Each is masked in CI and goes into
  containers through stdin or env files, never through a command line. The `.env`, token and key files are deleted
  when the run ends.
- **What the uploaded artifacts contain.** Repository readers can see them:
  - `evidence/`: the field evidence layout of `collect-333.sh`. Its `server.log` and `lab/services.log` can contain
    ARTEX's log line with the **one-time setup token**. That token is synthetic, already used, and dies with the lab.
  - `lab/`: `lab.json`, the image digests, isolation, the host list (synthetic) and the route tables.
  - `lab-verdict.json`.

  No password, API token or key is uploaded: the `.env`, token and key files are deleted, and the work directory is
  not uploaded.
- **Cleanup.** Every container, network and volume is named `ac13lab-*` and removed at the end, also on failure.
  `lab/cleanup.json` records the leftover count, which must be 0. The harness refuses to start if any `ac13lab-*`
  resource already exists.

## 3. Population (`manifest.json`)

| Profile | Open | Filtered | Why |
|---|---|---|---|
| counted | 12 | 109 | 121 hosts, like the 121 port scans of the baseline run; about 10 % open, so check 1 has scans with exact end times |
| calibration | 2 | 18 | **Approved (owner O3)**, fixed before the measurement: the counted mix at 20 hosts |

**Calibration selection (fixed before the measurement, owner O3).** `lab.sh` assigns the hosts in manifest order:
`o001`–`o002.qua-lab.example` are open at `198.51.100.2`–`.3` (ports 22 and 80), and `f001`–`f018.qua-lab.example` are
filtered at `198.51.100.4`–`.21`. That is the counted population's mix (about 10 % open) and the same host behaviour,
on 20 hosts, so the serial full-port control run (about 179 s per host, about 60 min) fits a hosted job. The criterion
is a per-hour rate (18.81/h ± 20 %); the calibration does not change the 94.04/h threshold. The manifest's sha256,
recorded by every run, fixes this selection.

- **One address per name.** A shared address would share the per-address token bucket and distort the timings.
- **Open hosts.** They listen on 22 (SSH banner) and 80 (minimal HTTP). Their closed ports answer RST.
- **Lab servers bind only their own lab addresses**, never all interfaces: each open host's address, the two control
  addresses, and the CT address `203.0.113.10`. The synthetic CT service accepts TLS 1.2 or later only.
- **Filtered hosts.** SYNs arrive, but the replies to ARTEX are routed to a gateway that does not exist. ARTEX sees no
  SYN-ACK, no RST and no ICMP, so every dial waits its full 3 s connect timeout. From ARTEX's side this is equivalent to
  `DROP`. It needs `NET_ADMIN` only inside the target container, with no iptables or sudo on the runner.
- **Scope controls:**
  - the seed name and `notowned.qua-lab.example` resolve to `198.51.100.200`, outside the owned range;
  - `excl.qua-lab.example` (→ `198.51.100.126`) is in the scope's domain exclusions, and `198.51.100.126` is in its IP
    exclusions too, because that address lies inside the owned range;
  - a listener on both addresses counts every connection.

## 4. One run (`lab.sh`)

1. Pull the images, create the lab CA and the CT name list, and write the compose project. Its `artex` and `postgres`
   services are named as in the field, because `collect-333.sh` reads them by those names.
2. Start the targets, then ARTEX. Record isolation and set up the admin through the setup token.
3. Create one schedule:
   - one daily cron slot about 3 minutes ahead, with the window opening at that slot (60 min counted, 150 min
     calibration);
   - scope `seed_domains` plus `owned_cidrs` 198.51.100.0/25, with exclusions;
   - the limits from `config.json`;
   - the synthetic RoE.

   Then enable the schedule. **The cron slot starts the run**, not a manual run, so `ac13.py`'s expected-run logic
   applies unchanged.
4. Wait for the run to end. The harness never starts, stops or changes the run.
5. Run the unchanged `collect-333.sh`. The host cannot reach the internal network, so its API calls go through
   `curl-in-artex.sh`. That shim is the same curl call run inside the ARTEX container, and the auth header travels as a
   stdin config. `collect-333.sh` then runs `ac13.py analyze`.
6. Record `lab/lab.json`:
   - mode and window;
   - sha256 of the manifest, configuration, `ac13.py`, `collect-333.sh`, `lab_eval.py` and `lab.sh`;
   - harness commit, CI run ID, attempt, job and workflow SHA;
   - host kernel, CPU count and Docker version;
   - images, isolation, the negative-control connection count and the CT query count.
7. Run `lab_eval.py run`, write `lab-verdict.json`, and remove the lab.

## 5. Verdict (`lab_eval.py`)

A run is PASS only if AC13.1 and AC13.2 are PASS and **every** lab condition is PASS. Nothing missing, skipped or
unconfirmed is PASS.

| Item | PASS needs | Otherwise |
|---|---|---|
| AC13.1 | `ac13.py` check 1 PASS: overlap proven from exact `observed_at` ends and the rate floor | as `ac13.py` |
| AC13.2 | `ac13.py` check 2 PASS: ≥ 94.04 executed scans per hour of run time | as `ac13.py` |
| `ac13_frozen` | `pins.json` holds both `ac13_py_commit` and `ac13_py_sha256`; the `ac13.py` that ran has that sha256; and `scripts/qua/ac13.py` at the pinned commit hashes to it (checked by `lab.sh` with `git show`, recorded in `lab.json`) | INCONCLUSIVE (provisional) |
| `config_frozen` | `pins.json` holds `config_sha256`, and `config.json` has that sha256 | INCONCLUSIVE (provisional) |
| `pins` | no option or dispatch input differs from a committed pin (`lab.sh` refuses such a run up front) | INCONCLUSIVE |
| `manifest` | the run recorded this manifest | INCONCLUSIVE |
| `isolation` | all three networks internal; the ARTEX route tables were read and hold no default route; Docker ≥ 26.0.0; the host does not hold the gateway address | INCONCLUSIVE |
| `digest`, `no_restart` | `ac13.py`'s conditions OK | INCONCLUSIVE |
| `asm_env` | the container's `ARTEX_ASM_*` env equals the declared one (calibration: `PARALLEL_SCANS=1`, `FILTERED_PROBE=0`) | INCONCLUSIVE |
| `slot` | exactly one expected slot, executed, `complete`, no issues | failed or stopped: FAIL; otherwise INCONCLUSIVE |
| `population` | each declared host port-scanned once, as declared (open: `N/N` with its open ports; filtered: `K/N stopped=FILTERED`); no other name scanned | INCONCLUSIVE |
| `scope_controls` | excluded name dropped at CT, outside name `unverified` and never probed, 0 connections to the control listener | any probe or connection: FAIL |

- **Calibration run.** The rate from `ac13.py` check 2 must lie within 18.81/h ± 20 %, that is 15.05 to 22.57/h.
- **Aggregate.** The lab part is PASS only if all of the following hold:
  - the calibration run is PASS;
  - exactly three counted runs are PASS, each from its own environment and window;
  - all four runs share the same manifest, configuration, tools and images.

  A calibration that is not PASS makes AC13.2 INCONCLUSIVE, never PASS or FAIL. A calibration population that differs
  from the counted one also makes it INCONCLUSIVE, until the manifest marks that population approved.
- **Not lab conditions.** `ac13.py`'s field-only conditions (preflight, night window, schedule and scope against night
  1) and checks 3 and 4 belong to AC13.3/4 on QUA. The lab never writes a preflight or condition file to satisfy them.

## 6. Deviations from QUA

**Declared in the coordinator's GO (2026-12-29); accepted by the owner (O4, 2026-12-29):**
1. **Synthetic CT source** instead of crt.sh.
2. **`SSL_CERT_FILE`** replaces the panel container's trust store with the lab CA.

**Declared here; accepted by the owner (O4, 2026-12-29), sandbox off only inside the isolated lab:**

3. **`ARTEX_SANDBOX=off`.** ASM runs in the panel process, and the sandbox mode only governs agent commands. Running
   with the sandbox required would need the runner and worker stack in the lab.
4. **Name resolution through `/etc/hosts`** (`extra_hosts`) instead of DNS. The guard resolves names through Go's
   resolver, which reads `/etc/hosts` first.
5. **RFC 5737 addresses without `scope_allow_private`.** The #559 proposal text says "a lab-only private range … with
   the operator confirmation". RFC 5737 ranges are in neither the forbidden nor the private list of v0.8.9m, so no
   private-range confirmation is involved. The scope checks, exclusions and guard still run unchanged.
6. **No literal `OUT_OF_SCOPE` refusal.** The #559 text asks for one. The deterministic pipeline without an LLM makes no
   tool call to an outside address, so v0.8.9m produces no such refusal on this path. The negative control is the
   evidence instead: the excluded name dropped at CT, the outside name recorded `unverified` and never probed, and zero
   connections at the control listener.
7. **Filtered hosts by a dead-gateway return route** instead of `DROP` rules. This is equivalent from ARTEX's side
   (section 3).
8. **LAN timing for open hosts.** No `netem` delay is configured. For filtered hosts the scan time is set by the
   connect timeout and the rate limiter, not by round-trip time (#559 risk note).

## 7. Running it

- **Hosted runner (primary).** Dispatch `ac13-lab` with `frozen_ac13_sha256` and `expect_config_sha256`.
  - The workflow runs one calibration job and three counted jobs, each on a fresh runner, then the aggregate.
  - Permissions: `contents: read`, no secrets, no login, no cache, no publishing. Actions are pinned by SHA.
  - `workflow_dispatch` runs only once the file is on main.
  - **The committed `pins.json` is the freeze.** The two optional dispatch inputs can only repeat a committed pin
    (`lab.sh` refuses a different value) or label a provisional run while the pin is empty; they never make a run count.
    The configuration is the committed file, never an input.
  - **The limits are public anyway.** The field `summary-333.md`, which is posted on #333, prints the limits and the
    `ARTEX_ASM_*` values (`ac13.py` `render()`, "Settings:"). The committed `config.json`, the uploaded
    `schedule-settings.json` and `ac13.json` therefore disclose nothing the field summary does not. The scope, targets
    and addresses of QUA never enter the lab.
- **Isolated VM (fallback).** Run the same command, with the same refusal to start next to `ac13lab-*` leftovers:

  ```bash
  scripts/qua/lab/lab.sh --mode calibration|counted --out DIR \
    --frozen-ac13-sha256 HEX --expect-config-sha256 HEX
  ```

  Then run `lab_eval.py aggregate` over the four `lab-verdict.json` files. Record the run IDs and hashes by hand.
- **Self-test.** Run `scripts/qua/lab/selftest-lab.sh`. It needs no Docker, database or network.

## 8. Decisions and open points

Owner decision 2026-12-29 on #333:

| # | Point | Decision | State |
|---|---|---|---|
| O1 | `ac13.py` freeze | APPROVED: freeze its final commit SHA and sha256 **before** the measurement | DONE (#333, #559): `ac13.py` frozen at `docs/090-runbooks` commit `4646372b79210cfcfe550120b71997f855f44015`, sha256 `5a171625efa47799bde7a49702285a10cfd7d3d2ea057e286ebfcf780ea71ec0` (`collect-333.sh` `48c8efdc7f821173dddd1cbbbde3d9993c072420e17d5d95d2a7d1c810f66edb`); both are byte-identical here, and the commit and sha256 are committed in `pins.json`. `lab.sh` reads the pinned commit from the checkout's full history (the workflow fetches every branch with `fetch-depth: 0`); an unreachable commit leaves the run INCONCLUSIVE |
| O2 | Configuration | APPROVED: publish only the approved traffic-rate and concurrency limits, no QUA infrastructure data | OPEN: `config.json` holds the v0.8.9m defaults (placeholder) until the approved values are supplied; then its sha256 goes into `pins.json` |
| O3 | Calibration population | APPROVED: 20 representative synthetic hosts, chosen before the measurement | DONE: section 3, `approved: true` in the manifest |
| O4 | Deviations (section 6) | APPROVED, including `ARTEX_SANDBOX=off` **only** inside the isolated lab | DONE |
| O5 | Independent review | – | G2 review of the test-infrastructure PR |
| O6 | Workflow on main | APPROVED: merge the test infrastructure after review, then one hosted **dry run that is not AC13 evidence** | OPEN: the dry run checks `host_holds_gateway=false` and the hosted path; the coordinator dispatches it |
