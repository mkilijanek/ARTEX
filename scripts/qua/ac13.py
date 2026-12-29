#!/usr/bin/env python3
"""AC13 evaluation of one #333 QUA field night (runbook docs/runbooks/qua-333-field-nights.md).

Owner decision 2026-12-29, variant A: one aggregate verdict for ALL runs of the selected schedule within one night
window. Every cron slot of the schedule inside the window is an expected run; its run is the one the scheduler started:
the one the slot's log line in server.log reports (within SLOT_MATCH), or, where server.log does not cover the slot, one
that started within SLOT_START_MAX of it. Check 1 and check 4 are judged per run (overlap only within a run, never across
runs), check 2 over the union of the run intervals, check 3 over the whole window.

Run with ``python3 -I``. Standard library only. It reads an evidence directory that collect-333.sh filled
and never touches the network, Docker or the database.

    python3 -I ac13.py window-runs RUNS_JSON --schedule SID --window-start T --window-end T
        prints the ids of the finished runs of the schedule that started in the window, one per line, to collect
    python3 -I ac13.py analyze EVIDENCE_DIR
        writes EVIDENCE_DIR/ac13.json (private) and EVIDENCE_DIR/summary-333.md (sanitised, for #333)

Verdicts follow the runbook: PASS, FAIL, INCONCLUSIVE (missing or undeterminable data: never PASS) and
NOT_RUN (no slot in the window, or an expected run has not finished yet). A night is PASS only if every expected run
executed, all four checks are PASS and none of the owner's conditions (digest, configuration, schedule and scope) is
violated or unknown.

Code facts this relies on, all at the v0.8.9m tag 5f515ca4:
- actions.log line: "<RFC3339 time, seconds> tool=<name> <outcome> <detail>", the time taken when the call is
  logged, after it returned (server/asm_agent.go asmLog). There is no per-call start time or duration.
- a finished port scan logs "ok host=.. ip=.. scanned=x/y open=n stopped=<why>" (server/asm_active.go:669).
- the exact end of a scan with open ports is asm_observations.observed_at of its port_open rows (asm_active.go:599,
  :634), joined to the call by evidence_ref = tool use id; its scanned count is in the call's tool_result.
- each completed dial takes one token of the per-address bucket (asm/limiter.go), which bounds a scan's duration below.
"""

import datetime as dt
import hashlib
import json
import math
import os
import re
import sys

PASS, FAIL, INCONCLUSIVE, NOT_RUN = "PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"
BASELINE_SCANS, BASELINE_MINUTES, FACTOR = 121, 386, 5
THRESHOLD_PER_HOUR = FACTOR * BASELINE_SCANS / BASELINE_MINUTES * 60  # 94.04...; runbook and #333 agree
CODE_SHA = "5f515ca41af5c6020ef0a7cb663b8b66b3e56e95"
TERMINAL = {"complete", "partial", "failed"}
SKIPPED = ("skipped_overlap", "skipped_window")
SLOT_MATCH = 5 * 60  # a row of a slot (skipped, or bound to its log line) starts within 5 min of it, before the next
SCHEDULER_TICK = 5  # seconds, server/scheduler.go:37
# Only where server.log does not cover a slot: a scheduled run's started_at is then expected within a few ticks of it.
# It is no punctuality rule: the scheduler starts due schedules one after another, so a later start that the slot's own
# log line reports counts (up to SLOT_MATCH).
SLOT_START_MAX = 6 * SCHEDULER_TICK
# the server log slice must reach at least this far past the later of the window end and the last run's end: counters
# writes of late tool results and the settle of a run's calls log after finished_at (server/asm_agent.go:431-435,
# asmSettleGrace 10 s at :482); the collector asks for 15 min
LOG_TAIL = 5 * 60
RUNS_LIST_LIMIT = 500  # GET /api/asm/schedules/{id}/runs?limit=500, the most db.ListASMRuns returns (db/asm.go:547)
SCHEMA = "qua-333-ac13/2"

LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) tool=([a-z0-9_]+) (\S+)(.*)$")
# check 3: a counters write that hit its deadline. v0.8.9m logs "[asm] run=N counters: %v" (server/asm_agent.go:474) and,
# with the same meaning, "pipeline counters", "settle coverage counters" and "token counters" (asm_pipeline.go:143,
# asm_run.go:630, :689); pgx v5 reports a deadline hit during a lock wait or a slow query as "timeout: context deadline
# exceeded", and a context that ended before the query as "context already done: ...". Any other error of such a line
# is not a deadline but keeps the check from passing.
DEADLINE_RE = re.compile(r"counters: (?:timeout: )?context deadline exceeded|counters: .*context already done: ")
COUNTERS_ERR_RE = re.compile(r"\[asm\] run=\d+ (?:[a-z ]+ )?counters: \S")
LOG_CUT_MARKER = "[actions.log is at its size cap; later lines were dropped]"  # server/asm_buf.go:81
TS_RE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))")


def ts(s):
    """Parse RFC3339 (with Z, offsets and up to nanoseconds) to an aware datetime, or None."""
    if not s or not isinstance(s, str):
        return None
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$", s.strip())
    if not m:
        return None
    frac = (m.group(2) or "")[:7].ljust(7, "0") if m.group(2) else ""
    tz = m.group(3) or "Z"
    tz = "+00:00" if tz == "Z" else tz
    try:
        return dt.datetime.fromisoformat(m.group(1) + frac + tz)
    except ValueError:
        return None


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def read_json(path):
    s = read(path)
    if s is None:
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

# ---- cron (same rules as asm/cron.go) -----------------------------------------------------------------------------------

def _cron_set(field, lo, hi):
    out, star = set(), field.startswith("*")
    for item in field.split(","):
        rng, _, step = item.partition("/")
        st = int(step) if step else 1
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a, b = (int(x) for x in rng.split("-", 1))
        else:
            a = int(rng)
            b = hi if step else a
        out.update(range(a, b + 1, st))
    return out, star


def cron_slots(expr, tz, start, end):
    """The cron slots in [start, end), minute by minute, with the matching rules of asm/cron.go (dayMatches: day of month
    and day of week are ANDed when either is *, else ORed; 7 is Sunday; a local time in a DST gap does not exist)."""
    p = expr.split()
    if len(p) != 5:
        raise ValueError("cron must have 5 fields")
    mi, _ = _cron_set(p[0], 0, 59)
    hr, _ = _cron_set(p[1], 0, 23)
    dom, dom_star = _cron_set(p[2], 1, 31)
    mon, _ = _cron_set(p[3], 1, 12)
    dow, dow_star = _cron_set(p[4], 0, 7)
    dow = {0 if d == 7 else d for d in dow}
    out, t = [], start.replace(second=0, microsecond=0)
    if t < start:
        t += dt.timedelta(minutes=1)
    while t < end:
        lt = t.astimezone(tz)
        d_ok, w_ok = lt.day in dom, (lt.isoweekday() % 7) in dow
        day = (d_ok and w_ok) if (dom_star or dow_star) else (d_ok or w_ok)
        if lt.month in mon and day and lt.hour in hr and lt.minute in mi:
            out.append(t)
        t += dt.timedelta(minutes=1)
    return out


def log_gap(text):
    """Why the actions.log of an executed run is not complete evidence, or None. The server writes one line per call,
    "<time> tool=<name> <outcome> ...", each ended by a newline (server/asm_agent.go:454, asm_run.go:589), and
    LOG_CUT_MARKER as the last line when it drops the rest."""
    if text is None:
        return "actions.log is missing"
    rows = [r for r in text.split("\n") if r.strip()]
    if not rows:
        return "actions.log is empty"
    if LOG_CUT_MARKER in rows:
        return "actions.log was cut at its size cap"
    if not text.endswith("\n"):
        return "actions.log ends inside a line: it was cut"
    bad = sum(1 for r in rows if not ((m := LINE_RE.match(r)) and ts(m.group(1))))
    return f"actions.log has {bad} unreadable line(s)" if bad else None


def parse_actions(text):
    out = []
    for raw in text.split("\n"):
        m = LINE_RE.match(raw)
        if not m:
            continue
        t = ts(m.group(1))
        rest = m.group(4)
        host = re.search(r"\bhost=(\S+)", rest)
        sc = re.search(r"\bscanned=(\d+)/(\d+)", rest)
        op = re.search(r"\bopen=(\d+)", rest)
        stp = re.search(r"\bstopped=([A-Z_]*)", rest)
        out.append({
            "t": t, "tool": m.group(2), "outcome": m.group(3), "rest": rest,
            "host": host.group(1) if host else None,
            "scanned": (int(sc.group(1)), int(sc.group(2))) if sc else None,
            "open": int(op.group(1)) if op else None,
            "stopped": stp.group(1) if stp else None,
            "not_started": " not_started" in (" " + rest + " ") or rest.strip().startswith("not_started"),
        })
    return out


def parse_scan_ends(text, full_ports=None, stats=None):
    """scan-ends.txt from the collector, one line per port-scan call with at least one open port:
    <call id hash>|<min observed_at, epoch s>|<max observed_at, epoch s>|<scanned>. observed_at of every port_open row of
    one call is the same instant `now`, taken right after the call's last dial (server/asm_active.go:599, passed at :634
    to asmRecordObservations, stored as asm_observations.observed_at). Lines whose two instants differ, or without a
    scanned count, are dropped; a call id that appears with conflicting values is dropped. stats["dropped"] counts the
    non-empty lines dropped: a run with any is missing data and cannot be "fewer than 2 usable scans" (n/a)."""
    seen = {}
    dropped = 0
    for ln in (text or "").splitlines():
        if not ln.strip():
            continue
        parts = ln.strip().split("|")
        if len(parts) != 4:
            dropped += 1
            continue
        cid, a, b, y = parts
        try:
            ea, eb = float(a), float(b)
        except ValueError:
            dropped += 1
            continue
        y = y.strip()
        if y == "FULL" and full_ports:
            y = str(full_ports)  # coverage ok/empty: every port of the run's list completed a dial
        if not re.fullmatch(r"\d+", y) or abs(ea - eb) > 1e-6:
            dropped += 1
            continue
        v = (ea, int(y))
        if cid in seen and seen[cid] not in (v, None):
            seen[cid] = None
            dropped += 1
        elif cid not in seen:
            seen[cid] = v
    if stats is not None:
        stats["dropped"] = dropped
    return [v for v in seen.values() if v is not None]


def proven_overlap(ends, rps_per_host):
    """Overlap from exact end times and a floor on each scan's dial phase. A scan that completed y dials to one address
    took y tokens of that address's bucket (asm/limiter.go: rate r = rps_per_host, burst b = max(1, ceil(r)), tokens
    never above b), so its last dial started at least (y - b) / r seconds after its first; 2b is used to allow for one
    reset of the run's limiter map. The dial phase [S, E] therefore contains [E - D, E] with D = (y - 2b) / r. Two such
    sub-intervals that intersect prove the two scans dialled at the same time. In serial mode the next scan starts only
    after the previous one returned (the scan slot is released on return, server/asm_active.go:498), so E_j - E_i >= D_j
    and no pair can qualify, however the log lines are written."""
    if not rps_per_host or rps_per_host <= 0:
        return None
    b = max(1, math.ceil(rps_per_host))
    iv = []
    for e, y in ends:
        d = (y - 2 * b) / rps_per_host
        if d > 0:
            iv.append((e - d, e, y, d))
    iv.sort(key=lambda x: x[1])
    pairs = 0
    for j in range(len(iv)):
        for i in range(j):
            if iv[j][0] < iv[i][1]:  # S_j <= E_j - D_j < E_i <= E_j
                pairs += 1
    best, best_t = 0, None
    for _, e, _, _ in iv:  # the most sub-intervals that contain one instant (checked at each end point)
        n = sum(1 for s0, e0, _, _ in iv if s0 < e <= e0)
        if n > best:
            best, best_t = n, e
    group = [x for x in iv if best_t is not None and x[0] < best_t <= x[1]] if best > 1 else []
    return {"usable_scans": len(iv), "pairs": pairs, "max_at_once": best if pairs else min(best, 1), "group": group}


def check_overlap(lines, hints, env, ends, rps_per_host):
    """Check 1. Direct proof only from exact end times (asm_observations.observed_at) and the rate-limit floor of each
    scan's duration (proven_overlap). actions.log end times alone are indirect evidence: the time on a line is taken after
    the ledger lock and a database write (server/asm_agent.go:428, :444, :454), which code does not bound below the
    connect timeout, so serial scans can be logged in the same second. They are reported, never a PASS."""
    res = {"method": "exact scan end times (asm_observations.observed_at) and the per-host rate floor of each scan's duration"}
    par = sorted({p for p, _ in hints if p is not None})
    res["parallel_scans"] = par
    res["rps_per_host"] = rps_per_host
    serial = (bool(par) and max(par) <= 1) or env.get("ARTEX_ASM_PARALLEL_SCANS") == "1"
    po = proven_overlap(ends or [], rps_per_host) if ends is not None else None
    res["scans_with_exact_end"] = len(ends) if ends is not None else None
    if po:
        res.update({"usable_scans": po["usable_scans"], "proven_pairs": po["pairs"], "max_concurrent_proven": po["max_at_once"]})
        res["excerpt_group"] = po["group"]
    # indirect: same-second FILTERED lines of actions.log
    if lines is not None:
        filt = [ln for ln in lines if ln["tool"] == "asm_port_scan" and ln["outcome"] == "ok" and ln["stopped"] == "FILTERED" and ln["t"]]
        groups = {}
        for ln in filt:
            k = ln["t"].replace(microsecond=0)
            groups[k] = groups.get(k, 0) + 1
        res["indirect_same_second_filtered_groups"] = sum(1 for n in groups.values() if n > 1)
        res["indirect_largest_group"] = max(groups.values()) if groups else 0
    ind = res.get("indirect_same_second_filtered_groups") or 0
    indirect = f"; indirect only: {ind} second(s) with several FILTERED scan lines" if ind else ""
    if po and po["pairs"]:
        if serial:
            return INCONCLUSIVE, "exact end times show overlap but the run reports serial scans: contradictory evidence", res
        return PASS, f"{po['pairs']} pair(s) of scans provably overlapped (exact end times); up to {po['max_at_once']} at once", res
    if serial:
        return FAIL, "scans ran serially (parallel_scans=1)", res
    if ends is None:
        return INCONCLUSIVE, "no exact scan end times collected" + indirect, res
    if po is None:
        return INCONCLUSIVE, "rps_per_host unknown: no duration floor" + indirect, res
    return INCONCLUSIVE, f"exact end times of {po['usable_scans']} scan(s) do not prove overlap" + indirect, res


COUNTERS = ("interrupted", "interrupted_not_started", "filtered_hosts", "active_probes", "tool_calls")


def counter(c, name):
    """A run counter: an absent one is 0 (the server omits zeros), None when it is there but is not a count."""
    v = c.get(name, 0)
    return v if type(v) is int and v >= 0 else None


def check_interrupted(run, total_text, lines):
    """Check 4. counters.interrupted equals the interrupted tool_result activities of the run's conversation."""
    res = {}
    c = run.get("counters")
    if isinstance(c, str):
        try:
            c = json.loads(c)
        except ValueError:
            c = None
    if lines is not None:
        res["actions_log_interrupted_lines"] = sum(1 for ln in lines if ln["outcome"] == "interrupted")
        res["actions_log_not_started_lines"] = sum(1 for ln in lines if ln["outcome"] == "interrupted" and ln["not_started"])
    if not isinstance(c, dict):
        return INCONCLUSIVE, "the run's counters are not readable", res
    res["counter"] = counter(c, "interrupted")
    if res["counter"] is None:
        return INCONCLUSIVE, "the run's interrupted counter is not a number", res
    if run.get("conversation_id") is None:
        return INCONCLUSIVE, "the run has no conversation_id", res
    t = (total_text or "").strip()
    if not re.fullmatch(r"\d+", t):
        return INCONCLUSIVE, "the interrupted tool_result count was not collected", res
    res["stored_results"] = int(t)
    if res["counter"] == res["stored_results"]:
        if any(counter(c, k) is None for k in COUNTERS):
            return INCONCLUSIVE, "a counter of the run is not a number", res
        return PASS, f"counter {res['counter']} = stored {res['stored_results']}", res
    return FAIL, f"counter {res['counter']} != stored {res['stored_results']}", res



# The only values of a run's status and stop_reason that are printed: what v0.8.9m writes (db/asm.go; server/asm_run.go,
# asm_pipeline.go, asm_agent.go, asm_salvage.go, asm_tokens.go; asm/diff_coverage.go). Anything else is "other".
STATUSES = ("queued", "running", "complete", "partial", "failed", "skipped_overlap", "skipped_window")
STOP_REASONS = ("window_closed", "stopped", "scope_changed", "tool_budget", "token_budget", "work_unreadable",
                "work_unfinished", "deterministic_incomplete", "discovery_error", "fingerprint_error", "baseline_error",
                "no_discovery", "discovery_incomplete", "coverage_missing", "baseline_unreadable", "agent_error",
                "finalize_failed", "start_failed", "interrupted")


def listed(value, allowed):
    return value if value in allowed else "other"


# ---- sanitising --------------------------------------------------------------------------------------------------------

ALLOWED_NAMES = {"actions.log", "summary.md", "server.log", "run-full.json", "artifacts.zip", "ac13.json",
                 "interrupted-total.txt", "interrupted-results.txt", "context-hints.txt", "image-after.txt",
                 "preflight.txt", "schedule-check.txt", "schedule-settings.json", "asm-env.txt", "meta.json",
                 "container-started.txt", "server-log-earliest.txt", "summary-333.md", "runs.json",
                 "collect-333.sh", "preflight-333.sh", "ac13.py", "scan-ends.txt"}
LEAK_PATTERNS = [
    ("ipv4", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    ("ipv6", re.compile(r"(?<![\w:])(?=[0-9a-fA-F:]*(?:[a-fA-F]|::))[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])")),
    ("domain", re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z]\b")),
    ("host field", re.compile(r"\b(?:host|ip|addr|target)=", re.I)),
    ("path", re.compile(r"(?:^|[\s`(])(?:/|~/|\./)[A-Za-z]")),
    ("secret", re.compile(r"Bearer|PASSWORD|TOKEN=|eyJ[A-Za-z0-9_-]{10,}")),
]


def leaks(text):
    scrub = text
    for n in ALLOWED_NAMES:
        scrub = scrub.replace(n, "")
    scrub = re.sub(r"sha256:[0-9a-f]{64}", "", scrub)
    scrub = re.sub(r"\b[0-9a-f]{40,64}\b", "", scrub)
    found = []
    for name, rx in LEAK_PATTERNS:
        if rx.search(scrub):
            found.append(name)
    return found


# ---- analyze -----------------------------------------------------------------------------------------------------------

def fmt_rel(t, base):
    s = int((t - base).total_seconds())
    sign = "-" if s < 0 else "+"
    s = abs(s)
    return f"t{sign}{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"




# ---- the runs of one night (owner decision 2026-12-29: variant A) ------------------------------------------------------

def load_tz(name):
    from zoneinfo import ZoneInfo
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - a zone that cannot be loaded means the slots cannot be computed
        return None


def expected_slots(settings, ws, we):
    """The cron slots of the schedule inside [ws, we): one expected run each (the scheduler fires every slot, 5 s tick,
    server/scheduler.go; a slot whose start is refused leaves a skipped_* row, server/asm_run.go). None if the schedule's
    cron or zone cannot be evaluated."""
    tz = load_tz(str(settings.get("timezone") or ""))
    if tz is None or not isinstance(settings.get("cron"), str):
        return None
    try:
        return cron_slots(settings["cron"], tz, ws, we)
    except (ValueError, TypeError):
        return None


def window_occurrence(settings, ws):
    """The schedule's own window occurrence that starts on the local date of ws: window_start .. window_end in the
    schedule's zone, crossing midnight when end <= start (as asm/window.go). None if it cannot be computed."""
    tz = load_tz(str(settings.get("timezone") or ""))
    hm = [re.fullmatch(r"(\d\d):(\d\d)", str(settings.get(k) or "")) for k in ("window_start", "window_end")]
    if tz is None or not all(hm):
        return None
    (h0, m0), (h1, m1) = ((int(m.group(1)), int(m.group(2))) for m in hm)
    day = ws.astimezone(tz).date()
    try:
        s = dt.datetime(day.year, day.month, day.day, h0, m0, tzinfo=tz)
        e = dt.datetime(day.year, day.month, day.day, h1, m1, tzinfo=tz)
    except ValueError:
        return None
    if e <= s:
        e = dt.datetime.combine(day + dt.timedelta(days=1), dt.time(h1, m1), tzinfo=tz)
    return s.astimezone(dt.timezone.utc), e.astimezone(dt.timezone.utc)


def window_lines(text, ws, we):
    """Whether server.log has a line (stamped by docker compose logs --timestamps) from inside the window."""
    stamps = (ts(ln.split(" ", 1)[0]) for ln in (text or "").split("\n"))
    return any(t is not None and ws <= t <= we for t in stamps)


def retained_from(e):
    """The time of the oldest line docker still keeps (server-log-earliest.txt), or None."""
    m = TS_RE.search(read(os.path.join(e, "server-log-earliest.txt")) or "")
    return ts(m.group(1)) if m else None


def scheduler_evidence(e, sid, ws, we):
    """pick(slot, hi, rows) -> the row the scheduler started for slot, or None. rows: (started_at, row) of the schedule's
    rows that are not skipped, oldest first.

    The scheduler logs "slot T: run started" (server/scheduler_asm.go:68) or "slot T: start failed: ..." (:73) after
    StartASMRun has returned, and a schedule has one active run at a time: the line reports the newest row that started
    at or before the line's own time (docker's stamp; Go's prefix has whole seconds only). That row must have started
    in [slot, hi); a stamp without a fraction with a row starting inside its second is ambiguous and binds nothing.
    Without a line: nothing where server.log covers the slot, else a start within SLOT_START_MAX (check 3 is then not
    PASS)."""
    log, first = read(os.path.join(e, "server.log")), retained_from(e)
    said = {}
    for at, slot, what in re.findall(
            r"^(\S+) [^\n]*?\[asm\] schedule=%d slot (\S+): (run started(?=\s*$)|start failed(?=: ))" % sid, log or "", re.M):
        said[ts(slot)] = None if ts(slot) in said else (at, what)  # two lines for one slot: ambiguous
    covers = first is not None and window_lines(log, ws, we)

    def pick(slot, hi, rows):
        if slot not in said:
            if covers and first <= slot:
                return None
            return next((r for st, r in rows if slot <= st <= slot + dt.timedelta(seconds=SLOT_START_MAX) and st < hi), None)
        at, what = said[slot] or (None, None)
        line = ts(at)
        if line is None or ("." not in at and any(line < st < line + dt.timedelta(seconds=1) for st, _ in rows)):
            return None
        before = [(st, r) for st, r in rows if st <= line]
        if not before:
            return None
        st, row = before[-1]
        if not slot <= st < hi or (what == "start failed" and row.get("status") != "failed"):
            return None
        return row
    return pick


def match_slots(slots, rows, sid, ws, we, pick):
    """A skipped_* row of the schedule in [slot, min(slot + SLOT_MATCH, next slot)) makes the slot skipped, whatever else
    (a hand-started run) started there. Otherwise the slot takes the row pick() binds to the scheduler, which started in
    that same interval. Rows in the window that match no slot (an admin run-now, a late start) are excluded and counted.
    Rows flagged out_of_window are admin run-nows outside the window and are never in it."""
    mine = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("schedule_id") == sid:
            st = ts(r.get("started_at"))
            if st is not None and ws <= st < we:
                mine.append((st, r.get("id") or 0, r))
    mine.sort(key=lambda x: (x[0], x[1]))
    started = [(st, r) for st, _, r in mine if r.get("status") not in SKIPPED]
    used, out = set(), []
    for i, s in enumerate(slots):
        hi = s + dt.timedelta(seconds=SLOT_MATCH)
        if i + 1 < len(slots):
            hi = min(hi, slots[i + 1])
        skipped = [r for st, rid, r in mine if s <= st < hi and rid not in used and r.get("status") in SKIPPED]
        row = skipped[0] if skipped else pick(s, hi, started)
        used.update(r.get("id") or 0 for r in (skipped or ([row] if row else [])))
        out.append((s, row))
    unmatched = [r for _, rid, r in mine if rid not in used]
    return out, unmatched


def union_seconds(intervals):
    """Length of the union of [start, end) intervals: overlapping run time is counted once."""
    total, cur_s, cur_e = 0.0, None, None
    for s, e in sorted(intervals):
        if e <= s:
            continue
        if cur_e is None or s > cur_e:
            if cur_e is not None:
                total += (cur_e - cur_s).total_seconds()
            cur_s, cur_e = s, e
        else:
            cur_e = max(cur_e, e)
    if cur_e is not None:
        total += (cur_e - cur_s).total_seconds()
    return total


def read_counters(run):
    c = run.get("counters")
    if isinstance(c, str):
        try:
            c = json.loads(c)
        except ValueError:
            c = None
    return c if isinstance(c, dict) else None


def eval_run(rd, run, env, rps, full_ports_hint):
    """Checks 1 and 4 of one run, and the data check 2 needs from it. rd is the run's evidence directory."""
    al = read(os.path.join(rd, "artifacts", "actions.log"))
    lines = parse_actions(al) if al is not None else None
    hints, hints_text = [], read(os.path.join(rd, "context-hints.txt"))
    for ln in (hints_text or "").splitlines():
        p, _, t = ln.partition("|")
        hints.append((int(p) if p.strip().isdigit() else None,
                      float(t) if re.fullmatch(r"\d+(?:\.\d+)?", t.strip()) else None))
    dens = {ln["scanned"][1] for ln in (lines or []) if ln["tool"] == "asm_port_scan" and ln["scanned"]}
    full_ports = dens.pop() if len(dens) == 1 else full_ports_hint
    se = read(os.path.join(rd, "scan-ends.txt"))
    se_stats = {}
    ends = parse_scan_ends(se, full_ports, se_stats) if se is not None else None
    c1 = check_overlap(lines, hints, env, ends, rps)
    c4 = check_interrupted(run, read(os.path.join(rd, "interrupted-total.txt")), lines)
    executed = None if lines is None else sum(1 for ln in lines if ln["tool"] == "asm_port_scan" and ln["t"] and ln["scanned"])
    raw = None if lines is None else sum(1 for ln in lines if ln["tool"] == "asm_port_scan" and ln["t"])
    c = read_counters(run) or {}
    sm = read(os.path.join(rd, "artifacts", "summary.md")) or ""
    m1 = re.search(r"^- Interrupted at window close: (\d+) tool calls \((\d+) never started\)$", sm, re.M)
    ns = c4[2].get("actions_log_not_started_lines")
    return {
        "log_gap": log_gap(al), "lines": lines, "c1": c1, "c4": c4, "executed": executed, "raw": raw,
        # None (unknown) blocks the night's check 1 unless this run proves overlap: no usable-scan count, context hints not
        # collected, or scan-end rows dropped for missing or inconsistent data (a scan without a count is not "too few scans")
        "qualifying": (None if se_stats.get("dropped") or hints_text is None or c1[2].get("usable_scans") is None
                       else c1[2]["usable_scans"] >= 2),
        "scan_end_rows_dropped": se_stats.get("dropped"),
        "counters": {k: counter(c, k) for k in COUNTERS},
        "summary_interrupted": [int(m1.group(1)), int(m1.group(2))] if m1 else None,
        "ledger_settled": None if ns is None or counter(c, "interrupted_not_started") is None
        else ns == counter(c, "interrupted_not_started"),
    }


def night_conditions(e, meta, first_start, window):
    """Night-wide owner conditions: same digest (or its platform image, per the preflight), the artex container not
    (re)started after the window opened, this night's preflight passed, schedule and scope equal to night 1's."""
    out = {}
    pinned = meta.get("pinned", "")
    accepted = [d for d in (meta.get("accepted_digests") or [pinned]) if re.fullmatch(r"sha256:[0-9a-f]{64}", str(d))]
    img = read(os.path.join(e, "image-after.txt"))
    if img is None or not pinned:
        out["digest"] = ("UNKNOWN", "image digest after the night not collected")
    elif any(re.search(r"@" + re.escape(d) + r"\s*$", img, re.M) for d in accepted):
        out["digest"] = ("OK", "the running artex image carries the pinned digest (or its platform image, per the preflight)")
    else:
        out["digest"] = ("VIOLATED", "the running artex image does not carry the pinned digest")
    started = ts((read(os.path.join(e, "container-started.txt")) or "").strip())
    if started is None or first_start is None:
        out["no_restart"] = ("UNKNOWN", "container start time not collected")
    elif started <= first_start:
        out["no_restart"] = ("OK", "the artex container ran unchanged through the night's runs")
    else:
        out["no_restart"] = ("VIOLATED", "the artex container was (re)started after the night's first run began")
    pf = read(os.path.join(e, "preflight.txt"))
    if pf is None:
        out["preflight"] = ("UNKNOWN", "no preflight report for this night")
    elif re.search(r"^RESULT night %s preflight: PASS" % re.escape(str(meta.get("night"))), pf, re.M):
        out["preflight"] = ("OK", "this night's preflight passed")
    else:
        out["preflight"] = ("VIOLATED", "this night's preflight did not pass")
    # the preflight lists the window of each approved night in order (preflight_checks.py schedule_nights): the evaluated
    # window must be the one of this night number
    listed_windows = re.findall(r"^\w+\s+schedule-window: night \S+: window (\S+) to (\S+) ", pf or "", re.M)
    n = meta.get("night")
    if not (type(n) is int and 1 <= n <= len(listed_windows)):
        out["night_window"] = ("UNKNOWN", "the preflight report does not list this night's window")
    elif tuple(map(ts, listed_windows[n - 1])) == window:
        out["night_window"] = ("OK", "the evaluated window is this night's window in the preflight report")
    else:
        out["night_window"] = ("UNKNOWN", "the evaluated window is not this night's window in the preflight report")
    sc = read(os.path.join(e, "schedule-check.txt")) or ""
    kv = dict(re.findall(r"^(scope|schedule)=(\w+)$", sc, re.M))
    if not kv or "unknown" in kv.values() or len(kv) < 2:
        out["schedule_scope"] = ("UNKNOWN", "schedule and scope not compared with night 1")
    elif all(v == "same" for v in kv.values()):
        out["schedule_scope"] = ("OK", "schedule and scope hashes equal night 1's")
    else:
        out["schedule_scope"] = ("VIOLATED", "schedule or scope changed since night 1")
    return out


# the fields of a run that both API answers carry and that the evaluation relies on: GET /api/asm/schedules/{id}/runs
# (runs.json) and GET /api/asm/runs/{id} (run-full.json) serialise the same db.ASMRun (server/asm_api.go asmListRuns,
# asmGetRun), so for a finished run they must agree
CROSS_FIELDS = ("schedule_id", "status", "started_at", "finished_at", "stop_reason", "out_of_window", "conversation_id")


def cross_check(row, run):
    """The names of the CROSS_FIELDS in which the run list's row and the run record differ (times compared as instants;
    a field absent from both is equal)."""
    out = []
    for k in CROSS_FIELDS:
        a, b = row.get(k), run.get(k)
        if k in ("started_at", "finished_at") and a is not None and b is not None:
            a, b = ts(a), ts(b)
            if a is None or b is None or a != b:  # unreadable, or two different instants
                out.append(k)
        elif a != b:
            out.append(k)
    return out


def overlaps_measured(r, meas):
    """Whether a run row's [started_at, finished_at] meets one of the measured intervals. A start that cannot be read,
    or an end that is missing (still going) or cannot be read, is taken as meeting them: concurrency is not excluded."""
    a, b = ts(r.get("started_at")), ts(r.get("finished_at"))
    if a is None or (r.get("finished_at") is not None and b is None):
        return True
    return any(a < me and (b is None or b > ms) for ms, me in meas)


def other_schedules(doc, ws, meas):
    """M3: the other schedules' runs as the collector kept them ({"complete": true, "schedules": [{"rows": [{id, status,
    started_at, finished_at}]}]}). verified is False when the list is missing, malformed, not complete, or a schedule's
    run list hit the API limit after the window start (older runs may be missing)."""
    out = {"verified": False, "overlapping": 0}
    if not isinstance(doc, dict) or doc.get("complete") is not True or not isinstance(doc.get("schedules"), list):
        return out
    n = 0
    for sch in doc["schedules"]:
        rows = sch.get("rows") if isinstance(sch, dict) else None
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            return out
        if len(rows) >= RUNS_LIST_LIMIT:
            starts = [ts(r.get("started_at")) for r in rows]
            if any(x is None for x in starts) or min(starts) >= ws:
                return out
        n += sum(1 for r in rows if r.get("status") not in SKIPPED and overlaps_measured(r, meas))
    return {"verified": True, "overlapping": n}


def worst(vs):
    for v in (FAIL, INCONCLUSIVE):
        if v in vs:
            return v
    return PASS


def env_value(env, key):
    """An environment value as published: empty, unset or a plain number; any other text could name a host."""
    if key not in env:
        return "unset (default)"
    return env[key] if re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?)?", env[key]) else "other"


def analyze(e):
    meta = read_json(os.path.join(e, "meta.json")) or {}
    ws, we = ts(meta.get("window_start")), ts(meta.get("window_end"))
    sid = meta.get("schedule_id")
    out = {"schema": SCHEMA, "night": meta.get("night"), "code_sha": CODE_SHA, "pinned": meta.get("pinned"),
           "logic_sha256": sha256(os.path.abspath(__file__)), "window_start": iso(ws), "window_end": iso(we),
           "checks": {}, "conditions": {}, "slots": [], "issues": []}

    def finish(verdict, reason):
        for k in ("1", "2", "3", "4"):
            out["checks"].setdefault(k, {"verdict": verdict if verdict == NOT_RUN else INCONCLUSIVE, "reason": reason})
        out["verdict"], out["reason"] = verdict, reason
        return out

    if ws is None or we is None or we <= ws or not isinstance(sid, int):
        return finish(INCONCLUSIVE, "the night's window or schedule is not known")
    settings = read_json(os.path.join(e, "schedule-settings.json"))
    if not isinstance(settings, dict):
        settings = {}  # unreadable: the schedule's window cannot be read either
    occ = window_occurrence(settings, ws)
    if occ is None:
        return finish(INCONCLUSIVE, "the schedule's window cannot be read")
    if occ != (ws, we):
        # a narrower window would drop expected slots, and a missing run in them could pass unseen
        return finish(INCONCLUSIVE, "the window given to the collector is not the schedule's window occurrence")
    slots = expected_slots(settings, ws, we)
    if slots is None:
        return finish(INCONCLUSIVE, "the expected runs cannot be computed (schedule cron or time zone not readable)")
    if not slots:
        return finish(NOT_RUN, "the schedule has no cron slot in this window: no run was expected")
    rows = read_json(os.path.join(e, "runs.json"))
    if not isinstance(rows, list):
        return finish(INCONCLUSIVE, "the schedule's run list was not collected")
    if len(rows) >= RUNS_LIST_LIMIT and not any((ts(r.get("started_at")) or we) < ws for r in rows if isinstance(r, dict)):
        return finish(INCONCLUSIVE, "the run list was cut at its limit before the window start: runs may be missing")
    matched, unmatched = match_slots(slots, rows, sid, ws, we, scheduler_evidence(e, sid, ws, we))
    out["unmatched_runs_excluded"] = len(unmatched)
    out["unmatched_runs_by_status"] = by_status = {}
    for r in unmatched:
        k = listed(r.get("status"), STATUSES)
        by_status[k] = by_status.get(k, 0) + 1

    lim = settings.get("limits") if isinstance(settings.get("limits"), dict) else {}
    rps = lim.get("rps_per_host")
    rps = float(rps) if isinstance(rps, (int, float)) and not isinstance(rps, bool) and rps > 0 else None
    env = dict(re.findall(r"^(ARTEX_ASM_[A-Z_]+)=(.*)$", read(os.path.join(e, "asm-env.txt")) or "", re.M))

    # one record per expected slot; slot_state decides what the slot can contribute
    per, evaluated = [], []
    for n, (s, row) in enumerate(matched, 1):
        rec = {"n": n, "slot_offset": fmt_rel(s, ws).replace("t+", "+"), "state": None}
        per.append(rec)
        if row is None:
            rec.update(state="missing", verdict=INCONCLUSIVE, reason="no run row for this expected slot")
            continue
        st = row.get("status")
        rec["run_id"] = row.get("id")
        if st in SKIPPED:
            rec.update(state="skipped", status=st, verdict=INCONCLUSIVE, reason=f"the expected run did not execute ({st})")
            continue
        if st not in TERMINAL:
            rec.update(state="unfinished", status=st, verdict=NOT_RUN, reason=f"status {st}: collect again after it ends")
            continue
        rd = os.path.join(e, "runs", str(row.get("id")))
        rf = read_json(os.path.join(rd, "run-full.json"))
        run = rf.get("run") if isinstance(rf, dict) and isinstance(rf.get("run"), dict) else None
        if run is None or run.get("id") != row.get("id"):
            rec.update(state="unreadable", status=st, verdict=INCONCLUSIVE, reason="run record not readable: run the collector again")
            continue
        differ = cross_check(row, run)
        if differ:
            # the run list and the run record must tell the same story (owner decision 2026-12-29)
            rec.update(state="inconsistent", status=st, verdict=INCONCLUSIVE,
                       reason="the run list and the run record differ in " + ", ".join(differ))
            continue
        rs, rf_ = ts(run.get("started_at")), ts(run.get("finished_at"))
        r = eval_run(rd, run, env, rps, None)
        rec.update(state="executed", status=run.get("status"), stop_reason=run.get("stop_reason") or "",
                   complete=bool(run.get("complete")), start=rs, end=rf_,
                   minutes=round((rf_ - rs).total_seconds() / 60, 1) if rs and rf_ else None,
                   c1=r["c1"][0], c1_reason=r["c1"][1], c1_data={k: v for k, v in r["c1"][2].items() if k != "excerpt_group"},
                   c4=r["c4"][0], c4_reason=r["c4"][1], c4_data=r["c4"][2], executed=r["executed"], raw=r["raw"],
                   qualifying=r["qualifying"], scan_end_rows_dropped=r["scan_end_rows_dropped"], counters=r["counters"], summary_interrupted=r["summary_interrupted"],
                   ledger_settled=r["ledger_settled"], excerpt=r["c1"][2].get("excerpt_group", []))
        run_issues = []
        if run.get("status") == "failed":
            run_issues.append((FAIL, "the run failed"))
        if (run.get("stop_reason") or "") == "stopped":
            run_issues.append((FAIL, "the run was stopped (operator or server shutdown) before its end"))
        if rs is None or rf_ is None:
            run_issues.append((INCONCLUSIVE, "the run's start or end is not known"))
        rec["log_gap"] = r["log_gap"]
        if r["log_gap"]:
            run_issues.append((INCONCLUSIVE, r["log_gap"]))
        rec["issues"] = [m for _, m in run_issues]
        if r["c1"][0] != FAIL and r["qualifying"] is False:
            rec["c1"] = "n/a"  # fewer than 2 usable scans: this run neither proves nor disproves overlap
        rec["verdict"] = worst([v for v, _ in run_issues] + [rec["c1"] if rec["c1"] != "n/a" else PASS, r["c4"][0]])
        evaluated.append((rec, run, r))
    out["slots"] = per
    slot_bad = [p for p in per if p["state"] in ("missing", "skipped", "unreadable", "inconsistent")]

    unfinished = [p for p in per if p["state"] == "unfinished"]
    if unfinished:
        out["verdict_note"] = "provisional"
        return finish(NOT_RUN, f"{len(unfinished)} expected run(s) not finished yet: collect again after they end")

    if not evaluated and not unfinished:
        return finish(INCONCLUSIVE, f"none of the {len(per)} expected run(s) executed: " +
                      ", ".join(f"R{p['n']} {p['state']}" for p in slot_bad))

    # check 1: overlap within each run only, never across runs
    c1v = [p["c1"] for p, _, _ in evaluated]  # "n/a" for runs with fewer than 2 usable scans
    qual = [p for p, _, _ in evaluated if p["qualifying"] is not False]  # True, or unknown (missing evidence) blocks
    proven = [p for p, _, _ in evaluated if p["c1"] == PASS]
    if FAIL in c1v:
        c1 = (FAIL, f"{c1v.count(FAIL)} run(s) scanned serially")
    elif proven and all(p["c1"] == PASS for p in qual):
        c1 = (PASS, f"overlap proven in {len(proven)} run(s); every run with 2 or more usable scans shows overlap")
    elif not proven:
        c1 = (INCONCLUSIVE, "no run proves overlap")
    else:
        c1 = (INCONCLUSIVE, f"{sum(1 for p in qual if p['c1'] != PASS)} run(s) with usable scans or missing evidence do not prove overlap")
    out["checks"]["1"] = {"verdict": c1[0], "reason": c1[1],
                          "data": {"runs_proving": len(proven), "runs_qualifying": sum(1 for p in qual if p["qualifying"]),
                                   "runs_evaluated": len(evaluated)}}

    # check 2: executed scans over the union of the run intervals
    th = {"threshold_per_hour": round(THRESHOLD_PER_HOUR, 2),
          "threshold_formula": f"{FACTOR} x {BASELINE_SCANS} / {BASELINE_MINUTES} min x 60"}
    if any(p["executed"] is None for p, _, _ in evaluated) or any(p.get("start") is None or p.get("end") is None for p, _, _ in evaluated):
        c2 = (INCONCLUSIVE, "actions.log or the start or end of a run is missing", th)
    elif any(p["log_gap"] for p, _, _ in evaluated):  # the executed scans are then not known
        c2 = (INCONCLUSIVE, "; ".join(f"R{p['n']}: {p['log_gap']}" for p, _, _ in evaluated if p["log_gap"]), th)
    elif any(p["end"] <= p["start"] for p, _, _ in evaluated):  # its scans would count with no run time
        c2 = (INCONCLUSIVE, "a run's finished_at is not after its started_at: its run time is not known", th)
    else:
        scans = sum(p["executed"] for p, _, _ in evaluated)
        raw = sum(p["raw"] for p, _, _ in evaluated)
        union = union_seconds([(p["start"], p["end"]) for p, _, _ in evaluated])
        wsec = (we - ws).total_seconds()
        th.update({"executed_scans": scans, "raw_line_count": raw, "union_minutes": round(union / 60, 1),
                   "sum_run_minutes": round(sum((p["end"] - p["start"]).total_seconds() for p, _, _ in evaluated) / 60, 1),
                   "window_minutes": round(wsec / 60, 1), "window_per_hour": round(scans / wsec * 3600, 2)})
        if union <= 0:
            c2 = (INCONCLUSIVE, "the runs have no working time", th)
        else:
            rate = scans / union * 3600
            th["union_per_hour"] = round(rate, 2)
            c2 = (PASS if rate >= THRESHOLD_PER_HOUR else FAIL,
                  f"{rate:.1f}/h of run time {'>=' if rate >= THRESHOLD_PER_HOUR else '<'} {THRESHOLD_PER_HOUR:.2f}/h", th)
    # manual runs (owner decision 2026-12-29): excluded from slot matching and throughput, and INCONCLUSIVE when they
    # disturb the measurement. A run that matches no slot and whose time [started_at, finished_at] (an unknown end:
    # still going) meets a measured run's time shares the server with it, so the rate of the measured runs is not
    # theirs alone. v0.8.9m refuses a second active run of one schedule (db.ErrASMRunActive), so this guards the
    # arithmetic; a manual run that makes a slot refused already shows as a skipped slot.
    meas = [(p["start"], p["end"]) for p, _, _ in evaluated if p.get("start") and p.get("end")]
    manual = []  # M2 (owner decision 2026-12-29): every manual run is listed in the report
    for r in sorted((r for r in unmatched if r.get("status") not in SKIPPED), key=lambda r: (ts(r.get("started_at")), r.get("id") or 0)):
        a, b = ts(r.get("started_at")), ts(r.get("finished_at"))
        m = {"n": len(manual) + 1, "run_id": r.get("id"), "status": r.get("status"), "start": a, "end": b,
             "overlaps": overlaps_measured(r, meas)}
        manual.append(m)
    disturbing = sum(1 for m in manual if m["overlaps"])
    out["unmatched_runs_overlapping"] = disturbing
    c2[2]["manual_runs_overlapping"] = disturbing
    if disturbing:
        c2 = (INCONCLUSIVE, f"{disturbing} run(s) that match no slot ran at the same time as a measured run "
                            f"(measured: {c2[1]})", c2[2])
    # M3 (owner decision 2026-12-29): runs of the other schedules share the server and its global rate limit. Any of
    # them at the same time as a measured run, or no way to tell, makes check 2 INCONCLUSIVE. Only counts are kept.
    oth = other_schedules(read_json(os.path.join(e, "other-runs.json")), ws, meas)
    c2[2]["other_schedules_verified"] = oth["verified"]
    c2[2]["other_schedule_runs_overlapping"] = oth["overlapping"]
    if not oth["verified"]:
        c2 = (INCONCLUSIVE, f"the runs of the other schedules cannot be checked for concurrency (measured: {c2[1]})", c2[2])
    elif oth["overlapping"]:
        c2 = (INCONCLUSIVE, f"{oth['overlapping']} run(s) of other schedules ran at the same time as a measured run "
                            f"(measured: {c2[1]})", c2[2])
    out["checks"]["2"] = {"verdict": c2[0], "reason": c2[1], "data": c2[2]}

    # check 3: the server log of the whole window
    first_start = min(p["start"] for p, _, _ in evaluated if p.get("start")) if any(p.get("start") for p, _, _ in evaluated) else None
    last_end = max(p["end"] for p, _, _ in evaluated if p.get("end")) if any(p.get("end") for p, _, _ in evaluated) else None
    # M4 with M1: the margin follows the latest end of the measured AND the manual runs, whose late counters writes
    # check 3 judges too. A manual run whose end is missing (still going) or unreadable leaves that end unknown.
    manual_ends = [m["end"] for m in manual if m["end"] is not None]
    manual_end_unknown = any(m["end"] is None for m in manual)
    if manual_ends:
        last_end = max([last_end] + manual_ends) if last_end else max(manual_ends)
    text = read(os.path.join(e, "server.log"))
    d3 = {}
    if text is None:
        c3 = (INCONCLUSIVE, "server.log missing")
    else:
        lines3 = text.splitlines()
        dl = [ln for ln in lines3 if DEADLINE_RE.search(ln)]
        other = [ln for ln in lines3 if COUNTERS_ERR_RE.search(ln) and not DEADLINE_RE.search(ln)]
        d3["deadline_errors_window"] = len(dl)
        d3["other_counters_errors_window"] = len(other)
        d3["deadline_errors_per_run"] = [sum(1 for ln in dl if re.search(r"\brun=%s\b" % re.escape(str(p.get("run_id"))), ln))
                                         for p, _, _ in evaluated]
        d3["late_tool_results"] = text.count("late tool result after")
        first = retained_from(e)
        collected = ts(meta.get("collected_at"))
        start_needed = min([ws] + ([first_start] if first_start else []))
        end_needed = max([we] + ([last_end] if last_end else []))
        covered = bool(first and collected and first <= start_needed and collected >= end_needed)
        in_window = window_lines(text, ws, we)
        covered = covered and in_window  # an empty or foreign server.log shows no zero, whatever the other inputs say
        # the period the collector asked docker for (owner decisions 2026-12-29, completeness of the log collection
        # period, and M4): from no later than the window start to at least LOG_TAIL after the later of the window end
        # and the last run's end. The collection itself must also be made at or after that point: a collector run too
        # early never shortens the margin, whatever log_until it asked for
        since, until = ts(meta.get("log_since")), ts(meta.get("log_until"))
        tail_end = end_needed + dt.timedelta(seconds=LOG_TAIL)
        period_ok = bool(since and until and collected and since <= start_needed and not manual_end_unknown
                         and until >= tail_end and collected >= tail_end)
        d3["manual_run_end_unknown"] = manual_end_unknown
        d3["log_period_complete"] = period_ok
        covered = covered and period_ok
        d3["log_covers_window"] = covered
        if d3["deadline_errors_window"] > 0:
            c3 = (FAIL, f"{d3['deadline_errors_window']} counters deadline error line(s) in the window")
        elif other:
            c3 = (INCONCLUSIVE, f"0 deadline errors, but {len(other)} other counters error line(s) in the window")
        elif not in_window:
            c3 = (INCONCLUSIVE, "server.log is empty or has no line from inside the window")
        elif not period_ok:
            c3 = (INCONCLUSIVE, "0 errors found, but the log collection period does not cover the whole window and every "
                                f"run up to {LOG_TAIL // 60} min after the last end")
        elif not covered:
            c3 = (INCONCLUSIVE, "0 errors found, but the retained log does not provably cover the whole window")
        else:
            c3 = (PASS, "0 counters errors (deadline or other) in the whole window")
    out["checks"]["3"] = {"verdict": c3[0], "reason": c3[1], "data": d3}

    # check 4: per run
    c4v = [p["c4"] for p, _, _ in evaluated]
    c4 = worst(c4v)
    out["checks"]["4"] = {"verdict": c4, "reason": {PASS: f"counter = stored results in all {len(c4v)} run(s)",
                                                     FAIL: f"{c4v.count(FAIL)} run(s) with counter != stored results",
                                                     INCONCLUSIVE: f"{c4v.count(INCONCLUSIVE)} run(s) without both numbers"}[c4]}
    # M1 (owner decision 2026-12-29): stability (checks 3 and 4) holds for manual runs too. Their deadline errors are in
    # the whole-window check 3 already; here a manual run whose interrupted counter differs from its stored results is
    # a FAIL of check 4. A failed or stopped manual run is no FAIL by itself, but nothing here explains it: INCONCLUSIVE,
    # as is a manual run whose accounting cannot be read (unfinished, or its records missing or not agreeing).
    for m in manual:
        st = m["status"]
        if st not in TERMINAL:
            m.update(c4=INCONCLUSIVE, issue="not finished: its accounting is not known yet")
            continue
        rd = os.path.join(e, "runs", str(m["run_id"]))
        rf = read_json(os.path.join(rd, "run-full.json"))
        run = rf.get("run") if isinstance(rf, dict) and isinstance(rf.get("run"), dict) else None
        row = next((r for r in unmatched if r.get("id") == m["run_id"]), {})
        if run is None or run.get("id") != m["run_id"] or cross_check(row, run):
            m.update(c4=INCONCLUSIVE, issue="its run record is missing or differs from the run list")
            continue
        m["c4"] = eval_run(rd, run, env, rps, None)["c4"][0]
        if st == "failed" or (run.get("stop_reason") or "") == "stopped":
            m["issue"] = "failed or stopped, and the evidence does not explain why"
    m_fail = [m for m in manual if m.get("c4") == FAIL]
    m_unknown = [m for m in manual if m.get("c4") != FAIL and (m.get("c4") != PASS or m.get("issue"))]
    out["manual_runs"] = [dict({k: m.get(k) for k in ("n", "status", "overlaps", "c4", "issue")},
                               start_offset=fmt_rel(m["start"], ws) if m["start"] else None,
                               end_offset=fmt_rel(m["end"], ws) if m["end"] else None) for m in manual]
    if m_fail:
        out["checks"]["4"] = {"verdict": FAIL, "reason": out["checks"]["4"]["reason"] +
                              f"; {len(m_fail)} manual run(s) with counter != stored results"}
    elif m_unknown and out["checks"]["4"]["verdict"] == PASS:
        out["checks"]["4"] = {"verdict": INCONCLUSIVE, "reason": out["checks"]["4"]["reason"] +
                              f"; but {len(m_unknown)} manual run(s) unexplained: " +
                              ", ".join(f"M{m['n']} {m.get('issue') or 'accounting not shown'}" for m in m_unknown)}

    if slot_bad:  # an expected run without evidence: what holds over the other runs is not the night's PASS
        for k in ("1", "2", "4"):
            if out["checks"][k]["verdict"] == PASS:
                out["checks"][k].update(verdict=INCONCLUSIVE, reason="not all expected runs have evidence (" +
                                        ", ".join(f"R{p['n']} {p['state']}" for p in slot_bad) + "); the others: " +
                                        out["checks"][k]["reason"])

    out["conditions"] = {k: {"state": s, "reason": r} for k, (s, r) in night_conditions(e, meta, first_start, (ws, we)).items()}
    out["settings"] = {"parallel_scans": sorted({x for p, _, _ in evaluated for x in (p["c1_data"].get("parallel_scans") or [])}),
                       **{k: env_value(env, k) for k in ("ARTEX_ASM_PARALLEL_SCANS", "ARTEX_ASM_FILTERED_PROBE")}}
    for k in ("rps_global", "rps_per_host", "max_conns_per_host", "top_ports", "run_max_tool_calls"):
        v = lim.get(k)
        out["settings"][k] = v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    out["scope_hash"] = meta.get("scope_hash") if re.fullmatch(r"[0-9a-f]{64}", str(meta.get("scope_hash"))) else None
    out["evidence_sha256"] = {}
    for n in ("server.log", "runs.json", "image-after.txt", "preflight.txt"):
        p = os.path.join(e, n)
        if os.path.isfile(p):
            out["evidence_sha256"][n] = sha256(p)
    for p, _, _ in evaluated:
        z = os.path.join(e, "runs", str(p["run_id"]), "artifacts.zip")
        if os.path.isfile(z):
            out["evidence_sha256"][f"R{p['n']} artifacts.zip"] = sha256(z)

    # the night
    run_fail = [p for p in per if p["state"] == "executed" and p.get("issues") and any(
        x.startswith("the run failed") or x.startswith("the run was stopped") for x in p["issues"])]
    run_unknown = [p for p in per if p["state"] == "executed" and any(
        x.startswith(("the run's start", "actions.log")) for x in p.get("issues", []))]
    vs = [out["checks"][k]["verdict"] for k in ("1", "2", "3", "4")]
    cs = [x["state"] for x in out["conditions"].values()]
    if FAIL in vs or "VIOLATED" in cs or run_fail:
        bad = [f"check {k}" for k in ("1", "2", "3", "4") if out["checks"][k]["verdict"] == FAIL]
        bad += [f"condition {k}" for k, x in out["conditions"].items() if x["state"] == "VIOLATED"]
        bad += [f"R{p['n']}: {p['issues'][0]}" for p in run_fail]
        return finish(FAIL, "failed: " + ", ".join(bad))
    if INCONCLUSIVE in vs or "UNKNOWN" in cs or slot_bad or run_unknown:
        bad = [f"check {k}" for k in ("1", "2", "3", "4") if out["checks"][k]["verdict"] == INCONCLUSIVE]
        bad += [f"condition {k}" for k, x in out["conditions"].items() if x["state"] == "UNKNOWN"]
        bad += [f"R{p['n']} {p['state']}" for p in slot_bad] + [f"R{p['n']}: {p['issues'][0]}" for p in run_unknown]
        return finish(INCONCLUSIVE, "not determinable: " + ", ".join(bad))
    return finish(PASS, f"all {len(per)} expected run(s) executed; all four checks PASS and every condition holds")


def render(r):
    L = []
    a = L.append
    a(f"## #333 AC13, QUA night {r.get('night')}: **{r['verdict']}**")
    a("")
    a(f"{r['reason']}.")
    a("")
    a(f"- Release v0.8.9m, code `{CODE_SHA[:8]}`, pinned image digest `{r.get('pinned')}`.")
    by_status = ", ".join(f"{k} {n}" for k, n in sorted(r.get("unmatched_runs_by_status", {}).items()))
    a(f"- One aggregate verdict for all runs of the selected schedule within one night window (owner decision 2026-12-29). "
      f"Expected runs (cron slots in the window): {len(r.get('slots', []))}; runs in the window that match no expected slot "
      f"(excluded, e.g. an admin run-now): {r.get('unmatched_runs_excluded', 0)}{f' ({by_status})' if by_status else ''}, of them at the same time as a measured run: {r.get('unmatched_runs_overlapping', 'n/a')}. Runs are numbered R1..Rn; times are relative "
      f"to the window start (slots) or to the run's start (scans).")
    if r.get("scope_hash"):
        a(f"- Scope: unchanged hash `{r['scope_hash'][:16]}` (the scope itself is not published).")
    if r.get("settings"):
        a("- Settings: " + ", ".join(f"`{k}`={v if v is not None else 'n/a'}" for k, v in r["settings"].items()) + ".")
    a("")
    if r.get("slots"):
        a("| Run | Slot | State | Status | Minutes | Executed scans | Check 1 (in this run) | Check 4 | Run verdict |")
        a("|---|---|---|---|---|---|---|---|---|")
        for p in r["slots"]:
            a(f"| R{p['n']} | {p['slot_offset']} | {p['state']} | {listed(p['status'], STATUSES) if 'status' in p else '-'}"
              f"{' / ' + listed(p['stop_reason'], STOP_REASONS) if p.get('stop_reason') else ''} | {p.get('minutes', '-')} | {p.get('executed', '-')} | "
              f"{p.get('c1', '-')} | {p.get('c4', '-')} | {p.get('verdict', '-')} |")
        a("")
    if r.get("manual_runs"):
        a("Runs in the window that match no slot (manual runs; excluded from slot matching and throughput, listed per owner decision M2):")
        a("")
        a("| Manual run | Start | End | Status | At the same time as a measured run | Check 4 | Note |")
        a("|---|---|---|---|---|---|---|")
        for m in r["manual_runs"]:
            a(f"| M{m['n']} | {m.get('start_offset') or '-'} | {m.get('end_offset') or '-'} | {listed(m.get('status'), STATUSES)} | "
              f"{'yes' if m.get('overlaps') else 'no'} | {m.get('c4') or '-'} | {m.get('issue') or ''} |")
        a("")
    a("| Check (night) | Verdict | Numbers |")
    a("|---|---|---|")
    names = {"1": "Overlap of scan times, within each run", "2": "Throughput over run time", "3": "Server log, whole window",
             "4": "Interrupted accounting, per run"}
    for k in ("1", "2", "3", "4"):
        c = r["checks"][k]
        a(f"| {k}. {names[k]} | {c['verdict']} | {c['reason']} |")
    a("")
    ex = [p for p in r.get("slots", []) if p["state"] == "executed"]
    if ex:
        d2, d3 = r["checks"]["2"].get("data", {}), r["checks"]["3"].get("data", {})
        a("Details:")
        a("1. Per run, exact scan end times (asm_observations.observed_at) and the per-host rate floor of each scan's duration; "
          "scans of different runs are never paired. Night rule: PASS only if at least one run proves overlap and every run "
          "with 2 or more usable scans proves it; FAIL if any run scanned serially; otherwise INCONCLUSIVE.")
        for p in ex:
            d = p.get("c1_data", {})
            a(f"   - R{p['n']}: {p.get('c1')}: {p.get('c1_reason')} (usable scans {d.get('usable_scans', 'n/a')}, pairs "
              f"{d.get('proven_pairs', 'n/a')}, most at once {d.get('max_concurrent_proven', 'n/a')}; indirect same-second "
              f"FILTERED groups {d.get('indirect_same_second_filtered_groups', 'n/a')}; scan-end rows dropped for missing or "
              f"inconsistent data {p.get('scan_end_rows_dropped') if p.get('scan_end_rows_dropped') is not None else 'n/a'})")
            for m, (s0, e0, y, dd) in enumerate(p.get("excerpt", [])[:3], 1):
                et = dt.datetime.fromtimestamp(e0, dt.timezone.utc)
                a(f"     - scan S{m}: ended {fmt_rel(et, p['start']) if p.get('start') else '?'} after the run start (exact), "
                  f"scanned={y}, dial phase >= {dd:.1f} s")
        a(f"2. Executed scans (lines with scanned=x/y) of all runs {d2.get('executed_scans', 'n/a')} over the union of the run "
          f"intervals {d2.get('union_minutes', 'n/a')} min (sum of run lengths {d2.get('sum_run_minutes', 'n/a')} min) = "
          f"{d2.get('union_per_hour', 'n/a')}/h; threshold {d2.get('threshold_formula', '')} = {d2.get('threshold_per_hour', 'n/a')}/h. "
          f"For information, over the full window ({d2.get('window_minutes', 'n/a')} min): {d2.get('window_per_hour', 'n/a')}/h. "
          f"All `tool=asm_port_scan` lines: {d2.get('raw_line_count', 'n/a')}. Comparison with the historical measurement: "
          f"the baseline is 121 port scans in 386 min of one run (#333), a rate per minute of run time; the night's rate is "
          f"likewise all executed scans of its runs per hour of run time, run time being the union of the runs' "
          f"[start, end] intervals (time covered by two runs counted once, gaps between runs not counted). The full-window "
          f"rate is information only, not the verdict.")
        a(f"3. counters deadline errors (`counters: [timeout: ]context deadline exceeded`, `counters: ... context already done: ...`): "
          f"{d3.get('deadline_errors_window', 'n/a')} in the window; other counters errors: {d3.get('other_counters_errors_window', 'n/a')} "
          f"(per run {d3.get('deadline_errors_per_run', 'n/a')}); `late tool result after`: {d3.get('late_tool_results', 'n/a')}; "
          f"log collection period complete: {d3.get('log_period_complete', 'n/a')}; retained log covers the whole window: {d3.get('log_covers_window', 'n/a')}.")
        a("4. Per run, `interrupted` counter vs interrupted `tool_result` activities of its conversation:")
        for p in ex:
            d = p.get("c4_data", {})
            a(f"   - R{p['n']}: {p.get('c4')}: counter {d.get('counter', 'n/a')}, stored {d.get('stored_results', 'n/a')}; "
              f"ledger settled {p.get('ledger_settled') if p.get('ledger_settled') is not None else 'n/a'}; summary.md interrupted "
              f"{p.get('summary_interrupted') or 'absent'}; counters {p.get('counters')}")
        a("")
        a("Conditions: " + "; ".join(f"{k} {v['state']}" for k, v in r.get("conditions", {}).items()) + ".")
        if r.get("evidence_sha256"):
            a("")
            a("Evidence sha256 (raw files stay with the owner):")
            for n, h in r["evidence_sha256"].items():
                a(f"- `{n}` `{h}`")
    a("")
    a(f"Verdict logic: `ac13.py` sha256 `{r.get('logic_sha256', 'n/a')}` (variant A with the check-3 matcher fix and the review fixes; pending the owner's re-freeze).")
    a("Generated by `scripts/qua/collect-333.sh` (verdicts: PASS, FAIL, INCONCLUSIVE, NOT_RUN; INCONCLUSIVE and NOT_RUN are never PASS).")
    return "\n".join(L) + "\n"


def window_runs(rows, sid, ws, we):
    """The run ids to collect: every row of the schedule that started in the window (expected slot or not, failed or not);
    the analysis matches them to the expected slots."""
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("schedule_id") == sid:
            st = ts(r.get("started_at"))
            if st is not None and ws <= st < we and r.get("status") in TERMINAL:
                out.append(r.get("id"))
    return sorted(x for x in out if isinstance(x, int))


def main(argv):
    if len(argv) >= 2 and argv[1] == "window-runs":
        a = argv[2:]
        try:
            rows = read_json(a[0])
            sid = int(a[a.index("--schedule") + 1])
            ws, we = ts(a[a.index("--window-start") + 1]), ts(a[a.index("--window-end") + 1])
        except (IndexError, ValueError):
            print("usage: window-runs RUNS_JSON --schedule SID --window-start T --window-end T", file=sys.stderr)
            return 2
        if ws is None or we is None or we <= ws:
            print("window start and end must be RFC3339, start before end", file=sys.stderr)
            return 2
        for rid in window_runs(rows, sid, ws, we):
            print(rid)
        return 0
    if len(argv) == 3 and argv[1] == "analyze":
        e = argv[2]
        for n in ("summary-333.md", "ac13.json"):  # a crash or a refusal below must not leave an earlier result
            try:
                os.remove(os.path.join(e, n))
            except FileNotFoundError:
                pass
        r = analyze(e)
        with open(os.path.join(e, "ac13.json"), "w", encoding="utf-8") as f:
            json.dump(r, f, indent=2, default=str)
            f.write("\n")
        md = render(r)
        bad = leaks(md)
        if bad:
            print("REFUSED: the summary would contain " + ", ".join(bad) + "; nothing written to summary-333.md", file=sys.stderr)
            return 3
        with open(os.path.join(e, "summary-333.md"), "w", encoding="utf-8") as f:
            f.write(md)
        print(f"night {r.get('night')}: {r['verdict']} ({r['reason']})")
        for k in ("1", "2", "3", "4"):
            print(f"  check {k}: {r['checks'][k]['verdict']}: {r['checks'][k]['reason']}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
