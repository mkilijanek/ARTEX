#!/usr/bin/env python3
"""AC13 evaluation of one #333 QUA field night (runbook docs/runbooks/qua-333-field-nights.md).

Run with ``python3 -I``. Standard library only. It reads an evidence directory that collect-333.sh filled
and never touches the network, Docker or the database.

    python3 -I ac13.py select-run RUNS_JSON --schedule SID --window-start T --window-end T
        prints the id of the run of tonight's window, or "NONE <reason>" (exit 0 either way)
    python3 -I ac13.py analyze EVIDENCE_DIR
        writes EVIDENCE_DIR/ac13.json (private) and EVIDENCE_DIR/summary-333.md (sanitised, for #333)

Verdicts follow the runbook: PASS, FAIL, INCONCLUSIVE (missing or undeterminable data: never PASS) and
NOT_RUN (no run executed and finished in the window). A night is PASS only if all four checks are PASS
and none of the owner's conditions (digest, configuration, schedule and scope) is violated or unknown.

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
FULL_WINDOW_START_SLACK = 15 * 60  # seconds after the window start within which the scheduled run must start
SCHEMA = "qua-333-ac13/1"

LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) tool=([a-z0-9_]+) (\S+)(.*)$")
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


# ---- select-run --------------------------------------------------------------------------------------------------------

def select_run(runs, sid, ws, we):
    if not isinstance(runs, list):
        return None, "the runs list is not readable"
    cand = []
    for r in runs:
        if not isinstance(r, dict) or r.get("schedule_id") != sid:
            continue
        st = ts(r.get("started_at"))
        if st is None or not (ws <= st < we):
            continue
        if r.get("out_of_window"):
            continue  # an admin run-now outside the window is not a night of the schedule
        executed = not str(r.get("status", "")).startswith("skipped")
        cand.append((executed, st, r.get("id"), r))
    if not cand:
        return None, "no run of the schedule started in tonight's window"
    cand.sort(key=lambda x: (x[0], x[1], x[2]))  # an executed run beats a later skipped_* row
    return cand[-1][3], ""


# ---- schedule-nights (preflight, owner Q4) ------------------------------------------------------------------------------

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


def schedule_nights(sched, nights):
    """Lines of (verdict, message) for the owner's nights: each night D/D+1 must have a window occurrence (window_start ..
    window_end in the schedule's zone, crossing midnight when end <= start, as asm/window.go WindowAt) and a cron slot
    inside it, early enough for a full window. Times are printed in the schedule's zone and in UTC (local output only)."""
    from zoneinfo import ZoneInfo
    res = []
    tzname = sched.get("timezone") or ""
    try:
        tz = ZoneInfo(tzname)
    except Exception:  # noqa: BLE001 - any failure to load the zone means the windows cannot be evaluated
        return [(FAIL, f"time zone {tzname!r} cannot be loaded on this host: windows not evaluated")]
    res.append(("INFO", f"schedule time zone {tzname}, window {sched.get('window_start')}-{sched.get('window_end')}, cron {sched.get('cron')!r}"))
    try:
        a = [int(x) for x in str(sched.get("window_start")).split(":")]
        b = [int(x) for x in str(sched.get("window_end")).split(":")]
    except ValueError:
        return res + [(FAIL, "window_start or window_end is not HH:MM")]
    if not sched.get("enabled"):
        res.append((FAIL, "the schedule is disabled: no night will run"))
    roe = ts(sched.get("roe_valid_until")) if sched.get("roe_valid_until") else None
    for d in nights:
        day = dt.date.fromisoformat(d)
        if a[0] * 60 + a[1] < 12 * 60:  # a window that opens before noon belongs to the night ending on that morning
            day = day + dt.timedelta(days=1)
        s0 = dt.datetime(day.year, day.month, day.day, a[0], a[1], tzinfo=tz)
        e0 = dt.datetime(day.year, day.month, day.day, b[0], b[1], tzinfo=tz)
        if e0 <= s0:
            e0 = e0 + dt.timedelta(days=1)
            e0 = dt.datetime(e0.year, e0.month, e0.day, b[0], b[1], tzinfo=tz)
        label = f"night {d}: window {s0.isoformat()} to {e0.isoformat()} ({iso(s0)} to {iso(e0)})"
        try:
            slots = cron_slots(sched.get("cron") or "", tz, s0.astimezone(dt.timezone.utc), e0.astimezone(dt.timezone.utc))
        except (ValueError, TypeError):
            res.append((FAIL, f"{label}: the cron expression cannot be evaluated"))
            continue
        if not slots:
            res.append((FAIL, f"{label}: no cron slot inside the window, so no run starts"))
        elif (slots[0] - s0).total_seconds() > FULL_WINDOW_START_SLACK:
            res.append((FAIL, f"{label}: the first cron slot is {iso(slots[0])}, more than 15 min after the window opens (not a full window)"))
        else:
            res.append((PASS, f"{label}: first cron slot {iso(slots[0])}, {int((e0 - s0).total_seconds() // 60)} min window"))
        if roe is not None and roe < e0:
            res.append((FAIL, f"night {d}: the authorization (roe_valid_until {iso(roe)}) ends before the window does"))
    return res


# ---- the four checks ---------------------------------------------------------------------------------------------------

def parse_actions(text):
    out = []
    for raw in text.splitlines():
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


def parse_scan_ends(text, full_ports=None):
    """scan-ends.txt from the collector, one line per port-scan call with at least one open port:
    <call id hash>|<min observed_at, epoch s>|<max observed_at, epoch s>|<scanned>. observed_at of every port_open row of
    one call is the same instant `now`, taken right after the call's last dial (server/asm_active.go:599, passed at :634
    to asmRecordObservations, stored as asm_observations.observed_at). Lines whose two instants differ, or without a
    scanned count, are dropped; a call id that appears with conflicting values is dropped."""
    seen = {}
    for ln in (text or "").splitlines():
        parts = ln.strip().split("|")
        if len(parts) != 4:
            continue
        cid, a, b, y = parts
        try:
            ea, eb = float(a), float(b)
        except ValueError:
            continue
        y = y.strip()
        if y == "FULL" and full_ports:
            y = str(full_ports)  # coverage ok/empty: every port of the run's list completed a dial
        if not re.fullmatch(r"\d+", y) or abs(ea - eb) > 1e-6:
            continue
        v = (ea, int(y))
        if cid in seen and seen[cid] not in (v, None):
            seen[cid] = None
        elif cid not in seen:
            seen[cid] = v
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


def check_throughput(lines):
    """Check 2. Runbook method: port-scan lines divided by the minutes between the first and the last. The verdict uses
    the executed scans (lines with scanned=x/y); the raw grep count, which also counts refused and never-started calls,
    is reported next to it."""
    res = {"threshold_per_hour": round(THRESHOLD_PER_HOUR, 2),
           "threshold_formula": f"{FACTOR} x {BASELINE_SCANS} / {BASELINE_MINUTES} min x 60"}
    if lines is None:
        return INCONCLUSIVE, "actions.log missing", res
    allps = [ln for ln in lines if ln["tool"] == "asm_port_scan" and ln["t"]]
    ex = [ln for ln in allps if ln["scanned"] is not None]
    res["raw_line_count"] = len(allps)
    res["executed_scans"] = len(ex)
    res["filtered_scans"] = sum(1 for ln in ex if ln["stopped"] == "FILTERED")

    def rate(xs):
        if len(xs) < 2:
            return None, 0.0
        span = (max(x["t"] for x in xs) - min(x["t"] for x in xs)).total_seconds() / 60
        return (len(xs) / span * 60 if span > 0 else None), span

    r_ex, span = rate(ex)
    r_raw, _ = rate(allps)
    res["scan_minutes"] = round(span, 1)
    res["executed_per_hour"] = round(r_ex, 2) if r_ex is not None else None
    res["raw_per_hour"] = round(r_raw, 2) if r_raw is not None else None
    if r_ex is None:
        return INCONCLUSIVE, f"{len(ex)} executed scan(s) over {span:.1f} min: no rate", res
    if r_ex >= THRESHOLD_PER_HOUR:
        return PASS, f"{r_ex:.1f}/h >= {THRESHOLD_PER_HOUR:.2f}/h", res
    return FAIL, f"{r_ex:.1f}/h < {THRESHOLD_PER_HOUR:.2f}/h", res


def check_server_log(text, earliest, run, collected_at, rid):
    """Check 3. Zero 'counters: context deadline exceeded'. A clean count proves nothing unless the retained log reaches
    back before the run started (the json-file driver drops the oldest lines first; a recreated container loses all)."""
    res = {}
    if text is None:
        return INCONCLUSIVE, "server.log missing", res
    res["deadline_errors_window"] = text.count("counters: context deadline exceeded")
    res["deadline_errors_run"] = len(re.findall(r"run=%s counters: context deadline exceeded" % re.escape(str(rid)), text))
    res["late_tool_results"] = text.count("late tool result after")
    first = ts(earliest.strip().split()[0]) if earliest and earliest.strip() else None
    if first is None and earliest:
        m = TS_RE.search(earliest)
        first = ts(m.group(1)) if m else None
    st, fin = ts(run.get("started_at")), ts(run.get("finished_at"))
    covered = bool(first and st and fin and collected_at and first <= st and collected_at >= fin)
    res["log_covers_run"] = covered
    if res["deadline_errors_window"] > 0:
        return FAIL, f"{res['deadline_errors_window']} 'counters: context deadline exceeded' line(s)", res
    if not covered:
        return INCONCLUSIVE, "0 errors found, but the retained log does not provably cover the whole run", res
    return PASS, "0 'counters: context deadline exceeded'", res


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
    res["counter"] = int(c.get("interrupted", 0))
    if run.get("conversation_id") is None:
        return INCONCLUSIVE, "the run has no conversation_id", res
    t = (total_text or "").strip()
    if not re.fullmatch(r"\d+", t):
        return INCONCLUSIVE, "the interrupted tool_result count was not collected", res
    res["stored_results"] = int(t)
    if res["counter"] == res["stored_results"]:
        return PASS, f"counter {res['counter']} = stored {res['stored_results']}", res
    return FAIL, f"counter {res['counter']} != stored {res['stored_results']}", res


# ---- conditions --------------------------------------------------------------------------------------------------------

def conditions(e, meta, run):
    """The owner's conditions that the evidence can show: same digest, container not restarted into another image during
    the night, a passing preflight of this night, schedule and scope unchanged. VIOLATED fails the night; UNKNOWN keeps it
    from passing."""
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
    rst = ts(run.get("started_at"))
    if started is None or rst is None:
        out["no_restart"] = ("UNKNOWN", "container start time not collected")
    elif started <= rst:
        out["no_restart"] = ("OK", "the artex container ran unchanged through the run")
    else:
        out["no_restart"] = ("VIOLATED", "the artex container was (re)started after the run began")
    ws = ts(meta.get("window_start"))
    stop = run.get("stop_reason") or ""
    if stop == "stopped":
        out["full_window"] = ("VIOLATED", "the run was stopped (operator or server shutdown) before its end")
    elif rst is None or ws is None:
        out["full_window"] = ("UNKNOWN", "run start or window start not known")
    elif (rst - ws).total_seconds() > FULL_WINDOW_START_SLACK:
        out["full_window"] = ("UNKNOWN", f"the run started {int((rst - ws).total_seconds() // 60)} min after the window opened")
    else:
        out["full_window"] = ("OK", f"started within {FULL_WINDOW_START_SLACK // 60} min of the window start; stop reason {stop or '-'}")
    pf = read(os.path.join(e, "preflight.txt"))
    if pf is None:
        out["preflight"] = ("UNKNOWN", "no preflight report for this night")
    elif re.search(r"^RESULT night %s preflight: PASS" % re.escape(str(meta.get("night"))), pf, re.M):
        out["preflight"] = ("OK", "this night's preflight passed")
    else:
        out["preflight"] = ("VIOLATED", "this night's preflight did not pass")
    sc = read(os.path.join(e, "schedule-check.txt")) or ""
    kv = dict(re.findall(r"^(scope|schedule)=(\w+)$", sc, re.M))
    if not kv or "unknown" in kv.values() or len(kv) < 2:
        out["schedule_scope"] = ("UNKNOWN", "schedule and scope not compared with night 1")
    elif all(v == "same" for v in kv.values()):
        out["schedule_scope"] = ("OK", "schedule and scope hashes equal night 1's")
    else:
        out["schedule_scope"] = ("VIOLATED", "schedule or scope changed since night 1")
    return out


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


def analyze(e):
    meta = read_json(os.path.join(e, "meta.json")) or {}
    run_full = read_json(os.path.join(e, "run-full.json"))
    run = run_full.get("run") if isinstance(run_full, dict) and isinstance(run_full.get("run"), dict) else None
    night = meta.get("night")
    out = {"schema": SCHEMA, "night": night, "code_sha": CODE_SHA, "pinned": meta.get("pinned"),
           "logic_sha256": sha256(os.path.abspath(__file__)),
           "window_start": iso(ts(meta.get("window_start"))), "window_end": iso(ts(meta.get("window_end"))),
           "checks": {}, "conditions": {}}

    def finish(verdict, reason):
        out["verdict"], out["reason"] = verdict, reason
        return out

    if meta.get("rid") and run is None:
        for k in ("1", "2", "3", "4"):
            out["checks"][k] = {"verdict": INCONCLUSIVE, "reason": "run record not readable"}
        return finish(INCONCLUSIVE, f"run {meta.get('rid')} was selected but its record could not be read: run the collector again")
    if not meta.get("rid") or run is None:
        for k in ("1", "2", "3", "4"):
            out["checks"][k] = {"verdict": NOT_RUN, "reason": "no run"}
        return finish(NOT_RUN, meta.get("select_reason") or "no run of tonight's window was collected")
    status = run.get("status")
    out["run"] = {k: run.get(k) for k in ("id", "status", "stop_reason", "started_at", "finished_at", "complete", "out_of_window")}
    if status not in TERMINAL:
        for k in ("1", "2", "3", "4"):
            out["checks"][k] = {"verdict": NOT_RUN, "reason": f"run status {status}"}
        return finish(NOT_RUN, f"the run has not finished (status {status}): collect again after it ends"
                      if status in ("queued", "running") else f"the run did not execute (status {status})")

    al = read(os.path.join(e, "artifacts", "actions.log"))
    lines = parse_actions(al) if al is not None else None
    hints = []
    for ln in (read(os.path.join(e, "context-hints.txt")) or "").splitlines():
        p, _, t = ln.partition("|")
        hints.append((int(p) if p.strip().isdigit() else None,
                      float(t) if re.fullmatch(r"\d+(?:\.\d+)?", t.strip()) else None))
    env = dict(re.findall(r"^(ARTEX_ASM_[A-Z_]+)=(.*)$", read(os.path.join(e, "asm-env.txt")) or "", re.M))
    collected = ts(meta.get("collected_at"))

    ss = read_json(os.path.join(e, "schedule-settings.json")) or {}
    lim = ss.get("limits") if isinstance(ss.get("limits"), dict) else {}
    rps = lim.get("rps_per_host")
    rps = float(rps) if isinstance(rps, (int, float)) and not isinstance(rps, bool) and rps > 0 else None
    se = read(os.path.join(e, "scan-ends.txt"))
    # the run's port list length: the one denominator of every scanned=x/N line (all scans of a run use one list)
    dens = {ln["scanned"][1] for ln in (lines or []) if ln["tool"] == "asm_port_scan" and ln["scanned"]}
    full_ports = dens.pop() if len(dens) == 1 else None
    c1 = check_overlap(lines, hints, env, parse_scan_ends(se, full_ports) if se is not None else None, rps)
    c2 = check_throughput(lines)
    c3 = check_server_log(read(os.path.join(e, "server.log")), read(os.path.join(e, "server-log-earliest.txt")),
                          run, collected, run.get("id"))
    c4 = check_interrupted(run, read(os.path.join(e, "interrupted-total.txt")), lines)
    for k, (v, why, data) in zip(("1", "2", "3", "4"), (c1, c2, c3, c4)):
        out["checks"][k] = {"verdict": v, "reason": why, "data": {x: y for x, y in data.items() if x != "excerpt_group"}}

    # sanitised overlap excerpt: hosts as H1..Hn, times relative to the run start, fixed tokens only
    hosts, excerpt = {}, []
    base = ts(run.get("started_at"))
    for ln in (lines or []):
        if ln["host"] and ln["host"] not in hosts:
            hosts[ln["host"]] = "H%d" % (len(hosts) + 1)
    for n, (s0, e0, y, d) in enumerate(c1[2].get("excerpt_group", [])[:6], 1):
        et = dt.datetime.fromtimestamp(e0, dt.timezone.utc)
        excerpt.append(f"scan S{n}: ended {fmt_rel(et, base) if base else '?'} (exact), scanned={y}, "
                       f"dial phase >= {d:.1f} s by the rate floor")
    out["checks"]["1"]["excerpt"] = excerpt

    c = run.get("counters")
    if isinstance(c, str):
        try:
            c = json.loads(c)
        except ValueError:
            c = None
    c = c if isinstance(c, dict) else {}
    out["counters"] = {k: int(c.get(k, 0)) for k in ("interrupted", "interrupted_not_started", "filtered_hosts", "active_probes", "tool_calls")}
    sm = read(os.path.join(e, "artifacts", "summary.md")) or ""
    m1 = re.search(r"^- Interrupted at window close: (\d+) tool calls \((\d+) never started\)$", sm, re.M)
    m2 = re.search(r"^- Filtered hosts \(partial port scan\): (\d+)$", sm, re.M)
    out["summary_lines"] = {"interrupted": [int(m1.group(1)), int(m1.group(2))] if m1 else None,
                            "filtered_hosts": int(m2.group(1)) if m2 else None}
    ns = c4[2].get("actions_log_not_started_lines")
    out["ledger_settled"] = None if ns is None else (ns == out["counters"]["interrupted_not_started"])
    out["settings"] = {"parallel_scans": c1[2].get("parallel_scans"),
                       "ARTEX_ASM_PARALLEL_SCANS": env.get("ARTEX_ASM_PARALLEL_SCANS", "unset (default)"),
                       "ARTEX_ASM_FILTERED_PROBE": env.get("ARTEX_ASM_FILTERED_PROBE", "unset (default)")}
    for k in ("rps_global", "rps_per_host", "max_conns_per_host", "top_ports", "run_max_tool_calls"):
        v = lim.get(k)
        out["settings"][k] = v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    out["scope_hash"] = meta.get("scope_hash") if re.fullmatch(r"[0-9a-f]{64}", str(meta.get("scope_hash"))) else None
    out["conditions"] = {k: {"state": s, "reason": r} for k, (s, r) in conditions(e, meta, run).items()}
    out["evidence_sha256"] = {}
    for n in ("artifacts.zip", "run-full.json", "server.log", "interrupted-total.txt", "image-after.txt", "preflight.txt"):
        p = os.path.join(e, n)
        if os.path.isfile(p):
            out["evidence_sha256"][n] = sha256(p)

    vs = [out["checks"][k]["verdict"] for k in ("1", "2", "3", "4")]
    cs = [x["state"] for x in out["conditions"].values()]
    if FAIL in vs or "VIOLATED" in cs:
        bad = [f"check {k}" for k in ("1", "2", "3", "4") if out["checks"][k]["verdict"] == FAIL]
        bad += [f"condition {k}" for k, x in out["conditions"].items() if x["state"] == "VIOLATED"]
        return finish(FAIL, "failed: " + ", ".join(bad))
    if INCONCLUSIVE in vs or "UNKNOWN" in cs:
        bad = [f"check {k}" for k in ("1", "2", "3", "4") if out["checks"][k]["verdict"] == INCONCLUSIVE]
        bad += [f"condition {k}" for k, x in out["conditions"].items() if x["state"] == "UNKNOWN"]
        return finish(INCONCLUSIVE, "not determinable: " + ", ".join(bad))
    return finish(PASS, "all four checks PASS and every condition holds")


def render(r):
    L = []
    a = L.append
    a(f"## #333 AC13, QUA night {r.get('night')}: **{r['verdict']}**")
    a("")
    a(f"{r['reason']}.")
    a("")
    a(f"- Release v0.8.9m, code `{CODE_SHA[:8]}`, pinned image digest `{r.get('pinned')}`.")
    run = r.get("run")
    if run:
        st, fin = ts(run.get("started_at")), ts(run.get("finished_at"))
        dur = f", {int((fin - st).total_seconds() // 60)} min" if st and fin else ""
        a(f"- Run {run.get('id')}: status `{run.get('status')}`, stop reason `{run.get('stop_reason') or '-'}`, "
          f"complete baseline: {'yes' if run.get('complete') else 'no'}.")
        a(f"- Actual start {iso(st)}, end {iso(fin)}{dur}. Window of the night {r.get('window_start')} to {r.get('window_end')}"
 + ".")
    else:
        a(f"- Window of the night {r.get('window_start')} to {r.get('window_end')}.")
    if r.get("scope_hash"):
        a(f"- Scope: unchanged hash `{r['scope_hash'][:16]}` (the scope itself is not published).")
    if r.get("settings"):
        s = r["settings"]
        a("- Settings: " + ", ".join(f"`{k}`={v if v is not None else 'n/a'}" for k, v in s.items()) + ".")
    a("")
    a("| Check | Verdict | Numbers |")
    a("|---|---|---|")
    names = {"1": "Overlap of scan times", "2": "Throughput", "3": "Server log", "4": "Interrupted accounting"}
    for k in ("1", "2", "3", "4"):
        c = r["checks"][k]
        a(f"| {k}. {names[k]} | {c['verdict']} | {c['reason']} |")
    a("")
    if r["verdict"] != NOT_RUN:
        d1, d2 = r["checks"]["1"].get("data", {}), r["checks"]["2"].get("data", {})
        d3, d4 = r["checks"]["3"].get("data", {}), r["checks"]["4"].get("data", {})
        a("Details:")
        a(f"1. Method: {d1.get('method', 'n/a')}; scans with an exact end {d1.get('scans_with_exact_end', 'n/a')}, usable "
          f"{d1.get('usable_scans', 'n/a')}, proven overlapping pairs {d1.get('proven_pairs', 'n/a')}, most at once "
          f"{d1.get('max_concurrent_proven', 'n/a')}; `parallel_scans` {d1.get('parallel_scans', 'n/a')}, `rps_per_host` "
          f"{d1.get('rps_per_host', 'n/a')}. Indirect only (actions.log end times, not a proof): "
          f"{d1.get('indirect_same_second_filtered_groups', 'n/a')} second(s) with several FILTERED lines, largest "
          f"{d1.get('indirect_largest_group', 'n/a')}.")
        if r["checks"]["1"].get("excerpt"):
            a("   ```")
            for x in r["checks"]["1"]["excerpt"]:
                a("   " + x)
            a("   ```")
        a(f"2. Executed scans {d2.get('executed_scans', 'n/a')} (FILTERED {d2.get('filtered_scans', 'n/a')}) over "
          f"{d2.get('scan_minutes', 'n/a')} min = {d2.get('executed_per_hour', 'n/a')}/h; all `tool=asm_port_scan` lines "
          f"{d2.get('raw_line_count', 'n/a')} = {d2.get('raw_per_hour', 'n/a')}/h; threshold {d2.get('threshold_formula', '')} = "
          f"{d2.get('threshold_per_hour', 'n/a')}/h.")
        a(f"3. `counters: context deadline exceeded`: {d3.get('deadline_errors_window', 'n/a')} in the window "
          f"({d3.get('deadline_errors_run', 'n/a')} for this run); `late tool result after`: {d3.get('late_tool_results', 'n/a')}; "
          f"retained log covers the run: {d3.get('log_covers_run', 'n/a')}.")
        a(f"4. `interrupted` counter {d4.get('counter', 'n/a')}, interrupted `tool_result` activities {d4.get('stored_results', 'n/a')}; "
          f"cross-check `interrupted` lines in actions.log {d4.get('actions_log_interrupted_lines', 'n/a')}.")
        a("")
        co = r.get("counters", {})
        a("Counters: " + ", ".join(f"`{k}` {v}" for k, v in co.items()) + ".")
        sl = r.get("summary_lines") or {}
        a(f"summary.md lines: interrupted {sl.get('interrupted') or 'absent'}, filtered hosts {sl.get('filtered_hosts') if sl.get('filtered_hosts') is not None else 'absent'}. "
          f"Ledger settled (`not_started` lines = `interrupted_not_started`): {r.get('ledger_settled') if r.get('ledger_settled') is not None else 'n/a'}.")
        a("")
        a("Conditions: " + "; ".join(f"{k} {v['state']}" for k, v in r.get("conditions", {}).items()) + ".")
        if r.get("evidence_sha256"):
            a("")
            a("Evidence sha256 (raw files stay with the owner):")
            for n, h in r["evidence_sha256"].items():
                a(f"- `{n}` `{h}`")
    a("")
    a(f"Verdict logic: `ac13.py` sha256 `{r.get('logic_sha256', 'n/a')}` (frozen 2026-12-29).")
    a("Generated by `scripts/qua/collect-333.sh` (verdicts: PASS, FAIL, INCONCLUSIVE, NOT_RUN; INCONCLUSIVE and NOT_RUN are never PASS).")
    return "\n".join(L) + "\n"


def main(argv):
    if len(argv) >= 2 and argv[1] == "select-run":
        a = argv[2:]
        try:
            runs = read_json(a[0])
            sid = int(a[a.index("--schedule") + 1])
            ws, we = ts(a[a.index("--window-start") + 1]), ts(a[a.index("--window-end") + 1])
        except (IndexError, ValueError):
            print("usage: select-run RUNS_JSON --schedule SID --window-start T --window-end T", file=sys.stderr)
            return 2
        if ws is None or we is None or we <= ws:
            print("window start and end must be RFC3339, start before end", file=sys.stderr)
            return 2
        r, why = select_run(runs, sid, ws, we)
        print(r["id"] if r else "NONE " + why)
        return 0
    if len(argv) >= 3 and argv[1] == "schedule-nights":
        sched = read_json(argv[2])
        nights = argv[3].split(",") if len(argv) > 3 else ["2026-12-29", "2026-12-30", "2026-12-31"]
        if not isinstance(sched, dict):
            print("FAIL the schedule is not readable")
            return 1
        try:
            for d in nights:
                dt.date.fromisoformat(d)
        except ValueError:
            print("usage: schedule-nights SCHEDULE_JSON [YYYY-MM-DD,...]", file=sys.stderr)
            return 2
        lines = schedule_nights(sched, nights)
        for v, m in lines:
            print(f"{v} {m}")
        return 1 if any(v == FAIL for v, _ in lines) else 0
    if len(argv) == 3 and argv[1] == "analyze":
        e = argv[2]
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
