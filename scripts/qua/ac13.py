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
- a finished port scan logs "ok host=.. ip=.. scanned=x/y open=n stopped=<why>" (server/asm_active.go);
  stopped=FILTERED means each of the first K probes timed out, so the scan dialled for at least one full
  connect timeout (asmConnectTimeout = 3 s, reported as port_scan.connect_timeout_seconds by asm_get_context).
"""

import datetime as dt
import hashlib
import json
import os
import re
import sys

PASS, FAIL, INCONCLUSIVE, NOT_RUN = "PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"
BASELINE_SCANS, BASELINE_MINUTES, FACTOR = 121, 386, 5
THRESHOLD_PER_HOUR = FACTOR * BASELINE_SCANS / BASELINE_MINUTES * 60  # 94.04...; runbook and #333 agree
CODE_SHA = "5f515ca41af5c6020ef0a7cb663b8b66b3e56e95"
DEFAULT_CONNECT_TIMEOUT = 3.0  # server/asm_active.go asmConnectTimeout at 5f515ca4
# The overlap rule assumes the write between a scan's last dial and its actions.log line (asset, observations,
# coverage: local database writes) takes under this many seconds.
MAX_WRITE_LAG = 1.0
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


def check_overlap(lines, hints, env):
    """Check 1. Proof from end times: two FILTERED scans whose lines carry the same second ended less than 1 s apart;
    each dialled for at least one connect timeout T > 1 s + MAX_WRITE_LAG, so the later one started before the earlier
    one's last dial ended: they ran at the same time. Pairwise-overlapping intervals share a point, so a group of k such
    lines in one second is k scans running at once."""
    res = {"method": "same-second end times of stopped=FILTERED scans (each >= one connect timeout long)"}
    if lines is None:
        return INCONCLUSIVE, "actions.log missing", res
    par = sorted({p for p, _ in hints if p is not None})
    tmo = sorted({t for _, t in hints if t is not None})
    res["parallel_scans"] = par
    serial_env = env.get("ARTEX_ASM_PARALLEL_SCANS") == "1"
    T = tmo[0] if tmo else DEFAULT_CONNECT_TIMEOUT
    res["connect_timeout_seconds"] = T
    res["connect_timeout_source"] = "asm_get_context" if tmo else "v0.8.9m code constant"
    scans = [ln for ln in lines if ln["tool"] == "asm_port_scan"]
    filt = [ln for ln in scans if ln["outcome"] == "ok" and ln["stopped"] == "FILTERED" and ln["t"]]
    groups = {}
    for ln in filt:
        groups.setdefault(ln["t"].replace(microsecond=0), []).append(ln)
    pairs = sum(len(g) * (len(g) - 1) // 2 for g in groups.values())
    best = max(groups.values(), key=len) if groups else []
    res.update({"filtered_scans": len(filt), "proven_pairs": pairs, "max_concurrent_proven": len(best) if pairs else (1 if filt else 0)})
    any_groups = {}
    for ln in scans:
        if ln["t"] and ln["scanned"]:
            any_groups.setdefault(ln["t"].replace(microsecond=0), 0)
            any_groups[ln["t"].replace(microsecond=0)] += 1
    res["supporting_same_second_scan_ends"] = sum(1 for n in any_groups.values() if n > 1)
    res["excerpt_group"] = best if pairs else []
    if T <= 1.0 + MAX_WRITE_LAG:
        return INCONCLUSIVE, f"connect timeout {T:g} s is too short for the end-time rule", res
    if pairs and ((par and max(par) <= 1) or serial_env):
        return INCONCLUSIVE, "end times show overlap but the run reports serial scans: contradictory evidence", res
    if pairs:
        return PASS, f"{pairs} pair(s) of FILTERED scans provably overlapped; up to {len(best)} at once", res
    if (par and max(par) <= 1) or serial_env:
        return FAIL, "scans ran serially (parallel_scans=1)", res
    if not par:
        return INCONCLUSIVE, "no overlap shown by end times and parallel_scans unknown", res
    return INCONCLUSIVE, f"parallel_scans={max(par)} but end times do not prove overlap ({len(filt)} FILTERED scans)", res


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
    img = read(os.path.join(e, "image-after.txt"))
    if img is None or not pinned:
        out["digest"] = ("UNKNOWN", "image digest after the night not collected")
    elif re.search(r"@" + re.escape(pinned) + r"\s*$", img, re.M):
        out["digest"] = ("OK", "the running artex image carries the pinned digest")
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
                 "collect-333.sh", "preflight-333.sh"}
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

    c1 = check_overlap(lines, hints, env)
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
    for ln in c1[2].get("excerpt_group", [])[:6]:
        sc = "%d/%d" % ln["scanned"] if ln["scanned"] else "?"
        excerpt.append(f"{fmt_rel(ln['t'], base) if base else '?'} asm_port_scan {hosts.get(ln['host'], 'H?')} ok "
                       f"scanned={sc} open={ln['open'] if ln['open'] is not None else '?'} stopped={ln['stopped'] or ''}")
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
    ss = read_json(os.path.join(e, "schedule-settings.json")) or {}
    lim = ss.get("limits") if isinstance(ss.get("limits"), dict) else {}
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
        a(f"1. Method (proposed in #713, pending the owner's approval): {d1.get('method', 'n/a')}; connect timeout {d1.get('connect_timeout_seconds', 'n/a')} s "
          f"({d1.get('connect_timeout_source', 'n/a')}); FILTERED scans {d1.get('filtered_scans', 'n/a')}, proven overlapping pairs "
          f"{d1.get('proven_pairs', 'n/a')}, most at once {d1.get('max_concurrent_proven', 'n/a')}; `parallel_scans` {d1.get('parallel_scans', 'n/a')}.")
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
