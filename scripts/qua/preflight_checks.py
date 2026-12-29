#!/usr/bin/env python3
"""Preflight-only checks for the #333 QUA nights. Run with python3 -I. Standard library only. Reads JSON files that
preflight-333.sh fetched from the local API. Nothing here changes the night's verdict (that is ac13.py, frozen).

    python3 -I preflight_checks.py schedule-nights SCHEDULE_JSON [YYYY-MM-DD,...]
    python3 -I preflight_checks.py scope SCHEDULE_JSON [RUNS_JSON]

Each prints lines "<PASS|FAIL|WARN|INFO> <message>" and exits 1 if any line is FAIL. Messages carry counts and the
schedule's window times only (printed on the host, never posted); never a prefix, host or target.

Code facts at the v0.8.9m tag 5f515ca4:
- the window is window_start .. window_end in the schedule's IANA zone, crossing midnight when end <= start
  (asm/window.go WindowAt); the scheduler starts a run at the latest cron slot (asm/cron.go LatestSlot,
  server/scheduler_asm.go), and a run whose slot is outside the window is skipped;
- a schedule without a RoE id, an approver and a valid-until in the future starts no run (server/asm_run.go);
- the stored scope is asm.Scope.CanonicalJSON (asm/scope_json.go): owned_cidrs and owned_asns; the prefixes of the
  owned ASNs are expanded and frozen per run in asm_runs.owned_prefixes (a JSON list) when the run starts. A host is
  in scope only inside those (asm/guard.go: anything else is OUT_OF_SCOPE).
"""

import datetime as dt
import json
import sys

PASS, FAIL, WARN, INFO = "PASS", "FAIL", "WARN", "INFO"
SHORT_SPAN = 6 * 3600  # informational: a run span under 6 h gets a WARN


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def ts(s):
    if not isinstance(s, str) or not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    """Cron slots in [start, end), minute by minute, matching asm/cron.go dayMatches (day of month and day of week are
    ANDed when either is *, else ORed; 7 is Sunday)."""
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
    """For each night D/D+1: a window occurrence, at least one cron slot inside it (so the run starts with time left
    before window_end), and an authorization that lasts at least to window_end. The span slot -> window_end is printed,
    with a WARN under 6 h (informational: it changes no AC13 criterion)."""
    from zoneinfo import ZoneInfo
    res = []
    tzname = sched.get("timezone") or ""
    try:
        tz = ZoneInfo(tzname)
    except Exception:  # noqa: BLE001 - a zone that cannot be loaded means the windows cannot be evaluated
        return [(FAIL, f"time zone {tzname!r} cannot be loaded on this host: windows not evaluated")]
    res.append((INFO, f"schedule time zone {tzname}, window {sched.get('window_start')}-{sched.get('window_end')}, cron {sched.get('cron')!r}"))
    try:
        a = [int(x) for x in str(sched.get("window_start")).split(":")]
        b = [int(x) for x in str(sched.get("window_end")).split(":")]
        if len(a) != 2 or len(b) != 2:
            raise ValueError
    except ValueError:
        return res + [(FAIL, "window_start or window_end is not HH:MM")]
    if not sched.get("enabled"):
        res.append((FAIL, "the schedule is disabled: no night will run"))
    if not sched.get("roe_id") or not sched.get("roe_approver"):
        res.append((FAIL, "the authorization record (roe_id, roe_approver) is incomplete: no run starts"))
    roe = ts(sched.get("roe_valid_until"))
    if roe is None:
        res.append((FAIL, "roe_valid_until is missing or not a time: no run starts"))
    for d in nights:
        day = dt.date.fromisoformat(d)
        if a[0] * 60 + a[1] < 12 * 60:  # a window that opens before noon belongs to the night ending that morning
            day = day + dt.timedelta(days=1)
        s0 = dt.datetime(day.year, day.month, day.day, a[0], a[1], tzinfo=tz)
        e0 = dt.datetime(day.year, day.month, day.day, b[0], b[1], tzinfo=tz)
        if e0 <= s0:
            n = day + dt.timedelta(days=1)
            e0 = dt.datetime(n.year, n.month, n.day, b[0], b[1], tzinfo=tz)
        label = f"night {d}: window {s0.isoformat()} to {e0.isoformat()} ({iso(s0)} to {iso(e0)})"
        try:
            slots = cron_slots(sched.get("cron") or "", tz, s0.astimezone(dt.timezone.utc), e0.astimezone(dt.timezone.utc))
        except (ValueError, TypeError):
            res.append((FAIL, f"{label}: the cron expression cannot be evaluated"))
            continue
        if not slots:
            res.append((FAIL, f"{label}: no cron slot inside the window, so no run starts"))
        else:
            span = (e0 - slots[0]).total_seconds()
            msg = f"{label}: first slot {iso(slots[0])}, run span slot -> window_end {int(span // 3600)} h {int(span % 3600 // 60)} min"
            res.append((PASS, msg))
            if span < SHORT_SPAN:
                res.append((WARN, f"night {d}: run span under 6 h (informational, not an AC13 criterion)"))
        if roe is not None and roe < e0:
            res.append((FAIL, f"night {d}: the authorization (roe_valid_until {iso(roe)}) ends before window_end"))
    return res


def scope_check(sched, runs):
    """The schedule must own something active: owned_cidrs, or owned_asns whose prefixes are frozen per run. Counts only."""
    sc = sched.get("scope")
    if isinstance(sc, str):
        try:
            sc = json.loads(sc)
        except ValueError:
            sc = None
    if not isinstance(sc, dict):
        return [(FAIL, "the schedule's scope is not readable")]
    cidrs = sc.get("owned_cidrs") if isinstance(sc.get("owned_cidrs"), list) else []
    asns = sc.get("owned_asns") if isinstance(sc.get("owned_asns"), list) else []
    latest = None
    if isinstance(runs, list):
        own = [r for r in runs if isinstance(r, dict) and r.get("schedule_id") == sched.get("id")]
        if own:
            latest = max(own, key=lambda r: r.get("id") or 0)
    lp = latest.get("owned_prefixes") if latest else None
    n_prefixes = len(lp) if isinstance(lp, list) else None
    counts = f"owned_cidrs {len(cidrs)}, owned_asns {len(asns)}" + (
        f", owned_prefixes frozen in the latest run {n_prefixes}" if n_prefixes is not None else "")
    if not cidrs and not asns:
        return [(FAIL, f"schedule has no owned active scope: port_scan/http/tls will be OUT_OF_SCOPE, AC13 cannot be evidenced ({counts})")]
    if not cidrs and n_prefixes == 0:
        return [(WARN, f"the scope owns only ASNs and the latest run froze no prefix from them: scans may be OUT_OF_SCOPE ({counts})")]
    return [(PASS, f"owned active scope present ({counts})")]


def main(argv):
    if len(argv) >= 3 and argv[1] in ("schedule-nights", "scope"):
        sched = read_json(argv[2])
        if not isinstance(sched, dict):
            print("FAIL the schedule is not readable")
            return 1
        if argv[1] == "scope":
            lines = scope_check(sched, read_json(argv[3]) if len(argv) > 3 else None)
        else:
            nights = argv[3].split(",") if len(argv) > 3 else ["2026-12-29", "2026-12-30", "2026-12-31"]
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
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
