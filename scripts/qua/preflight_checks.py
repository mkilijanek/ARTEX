#!/usr/bin/env python3
"""Preflight-only checks for the #333 QUA nights. Run with python3 -I. Standard library only. Reads JSON files that
preflight-333.sh fetched from the local API. Nothing here changes the night's verdict (that is ac13.py, frozen).

    python3 -I preflight_checks.py schedule-nights SCHEDULE_JSON [YYYY-MM-DD,...]
    python3 -I preflight_checks.py scope SCHEDULE_JSON [RUNS_JSON]
    python3 -I preflight_checks.py retention SCHEDULE_JSON [YYYY-MM-DD,...]
    python3 -I preflight_checks.py backup DUMP_GZ

Each prints lines "<PASS|FAIL|WARN|INFO> <message>" and exits 1 if any line is FAIL. Messages carry counts and the
schedule's window times only (printed on the host, never posted); never a prefix, host or target.

Code facts at the v0.8.9m tag 5f515ca4:
- the window is window_start .. window_end in the schedule's IANA zone, crossing midnight when end <= start
  (asm/window.go WindowAt); the scheduler starts a run at the latest cron slot (asm/cron.go LatestSlot,
  server/scheduler_asm.go), and a run whose slot is outside the window is skipped. Both build local times with Go's
  time.Date (go_date below): a local time in a spring gap moves forward by the gap and is no cron slot; an ambiguous
  autumn time is the second (standard-time) instant, and a cron slot fires once there;
- a run's end is the window end, clipped to roe_valid_until (server/asm_run.go StartASMRun);
- night D/D+1 is the window occurrence that contains the midnight between D and D+1 when the window crosses midnight
  (it starts on D); a window that does not cross midnight belongs to the night of D/D+1 if it opens before noon on
  D+1, else it opens on D;
- retention counts only executed runs (not skipped, queued or running) per schedule, newest first
  (db/asm_work.go PruneASMArtifacts): actions.log of all but the newest actions_log_runs and the artifacts of all but
  the newest retention_runs are deleted when a run finishes (server/asm_run.go:723);
- a schedule without a RoE id, an approver and a valid-until in the future starts no run (server/asm_run.go);
- the stored scope is asm.Scope.CanonicalJSON (asm/scope_json.go): owned_cidrs and owned_asns; the prefixes of the
  owned ASNs are expanded and frozen per run in asm_runs.owned_prefixes (a JSON list) when the run starts. A host is
  in scope only inside those (asm/guard.go: anything else is OUT_OF_SCOPE).
"""

import collections
import datetime as dt
import gzip
import json
import sys
import zlib

PASS, FAIL, WARN, INFO = "PASS", "FAIL", "WARN", "INFO"
SHORT_SPAN = 6 * 3600  # informational: a run span under 6 h gets a WARN
RETENTION_MARGIN = 2  # runs beyond one night's slots: an admin run-now, a collection a little late
RUNS_LIST_LIMIT = 500  # the most GET /api/asm/schedules/{id}/runs returns (db/asm.go:547)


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


def go_date(y, mo, d, h, mi, tz):
    """time.Date(y, mo, d, h, mi, 0, 0, tz) of Go as an aware UTC datetime: the local fields are read as UTC, the zone's
    offset at that instant is tried, and if the result falls outside that offset's period the offset at the result is
    used (Go src/time/time.go Date). So a time in a spring gap moves forward by the gap, and an ambiguous autumn time is
    the later (standard-time) instant. Python's fold=0 would pick the earlier one there."""
    base = dt.datetime(y, mo, d, tzinfo=dt.timezone.utc) + dt.timedelta(hours=h, minutes=mi)  # also normalises the day
    off = base.astimezone(tz).utcoffset()
    utc = base - off
    off2 = utc.astimezone(tz).utcoffset()
    if off2 != off:
        utc = base - off2
    return utc


def cron_slots(expr, tz, start, end):
    """Cron slots in [start, end), built as asm/cron.go LatestSlot does: for each local day whose noon matches
    dayMatches (month; day of month and day of week ANDed when either is *, else ORed; 7 is Sunday), each hour and
    minute through Go's time.Date; a result whose local fields differ (a spring gap) is no slot."""
    p = expr.split()
    if len(p) != 5:
        raise ValueError("cron must have 5 fields")
    mi, _ = _cron_set(p[0], 0, 59)
    hr, _ = _cron_set(p[1], 0, 23)
    dom, dom_star = _cron_set(p[2], 1, 31)
    mon, _ = _cron_set(p[3], 1, 12)
    dow, dow_star = _cron_set(p[4], 0, 7)
    dow = {0 if d == 7 else d for d in dow}
    out = []
    day = start.astimezone(tz).date() - dt.timedelta(days=1)
    last = end.astimezone(tz).date() + dt.timedelta(days=1)
    while day <= last:
        d_ok, w_ok = day.day in dom, (day.isoweekday() % 7) in dow
        ok = (d_ok and w_ok) if (dom_star or dow_star) else (d_ok or w_ok)
        if day.month in mon and ok:
            for h in sorted(hr):
                for m in sorted(mi):
                    t = go_date(day.year, day.month, day.day, h, m, tz)
                    lt = t.astimezone(tz)
                    if (lt.hour, lt.minute, lt.day) != (h, m, day.day):
                        continue  # the local time does not exist (spring gap)
                    if start <= t < end:
                        out.append(t)
        day += dt.timedelta(days=1)
    return sorted(set(out))


def night_window(d, a, b, tz):
    """The window occurrence of night d/d+1 (see the module notes), as UTC instants, built like asm/window.go."""
    am, bm = a[0] * 60 + a[1], b[0] * 60 + b[1]
    crosses = bm <= am
    day = d if crosses or am >= 12 * 60 else d + dt.timedelta(days=1)
    s0 = go_date(day.year, day.month, day.day, a[0], a[1], tz)
    e_day = day + dt.timedelta(days=1) if crosses else day
    e0 = go_date(e_day.year, e_day.month, e_day.day, b[0], b[1], tz)
    return s0, e0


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
    if a == b:
        return res + [(FAIL, "window_start equals window_end: the server refuses such a window (asm/window.go)")]
    for d in nights:
        s0, e0 = night_window(dt.date.fromisoformat(d), a, b, tz)
        label = (f"night {d}: window {s0.astimezone(tz).isoformat()} to {e0.astimezone(tz).isoformat()} "
                 f"({iso(s0)} to {iso(e0)}); use these as --window-start/--window-end")
        try:
            slots = cron_slots(sched.get("cron") or "", tz, s0.astimezone(dt.timezone.utc), e0.astimezone(dt.timezone.utc))
        except (ValueError, TypeError):
            res.append((FAIL, f"{label}: the cron expression cannot be evaluated"))
            continue
        if not slots:
            res.append((FAIL, f"{label}: no cron slot inside the window, so no run starts"))
        else:
            span = (e0 - slots[0]).total_seconds()
            msg = f"{label}: {len(slots)} slot(s), first {iso(slots[0])}, run span slot -> window_end {int(span // 3600)} h {int(span % 3600 // 60)} min"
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


def retention_check(sched, nights):
    """actions_log_runs and retention_runs must each hold one night's expected runs plus RETENTION_MARGIN, so the
    morning collection finds every run's actions.log and artifacts. Numbers only."""
    from zoneinfo import ZoneInfo
    try:
        tz = ZoneInfo(sched.get("timezone") or "")
        a = [int(x) for x in str(sched.get("window_start")).split(":")]
        b = [int(x) for x in str(sched.get("window_end")).split(":")]
        per_night = [len(cron_slots(sched.get("cron") or "", tz, *night_window(dt.date.fromisoformat(d), a, b, tz))) for d in nights]
        s0 = dt.datetime.combine(dt.date.fromisoformat(nights[0]), dt.time(0), tzinfo=dt.timezone.utc)
        per_day = len(cron_slots(sched.get("cron") or "", tz, s0, s0 + dt.timedelta(days=1)))
    except Exception:  # noqa: BLE001 - zone, window or cron unreadable: the slots cannot be counted
        return [(FAIL, "the expected runs per night cannot be counted (zone, window or cron unreadable)")]
    need = max(per_night) + RETENTION_MARGIN
    res = [(INFO, f"expected runs per night {per_night}, required at least {need} (max + {RETENTION_MARGIN})")]
    for k in ("actions_log_runs", "retention_runs"):
        v = sched.get(k)
        if not isinstance(v, int) or isinstance(v, bool):
            res.append((FAIL, f"{k} is not readable"))
        elif v < need:
            res.append((FAIL, f"{k} {v} < {need}: the oldest runs of a night lose their evidence before collection"))
        else:
            res.append((PASS, f"{k} {v} >= {need}"))
    if per_day + max(per_night) + RETENTION_MARGIN > RUNS_LIST_LIMIT:
        res.append((WARN, f"{per_day} cron slots a day: the run list (at most {RUNS_LIST_LIMIT} rows, skipped rows included) "
                          "may not reach back to the window start by the morning; collect early"))
    return res


def backup_check(path):
    """Read the whole pg_dump through gzip (so the gzip CRC and length of every member are verified and nothing closes
    a pipe early): it must start like a pg_dump in its first 40 lines and carry the completion line in its last 20."""
    head, tail, n = False, collections.deque(maxlen=20), 0
    try:
        with gzip.open(path, "rb") as f:
            for line in f:
                n += 1
                if n <= 40 and b"PostgreSQL database dump" in line:
                    head = True
                tail.append(line)
    except (OSError, EOFError, zlib.error) as e:
        return [(FAIL, f"the backup is not a complete valid gzip file ({type(e).__name__})")]
    if not head:
        return [(FAIL, "the backup does not start like a pg_dump")]
    if not any(b"PostgreSQL database dump complete" in ln for ln in tail):
        return [(FAIL, "the backup has no pg_dump completion line: it is truncated or failed")]
    return [(PASS, f"complete pg_dump, {n} lines")]


def main(argv):
    if len(argv) == 3 and argv[1] == "backup":
        lines = backup_check(argv[2])
        for v, m in lines:
            print(f"{v} {m}")
        return 1 if any(v == FAIL for v, _ in lines) else 0
    if len(argv) >= 3 and argv[1] in ("schedule-nights", "scope", "retention"):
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
                print(f"usage: {argv[1]} SCHEDULE_JSON [YYYY-MM-DD,...]", file=sys.stderr)
                return 2
            lines = schedule_nights(sched, nights) if argv[1] == "schedule-nights" else retention_check(sched, nights)
        for v, m in lines:
            print(f"{v} {m}")
        return 1 if any(v == FAIL for v, _ in lines) else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
