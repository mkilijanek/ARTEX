#!/usr/bin/env python3
"""Synthetic evidence directories for the ac13.py self-test. Run with python3 -I.

    python3 -I gen_fixtures.py OUT_DIR

Every value is synthetic: hosts are hNNN.example.test, addresses come from 192.0.2.0/24 (RFC 5737), the digest is
the published v0.8.9m one. Each case is the passing base night with one change, and carries expected.json.
"""

import datetime as dt
import json
import os
import sys

PINNED = "sha256:9f061db61601b4cef713c27e59f0e592dcee7f26cde358440336a4f6fb37ff1f"
OTHER = "sha256:" + "0" * 64
PLATFORM = "sha256:" + "1" * 64  # a synthetic platform image of the pinned manifest list
RUN_START = dt.datetime(2037, 12, 29, 20, 0, 0, tzinfo=dt.timezone.utc)
RUN_END = RUN_START + dt.timedelta(minutes=386, seconds=10)


def z(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def host(i):
    return f"host=h{i:03d}.example.test ip=192.0.2.{i % 250 + 1}"


def actions(group=4, every_s=120, groups=190, serial_s=None, start=None, end=None):
    """Port scans: `groups` groups of `group` FILTERED scans ending in the same second, a group every `every_s` seconds.
    serial_s: instead one FILTERED scan every serial_s seconds (no two in the same second)."""
    start, end = start or RUN_START, end or RUN_END
    L = [f"{z(start + dt.timedelta(seconds=20))} tool=asm_get_context ok"]
    t0 = start + dt.timedelta(minutes=1)
    n = 0
    if serial_s:
        for i in range(group * groups):
            t = t0 + dt.timedelta(seconds=i * serial_s)
            L.append(f"{z(t)} tool=asm_port_scan ok {host(i)} scanned=16/1000 open=0 stopped=FILTERED")
        n = group * groups
    else:
        for g in range(groups):
            t = t0 + dt.timedelta(seconds=g * every_s)
            for k in range(group):
                L.append(f"{z(t)} tool=asm_port_scan ok {host(n)} scanned=16/1000 open=0 stopped=FILTERED")
                n += 1
    last = t0 + dt.timedelta(seconds=(groups - 1) * every_s if not serial_s else (group * groups - 1) * serial_s)
    # a responsive host, a refusal, an executing scan cut at the window and two calls that never started
    L.append(f"{z(last + dt.timedelta(seconds=7))} tool=asm_port_scan ok {host(900)} scanned=1000/1000 open=2 stopped=")
    L.append(f"{z(last + dt.timedelta(seconds=8))} tool=asm_service_probe refused UNKNOWN_ASSET {host(901)}")
    L.append(f"{z(end - dt.timedelta(seconds=5))} tool=asm_port_scan interrupted WINDOW_CLOSED {host(902)} scanned=10/1000 open=0 stopped=WINDOW_CLOSED")
    L.append(f"{z(end - dt.timedelta(seconds=4))} tool=asm_port_scan interrupted WINDOW_CLOSED not_started")
    L.append(f"{z(end - dt.timedelta(seconds=4))} tool=asm_port_scan interrupted WINDOW_CLOSED not_started")
    return "\n".join(L) + "\n"


def scan_ends(offsets, scanned=1000, spread=0.0, start=None):
    """scan-ends.txt: <call hash>|<min observed_at>|<max observed_at>|<scanned>, one line per scan with open ports,
    ending `offsets` seconds after the run start. With rps_per_host 5 (burst 5) a 1000-port scan dials >= 198 s."""
    base = (start or RUN_START).timestamp()
    return "".join(f"{i:064x}|{base + o:.6f}|{base + o + spread:.6f}|{scanned}\n" for i, o in enumerate(offsets, 1))


SERIAL_ENDS = scan_ends([400, 650, 900, 1150])     # 250 s apart: each dial phase >= 198 s, so no overlap is proven
OVERLAP_ENDS = scan_ends([400.25, 410.5, 420.75])  # 10 s apart: three scans proven at once


def slot_line(slot, outcome="run started", at=None):
    """The scheduler's line for a slot (server/scheduler_asm.go), behind docker's and Go's own timestamps. It is logged
    after the start returns: at = when (default 1 s after the slot)."""
    at = at or slot + dt.timedelta(seconds=1)
    return f"{z(at)[:-1]}.123456789Z {at:%Y/%m/%d %H:%M:%S} [asm] schedule=7 slot {z(slot)}: {outcome}"


def window_line(night, s=None, hours=6.5):
    """The preflight's line for a night (preflight_checks.py schedule_nights): 1..3 is 20:00+00:00 for 6 h 30 min."""
    s = s or dt.datetime(2037, 12, 29, 20, 0, tzinfo=dt.timezone.utc) + dt.timedelta(days=night - 1)
    e = s + dt.timedelta(hours=hours)
    return (f"PASS  schedule-window: night {s.date()}: window {s.isoformat()} to {e.isoformat()} (x to y); use these as "
            "--window-start/--window-end: 1 slot(s), first x, run span slot -> window_end x\n")


def server_log(extra=(), slots=(RUN_START,)):
    L = [f"{z(RUN_START - dt.timedelta(minutes=1))} [asm] scheduler tick",
         *[slot_line(s) for s in slots],
         f"{z(RUN_END)} [asm] run=4242 late tool result after finalize: tool=asm_port_scan not started",
         f"{z(RUN_END + dt.timedelta(seconds=2))} [asm] run=4242 finished partial"]
    return "\n".join(list(L) + list(extra)) + "\n"


def base():
    run = {"id": 4242, "schedule_id": 7, "conversation_id": 77, "status": "partial", "stop_reason": "window_closed",
           "started_at": z(RUN_START), "finished_at": z(RUN_END), "complete": False, "out_of_window": False,
           "counters": {"interrupted": 3, "interrupted_not_started": 2, "filtered_hosts": 200, "active_probes": 203, "tool_calls": 260}}
    return {
        "meta.json": json.dumps({"night": 1, "schedule_id": 7, "collected_runs": [4242], "window_start": "2037-12-29T20:00:00+00:00",
                                 "window_end": "2037-12-30T02:30:00+00:00", "pinned": PINNED,
                                 "collected_at": "2037-12-30T06:00:00Z", "scope_hash": "ab" * 32}),
        "run-full.json": json.dumps({"run": run, "artifacts": []}),
        "artifacts/actions.log": actions(),
        "artifacts/summary.md": "# Run 4242\n- Interrupted at window close: 3 tool calls (2 never started)\n- Filtered hosts (partial port scan): 200\n",
        "server.log": server_log(),
        "server-log-earliest.txt": "2037-12-28T09:00:00.000000000Z\n",
        "interrupted-total.txt": "3\n",
        "context-hints.txt": "4|3\n4|3\n",
        "scan-ends.txt": OVERLAP_ENDS,
        "asm-env.txt": "",
        "image-after.txt": f"ghcr.io/mkilijanek/artex@{PINNED}\n",
        "container-started.txt": "2037-12-28T08:59:00.123456789Z\n",
        "preflight.txt": "PASS  digest: ...\n" + "".join(map(window_line, (1, 2, 3))) +
                         "RESULT night 1 preflight: PASS (0 fail, 0 warn). Report: x\n",
        "schedule-check.txt": "scope=same\nschedule=same\n",
        "schedule-settings.json": json.dumps(SETTINGS),
        "other-runs.json": json.dumps(OTHER_RUNS),
    }


# M3: the other schedules' runs as the collector keeps them: one schedule ran the night before, and a skipped row of it
# inside the window is no run
OTHER_RUNS = {"complete": True, "schedules": [{"rows": [
    {"id": 6001, "status": "complete", "started_at": "2037-12-28T20:00:00Z", "finished_at": "2037-12-28T21:00:00Z"},
    {"id": 6002, "status": "skipped_window", "started_at": "2037-12-29T22:30:00Z", "finished_at": "2037-12-29T22:30:00Z"}]}]}


# the schedule: one slot at the window start (UTC zone, so the slots are plain to read)
SETTINGS = {"enabled": True, "cron": "0 20 * * *", "timezone": "UTC", "window_start": "20:00", "window_end": "02:30",
            "limits": {"rps_global": 50, "rps_per_host": 5, "max_conns_per_host": 4, "top_ports": 1000}}
PER_RUN = {"run-full.json", "artifacts/actions.log", "artifacts/summary.md", "interrupted-total.txt", "context-hints.txt",
           "scan-ends.txt", "interrupted-results.txt"}


def runs_with(**kw):
    r = json.loads(base()["run-full.json"])
    r["run"].update(kw)
    return json.dumps(r)


A = ["1", "2", "3", "4"]


def exp(night, **checks):
    c = {k: "PASS" for k in A}
    c.update({k[1:]: v for k, v in checks.items()})
    return {"verdict": night, "checks": c}


CASES = {
    # name: (changes, removed files, expected)
    "pass_all": ({}, [], exp("PASS")),
    "overlap_absent_serial": ({"artifacts/actions.log": actions(serial_s=30), "context-hints.txt": "1|3\n",
                               "scan-ends.txt": SERIAL_ENDS}, [], exp("FAIL", c1="FAIL")),
    "overlap_absent_env_serial": ({"artifacts/actions.log": actions(serial_s=30), "context-hints.txt": "",
                                   "asm-env.txt": "ARTEX_ASM_PARALLEL_SCANS=1\n", "scan-ends.txt": SERIAL_ENDS}, [],
                                  exp("FAIL", c1="FAIL")),
    "overlap_not_determinable": ({"artifacts/actions.log": actions(serial_s=30), "scan-ends.txt": SERIAL_ENDS}, [],
                                 exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    # owner Q1 negative test: serial scans that ended at different moments but whose actions.log lines carry the same
    # second (a delayed log write). End times alone never prove overlap: INCONCLUSIVE, never PASS.
    "negative_serial_logged_same_second": ({"scan-ends.txt": SERIAL_ENDS}, [], exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "end_times_only": ({}, ["scan-ends.txt"], exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "rps_per_host_unknown": ({"schedule-settings.json": json.dumps(dict(SETTINGS, limits={"rps_global": 50}))}, [],
                             exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "observed_at_inconsistent": ({"scan-ends.txt": scan_ends([400.25, 410.5, 420.75], spread=0.5)}, [],
                                 exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "short_scans_no_floor": ({"scan-ends.txt": scan_ends([400.25, 400.5, 400.75], scanned=8)}, [],
                             exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "overlap_contradicts_serial": ({"context-hints.txt": "1|3\n"}, [], exp("INCONCLUSIVE", c1="INCONCLUSIVE")),
    "throughput_below": ({"artifacts/actions.log": actions(every_s=240, groups=95)}, [], exp("FAIL", c2="FAIL")),
    "throughput_above_just": ({"artifacts/actions.log": actions(group=4, every_s=150, groups=152)}, [], exp("PASS")),
    "deadline_error": ({"server.log": server_log([f"{z(RUN_END)} [asm] run=4242 counters: context deadline exceeded"])}, [],
                       exp("FAIL", c3="FAIL")),
    # check 3 forms (G3): pgx v5 reports a deadline hit in a lock wait or slow query as "timeout: context deadline exceeded"
    "deadline_error_timeout_form": ({"server.log": server_log([f"{z(RUN_END)} [asm] run=4242 counters: timeout: context deadline exceeded"])}, [],
                                    exp("FAIL", c3="FAIL")),
    "deadline_error_context_already_done": ({"server.log": server_log([f"{z(RUN_END)} [asm] run=4242 counters: begin: context already done: context deadline exceeded"])}, [],
                                            exp("FAIL", c3="FAIL")),
    "deadline_error_pipeline_counters": ({"server.log": server_log([f"{z(RUN_END)} [asm] run=4242 pipeline counters: timeout: context deadline exceeded"])}, [],
                                         exp("FAIL", c3="FAIL")),
    "counters_unknown_error": ({"server.log": server_log([f"{z(RUN_END)} [asm] run=4242 counters: ERROR: deadlock detected (SQLSTATE 40P01)"])}, [],
                               exp("INCONCLUSIVE", c3="INCONCLUSIVE")),
    "log_does_not_cover_run": ({"server-log-earliest.txt": "2037-12-29T22:00:00Z\n"}, [], exp("INCONCLUSIVE", c3="INCONCLUSIVE")),
    "server_log_missing": ({}, ["server.log"], exp("INCONCLUSIVE", c3="INCONCLUSIVE")),
    "interrupted_mismatch": ({"interrupted-total.txt": "2\n"}, [], exp("FAIL", c4="FAIL")),
    "interrupted_match_zero": ({"run-full.json": runs_with(counters={"interrupted_not_started": 0}), "interrupted-total.txt": "0\n"}, [],
                               exp("PASS")),
    "interrupted_not_collected": ({}, ["interrupted-total.txt"], exp("INCONCLUSIVE", c4="INCONCLUSIVE")),
    "no_conversation": ({"run-full.json": runs_with(conversation_id=None)}, [], exp("INCONCLUSIVE", c4="INCONCLUSIVE")),
    "actions_log_missing": ({}, ["artifacts/actions.log"], exp("INCONCLUSIVE", c2="INCONCLUSIVE")),  # check 1 needs no actions.log
    # variant A: the night's one slot has no run: a missing expected run is INCONCLUSIVE, never PASS (was NOT_RUN)
    "no_run_missing_slot": ({"meta.json": json.dumps(dict(json.loads(base()["meta.json"]), night=2, collected_runs=[],
                                                          window_start="2037-12-30T20:00:00+00:00", window_end="2037-12-31T02:30:00+00:00"))},
                            [], exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE")),
    "no_slot_in_window": ({"schedule-settings.json": json.dumps(dict(SETTINGS, cron="0 12 * * *"))}, [],
                          exp("NOT_RUN", c1="NOT_RUN", c2="NOT_RUN", c3="NOT_RUN", c4="NOT_RUN")),
    "skipped_slot": ({"runs.json": json.dumps([{"id": 4242, "schedule_id": 7, "status": "skipped_overlap", "started_at": z(RUN_START),
                                                "finished_at": z(RUN_START), "out_of_window": False}])}, ["run-full.json"],
                     exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE")),
    "not_run_still_running": ({"run-full.json": runs_with(status="running", finished_at=None)}, [],
                              exp("NOT_RUN", c1="NOT_RUN", c2="NOT_RUN", c3="NOT_RUN", c4="NOT_RUN")),
    "digest_changed": ({"image-after.txt": f"ghcr.io/mkilijanek/artex@{OTHER}\n"}, [], exp("FAIL")),
    "container_restarted": ({"container-started.txt": "2037-12-29T22:30:00Z\n"}, [], exp("FAIL")),
    "preflight_missing": ({}, ["preflight.txt"], exp("INCONCLUSIVE")),
    "run_record_unreadable": ({"run-full.json": ""}, [], exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE",
                                                              c3="INCONCLUSIVE", c4="INCONCLUSIVE")),
    "stopped_by_operator": ({"run-full.json": runs_with(stop_reason="stopped")}, [], exp("FAIL")),
    # variant A: a run that started more than SLOT_START_MAX after its slot is not the slot's run (the slot is missing)
    "started_late": ({"run-full.json": runs_with(started_at=z(RUN_START + dt.timedelta(minutes=20)))}, [],
                     exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE")),
    "failed_run": ({"run-full.json": runs_with(status="failed", stop_reason="error")}, [], exp("FAIL")),
    "digest_platform_image_accepted": ({"image-after.txt": f"ghcr.io/mkilijanek/artex@{PLATFORM}\n",
                                        "meta.json": json.dumps(dict(json.loads(base()["meta.json"]), accepted_digests=[PINNED, PLATFORM]))},
                                       [], exp("PASS")),
    "digest_platform_image_not_accepted": ({"image-after.txt": f"ghcr.io/mkilijanek/artex@{PLATFORM}\n"}, [], exp("FAIL")),
    # scans of the deterministic pipeline: no tool_result, the count comes from an ok coverage attempt (FULL = the
    # run's port list, the one denominator of the scanned=x/N lines)
    "pipeline_full_scans": ({"scan-ends.txt": scan_ends([400.25, 410.5, 420.75], scanned="FULL")}, [], exp("PASS")),
    "pipeline_full_without_port_list": ({"scan-ends.txt": scan_ends([400.25, 410.5, 420.75], scanned="FULL")},
                                        ["artifacts/actions.log"], exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE")),
    "scope_changed": ({"schedule-check.txt": "scope=changed\nschedule=same\n"}, [], exp("FAIL")),
}


# ---- several runs in one window (owner decision 2026-12-29, variant A) -----------------------------------------------

def run_files(rid, start, minutes, status="partial", groups=52, ends=None, hints="4|3\n", interrupted=3, total=None,
              serial_s=None, conv=None):
    end = start + dt.timedelta(minutes=minutes)
    run = {"id": rid, "schedule_id": 7, "conversation_id": conv if conv is not None else rid + 1000, "status": status,
           "stop_reason": "window_closed" if status == "partial" else "", "started_at": z(start), "finished_at": z(end),
           "complete": status == "complete", "out_of_window": False,
           "counters": {"interrupted": interrupted, "interrupted_not_started": 2, "filtered_hosts": 4 * groups, "tool_calls": 300}}
    d = f"runs/{rid}/"
    return run, {
        d + "run-full.json": json.dumps({"run": run, "artifacts": []}),
        d + "artifacts/actions.log": actions(groups=groups, serial_s=serial_s, start=start, end=end),
        d + "artifacts/summary.md": f"# Run\n- Interrupted at window close: {interrupted} tool calls (2 never started)\n",
        d + "interrupted-total.txt": f"{interrupted if total is None else total}\n",
        d + "context-hints.txt": hints,
        d + "scan-ends.txt": ends if ends is not None else scan_ends([400.25, 410.5, 420.75], start=start),
    }


H = dt.timedelta(hours=1)
M = dt.timedelta(minutes=1)
NY = dt.datetime(2037, 12, 31, 20, 0, 0, tzinfo=dt.timezone.utc)
MULTI_CRON = "0 20,22,0 * * *"  # three slots in the window: 20:00Z, 22:00Z, 00:00Z


def multi(specs, rows_extra=(), drop_rows=(), cron=MULTI_CRON, manual=()):
    """specs: the scheduled runs (with a scheduler line each); manual: finished manual runs, collected like any run of
    the window but with no scheduler line; rows_extra: rows of the run list only."""
    files = {k: v for k, v in base().items() if k not in PER_RUN}
    files["schedule-settings.json"] = json.dumps(dict(SETTINGS, cron=cron))
    rows = []
    for spec in list(specs) + list(manual):
        run, fs = run_files(**spec)
        files.update(fs)
        if run["id"] not in drop_rows:
            rows.append(run)
    rows += list(rows_extra)
    files["runs.json"] = json.dumps(sorted(rows, key=lambda r: -r["id"]))
    meta = json.loads(files["meta.json"])
    meta["collected_runs"] = [r["id"] for r in rows if r["status"] in ("complete", "partial", "failed")]
    files["meta.json"] = json.dumps(meta)
    files["server.log"] = server_log([slot_line(s["start"].replace(second=0, microsecond=0),
                                                at=s["start"] + dt.timedelta(seconds=1)) for s in specs], slots=())
    return files


R1 = dict(rid=5001, start=RUN_START, minutes=110)
R2 = dict(rid=5002, start=RUN_START + 2 * H, minutes=110)
R3 = dict(rid=5003, start=RUN_START + 4 * H, minutes=110)
# an admin run-now after the last measured run (R3 ends 01:50) and inside the window: v0.8.9m refuses one while a run of
# the schedule is active, so it cannot run beside a measured run
ADMIN_RUN_NOW = {"id": 5009, "schedule_id": 7, "status": "complete", "started_at": z(RUN_START + 5 * H + dt.timedelta(minutes=55)),
                 "finished_at": z(RUN_START + 6 * H + dt.timedelta(minutes=10)), "out_of_window": False}
# the same run, collected with its files (the collector collects every finished run of the window)
ADMIN = dict(rid=5009, start=RUN_START + 5 * H + dt.timedelta(minutes=55), minutes=15, status="complete", groups=5)
SKIPPED_R3 = {"id": 5003, "schedule_id": 7, "status": "skipped_overlap", "started_at": z(RUN_START + 4 * H),
              "finished_at": z(RUN_START + 4 * H), "out_of_window": False}

# an expected run without evidence: checks 1, 2 and 4 cannot be PASS; check 3 (server log) is its own
NO_SLOT = exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c4="INCONCLUSIVE")

MULTI = {
    # all three expected runs, each with proven overlap and matching interrupted counts; an admin run-now in the window
    # that matches no slot is excluded
    "multi_all_slots_pass": (multi([R1, R2, R3], manual=[ADMIN]), exp("PASS"), {}),
    # one of the runs failed: it is included in every check and fails the night
    "multi_one_failed_run": (multi([R1, dict(R2, status="failed"), R3]), exp("FAIL"), {}),
    # the third slot has no run row at all
    "multi_missing_slot": (multi([R1, R2, R3], drop_rows=[5003]), NO_SLOT, {}),
    # the third slot was refused (skipped_overlap)
    "multi_skipped_slot": (multi([R1, R2], rows_extra=[SKIPPED_R3]), NO_SLOT, {}),
    # two run intervals overlap by 1 h (20:00-23:00 and 22:00-01:00; v0.8.9m refuses a second active run of a schedule,
    # so this only tests the arithmetic): run time is their union, 300 min, not the 360 min sum. 2 x 250 executed scans:
    # 500 / 300 min = 100/h PASS, where dividing by the sum (83.3/h) would wrongly FAIL
    "multi_union_overlapping_runs": (multi([dict(R1, minutes=180, groups=62), dict(R2, minutes=180, groups=62)],
                                           cron="0 20,22 * * *"), exp("PASS"),
                                     {"2": {"union_minutes": 300.0, "sum_run_minutes": 360.0, "executed_scans": 500,
                                            "union_per_hour": 100.0}}),
    # 2 x 222 executed scans over the same union: 88.8/h < 94.04/h
    "multi_union_below_threshold": (multi([dict(R1, minutes=180, groups=55), dict(R2, minutes=180, groups=55)],
                                          cron="0 20,22 * * *"), exp("FAIL", c2="FAIL"),
                                    {"2": {"union_minutes": 300.0, "executed_scans": 444}}),
    # overlap proven in one run, the other ran serially: never PASS
    "multi_overlap_one_serial": (multi([R1, dict(R2, hints="1|3\n", serial_s=25, ends=scan_ends([400, 650, 900, 1150], start=R2["start"])), R3]),
                                 exp("FAIL", c1="FAIL"), {}),
    # overlap in one run, the other's end times do not prove it: INCONCLUSIVE
    "multi_overlap_one_unproven": (multi([R1, dict(R2, ends=scan_ends([400, 650, 900, 1150], start=R2["start"])), R3]),
                                   exp("INCONCLUSIVE", c1="INCONCLUSIVE"), {}),
    # G3 M1: every scan-end row of one run lacks its scanned count (dropped as missing data): that run is not "too few
    # scans" but unknown, so another run's proof cannot make the night PASS check 1
    "multi_one_run_scan_ends_without_count": (multi([R1, dict(R2, ends=scan_ends([400.25, 410.5, 420.75], scanned="", start=R2["start"])), R3]),
                                              exp("INCONCLUSIVE", c1="INCONCLUSIVE"), {}),
    # a run with fewer than 2 usable scans neither proves nor blocks overlap; the others prove it
    "multi_one_run_too_few_scans": (multi([R1, dict(R2, ends=scan_ends([400.25], start=R2["start"])), R3]), exp("PASS"), {}),
    # the interrupted counter of one run does not match its stored results
    "multi_interrupted_mismatch_one_run": (multi([R1, dict(R2, total=2), R3]), exp("FAIL", c4="FAIL"), {}),
    # the window given to the collector ends early and would drop the third slot, whose run is missing: the window must
    # be the schedule's own occurrence, else INCONCLUSIVE (a narrower window must never hide a missing run)
    "window_narrower_than_schedule": (dict(multi([R1, R2, R3], drop_rows=[5003]),
                                           **{"meta.json": json.dumps(dict(json.loads(base()["meta.json"]), collected_runs=[5001, 5002],
                                                                           window_end="2037-12-29T23:30:00+00:00"))}),
                                      exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # a window opening in the morning and ending next morning (08:00-03:00 UTC): night 29/30 is the occurrence that
    # starts on the 29th, as asm/window.go and the preflight print it; its evening and after-midnight slots are expected
    "window_morning_start_crosses_midnight": (dict(multi([R1, R2, R3]), **{
        "schedule-settings.json": json.dumps(dict(SETTINGS, cron=MULTI_CRON, window_start="08:00", window_end="03:00")),
        "meta.json": json.dumps(dict(json.loads(base()["meta.json"]), collected_runs=[5001, 5002, 5003],
                                     window_start="2037-12-29T08:00:00Z", window_end="2037-12-30T03:00:00Z")),
        "preflight.txt": window_line(1, dt.datetime(2037, 12, 29, 8, 0, tzinfo=dt.timezone.utc), hours=19) +
                         "RESULT night 1 preflight: PASS (0 fail, 0 warn). Report: x\n"}), exp("PASS"), {}),
    # the same schedule with the next day's occurrence given (the old noon rule's choice): the night's runs are not in
    # it, its slots are missing: never PASS
    "window_morning_start_wrong_day": (dict(multi([R1, R2, R3]), **{
        "schedule-settings.json": json.dumps(dict(SETTINGS, cron=MULTI_CRON, window_start="08:00", window_end="03:00")),
        "meta.json": json.dumps(dict(json.loads(base()["meta.json"]), collected_runs=[],
                                     window_start="2037-12-30T08:00:00Z", window_end="2037-12-31T03:00:00Z"))}),
        exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # night 3 across New Year: slots on 31.12 and 01.01, a slot at 00:00Z just after midnight
    "new_year_night_3": (dict(multi([dict(R1, start=NY), dict(R2, start=NY + 2 * H), dict(R3, start=NY + 4 * H)],
                                    cron="0 20,22,0 * * *"), **{
        "meta.json": json.dumps(dict(json.loads(base()["meta.json"]), night=3, collected_runs=[5001, 5002, 5003],
                                     window_start="2037-12-31T20:00:00+00:00", window_end="2038-01-01T02:30:00+00:00",
                                     collected_at="2038-01-01T06:00:00Z")),
        "preflight.txt": "".join(map(window_line, (1, 2, 3))) +
                         "RESULT night 3 preflight: PASS (0 fail, 0 warn). Report: x\n"}), exp("PASS"), {}),
    # one run not finished yet: the night is NOT_RUN until collected again
    "multi_one_still_running": (multi([R1, R2, dict(R3, status="running")]),
                                exp("NOT_RUN", c1="NOT_RUN", c2="NOT_RUN", c3="NOT_RUN", c4="NOT_RUN"), {}),
}


# ---- regressions of the 2026-12-29 independent review --------------------------------------------------------------

def later(spec, seconds):
    return dict(spec, start=spec["start"] + dt.timedelta(seconds=seconds))


def patch(files, name, fn):
    """files with fn applied to the text of one of them."""
    return dict(files, **{name: fn(files[name])})


def patch_run(files, rid, **kw):
    def fn(body):
        j = json.loads(body)
        j["run"].update(kw)
        return json.dumps(j)
    return patch(files, f"runs/{rid}/run-full.json", fn)


def patch_meta(files, **kw):
    return patch(files, "meta.json", lambda body: json.dumps(dict(json.loads(body), **kw)))


def patch_both(files, rid, **kw):
    """patch_run, and the same change in the run's row of runs.json, so both API answers agree."""
    def fn(body):
        rows = json.loads(body)
        for r in rows:
            if r.get("id") == rid:
                r.update(kw)
        return json.dumps(rows)
    return patch(patch_run(files, rid, **kw), "runs.json", fn)


def three(**r2):
    return multi([R1, dict(R2, **r2), R3])


def without(files, name):
    return {k: v for k, v in files.items() if k != name}


def ends2(offsets=(400.25, 410.5, 420.75), **kw):
    return scan_ends(list(offsets), start=R2["start"], **kw)


SKIP_AFTER_MANUAL = dict(SKIPPED_R3, id=5010, started_at=z(R3["start"] + dt.timedelta(seconds=4)))
TWO_LINES = (RUN_START, RUN_START + 2 * H)  # the scheduler started only the first two slots
C1 = exp("INCONCLUSIVE", c1="INCONCLUSIVE")
C2 = exp("INCONCLUSIVE", c2="INCONCLUSIVE")
C3 = exp("INCONCLUSIVE", c3="INCONCLUSIVE")
C4 = exp("INCONCLUSIVE", c4="INCONCLUSIVE")
LOG2 = "runs/5002/artifacts/actions.log"
CUT = "[actions.log is at its size cap; later lines were dropped]\n"
NIGHT2_PREFLIGHT = base()["preflight.txt"].replace("RESULT night 1", "RESULT night 2")
NIGHT2 = dt.timedelta(days=1)


def night2(files):
    return dict(patch_meta(files, night=2), **{"preflight.txt": NIGHT2_PREFLIGHT})


REGRESSIONS = {
    # 1: a hand-started run 1 s after the slot, the scheduler's skipped_overlap row 4 s after it: the slot was skipped
    "manual_hides_skip": (multi([R1, R2, later(R3, 1)], rows_extra=[SKIP_AFTER_MANUAL]), NO_SLOT,
                          {"1": {"runs_evaluated": 2}}),
    # 2: no scheduler row for the third slot; a hand-started run 4 minutes later is not the slot's run
    "manual_replaces_missing": (multi([R1, R2, later(R3, 240)]), NO_SLOT, {"1": {"runs_evaluated": 2}}),
    # 2: the same within the tolerance, but the server log has no "run started" line for the slot
    "manual_in_bound_no_log_line": (dict(multi([R1, R2, later(R3, 10)]), **{"server.log": server_log(slots=TWO_LINES)}),
                                    NO_SLOT, {"1": {"runs_evaluated": 2}}),
    # 2: a scheduled run that failed at its start ("start failed" line) is still the slot's run: FAIL stays FAIL
    "scheduled_start_failed": (dict(multi([R1, R2, dict(R3, status="failed")]), **{
        "server.log": server_log([slot_line(R3["start"], "start failed: x")], slots=TWO_LINES)}), exp("FAIL"), {}),
    # 3: an empty server log, or one without a line from inside the window, proves no zero
    "serverlog_empty": (dict(multi([R1, R2, R3]), **{"server.log": ""}), C3, {}),
    "serverlog_outside_window": (dict(multi([R1, R2, R3]), **{
        "server.log": f"{z(RUN_START - H)} [asm] scheduler tick\n"}), C3, {}),
    # 4: actions.log of an executed run that is empty, cut or has unreadable lines is incomplete evidence
    "actionslog_empty": (dict(three(minutes=5, ends=""), **{LOG2: ""}), C2, {}),
    "actionslog_cut": (patch(three(), LOG2, lambda b: b + CUT), C2, {}),
    "actionslog_binary": (dict(three(minutes=5, ends=""), **{LOG2: "\x00garbage\n"}), C2, {}),
    "actionslog_one_bad_line": (patch(three(), LOG2, lambda b: b + "not a log line\n"), C2, {}),
    "actionslog_bad_time": (patch(three(), LOG2, lambda b: b + "2037-13-45T99:00:00Z tool=asm_port_scan ok x\n"), C2, {}),
    # 5: a run is "n/a" for check 1 only when no scan end line was dropped and its hints were collected
    "ends_inconsistent_R2": (three(ends=ends2(spread=0.5)), C1, {}),
    "ends_noscanned_R2": (three(ends=ends2(scanned="")), C1, {}),
    "ends_garbage_R2": (three(ends="ERROR\n"), C1, {}),
    "ends_conflicting_R2": (three(ends=ends2((400.25,)) + ends2((410.5,))), C1, {}),
    "ends_FULL_mixed_denoms": (patch(three(ends=ends2(scanned="FULL")), LOG2,
                                     lambda b: b.replace("scanned=1000/1000", "scanned=1001/1001")), C1, {}),
    "no_hints_no_ends_R2": (without(three(ends=""), "runs/5002/context-hints.txt"), C1, {}),
    # 6: a counter that is null or not a number: no crash, check 4 cannot be PASS
    "counter_null": (patch_run(three(), 5002, counters={"interrupted": None}), C4, {}),
    "counter_str": (patch_run(three(), 5002, counters={"interrupted": "x"}), C4, {}),
    "counter_ns_null": (patch_run(three(), 5002, counters={"interrupted": 3, "filtered_hosts": None}), C4, {}),
    "counter_mismatch_stays_fail": (patch_run(three(total=2), 5002, counters={"interrupted": 3, "tool_calls": "x"}),
                                    exp("FAIL", c4="FAIL"), {}),
    # 7: a run without positive run time must not add scans to the rate
    "zero_len_run_scans": (patch_both(multi([R1, R2, dict(R3, groups=20)]), 5003, finished_at=z(R3["start"])), C2, {}),
    # 8: free text of the run record is not published (the self-test greps the summary for it)
    "leak_label": (patch_both(three(), 5002, stop_reason="srv-db01"), exp("PASS"), {}),
    # owner decision 2026-12-29: the run list (runs.json) and the run record (run-full.json) must agree for every
    # expected run; a mismatch makes that slot INCONCLUSIVE, never PASS
    "crosscheck_status_differs": (patch_run(three(), 5002, status="failed"), NO_SLOT, {}),
    "crosscheck_finished_differs": (patch_run(three(), 5002, finished_at=z(R2["start"] + dt.timedelta(minutes=100))), NO_SLOT, {}),
    "crosscheck_started_same_instant": (patch_run(three(), 5002, started_at=R2["start"].strftime("%Y-%m-%dT%H:%M:%S+00:00")),
                                        exp("PASS"), {}),
    "crosscheck_stop_reason_differs": (patch_run(three(), 5002, stop_reason="stopped"), NO_SLOT, {}),
    "crosscheck_conversation_differs": (patch_run(three(), 5002, conversation_id=99), NO_SLOT, {}),
    "crosscheck_schedule_differs": (patch_run(three(), 5002, schedule_id=8), NO_SLOT, {}),
    # the run record's status differs from the run list's: the cross-check stops it, and the value is still not printed
    "leak_status": (patch_run(three(), 5002, status="srv-db02"), NO_SLOT, {}),
    # owner decision 2026-12-29, manual runs: excluded from slots and throughput; INCONCLUSIVE when one ran at the same
    # time as a measured run (R1 20:00-21:50, R2 22:00-23:50, R3 00:00-01:50)
    "manual_overlaps_measured": (multi([R1, R2, R3], manual=[dict(ADMIN, start=RUN_START + 2 * H + 30 * M, minutes=20)]),
                                 C2, {"2": {"manual_runs_overlapping": 1}}),
    # M2: in a gap it does not affect throughput (it is listed in the report: the self-test greps the summary)
    "manual_in_gap": (multi([R1, R2, R3], manual=[dict(ADMIN, start=RUN_START + 1 * H + 51 * M, minutes=7)]),
                      exp("PASS"), {"2": {"manual_runs_overlapping": 0}}),
    # ends exactly when R2 starts: the times only touch
    "manual_touches_measured": (multi([R1, R2, R3], manual=[dict(ADMIN, start=RUN_START + 1 * H + 51 * M, minutes=9)]),
                                exp("PASS"), {"2": {"manual_runs_overlapping": 0}}),
    # still running (no end) since before R2 started: overlapping, and its accounting is not known (M1)
    "manual_running_from_gap": (multi([R1, R2, R3], rows_extra=[dict(ADMIN_RUN_NOW, status="running", finished_at=None,
                                                                    started_at=z(RUN_START + 1 * H + 51 * M))]),
                                exp("INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"),
                                {"2": {"manual_runs_overlapping": 1}, "3": {"manual_run_end_unknown": True}}),
    "manual_failed_overlaps": (multi([R1, R2, R3], manual=[dict(ADMIN, status="failed", start=RUN_START + 30 * M, minutes=10)]),
                               exp("INCONCLUSIVE", c2="INCONCLUSIVE", c4="INCONCLUSIVE"), {"2": {"manual_runs_overlapping": 1}}),
    # an end that cannot be read is no end: it may reach into a later measured run (and the run list and the run
    # record then differ: M1 INCONCLUSIVE too)
    "manual_end_unreadable": (patch(multi([R1, R2, R3], manual=[dict(ADMIN, start=RUN_START + 1 * H + 51 * M, minutes=7)]),
                                    "runs.json", lambda b: b.replace(z(RUN_START + 1 * H + 58 * M), "x")),
                              exp("INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"),
                              {"2": {"manual_runs_overlapping": 1}, "3": {"manual_run_end_unknown": True, "log_period_complete": False}}),
    # a skipped row of a manual start is no run
    "manual_skipped_row": (multi([R1, R2, R3], rows_extra=[dict(ADMIN_RUN_NOW, status="skipped_overlap", started_at=z(RUN_START + 30 * M),
                                                               finished_at=z(RUN_START + 30 * M))]),
                           exp("PASS"), {"2": {"manual_runs_overlapping": 0}}),
    # M1: stability (checks 3 and 4) covers manual runs. Its interrupted counter differs from its stored results: FAIL
    "manual_interrupted_mismatch": (multi([R1, R2, R3], manual=[dict(ADMIN, total=2)]), exp("FAIL", c4="FAIL"), {}),
    # its deadline error is a check 3 FAIL (the window-wide count)
    "manual_deadline_error": (patch(multi([R1, R2, R3], manual=[ADMIN]), "server.log", lambda b: b + (
        f"{z(ADMIN['start'] + 5 * M)} [asm] run=5009 counters: context deadline exceeded\n")), exp("FAIL", c3="FAIL"), {}),
    # stopped, with its accounting in order: no FAIL by itself, but not explained either
    "manual_stopped": (patch_both(multi([R1, R2, R3], manual=[ADMIN]), 5009, stop_reason="stopped"),
                       exp("INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # its record was not collected
    "manual_record_missing": ({k: v for k, v in multi([R1, R2, R3], manual=[ADMIN]).items() if k != "runs/5009/run-full.json"},
                              exp("INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # its run list row and run record differ
    "manual_record_differs": (patch_run(multi([R1, R2, R3], manual=[ADMIN]), 5009, status="partial"),
                              exp("INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # unmatched failed and running rows without collected records: both unexplained (M1; was PASS before M1). The
    # running one started after the last measured run, so throughput is not affected; its end is not known, so the log
    # margin after it is not either (G2 C1 on #811: check 3 INCONCLUSIVE)
    "unmatched_failed_and_running": (multi([R1, R2, R3], rows_extra=[dict(ADMIN_RUN_NOW, status="failed"),
                                     dict(ADMIN_RUN_NOW, id=5011, status="running", finished_at=None)]),
                                     exp("INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"),
                                     {"2": {"manual_runs_overlapping": 0}, "3": {"manual_run_end_unknown": True}}),
    # G2 C1 on #811 (M4 with M1): the margin follows a manual run that ends after the window and after every measured
    # run (ADMIN 01:55-02:40 against window end 02:30 and R3 end 01:50: margin end 02:45)
    "manual_end_margin_1s_early": (patch_meta(multi([R1, R2, R3], manual=[dict(ADMIN, minutes=45)]), log_since="2037-12-29T20:00:00Z",
                                              log_until="2037-12-30T02:45:00Z", collected_at="2037-12-30T02:44:59Z"),
                                   C3, {"3": {"log_period_complete": False}}),
    "manual_end_margin_exact": (patch_meta(multi([R1, R2, R3], manual=[dict(ADMIN, minutes=45)]), log_since="2037-12-29T20:00:00Z",
                                           log_until="2037-12-30T02:45:00Z", collected_at="2037-12-30T02:45:00Z"),
                                exp("PASS"), {"3": {"log_period_complete": True}}),
    # log_until short of the manual run's margin, though past the measured runs' and the window's
    "manual_end_margin_until_short": (patch_meta(multi([R1, R2, R3], manual=[dict(ADMIN, minutes=45)]), log_since="2037-12-29T20:00:00Z",
                                                 log_until="2037-12-30T02:44:59Z"),
                                      C3, {"3": {"log_period_complete": False}}),
    # M3: runs of other schedules. One ran at the same time as R2
    "other_overlap": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": [
        {"rows": [{"id": 6003, "status": "complete", "started_at": z(RUN_START + 2 * H + 10 * M), "finished_at": z(RUN_START + 2 * H + 40 * M)}]}]})}),
                      C2, {"2": {"other_schedules_verified": True, "other_schedule_runs_overlapping": 1}}),
    # still running, started before the window
    "other_running": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": [
        {"rows": [{"id": 6003, "status": "running", "started_at": "2037-12-29T19:00:00Z", "finished_at": None}]}]})}),
                      C2, {"2": {"other_schedule_runs_overlapping": 1}}),
    "other_none": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": []})}),
                   exp("PASS"), {"2": {"other_schedules_verified": True, "other_schedule_runs_overlapping": 0}}),
    # concurrency cannot be verified: the file is missing, incomplete or malformed, or a list was cut after the window start
    "other_missing": ({k: v for k, v in multi([R1, R2, R3]).items() if k != "other-runs.json"}, C2,
                      {"2": {"other_schedules_verified": False}}),
    "other_incomplete": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps(dict(OTHER_RUNS, complete=False))}), C2,
                         {"2": {"other_schedules_verified": False}}),
    "other_malformed": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": [{"rows": [1]}]})}),
                        C2, {"2": {"other_schedules_verified": False}}),
    "other_capped_after_window_start": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": [
        {"rows": [{"id": 7000 + i, "status": "skipped_window", "started_at": "2037-12-30T03:00:00Z", "finished_at": "2037-12-30T03:00:00Z"}
                  for i in range(500)]}]})}), C2, {"2": {"other_schedules_verified": False}}),
    "other_capped_reaching_back": (dict(multi([R1, R2, R3]), **{"other-runs.json": json.dumps({"complete": True, "schedules": [
        {"rows": [{"id": 7000 + i, "status": "skipped_window", "started_at": "2037-12-30T03:00:00Z", "finished_at": "2037-12-30T03:00:00Z"}
                  for i in range(499)] + [{"id": 6999, "status": "complete", "started_at": "2037-12-28T20:00:00Z",
                                           "finished_at": "2037-12-28T21:00:00Z"}]}]})}),
                                   exp("PASS"), {"2": {"other_schedules_verified": True}}),
    # 12: the window must be the one the night's preflight lists for this night number
    "night2_same_window": (night2(multi([R1, R2, R3])), exp("INCONCLUSIVE"), {}),
    "night2_own_window": (night2(dict(patch_meta(multi([later(R1, 86400), later(R2, 86400), later(R3, 86400)]),
                                                 window_start="2037-12-30T20:00:00+00:00",
                                                 window_end="2037-12-31T02:30:00+00:00",
                                                 collected_at="2037-12-31T06:00:00Z"),
                                      **{"server.log": server_log(slots=[s + NIGHT2 for s in (
                                          RUN_START, RUN_START + 2 * H, RUN_START + 4 * H)])})), exp("PASS"), {}),
    "preflight_without_windows": (dict(multi([R1, R2, R3]), **{
        "preflight.txt": "RESULT night 1 preflight: PASS (0 fail, 0 warn). Report: x\n"}), exp("INCONCLUSIVE"), {}),
}


# ---- regressions of the re-review: the slot's log line is bound to one row --------------------------------------

SLOTS3 = (RUN_START, RUN_START + 2 * H, RUN_START + 4 * H)


def after(spec, seconds):
    return spec["start"] + dt.timedelta(seconds=seconds)


def two_rows(manual, scheduled, line_at):
    """A hand-started run and the scheduler's own in the third slot; the slot's line is stamped line_at s after it."""
    files = multi([R1, R2, dict(R3, rid=4999, **manual), dict(R3, **scheduled)])
    return dict(files, **{"server.log": server_log([slot_line(R3["start"], at=after(R3, line_at))], slots=TWO_LINES)})


def hand(**kw):
    return dict(dict(start=after(R3, 1), minutes=0.3, groups=1, ends=""), **kw)


def whole_second_line():
    """The line's stamp without a fraction, and the scheduler's run started inside that same second."""
    files = two_rows(hand(), dict(start=after(R3, 20)), 20)
    files["server.log"] = files["server.log"].replace(f"{z(after(R3, 20))[:-1]}.123456789Z", z(after(R3, 20)))
    rows = json.loads(files["runs.json"])
    for r in rows:
        if r["id"] == 5003:
            r["started_at"] = z(after(R3, 20))[:-1] + ".500000Z"
    return dict(files, **{"runs.json": json.dumps(rows)})


REREVIEW = {
    "manual_ok_then_scheduled_failed": (two_rows(hand(), dict(start=after(R3, 20), status="failed"), 21),
                                        exp("FAIL"), {}),
    # owner decision M1 (2026-12-29): a failed manual run is no FAIL, but unexplained: check 4 INCONCLUSIVE (was PASS)
    "manual_failed_then_scheduled_ok": (two_rows(hand(status="failed"), dict(start=after(R3, 20)), 21),
                                        exp("INCONCLUSIVE", c4="INCONCLUSIVE"), {"1": {"runs_evaluated": 3}}),
    # the scheduler's run started more than 5 min late: the slot is missing; the hand run before it never stands in
    "manual_ok_scheduled_beyond_tolerance": (two_rows(hand(), dict(start=after(R3, 360), status="failed"), 361),
                                             NO_SLOT, {"1": {"runs_evaluated": 2}}),
    # the only run started after the slot's line was logged: it is not the run that line reports
    "row_started_after_the_line": (dict(multi([R1, R2, later(R3, 10)]), **{"server.log": server_log(slots=SLOTS3)}),
                                   NO_SLOT, {"1": {"runs_evaluated": 2}}),
    "whole_second_line_is_ambiguous": (whole_second_line(), NO_SLOT, {"1": {"runs_evaluated": 2}}),
    # a late start that the slot's own line confirms is the slot's run
    "scheduled_late_45s_with_line": (multi([R1, R2, later(R3, 45)]), exp("PASS"), {"1": {"runs_evaluated": 3}}),
    "scheduled_late_4min_with_line": (dict(multi([R1, R2, later(R3, 240)]), **{"server.log": server_log(
        [slot_line(R3["start"], at=after(R3, 241))], slots=TWO_LINES)}), exp("PASS"), {"1": {"runs_evaluated": 3}}),
    # every actions.log line ends with a newline: a last line without one was cut
    "actionslog_no_final_newline": (patch(three(), LOG2, lambda b: b[:-1]), C2, {}),
    "actionslog_cut_mid_line": (patch(three(), LOG2, lambda b: b[:b.rindex(" stopped=")]), C2, {}),
    # free text of the environment values is not published (the self-test greps the summary for it)
    "env_free_text": (dict(multi([R1, R2, R3]), **{"asm-env.txt": "ARTEX_ASM_FILTERED_PROBE=srv-db01\n"}), exp("PASS"), {}),
    "settings_not_object": (dict(multi([R1, R2, R3]), **{"schedule-settings.json": "[1]"}),
                            exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE", c3="INCONCLUSIVE", c4="INCONCLUSIVE"), {}),
    # owner decision 2026-12-29, completeness of the log collection period (window 20:00-02:30, last run end 01:50):
    # the collector recorded no period (its log request failed, or an older collector)
    "log_period_missing": (patch_meta(multi([R1, R2, R3]), log_since=None, log_until=None), C3, {"3": {"log_period_complete": False}}),
    # the period starts after the window opened
    "log_period_starts_late": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:01Z", log_until="2037-12-30T06:00:00Z"),
                               C3, {"3": {"log_period_complete": False}}),
    # the period ends at the window end: no tail for late counters writes
    "log_period_no_tail": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z", log_until="2037-12-30T02:30:00Z"),
                           C3, {"3": {"log_period_complete": False}}),
    # exactly the 5 min tail after the window end: complete
    "log_period_tail_exact": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T19:59:00Z", log_until="2037-12-30T02:35:00Z"),
                              exp("PASS"), {"3": {"log_period_complete": True}}),
    # a period asked to reach later than the collection itself reaches only up to the collection
    "log_period_until_after_collection": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z",
                                                     log_until="2037-12-30T09:00:00Z", collected_at="2037-12-30T02:31:00Z"),
                                          C3, {"3": {"log_period_complete": False}}),
    # M4: a collection 1 s before the full margin (02:35) is too early, even when log_until reaches far beyond it
    "log_period_collected_1s_early": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z",
                                                 log_until="2037-12-30T09:00:00Z", collected_at="2037-12-30T02:34:59Z"),
                                      C3, {"3": {"log_period_complete": False}}),
    "log_period_collected_at_margin": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z",
                                                  log_until="2037-12-30T02:35:00Z", collected_at="2037-12-30T02:35:00Z"),
                                       exp("PASS"), {"3": {"log_period_complete": True}}),
    "log_period_until_1s_short": (patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z",
                                             log_until="2037-12-30T02:34:59Z"),
                                  C3, {"3": {"log_period_complete": False}}),
    # a run that ends after the window end needs the tail after its own end
    "log_period_run_past_window": (patch_both(patch_meta(multi([R1, R2, R3]), log_since="2037-12-29T20:00:00Z",
                                                         log_until="2037-12-30T02:40:00Z"),
                                              5003, finished_at=z(RUN_START + 6 * H + dt.timedelta(minutes=38))),
                                   C3, {"3": {"log_period_complete": False}}),
    "log_period_unreadable": (patch_meta(multi([R1, R2, R3]), log_since="yesterday", log_until="2037-12-30T06:00:00Z"),
                              C3, {"3": {"log_period_complete": False}}),
}


def write(root, files):
    for name, body in files.items():
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(body)


def single(changes, removed):
    """The one-run night: base() with the case's changes, the per-run files under runs/4242/, and the API's run list
    (the run's row; a case may give its own runs.json)."""
    files = base()
    files.update(changes)
    for r in removed:
        files.pop(r, None)
    out = {}
    for k, v in files.items():
        out["runs/4242/" + k if k in PER_RUN else k] = v
    if "runs.json" not in out:
        try:
            row = json.loads(out.get("runs/4242/run-full.json", ""))["run"]
        except ValueError:
            row = json.loads(base()["run-full.json"])["run"]
        out["runs.json"] = json.dumps([row])
    return out


def main(out):
    cases = {n: (single(c, r), e, {}) for n, (c, r, e) in CASES.items()}
    cases.update(MULTI)
    cases.update(REGRESSIONS)
    cases.update(REREVIEW)
    for name, (files, expected, data) in cases.items():
        if "meta.json" in files:
            # the log collection period the collector records: by default the window start up to the collection, as the
            # collector asks for; the log-period cases set their own
            m = json.loads(files["meta.json"])
            if isinstance(m, dict) and "log_since" not in m:
                files = dict(files, **{"meta.json": json.dumps(dict(m, log_since=m.get("window_start"), log_until=m.get("collected_at")))})
        d = os.path.join(out, name)
        write(d, files)
        with open(os.path.join(d, "expected.json"), "w", encoding="utf-8") as f:
            json.dump(dict(expected, data=data), f)
    # window-runs input: the window's run, an admin run-now in it, a skipped row, the night before, another schedule
    with open(os.path.join(out, "runs.json"), "w", encoding="utf-8") as f:
        json.dump([
            {"id": 4241, "schedule_id": 7, "status": "partial", "started_at": "2037-12-28T20:00:00Z", "out_of_window": False},
            {"id": 4242, "schedule_id": 7, "status": "partial", "started_at": z(RUN_START), "out_of_window": False},
            {"id": 4243, "schedule_id": 7, "status": "complete", "started_at": "2037-12-29T21:10:00Z", "out_of_window": True},
            {"id": 4245, "schedule_id": 7, "status": "skipped_overlap", "started_at": "2037-12-29T21:30:00Z", "out_of_window": False},
            {"id": 4244, "schedule_id": 8, "status": "complete", "started_at": "2037-12-29T20:30:00Z", "out_of_window": False},
        ], f)


if __name__ == "__main__":
    main(sys.argv[1])
