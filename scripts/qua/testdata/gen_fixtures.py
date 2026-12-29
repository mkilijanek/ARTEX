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
RUN_START = dt.datetime(2026, 12, 29, 21, 0, 0, tzinfo=dt.timezone.utc)
RUN_END = RUN_START + dt.timedelta(minutes=386, seconds=10)


def z(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def host(i):
    return f"host=h{i:03d}.example.test ip=192.0.2.{i % 250 + 1}"


def actions(group=4, every_s=120, groups=190, serial_s=None):
    """Port scans: `groups` groups of `group` FILTERED scans ending in the same second, a group every `every_s` seconds.
    serial_s: instead one FILTERED scan every serial_s seconds (no two in the same second)."""
    L = [f"{z(RUN_START + dt.timedelta(seconds=20))} tool=asm_get_context ok"]
    t0 = RUN_START + dt.timedelta(minutes=1)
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
    L.append(f"{z(RUN_END - dt.timedelta(seconds=5))} tool=asm_port_scan interrupted WINDOW_CLOSED {host(902)} scanned=10/1000 open=0 stopped=WINDOW_CLOSED")
    L.append(f"{z(RUN_END - dt.timedelta(seconds=4))} tool=asm_port_scan interrupted WINDOW_CLOSED not_started")
    L.append(f"{z(RUN_END - dt.timedelta(seconds=4))} tool=asm_port_scan interrupted WINDOW_CLOSED not_started")
    return "\n".join(L) + "\n"


def scan_ends(offsets, scanned=1000, spread=0.0):
    """scan-ends.txt: <call hash>|<min observed_at>|<max observed_at>|<scanned>, one line per scan with open ports,
    ending `offsets` seconds after the run start. With rps_per_host 5 (burst 5) a 1000-port scan dials >= 198 s."""
    base = RUN_START.timestamp()
    return "".join(f"{i:064x}|{base + o:.6f}|{base + o + spread:.6f}|{scanned}\n" for i, o in enumerate(offsets, 1))


SERIAL_ENDS = scan_ends([400, 650, 900, 1150])     # 250 s apart: each dial phase >= 198 s, so no overlap is proven
OVERLAP_ENDS = scan_ends([400.25, 410.5, 420.75])  # 10 s apart: three scans proven at once


def server_log(extra=()):
    L = [f"{z(RUN_START - dt.timedelta(minutes=1))} [asm] scheduler tick",
         f"{z(RUN_START)} [asm] run=4242 started",
         f"{z(RUN_END)} [asm] run=4242 late tool result after finalize: tool=asm_port_scan not started",
         f"{z(RUN_END + dt.timedelta(seconds=2))} [asm] run=4242 finished partial"]
    return "\n".join(list(L) + list(extra)) + "\n"


def base():
    run = {"id": 4242, "schedule_id": 7, "conversation_id": 77, "status": "partial", "stop_reason": "window_closed",
           "started_at": z(RUN_START), "finished_at": z(RUN_END), "complete": False, "out_of_window": False,
           "counters": {"interrupted": 3, "interrupted_not_started": 2, "filtered_hosts": 200, "active_probes": 203, "tool_calls": 260}}
    return {
        "meta.json": json.dumps({"night": 1, "rid": 4242, "select_reason": "", "window_start": "2026-12-29T22:00:00+01:00",
                                 "window_end": "2026-12-30T04:30:00+01:00", "pinned": PINNED,
                                 "collected_at": "2026-12-30T07:00:00Z", "scope_hash": "ab" * 32}),
        "run-full.json": json.dumps({"run": run, "artifacts": []}),
        "artifacts/actions.log": actions(),
        "artifacts/summary.md": "# Run 4242\n- Interrupted at window close: 3 tool calls (2 never started)\n- Filtered hosts (partial port scan): 200\n",
        "server.log": server_log(),
        "server-log-earliest.txt": "2026-12-28T10:00:00.000000000Z\n",
        "interrupted-total.txt": "3\n",
        "context-hints.txt": "4|3\n4|3\n",
        "scan-ends.txt": OVERLAP_ENDS,
        "asm-env.txt": "",
        "image-after.txt": f"ghcr.io/mkilijanek/artex@{PINNED}\n",
        "container-started.txt": "2026-12-28T09:59:00.123456789Z\n",
        "preflight.txt": "PASS  digest: ...\nRESULT night 1 preflight: PASS (0 fail, 0 warn). Report: x\n",
        "schedule-check.txt": "scope=same\nschedule=same\n",
        "schedule-settings.json": json.dumps({"enabled": True, "window_start": "22:00", "window_end": "04:30", "timezone": "Europe/Example",
                                              "limits": {"rps_global": 50, "rps_per_host": 5, "max_conns_per_host": 4, "top_ports": 1000}}),
    }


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
    "rps_per_host_unknown": ({"schedule-settings.json": json.dumps({"limits": {"rps_global": 50}})}, [],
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
    "log_does_not_cover_run": ({"server-log-earliest.txt": "2026-12-29T23:00:00Z\n"}, [], exp("INCONCLUSIVE", c3="INCONCLUSIVE")),
    "server_log_missing": ({}, ["server.log"], exp("INCONCLUSIVE", c3="INCONCLUSIVE")),
    "interrupted_mismatch": ({"interrupted-total.txt": "2\n"}, [], exp("FAIL", c4="FAIL")),
    "interrupted_match_zero": ({"run-full.json": runs_with(counters={"interrupted_not_started": 0}), "interrupted-total.txt": "0\n"}, [],
                               exp("PASS")),
    "interrupted_not_collected": ({}, ["interrupted-total.txt"], exp("INCONCLUSIVE", c4="INCONCLUSIVE")),
    "no_conversation": ({"run-full.json": runs_with(conversation_id=None)}, [], exp("INCONCLUSIVE", c4="INCONCLUSIVE")),
    "actions_log_missing": ({}, ["artifacts/actions.log"], exp("INCONCLUSIVE", c2="INCONCLUSIVE")),  # check 1 needs no actions.log
    "not_run_no_run": ({"meta.json": json.dumps({"night": 2, "rid": None, "select_reason": "no run of the schedule started in tonight's window",
                                                 "window_start": "2026-12-30T22:00:00+01:00", "window_end": "2026-12-31T04:30:00+01:00",
                                                 "pinned": PINNED})},
                       ["run-full.json"], exp("NOT_RUN", c1="NOT_RUN", c2="NOT_RUN", c3="NOT_RUN", c4="NOT_RUN")),
    "not_run_still_running": ({"run-full.json": runs_with(status="running", finished_at=None)}, [],
                              exp("NOT_RUN", c1="NOT_RUN", c2="NOT_RUN", c3="NOT_RUN", c4="NOT_RUN")),
    "digest_changed": ({"image-after.txt": f"ghcr.io/mkilijanek/artex@{OTHER}\n"}, [], exp("FAIL")),
    "container_restarted": ({"container-started.txt": "2026-12-29T23:30:00Z\n"}, [], exp("FAIL")),
    "preflight_missing": ({}, ["preflight.txt"], exp("INCONCLUSIVE")),
    "run_record_unreadable": ({"run-full.json": ""}, [], exp("INCONCLUSIVE", c1="INCONCLUSIVE", c2="INCONCLUSIVE",
                                                              c3="INCONCLUSIVE", c4="INCONCLUSIVE")),
    "stopped_by_operator": ({"run-full.json": runs_with(stop_reason="stopped")}, [], exp("FAIL")),
    "started_late": ({"meta.json": json.dumps(dict(json.loads(base()["meta.json"]), window_start="2026-12-29T21:30:00+01:00"))}, [],
                     exp("INCONCLUSIVE")),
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


def write(root, files):
    for name, body in files.items():
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(body)


def main(out):
    for name, (changes, removed, expected) in CASES.items():
        d = os.path.join(out, name)
        files = base()
        files.update(changes)
        for r in removed:
            files.pop(r, None)
        write(d, files)
        with open(os.path.join(d, "expected.json"), "w", encoding="utf-8") as f:
            json.dump(expected, f)
    # select-run input: three runs, one in tonight's window, one admin run-now in it, one of another schedule
    with open(os.path.join(out, "runs.json"), "w", encoding="utf-8") as f:
        json.dump([
            {"id": 4241, "schedule_id": 7, "status": "partial", "started_at": "2026-12-28T21:00:00Z", "out_of_window": False},
            {"id": 4242, "schedule_id": 7, "status": "partial", "started_at": z(RUN_START), "out_of_window": False},
            {"id": 4243, "schedule_id": 7, "status": "complete", "started_at": "2026-12-29T22:10:00Z", "out_of_window": True},
            {"id": 4245, "schedule_id": 7, "status": "skipped_overlap", "started_at": "2026-12-29T22:30:00Z", "out_of_window": False},
            {"id": 4244, "schedule_id": 8, "status": "complete", "started_at": "2026-12-29T21:30:00Z", "out_of_window": False},
        ], f)


if __name__ == "__main__":
    main(sys.argv[1])
