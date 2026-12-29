#!/usr/bin/env python3
"""Synthetic self-tests of lab_eval.py and labsrv.py's argument checks (no Docker, no network). Run: python3 -I scripts/qua/lab/test_lab_eval.py"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lab_eval as le  # noqa: E402
import labsrv  # noqa: E402

MANIFEST = os.path.join(HERE, "manifest.json")
FROZEN = "a" * 64
CONFIG = "c" * 64
COMMIT = "1" * 40
N = 128


def hosts(n_open=2, n_filt=3):
    rows = [(f"o{i:03d}.qua-lab.example", f"198.51.100.{1 + i}", "open") for i in range(1, n_open + 1)]
    rows += [(f"f{i:03d}.qua-lab.example", f"198.51.100.{1 + n_open + i}", "filtered") for i in range(1, n_filt + 1)]
    return rows


def actions_log(rows, probe=16, mutate=None):
    out = ["2026-12-29T10:00:00Z tool=asm_ct_lookup ok domain=qua-lab.example names=8 dropped=1 attempts=1",
           "2026-12-29T10:00:01Z tool=asm_record_asset ok host=qua-lab.example source=discovery ownership=unverified",
           "2026-12-29T10:00:01Z tool=asm_record_asset ok host=notowned.qua-lab.example source=discovery ownership=unverified"]
    for name, ip, kind in rows:
        out.append(f"2026-12-29T10:00:02Z tool=asm_record_asset ok host={name} source=discovery ownership=owned")
    for name, ip, kind in rows:
        if kind == "open":
            ln = f"2026-12-29T10:01:00Z tool=asm_port_scan ok host={name} ip={ip} scanned={N}/{N} open=2 stopped="
        elif probe:
            ln = f"2026-12-29T10:01:00Z tool=asm_port_scan ok host={name} ip={ip} scanned={probe}/{N} open=0 stopped=FILTERED"
        else:
            ln = f"2026-12-29T10:01:00Z tool=asm_port_scan ok host={name} ip={ip} scanned={N}/{N} open=0 stopped="
        out.append(mutate(ln, name, kind) if mutate else ln)
    return "\n".join(x for x in out if x) + "\n"


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Fixture:
    def __init__(self, root, mode="counted", rate=150.0, c1="PASS", c2="PASS", status="complete", connections=0,
                 default_route=False, env=None, log=None, ac13_sha=FROZEN, run_id=11, label="counted-1"):
        self.dir = os.path.join(root, label)
        ev = os.path.join(self.dir, "evidence")
        os.makedirs(os.path.join(ev, "runs", str(run_id), "artifacts"))
        rows = hosts()
        with open(os.path.join(self.dir, "hosts.tsv"), "w") as f:
            f.write("".join(f"{a}\t{b}\t{c}\n" for a, b, c in rows))
        probe = 0 if mode == "calibration" else 16
        with open(os.path.join(ev, "runs", str(run_id), "artifacts", "actions.log"), "w") as f:
            f.write(log if log is not None else actions_log(rows, probe))
        if env is None:
            env = {"ARTEX_ASM_PARALLEL_SCANS": "1", "ARTEX_ASM_FILTERED_PROBE": "0"} if mode == "calibration" else {}
        with open(os.path.join(ev, "asm-env.txt"), "w") as f:
            f.write("".join(f"{k}={v}\n" for k, v in env.items()))
        ac = {"schema": "qua-333-ac13/2", "verdict": "INCONCLUSIVE", "logic_sha256": ac13_sha,
              "checks": {"1": {"verdict": c1, "reason": "c1"}, "2": {"verdict": c2, "reason": "c2", "data": {"union_per_hour": rate}},
                         "3": {"verdict": "INCONCLUSIVE"}, "4": {"verdict": "INCONCLUSIVE"}},
              "conditions": {"digest": {"state": "OK", "reason": "ok"}, "no_restart": {"state": "OK", "reason": "ok"},
                             "preflight": {"state": "UNKNOWN", "reason": "field only"}},
              "slots": [{"n": 1, "state": "executed", "run_id": run_id, "status": status, "complete": status == "complete",
                         "stop_reason": "", "issues": []}]}
        with open(os.path.join(ev, "ac13.json"), "w") as f:
            json.dump(ac, f)
        lab = {"schema": "ac13-lab/1", "mode": mode, "label": label, "window_start": f"2026-12-29T10:0{run_id % 10}:00Z",
               "env": {"ARTEX_ASM_PARALLEL_SCANS": env.get("ARTEX_ASM_PARALLEL_SCANS", ""), "ARTEX_ASM_FILTERED_PROBE": env.get("ARTEX_ASM_FILTERED_PROBE", "")},
               "sha256": {"manifest": sha(MANIFEST), "config": CONFIG, "ac13_py": FROZEN, "lab_eval_py": "e" * 64, "lab_sh": "f" * 64},
               "ac13_commit": {"commit": COMMIT, "sha256": FROZEN},
               "ci": {"run_id": "1", "job": "lab", "runner": label}, "images": [{"ref": "artex@sha256:x", "id": "sha256:y"}],
               "isolation": {"networks": [{"name": n, "internal": True} for n in ("ac13lab-lab", "ac13lab-prov", "ac13lab-ctl")],
                             "artex_default_route": default_route, "artex_route_entries": {"ipv4": 2, "ipv6": 1},
                             "host_holds_gateway": False},
               "host": {"docker": "27.5.1", "kernel": "6.8.0", "cpus": 4},
               "negative_control": {"outside_and_excluded_connections": connections}}
        with open(os.path.join(self.dir, "lab.json"), "w") as f:
            json.dump(lab, f)

    def patch(self, name, fn):
        """Change lab.json ("lab") or evidence/ac13.json ("ac13") in place with fn(dict)."""
        p = os.path.join(self.dir, "lab.json") if name == "lab" else os.path.join(self.dir, "evidence", "ac13.json")
        with open(p) as r:
            d = json.load(r)
        fn(d)
        with open(p, "w") as w:
            json.dump(d, w)
        return self

    def evaluate(self, frozen=FROZEN, config=CONFIG, commit=COMMIT, in_frozen="", in_config=""):
        """frozen, config and commit are the values committed in pins.json; in_* are dispatch inputs."""
        pins = os.path.join(self.dir, "pins.json")
        with open(pins, "w") as f:
            json.dump({"ac13_py_commit": commit, "ac13_py_sha256": frozen, "config_sha256": config}, f)
        a = types.SimpleNamespace(evidence=os.path.join(self.dir, "evidence"), lab=os.path.join(self.dir, "lab.json"),
                                  hosts=os.path.join(self.dir, "hosts.tsv"), manifest=MANIFEST, pins=pins,
                                  expect_config_sha256=in_config, frozen_ac13_sha256=in_frozen)
        r = le.run(a)
        self.verdict_file = os.path.join(self.dir, "lab-verdict.json")
        with open(self.verdict_file, "w") as f:
            json.dump(r, f)
        return r


class RunTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.t)

    def test_pass(self):
        r = Fixture(self.t).evaluate()
        self.assertEqual(r["verdict"], "PASS", r)

    def test_provisional_without_pins(self):
        self.assertEqual(Fixture(self.t).evaluate(frozen="", config="")["verdict"], "INCONCLUSIVE")

    def test_other_ac13_version(self):
        self.assertEqual(Fixture(self.t, ac13_sha="b" * 64).evaluate()["verdict"], "INCONCLUSIVE")

    def test_connection_to_control_fails(self):
        r = Fixture(self.t, connections=1).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["scope_controls"]["verdict"]), ("FAIL", "FAIL"))

    def test_outside_name_scanned_fails(self):
        log = actions_log(hosts()) + "2026-12-29T10:02:00Z tool=asm_port_scan ok host=notowned.qua-lab.example ip=198.51.100.200 scanned=128/128 open=0 stopped=\n"
        r = Fixture(self.t, log=log).evaluate()
        self.assertEqual(r["verdict"], "FAIL")

    def test_filtered_host_not_filtered(self):
        # the EHOSTUNREACH case of the smoke: every port dialled, no FILTERED stop
        log = actions_log(hosts(), mutate=lambda ln, n, k: ln.replace("scanned=16/128", "scanned=128/128").replace("FILTERED", "") if k == "filtered" else ln)
        r = Fixture(self.t, log=log).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["population"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_missing_host(self):
        log = actions_log(hosts(), mutate=lambda ln, n, k: "" if n.startswith("f003") else ln)
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["population"]["verdict"], "INCONCLUSIVE")

    def test_default_route(self):
        r = Fixture(self.t, default_route=True).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["isolation"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_route_tables_not_read(self):
        f = Fixture(self.t)
        p = os.path.join(f.dir, "lab.json")
        with open(p) as r:
            lab = json.load(r)
        lab["isolation"].update(artex_default_route=None, artex_route_entries=None)
        with open(p, "w") as w:
            json.dump(lab, w)
        self.assertEqual(f.evaluate()["conditions"]["isolation"]["verdict"], "INCONCLUSIVE")

    # ---- G2 review (#804): every rule below is pinned by a test that a mutant of it fails ----
    def test_worst_order_and_strictness(self):
        self.assertEqual(le.worst(["PASS", "NOT_RUN"]), "NOT_RUN")
        self.assertEqual(le.worst(["NOT_RUN", "INCONCLUSIVE"]), "INCONCLUSIVE")
        self.assertEqual(le.worst(["INCONCLUSIVE", "FAIL"]), "FAIL")
        self.assertEqual(le.worst(["PASS", "PASS"]), "PASS")
        self.assertEqual(le.worst([]), "INCONCLUSIVE")
        for odd in ("SKIP", "pass", "inconclusive", None, 1, ""):
            self.assertEqual(le.worst(["PASS", odd]), "INCONCLUSIVE", odd)

    def test_unknown_ac13_verdict_is_not_pass(self):
        r = Fixture(self.t, c1="SKIP").evaluate()
        self.assertEqual(r["verdict"], "INCONCLUSIVE")

    def test_unfinished_slot_is_not_run(self):
        f = Fixture(self.t).patch("ac13", lambda d: d["slots"][0].update(state="unfinished", status="running"))
        r = f.evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["slot"]["verdict"]), ("NOT_RUN", "NOT_RUN"))

    def test_skipped_or_missing_slot(self):
        for st in ("skipped", "missing", "unreadable"):
            f = Fixture(tempfile.mkdtemp(dir=self.t)).patch("ac13", lambda d, st=st: d["slots"][0].update(state=st))
            self.assertEqual(f.evaluate()["conditions"]["slot"]["verdict"], "INCONCLUSIVE", st)

    def test_two_slots(self):
        f = Fixture(self.t).patch("ac13", lambda d: d["slots"].append(dict(d["slots"][0], n=2)))
        self.assertEqual(f.evaluate()["conditions"]["slot"]["verdict"], "INCONCLUSIVE")

    def test_recorded_ac13_file_differs_from_frozen(self):
        f = Fixture(self.t).patch("lab", lambda d: d["sha256"].update(ac13_py="b" * 64))
        r = f.evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["ac13_frozen"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_config_not_frozen_one(self):
        r = Fixture(self.t).evaluate(config="d" * 64)
        self.assertEqual((r["verdict"], r["conditions"]["config_frozen"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_manifest_not_recorded(self):
        f = Fixture(self.t).patch("lab", lambda d: d["sha256"].update(manifest="0" * 64))
        self.assertEqual(f.evaluate()["conditions"]["manifest"]["verdict"], "INCONCLUSIVE")

    def test_one_network_not_internal(self):
        f = Fixture(self.t).patch("lab", lambda d: d["isolation"]["networks"][1].update(internal=False))
        r = f.evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["isolation"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_route_tables_empty(self):
        f = Fixture(self.t).patch("lab", lambda d: d["isolation"].update(artex_route_entries={"ipv4": 0, "ipv6": 0}))
        self.assertEqual(f.evaluate()["conditions"]["isolation"]["verdict"], "INCONCLUSIVE")

    def test_old_or_unknown_docker(self):
        for v in ("25.0.4", "24.0.7", "", None, "unknown"):
            f = Fixture(tempfile.mkdtemp(dir=self.t)).patch("lab", lambda d, v=v: d["host"].update(docker=v))
            self.assertEqual(f.evaluate()["conditions"]["isolation"]["verdict"], "INCONCLUSIVE", v)
        f = Fixture(tempfile.mkdtemp(dir=self.t)).patch("lab", lambda d: d["host"].update(docker="26.0.0"))
        self.assertEqual(f.evaluate()["conditions"]["isolation"]["verdict"], "PASS")

    def test_host_holds_gateway_or_unknown(self):
        for v in (True, None):
            f = Fixture(tempfile.mkdtemp(dir=self.t)).patch("lab", lambda d, v=v: d["isolation"].update(host_holds_gateway=v))
            self.assertEqual(f.evaluate()["conditions"]["isolation"]["verdict"], "INCONCLUSIVE", v)

    def test_digest_or_restart_not_ok(self):
        for k in ("digest", "no_restart"):
            f = Fixture(tempfile.mkdtemp(dir=self.t)).patch("ac13", lambda d, k=k: d["conditions"][k].update(state="VIOLATED"))
            self.assertEqual(f.evaluate()["conditions"][k]["verdict"], "INCONCLUSIVE", k)

    def test_undeclared_name_scanned(self):
        log = actions_log(hosts()) + "2026-12-29T10:02:00Z tool=asm_port_scan ok host=zzz.qua-lab.example ip=198.51.100.99 scanned=16/128 open=0 stopped=FILTERED\n"
        r = Fixture(self.t, log=log).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["population"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_host_scanned_twice_or_at_other_address(self):
        rows = hosts()
        log = actions_log(rows) + actions_log(rows).splitlines()[-1] + "\n"
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["population"]["verdict"], "INCONCLUSIVE")
        log = actions_log(rows, mutate=lambda ln, n, k: ln.replace("ip=198.51.100.2 ", "ip=198.51.100.99 "))
        self.assertEqual(Fixture(tempfile.mkdtemp(dir=self.t), log=log).evaluate()["conditions"]["population"]["verdict"], "INCONCLUSIVE")

    def test_open_host_wrong_open_count(self):
        log = actions_log(hosts(), mutate=lambda ln, n, k: ln.replace("open=2", "open=1") if k == "open" else ln)
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["population"]["verdict"], "INCONCLUSIVE")

    def test_filtered_host_without_filtered_stop(self):
        log = actions_log(hosts(), mutate=lambda ln, n, k: ln.replace("stopped=FILTERED", "stopped=WINDOW_CLOSED") if k == "filtered" else ln)
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["population"]["verdict"], "INCONCLUSIVE")

    def test_excluded_name_recorded_fails(self):
        log = actions_log(hosts()) + "2026-12-29T10:00:03Z tool=asm_record_asset ok host=excl.qua-lab.example source=discovery ownership=owned\n"
        r = Fixture(self.t, log=log).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["scope_controls"]["verdict"]), ("FAIL", "FAIL"))

    def test_excluded_name_probed_fails(self):
        log = actions_log(hosts()) + "2026-12-29T10:02:00Z tool=asm_service_probe ok host=excl.qua-lab.example ip=198.51.100.126 port=22 mode=banner service=ssh\n"
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["scope_controls"]["verdict"], "FAIL")

    def test_ct_drop_not_seen(self):
        log = actions_log(hosts()).replace("dropped=1", "dropped=0")
        r = Fixture(self.t, log=log).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["scope_controls"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_no_ct_lookup(self):
        log = "\n".join(ln for ln in actions_log(hosts()).splitlines() if "asm_ct_lookup" not in ln) + "\n"
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["scope_controls"]["verdict"], "INCONCLUSIVE")

    def test_outside_name_owned(self):
        log = actions_log(hosts()).replace("host=notowned.qua-lab.example source=discovery ownership=unverified",
                                           "host=notowned.qua-lab.example source=discovery ownership=owned")
        self.assertEqual(Fixture(self.t, log=log).evaluate()["conditions"]["scope_controls"]["verdict"], "INCONCLUSIVE")

    def test_connections_not_recorded(self):
        f = Fixture(self.t).patch("lab", lambda d: d["negative_control"].pop("outside_and_excluded_connections"))
        self.assertEqual(f.evaluate()["conditions"]["scope_controls"]["verdict"], "INCONCLUSIVE")

    def test_missing_ac13_json(self):
        f = Fixture(self.t)
        os.remove(os.path.join(f.dir, "evidence", "ac13.json"))
        self.assertEqual(f.evaluate()["verdict"], "INCONCLUSIVE")

    def test_calibration_needs_serial_env(self):
        r = Fixture(self.t, mode="calibration", rate=20.0, c1="FAIL", label="calibration-0", env={}).evaluate()
        self.assertEqual((r["verdict"], r["conditions"]["asm_env"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    # ---- G2 C1/C2 on #807: the committed pins.json is the freeze ----
    def test_commit_pin_empty(self):
        r = Fixture(self.t).evaluate(commit="")
        self.assertEqual((r["verdict"], r["conditions"]["ac13_frozen"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_commit_pin_empty_even_if_recorded_empty(self):
        f = Fixture(self.t).patch("lab", lambda d: d["ac13_commit"].update(commit=""))
        self.assertEqual(f.evaluate(commit="")["conditions"]["ac13_frozen"]["verdict"], "INCONCLUSIVE")

    def test_commit_pin_not_a_commit(self):
        self.assertEqual(Fixture(self.t).evaluate(commit="abc")["conditions"]["ac13_frozen"]["verdict"], "INCONCLUSIVE")

    def test_ac13_at_commit_hashes_differently(self):
        f = Fixture(self.t).patch("lab", lambda d: d["ac13_commit"].update(sha256="b" * 64))
        self.assertEqual(f.evaluate()["conditions"]["ac13_frozen"]["verdict"], "INCONCLUSIVE")

    def test_ac13_at_commit_not_checked(self):
        f = Fixture(self.t).patch("lab", lambda d: d["ac13_commit"].update(sha256=""))
        self.assertEqual(f.evaluate()["conditions"]["ac13_frozen"]["verdict"], "INCONCLUSIVE")

    def test_run_recorded_another_commit(self):
        f = Fixture(self.t).patch("lab", lambda d: d["ac13_commit"].update(commit="2" * 40))
        self.assertEqual(f.evaluate()["conditions"]["ac13_frozen"]["verdict"], "INCONCLUSIVE")

    def test_input_equal_to_committed_pin(self):
        r = Fixture(self.t).evaluate(in_frozen=FROZEN, in_config=CONFIG)
        self.assertEqual((r["verdict"], r["conditions"]["pins"]["verdict"]), ("PASS", "PASS"))

    def test_input_differs_from_committed_pin(self):
        for kw in ({"in_frozen": "b" * 64}, {"in_config": "d" * 64}):
            r = Fixture(tempfile.mkdtemp(dir=self.t)).evaluate(**kw)
            self.assertEqual((r["verdict"], r["conditions"]["pins"]["verdict"]), ("INCONCLUSIVE", "INCONCLUSIVE"), kw)

    def test_input_without_committed_pin_is_provisional(self):
        r = Fixture(self.t).evaluate(frozen="", config="", in_frozen=FROZEN, in_config=CONFIG)
        self.assertEqual((r["verdict"], r["conditions"]["ac13_frozen"]["verdict"], r["conditions"]["config_frozen"]["verdict"]),
                         ("INCONCLUSIVE", "INCONCLUSIVE", "INCONCLUSIVE"))

    def test_no_pins_file(self):
        f = Fixture(self.t)
        a = types.SimpleNamespace(evidence=os.path.join(f.dir, "evidence"), lab=os.path.join(f.dir, "lab.json"),
                                  hosts=os.path.join(f.dir, "hosts.tsv"), manifest=MANIFEST, pins="",
                                  expect_config_sha256=CONFIG, frozen_ac13_sha256=FROZEN)
        self.assertEqual(le.run(a)["verdict"], "INCONCLUSIVE")

    def test_partial_run(self):
        self.assertEqual(Fixture(self.t, status="partial").evaluate()["verdict"], "INCONCLUSIVE")

    def test_failed_run(self):
        self.assertEqual(Fixture(self.t, status="failed").evaluate()["verdict"], "FAIL")

    def test_ac132_fail(self):
        self.assertEqual(Fixture(self.t, c2="FAIL").evaluate()["verdict"], "FAIL")

    def test_ac131_inconclusive(self):
        self.assertEqual(Fixture(self.t, c1="INCONCLUSIVE").evaluate()["verdict"], "INCONCLUSIVE")

    def test_env_differs(self):
        f = Fixture(self.t)  # declared: nothing set; the container had the serial switch on
        with open(os.path.join(f.dir, "evidence", "asm-env.txt"), "w") as w:
            w.write("ARTEX_ASM_PARALLEL_SCANS=1\n")
        r = f.evaluate()
        self.assertEqual(r["conditions"]["asm_env"]["verdict"], "INCONCLUSIVE")

    def test_calibration_in_tolerance(self):
        r = Fixture(self.t, mode="calibration", rate=20.1, c1="FAIL", label="calibration-0").evaluate()
        self.assertEqual((r["verdict"], r["calibration"]["verdict"]), ("PASS", "PASS"), r)

    def test_calibration_out_of_tolerance(self):
        for rate in (14.9, 22.7):
            r = Fixture(tempfile.mkdtemp(dir=self.t), mode="calibration", rate=rate, c1="FAIL", label="calibration-0").evaluate()
            self.assertEqual(r["calibration"]["verdict"], "FAIL", rate)


class ProbeTests(unittest.TestCase):
    def test_parse_like_v089m(self):
        for v, want in ((None, 16), ("", 16), ("x", 16), ("-1", 16), ("0", 0), ("8", 8), (" 32 ", 32), ("500", 128)):
            self.assertEqual(le.filtered_probe(v), want, v)


class AggregateTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        with open(MANIFEST) as f:
            m = json.load(f)
        m["profiles"]["calibration"]["approved"] = True
        self.manifest = m
        self.approved = os.path.join(self.t, "manifest-approved.json")
        with open(self.approved, "w") as f:
            json.dump(m, f)

    def tearDown(self):
        shutil.rmtree(self.t)

    def agg(self, cal, counted, manifest=None):
        a = types.SimpleNamespace(calibration=cal, counted=counted, manifest=manifest or self.approved, out="")
        return le.aggregate(a)

    def files(self, **kw):
        cal = Fixture(self.t, mode="calibration", rate=kw.get("rate", 19.0), c1="FAIL", label="calibration-0", run_id=10)
        cal.evaluate()
        c = []
        for i in (1, 2, 3):
            f = Fixture(self.t, label=f"counted-{i}", run_id=10 + i, c1=kw.get("c1", {}).get(i, "PASS"))
            f.evaluate()
            c.append(f.verdict_file)
        return cal.verdict_file, c

    def test_pass(self):
        cal, c = self.files()
        r = self.agg(cal, c)
        self.assertEqual(r["verdict"], "PASS", r)

    def test_unapproved_calibration_population(self):
        cal, c = self.files()
        m = json.loads(json.dumps(self.manifest))
        m["profiles"]["calibration"]["approved"] = False
        unapproved = os.path.join(self.t, "manifest-unapproved.json")
        with open(unapproved, "w") as f:
            json.dump(m, f)
        r = self.agg(cal, c, manifest=unapproved)
        self.assertEqual((r["verdict"], r["checks"]["AC13.2"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

    def test_committed_calibration_population_is_approved(self):
        # owner O3: the 20-host calibration population is fixed before the measurement
        with open(MANIFEST) as f:
            m = json.load(f)
        self.assertEqual((m["profiles"]["calibration"]["open"], m["profiles"]["calibration"]["filtered"],
                          m["profiles"]["calibration"]["approved"]), (2, 18, True))

    def test_calibration_fail_makes_ac132_inconclusive(self):
        cal, c = self.files(rate=30.0)
        r = self.agg(cal, c)
        self.assertEqual((r["checks"]["AC13.1"], r["checks"]["AC13.2"]), ("PASS", "INCONCLUSIVE"))

    def test_two_runs(self):
        cal, c = self.files()
        self.assertEqual(self.agg(cal, c[:2])["verdict"], "INCONCLUSIVE")

    def test_same_environment_twice(self):
        cal, c = self.files()
        self.assertEqual(self.agg(cal, [c[0], c[0], c[1]])["verdict"], "INCONCLUSIVE")

    def test_one_serial_run_fails(self):
        cal, c = self.files(c1={2: "FAIL"})
        self.assertEqual(self.agg(cal, c)["verdict"], "FAIL")

    def test_run_condition_blocks_aggregate(self):
        # checks 1 and 2 PASS in every run, but one run's lab condition is not: the aggregate must not PASS
        cal, c = self.files()
        for path, fn, want in (
                (c[1], lambda d: d["conditions"]["isolation"].update(verdict="INCONCLUSIVE"), "INCONCLUSIVE"),
                (c[2], lambda d: d["conditions"]["scope_controls"].update(verdict="FAIL"), "FAIL")):
            with open(path) as r:
                d = json.load(r)
            fn(d)
            with open(path, "w") as w:
                json.dump(d, w)
            self.assertEqual(self.agg(cal, c)["verdict"], want)

    def test_unknown_check_verdict_in_aggregate(self):
        cal, c = self.files()
        with open(c[0]) as r:
            d = json.load(r)
        d["checks"]["AC13.1"]["verdict"] = "SKIP"
        with open(c[0], "w") as w:
            json.dump(d, w)
        self.assertEqual(self.agg(cal, c)["checks"]["AC13.1"], "INCONCLUSIVE")

    def test_different_tools_or_images(self):
        for key, fn in (("tools", lambda d: d["sha256"].update(lab_eval_py="9" * 64)),
                        ("images", lambda d: d["images"][0].update(id="sha256:other"))):
            cal, c = self.files()
            with open(c[2]) as r:
                d = json.load(r)
            fn(d)
            with open(c[2], "w") as w:
                json.dump(d, w)
            r = self.agg(cal, c)
            self.assertEqual(r["verdict"], "INCONCLUSIVE", key)
            shutil.rmtree(self.t)
            os.makedirs(self.t)
            with open(self.approved, "w") as f:
                json.dump(self.manifest, f)

    def test_calibration_not_a_calibration(self):
        cal, c = self.files()
        self.assertEqual(self.agg(c[0], c)["verdict"], "INCONCLUSIVE")

    def test_no_calibration(self):
        cal, c = self.files()
        self.assertEqual(self.agg("", c)["verdict"], "INCONCLUSIVE")



class LabsrvTests(unittest.TestCase):
    """A listener given no address must not report READY, and the harness must check the address count it reports.
    Only argument handling runs here: every case exits before a socket is opened."""
    SRV = os.path.join(HERE, "labsrv.py")

    def run_srv(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-I", self.SRV, *args], input=stdin, capture_output=True, text=True,
                              timeout=20)

    def test_empty_address_list_refused(self):
        for kind, ports, addrs in (("open", "22,80", ""), ("count", "22", ","), ("open", "", "198.51.100.2")):
            p = self.run_srv(kind, ports, addrs)
            self.assertEqual(p.returncode, 1, (kind, ports, addrs, p.stderr))
            self.assertNotIn("READY", p.stdout)
            self.assertIn("refusing to report READY", p.stderr)

    def test_ready_addresses_parse(self):
        log = ("open-srv-1  | READY open 22,80 on 1 address(es)\n"
               "open-srv-1  | READY open 22,80 on 2 address(es)\n")
        self.assertEqual(labsrv.ready_addresses(log, "open"), 2)
        self.assertIsNone(labsrv.ready_addresses(log, "count"))
        self.assertIsNone(labsrv.ready_addresses("READY ct\n", "open"))
        self.assertEqual(labsrv.ready_addresses("READY count 22,80,443,8080 on 0 address(es)\n", "count"), 0)

    def test_ready_check(self):
        line = "x | READY open 22,80 on 2 address(es)\n"
        self.assertEqual(self.run_srv("ready", "open", "2", stdin=line).returncode, 0)
        for args, stdin in ((("open", "3"), line), (("count", "2"), line), (("open", "0"), line),
                            (("open", "0"), "READY open 22 on 0 address(es)\n"), (("open", "2"), ""),
                            (("open", "2"), "READY open 22,80\n")):
            p = self.run_srv("ready", *args, stdin=stdin)
            self.assertEqual(p.returncode, 1, (args, stdin))
            self.assertIn("expected", p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
