#!/usr/bin/env python3
"""Synthetic self-tests of lab_eval.py (no Docker, no network). Run: python3 -I scripts/qua/lab/test_lab_eval.py"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lab_eval as le  # noqa: E402

MANIFEST = os.path.join(HERE, "manifest.json")
FROZEN = "a" * 64
CONFIG = "c" * 64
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
               "ci": {"run_id": "1", "job": "lab", "runner": label}, "images": [{"ref": "artex@sha256:x", "id": "sha256:y"}],
               "isolation": {"networks": [{"name": n, "internal": True} for n in ("ac13lab-lab", "ac13lab-prov", "ac13lab-ctl")],
                             "artex_default_route": default_route, "artex_route_entries": {"ipv4": 2, "ipv6": 1}},
               "negative_control": {"outside_and_excluded_connections": connections}}
        with open(os.path.join(self.dir, "lab.json"), "w") as f:
            json.dump(lab, f)

    def evaluate(self, frozen=FROZEN, config=CONFIG):
        a = types.SimpleNamespace(evidence=os.path.join(self.dir, "evidence"), lab=os.path.join(self.dir, "lab.json"),
                                  hosts=os.path.join(self.dir, "hosts.tsv"), manifest=MANIFEST,
                                  expect_config_sha256=config, frozen_ac13_sha256=frozen)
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
        r = self.agg(cal, c, manifest=MANIFEST)
        self.assertEqual((r["verdict"], r["checks"]["AC13.2"]), ("INCONCLUSIVE", "INCONCLUSIVE"))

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

    def test_no_calibration(self):
        cal, c = self.files()
        self.assertEqual(self.agg("", c)["verdict"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main(verbosity=1)
