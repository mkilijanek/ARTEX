#!/usr/bin/env python3
"""Self-test of gotest.py on synthetic go test -json streams (stdlib unittest). Run: python3 -I test_gotest.py"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GOTEST = os.path.join(HERE, "gotest.py")


def run(*args):
    p = subprocess.run([sys.executable, "-I", GOTEST, *args], capture_output=True, text=True)
    return p.returncode, p.stdout


class Base(unittest.TestCase):
    def stream(self, *events, raw=None):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        for e in events:
            f.write(json.dumps(e) + "\n")
        if raw:
            f.write(raw)
        f.close()
        return f.name


def out(t, o):
    return {"Action": "output", "Test": t, "Output": o}


class Mutant(Base):
    def result(self, path, *flags):
        rc, so = run("mutant", path, *flags)
        return rc, so.splitlines()[0].removeprefix("RESULT ")

    def test_assertion_failure_is_a_kill(self):
        p = self.stream({"Action": "run", "Test": "TestK"}, out("TestK", "    k_test.go:12: got 1, want 2\n"),
                        {"Action": "fail", "Test": "TestK"}, {"Action": "fail"})
        self.assertEqual(self.result(p), (0, "KILLED"))

    def test_timeout_is_invalid(self):
        p = self.stream(out("TestK", "panic: test timed out after 1s\n"), out("TestK", "    k_test.go:3: x\n"),
                        {"Action": "fail", "Test": "TestK"}, {"Action": "fail"})
        rc, r = self.result(p)
        self.assertEqual(rc, 1)
        self.assertTrue(r.startswith("INVALID(TIMEOUT"), r)

    def test_panic_is_invalid(self):
        p = self.stream(out("TestK", "panic: runtime error: index out of range\n"), out("TestK", "\tk_test.go:9 +0x1d\n"),
                        {"Action": "fail", "Test": "TestK"}, {"Action": "fail"})
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(PANIC"), r)

    def test_race_is_invalid_even_with_a_test_line(self):
        p = self.stream(out("TestK", "==================\n"), out("TestK", "WARNING: DATA RACE\n"),
                        out("TestK", "    k_test.go:7: some t.Log line\n"),
                        out("TestK", "    testing.go:1490: race detected during execution of test\n"),
                        {"Action": "fail", "Test": "TestK"}, {"Action": "fail"})
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(RACE"), r)

    def test_baseline_with_a_race_is_a_failed_baseline(self):
        p = self.stream(out("TestK", "WARNING: DATA RACE\n"), {"Action": "pass", "Test": "TestK"}, {"Action": "pass"})
        rc, r = self.result(p, "--baseline")
        self.assertTrue(rc == 1 and "RACE" in r and not r.startswith("BASELINE_PASS"), r)

    def test_build_failure_is_invalid(self):
        p = self.stream({"ImportPath": "x/sandbox", "Action": "build-output", "Output": "docker.go:3:1: syntax error\n"},
                        {"ImportPath": "x/sandbox", "Action": "build-fail"},
                        {"Action": "fail", "Package": "x/sandbox", "FailedBuild": "x/sandbox"})
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(BUILD"), r)

    def test_legacy_build_failure_text_is_invalid(self):
        p = self.stream(raw="# x/sandbox\nsandbox/docker.go:3:1: syntax error\nFAIL\tx/sandbox [build failed]\n")
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(BUILD"), r)

    def test_package_fail_without_test_fail_is_invalid(self):
        p = self.stream({"Action": "pass", "Test": "TestK"}, {"Action": "output", "Output": "leftover check failed\n"},
                        {"Action": "fail"})
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(PACKAGE_FAIL_WITHOUT_TEST_FAIL"), r)

    def test_fail_without_assertion_is_invalid(self):
        p = self.stream({"Action": "fail", "Test": "TestK"}, {"Action": "fail"})
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(FAIL_WITHOUT_ASSERTION"), r)

    def test_no_result_is_invalid(self):
        p = self.stream(raw="dial unix /var/run/docker.sock: connection refused\n")
        rc, r = self.result(p)
        self.assertTrue(rc == 1 and r.startswith("INVALID(NO_RESULT"), r)

    def test_clean_pass_survives_and_is_a_baseline(self):
        p = self.stream({"Action": "pass", "Test": "TestK"}, {"Action": "pass"})
        self.assertEqual(self.result(p), (1, "SURVIVED"))
        self.assertEqual(self.result(p, "--baseline"), (0, "BASELINE_PASS"))

    def test_empty_selection_is_no_baseline(self):
        p = self.stream({"Action": "output", "Output": "testing: warning: no tests to run\n"}, {"Action": "pass"})
        rc, r = self.result(p, "--baseline")
        self.assertTrue(rc == 1 and "NO_TESTS" in r, r)


class Verdict(Base):
    def test_required_skip_and_subtest_skip_fail(self):
        p = self.stream({"Action": "skip", "Test": "TestA/sub"}, {"Action": "pass", "Test": "TestA"},
                        {"Action": "skip", "Test": "TestB"}, {"Action": "pass"})
        self.assertEqual(run("verdict", p, "--expect", "TestA", "--allow-skip", "TestB")[0], 1)
        self.assertEqual(run("verdict", p, "--expect", "TestA", "--allow-skip", "TestB",
                             "--allow-subtest-skip", "TestA/sub")[0], 0)
        self.assertEqual(run("verdict", p, "--expect", "TestB")[0], 1)
        self.assertEqual(run("verdict", p, "--expect", "TestA,TestZ", "--allow-skip", "TestB",
                             "--allow-subtest-skip", "TestA/sub")[0], 1)


class Record(Base):
    def test_not_run_and_skip_are_never_pass(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "b19-live-abc"))
        with open(os.path.join(d, "b19-live-abc", "provenance.txt"), "w") as f:
            f.write("evidence covers a rebuild from abc, not published images\n")
        with open(os.path.join(d, "b19-live-abc", "b19.md"), "w") as f:
            f.write("| `TestX` | SKIP | x |\n| `TestY` | NOT_RUN | required, did not run |\n")
        needs = {"b19-live": {"result": "failure"}, "race-sandbox": {"result": "success"},
                 "mutations": {"result": "skipped"}}
        rc, so = run("record", "--dir", d, "--code-sha", "abc", "--workflow-sha", "wf", "--run-id", "1",
                     "--run-attempt", "2", "--needs", json.dumps(needs))
        self.assertEqual(rc, 1)
        self.assertIn("| b19-live | FAIL | TestX (SKIP) | TestY (NOT_RUN) |", so)
        self.assertIn("| race-sandbox | PASS |", so)
        self.assertIn("| mutations | NOT_RUN", so)
        self.assertIn("| race-server | NOT_RUN", so)
        self.assertIn("| selftest | NOT_RUN", so)
        self.assertIn("not published images", so)
        self.assertIn("attempt `2`", so)
        self.assertIn("| gate4 | NOT_RUN", so)

    def test_gate4_not_run_rows_and_integrity_are_listed(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "gate4-abc"))
        with open(os.path.join(d, "gate4-abc", "gate4.md"), "w") as f:
            f.write("| `D3b` | NOT_RUN | target-dependent, allowed: no #670 |\n| `D3e` | PASS | ok |\n")
        with open(os.path.join(d, "gate4-abc", "integrity.txt"), "w") as f:
            f.write("tag v0.8.9m -> 5f515ca4\n")
        rc, so = run("record", "--dir", d, "--code-sha", "abc", "--workflow-sha", "wf", "--run-id", "1",
                     "--run-attempt", "1", "--needs", json.dumps({"gate4": {"result": "success"}}))
        self.assertEqual(rc, 0)
        self.assertIn("| gate4 | PASS | - | D3b (NOT_RUN) |", so)
        self.assertIn("tag v0.8.9m -> 5f515ca4", so)
        self.assertIn("server under test is the OFFICIAL release binary", so)
        self.assertIn("never stands in for the official binary", so)


class Gate4(Base):
    REQ = "A1\nD3b\nD3e\n"

    def files(self, log):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "req.txt"), "w") as f:
            f.write("# comment\n" + self.REQ)
        with open(os.path.join(d, "gate.log"), "w") as f:
            f.write(log)
        return os.path.join(d, "gate.log"), os.path.join(d, "req.txt")

    # Ends with the summary lines the gate always prints (summary() in scripts/upgrade-gate-v089m.sh).
    OK = ("upgrade-gate-v089m: PASS A1 ledger\nupgrade-gate-v089m: NOT_RUN D3b no #670\n"
          "upgrade-gate-v089m: PASS D3e listed\n"
          "upgrade-gate-v089m: checks: 3 expected; FAIL [] NOT_RUN [D3b] MISSING [] unknown IDs []\n"
          "upgrade-gate-v089m: NOT_RUN allowed by UPGRADE_GATE_ALLOW_NOT_RUN: [D3b]; NOT_RUN not allowed: []\n"
          "upgrade-gate-v089m: RESULT OK: PASS=2 FAIL=0 NOT_RUN=1 MISSING=0 allowed_not_run=[D3b] from v0.8.9m 5f515ca41af5 to abc\n")

    def gate4(self, log, *args, exit_=0):
        lg, req = self.files(log)
        return run("gate4", lg, "--exit", str(exit_), "--required-file", req, *args)

    def test_pass_with_allowed_not_run(self):
        rc, so = self.gate4(self.OK, "--allow-not-run", "D3b", "--must-pass", "D3e")
        self.assertEqual(rc, 0, so)
        self.assertIn("| `D3b` | NOT_RUN | target-dependent, allowed:", so)
        self.assertIn("VERDICT: PASS", so)

    def test_not_run_not_allowed_fails(self):
        self.assertEqual(self.gate4(self.OK)[0], 1)

    def test_must_pass_not_run_fails(self):
        log = self.OK.replace("PASS D3e", "NOT_RUN D3e")
        self.assertEqual(self.gate4(log, "--allow-not-run", "D3b,D3e", "--must-pass", "D3e")[0], 1)

    def test_missing_fail_abort_exit_and_result_fail(self):
        allow = ("--allow-not-run", "D3b")
        self.assertEqual(self.gate4(self.OK.replace("upgrade-gate-v089m: PASS A1 ledger\n", ""), *allow)[0], 1)
        self.assertEqual(self.gate4(self.OK + "upgrade-gate-v089m: FAIL A1 changed\n", *allow)[0], 1)
        self.assertEqual(self.gate4(self.OK + "upgrade-gate-v089m: FAIL (aborted) line 9\n", *allow)[0], 1)
        self.assertEqual(self.gate4(self.OK, *allow, exit_=1)[0], 1)
        self.assertEqual(self.gate4(self.OK.replace("RESULT OK", "RESULT NOT OK"), *allow)[0], 1)
        self.assertEqual(self.gate4(self.OK + "upgrade-gate-v089m: RESULT OK: again\n", *allow)[0], 1)

    def test_unknown_check_id_line_fails(self):
        log = self.OK + "upgrade-gate-v089m: FAIL [Z9] is not an expected check ID (gate defect): PASS x\n"
        self.assertEqual(self.gate4(log, "--allow-not-run", "D3b")[0], 1)

    def test_extra_not_required_id(self):
        extra = self.OK + "upgrade-gate-v089m: NOT_RUN X1 not in the required list\n"
        rc, so = self.gate4(extra, "--allow-not-run", "D3b")
        self.assertEqual(rc, 1, so)
        self.assertIn("| `X1` | NOT_RUN | NOT allowed:", so)
        rc, so = self.gate4(self.OK + "upgrade-gate-v089m: PASS X2 extra\n", "--allow-not-run", "D3b")
        self.assertEqual(rc, 0, so)
        self.assertIn("(not in the required list)", so)


class WorkflowLint(unittest.TestCase):
    """release-evidence.yml runs tested (possibly contributor) code: it must never save an Actions cache, which a
    dispatch run would store in main's scope where release.yml could restore it."""

    WORKFLOW = os.path.join(HERE, "..", "..", ".github", "workflows", "release-evidence.yml")

    def steps(self):
        with open(self.WORKFLOW, encoding="utf-8") as f:
            lines = f.read().splitlines()
        steps, cur = [], None
        for l in lines:
            if re.match(r"^\s*- (uses|name|run|id)\b", l):
                cur = [l]
                steps.append(cur)
            elif cur is not None:
                if re.match(r"^\s{0,4}\S", l):  # back at job or top level
                    cur = None
                else:
                    cur.append(l)
        return steps

    def test_every_setup_go_disables_the_cache(self):
        found = 0
        for st in self.steps():
            text = "\n".join(st)
            if "actions/setup-go@" in text:
                found += 1
                self.assertRegex(text, r"(?m)^\s+cache:\s*false\s*$", f"setup-go without cache: false:\n{text}")
        self.assertGreater(found, 0, "no setup-go step found: the lint is not looking at the workflow")

    def test_no_cache_action(self):
        with open(self.WORKFLOW, encoding="utf-8") as f:
            text = f.read()
        self.assertNotRegex(text, r"actions/cache(/save|/restore)?@", "an actions/cache step in release-evidence.yml")
        self.assertNotRegex(text, r"(?m)^\s+cache:\s*true\b", "cache: true in release-evidence.yml")
        self.assertNotRegex(text, r"--cache-to|--cache-from|type=gha", "a docker build cache export/import")


if __name__ == "__main__":
    unittest.main()
