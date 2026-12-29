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
