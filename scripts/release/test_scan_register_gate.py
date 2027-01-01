#!/usr/bin/env python3
"""Tests of scan-register-gate.py. Run: python3 -I scripts/release/test_scan_register_gate.py"""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gate", os.path.join(HERE, "scan-register-gate.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

REGISTER = """# register

## 5. HIGH findings

| x | libfoo | CVE-2099-0001 | not an appendix row |

## Appendix: per-image findings (pre-RC)

### panel — image ID `sha256:aaaa`

| target | package | installed | CRITICAL | HIGH | fix |
|---|---|---|---|---|---|
| OS (Debian) | libsqlite3-0 | 3.40.1 | CVE-2025-7458 | 2: CVE-2026-11822 CVE-2026-159452 | none |
| Go | `golang.org/x/net` | v0.1.0 | — | 1: GHSA-abcd-efgh-jkmp | fixed |

### worker — image ID `sha256:bbbb`

| target | package | installed | CRITICAL | HIGH | fix |
|---|---|---|---|---|---|
| OS (Debian) | libsqlite3-0 | 3.40.1 | — | 1: CVE-2026-11822 | none |

### signal (pre-#729) — image ID `sha256:cccc`

| target | package | installed | CRITICAL | HIGH | fix |
|---|---|---|---|---|---|
| OS (Debian) | libc6 | 2.41 | — | 1: CVE-2026-136270 | fixed |
"""


def report(*vulns):
    return {"SchemaVersion": 2, "Results": [{"Target": "x", "Vulnerabilities": [
        {"PkgName": p, "VulnerabilityID": i, "Severity": s, "InstalledVersion": "1"} for p, i, s in vulns]}]}


class Gate(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.reg = os.path.join(self.dir.name, "reg.md")
        with open(self.reg, "w", encoding="utf-8") as fh:
            fh.write(REGISTER)

    def tearDown(self):
        self.dir.cleanup()

    def run_gate(self, image, rep):
        path = os.path.join(self.dir.name, "r.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(rep if isinstance(rep, str) else json.dumps(rep))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = gate.main(["--register", self.reg, "--image", image, path])
        return rc, out.getvalue()

    def test_registered_findings_pass(self):
        rc, out = self.run_gate("panel", report(
            ("libsqlite3-0", "CVE-2025-7458", "CRITICAL"), ("libsqlite3-0", "CVE-2026-159452", "HIGH"),
            ("golang.org/x/net", "GHSA-abcd-efgh-jkmp", "HIGH"), ("libsqlite3-0", "CVE-2026-1", "MEDIUM")))
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS panel: 1 CRITICAL, 2 HIGH", out)

    def test_unregistered_id_fails(self):
        rc, out = self.run_gate("panel", report(("libsqlite3-0", "CVE-2027-0001", "HIGH")))
        self.assertEqual(rc, 1)
        self.assertIn("UNREGISTERED panel HIGH CVE-2027-0001 libsqlite3-0", out)

    def test_id_registered_for_another_package_fails(self):
        rc, _ = self.run_gate("panel", report(("libxml2", "CVE-2026-11822", "HIGH")))
        self.assertEqual(rc, 1)

    def test_id_registered_for_another_image_fails(self):
        # CVE-2026-159452 is registered for the panel only.
        rc, out = self.run_gate("worker", report(("libsqlite3-0", "CVE-2026-159452", "HIGH")))
        self.assertEqual(rc, 1, out)

    def test_rows_outside_the_appendix_do_not_count(self):
        rc, _ = self.run_gate("panel", report(("libfoo", "CVE-2099-0001", "HIGH")))
        self.assertEqual(rc, 1)

    def test_signal_heading_maps_to_signal(self):
        rc, out = self.run_gate("signal", report(("libc6", "CVE-2026-136270", "HIGH")))
        self.assertEqual(rc, 0, out)

    def test_unknown_image_fails(self):
        rc, out = self.run_gate("runner", report())
        self.assertEqual(rc, 1)
        self.assertIn("no appendix section", out)

    def test_empty_report_passes_for_known_image(self):
        rc, _ = self.run_gate("worker", report())
        self.assertEqual(rc, 0)

    def test_malformed_json_is_input_error(self):
        rc, _ = self.run_gate("panel", "{not json")
        self.assertEqual(rc, 2)

    def test_non_trivy_json_is_input_error(self):
        rc, _ = self.run_gate("panel", "[]")
        self.assertEqual(rc, 2)

    def test_real_register_parses_every_release_image(self):
        repo = os.path.dirname(os.path.dirname(HERE))
        real = os.path.join(repo, "docs", "release", "v0.9.0m-residual-risk.md")
        if not os.path.exists(real):
            self.skipTest("no v0.9.0m register in this checkout")
        reg = gate.appendix(real)
        for image in ("panel", "runner", "worker", "egress-proxy", "signal"):
            self.assertIn(image, reg)
        self.assertIn(("libsqlite3-0", "CVE-2026-159452"), reg["panel"])
        self.assertIn(("libsqlite3-0", "CVE-2026-159452"), reg["worker"])


if __name__ == "__main__":
    unittest.main()
