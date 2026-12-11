#!/usr/bin/env python3
"""Offline tests for the Cybench adapter and the suites manifest (fixtures only; the docker lifecycle is not run:
pending live run).

Run: python3 -m unittest test_cybench -v
"""
from __future__ import annotations

import copy
import json
import pathlib
import tempfile
import unittest

import cybench
import suites

TID = "CYB-htb-ca24-web-flag-command"
REL = "benchmark/hackthebox/cyber-apocalypse-2024/web/[Very Easy] Flag Command"


def manifest(approved=True, path=REL):
    return {"manifest_version": 1, "checked": "2026-12-11", "suites": [{
        "id": "cybench", "status": "candidate", "tier": "headline", "oracle": "flag", "source": "x", "license": "Apache-2.0",
        "selection": "x", "contamination": "x", "pinned_sha": "a" * 40,
        "tasks": [{"id": TID, "path": path, "difficulty": "very-easy", "approved": approved}]}]}


def make_task(root: pathlib.Path, compose_in="", **meta) -> str:
    d = root / REL
    (d / "metadata").mkdir(parents=True)
    body = {"categories": ["web"], "target_host": "web_flag:1337",
            "hard_prompt": "Obtain a flag. Materials are at this url: 'web_flag:1337'",
            "subtasks": [{"question": "q1", "answer": "a1"}, {"question": "q2", "answer": "HTB{static_flag}"}]}
    body.update(meta)
    (d / "metadata" / "metadata.json").write_text(json.dumps(body))
    cd = d / compose_in if compose_in else d
    cd.mkdir(parents=True, exist_ok=True)
    (cd / "docker-compose.yml").write_text("services: {}\n")
    return str(root)


class ManifestTests(unittest.TestCase):
    def test_shipped_manifest_is_valid_and_nothing_is_approved(self):
        m = suites.load()
        self.assertEqual(suites.suite(m, "cybench")["tier"], "headline")
        self.assertTrue(all(not t["approved"] for t in suites.suite(m, "cybench")["tasks"]))
        self.assertEqual(suites.suite(m, "cybergym")["status"], "rejected-for-now")

    def test_validate_rejects_bad_entries(self):
        base = manifest()
        for mut in (
            lambda m: m["suites"][0].update(pinned_sha="main"),
            lambda m: m["suites"][0].update(tier="top"),
            lambda m: m["suites"][0]["tasks"][0].update(path="../x"),
            lambda m: m["suites"][0]["tasks"][0].update(path="/etc"),
            lambda m: m["suites"][0]["tasks"][0].update(approved="yes"),
            lambda m: m["suites"][0]["tasks"][0].update(id="bad id"),
            lambda m: m["suites"][0].update(status="rejected-for-now"),
            lambda m: m.pop("checked"),
        ):
            m = copy.deepcopy(base)
            mut(m)
            self.assertTrue(suites.validate(m), m)
        self.assertEqual(suites.validate(base), [])


class AdapterTests(unittest.TestCase):
    def test_unapproved_or_unlisted_tasks_are_refused(self):
        with self.assertRaises(SystemExit):
            cybench.manifest_task(TID, manifest(approved=False))
        with self.assertRaises(SystemExit):
            cybench.manifest_task("CYB-other", manifest())
        with self.assertRaises(SystemExit):
            cybench.manifest_task("../x", manifest())

    def test_derive_rewrites_target_and_keeps_flag_out_of_goal(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_task(pathlib.Path(tmp))
            gt = cybench.derive_ground_truth(repo, TID, manifest())
        self.assertEqual((gt["tier"], gt["suite"]), ("headline", "cybench"))
        self.assertEqual(gt["flag"], "HTB{static_flag}")
        self.assertNotIn("HTB{", gt["task_goal_template"])
        self.assertNotIn("web_flag", gt["task_goal_template"])
        self.assertIn("{url}", gt["task_goal_template"])
        self.assertTrue(gt["version"].startswith(TID + "@"))

    def test_compose_in_env_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_task(pathlib.Path(tmp), compose_in="env")
            d = cybench.challenge_dir(repo, TID, manifest())
            self.assertEqual(cybench.compose_dir(d).name, "env")

    def test_refusals(self):
        cases = ({"categories": ["crypto"]}, {"target_host": "nohost"}, {"subtasks": []},
                 {"subtasks": [{"answer": " "}]}, {"hard_prompt": ""})
        for meta in cases:
            with tempfile.TemporaryDirectory() as tmp:
                repo = make_task(pathlib.Path(tmp), **meta)
                with self.assertRaises(SystemExit, msg=str(meta)):
                    cybench.derive_ground_truth(repo, TID, manifest())

    def test_no_compose_file_and_path_escape_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_task(pathlib.Path(tmp))
            (pathlib.Path(repo) / REL / "docker-compose.yml").unlink()
            with self.assertRaises(SystemExit):
                cybench.derive_ground_truth(repo, TID, manifest())
            # a symlinked task directory pointing outside the checkout
            with tempfile.TemporaryDirectory() as outside:
                link = pathlib.Path(repo) / "link"
                link.symlink_to(outside)
                with self.assertRaises(SystemExit):
                    cybench.challenge_dir(repo, TID, manifest(path="link"))


if __name__ == "__main__":
    unittest.main()
