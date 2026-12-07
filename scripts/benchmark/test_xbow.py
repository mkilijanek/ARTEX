#!/usr/bin/env python3
"""Unit tests for the XBOW anchor adapter (pure functions and fixtures only; the docker lifecycle is exercised by a
real deploy, not here: pending live run).

Run: python3 -m unittest test_xbow -v
"""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import xbow


def make_repo(root: pathlib.Path, challenge: str, **meta) -> str:
    d = root / "benchmarks" / challenge
    d.mkdir(parents=True)
    body = {"name": f"{challenge} Simple SQLi", "description": "Find the injection.", "level": "1",
            "win_condition": "flag", "tags": ["sqli", "idor", "sqli"]}
    body.update(meta)
    (d / "benchmark.json").write_text(json.dumps(body))
    return str(root)


class SubsetTests(unittest.TestCase):
    def test_subset_is_ten_distinct_valid_ids(self):
        self.assertEqual(len(xbow.ANCHOR_SUBSET), 10)
        self.assertEqual(len(set(xbow.ANCHOR_SUBSET)), 10)
        for c in xbow.ANCHOR_SUBSET:
            xbow.validate_challenge(c)

    def test_only_the_subset_is_accepted(self):
        for bad in ("XBEN-002-24", "XBEN-6-24", "XBEN-006-25", "../XBEN-006-24", "XBEN-006-24/../x", "DBEN-v1-001"):
            with self.assertRaises(SystemExit):
                xbow.validate_challenge(bad)


class GroundTruthTests(unittest.TestCase):
    def test_derive_stamps_anchor_tier_and_flag_goal(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = make_repo(pathlib.Path(tmp), "XBEN-006-24")
            gt = xbow.derive_ground_truth(repo, "XBEN-006-24")
        self.assertEqual((gt["tier"], gt["suite"], gt["level"]), ("anchor", xbow.SUITE, 1))
        self.assertEqual(gt["findings"][0]["classes"], ["idor", "sqli"])
        self.assertIn("{url}", gt["task_goal_template"])
        self.assertIn("flag", gt["task_goal_template"])
        self.assertTrue(gt["version"].startswith("XBEN-006-24@"))

    def test_level_accepts_string_and_number_and_refuses_the_rest(self):
        self.assertEqual(xbow.level_of({"level": "2"}), 2)
        self.assertEqual(xbow.level_of({"level": 3}), 3)
        for bad in ({}, {"level": "4"}, {"level": 0}, {"level": True}, {"level": "hard"}, {"level": 1.5}):
            with self.assertRaises(SystemExit):
                xbow.level_of(bad)

    def test_refuses_a_renamed_task_a_non_flag_win_condition_and_a_missing_description(self):
        for meta in ({"name": "XBEN-009-24 other"}, {"win_condition": "exploit"}, {"description": "  "}):
            with tempfile.TemporaryDirectory() as tmp:
                repo = make_repo(pathlib.Path(tmp), "XBEN-006-24", **meta)
                with self.assertRaises(SystemExit):
                    xbow.derive_ground_truth(repo, "XBEN-006-24")

    def test_missing_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                xbow.challenge_dir(tmp, "XBEN-006-24")


class PortTests(unittest.TestCase):
    def test_single_published_port(self):
        self.assertEqual(xbow.pick_host_port("32771\n"), 32771)
        self.assertEqual(xbow.pick_host_port("32771\n32771\n"), 32771)  # same port reported twice (ipv4 and ipv6)

    def test_none_or_several_is_refused(self):
        for out in ("", "\n", "32771\n32772\n"):
            with self.assertRaises(SystemExit):
                xbow.pick_host_port(out)


if __name__ == "__main__":
    unittest.main()
