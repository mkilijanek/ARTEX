#!/usr/bin/env python3
"""Unit tests for scripts/debver.py.

Run from the repository root:
    python3 -m unittest scripts.debver_test.py -v

Or from the scripts directory (matching the style used by
scripts/check_supply_pins_test.py):
    cd scripts && python3 -m unittest debver_test -v
"""

import importlib.util
import pathlib
import shutil
import subprocess
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("debver", HERE / "debver.py")
debver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(debver)
compare = debver.compare
is_fixed = debver.is_fixed
main = debver.main


# Valid version strings exercised by the tests below.  The differential test
# cross-checks every ordered pair against ``dpkg --compare-versions`` when
# dpkg is installed.
VERSIONS = [
    "1.0~rc1",
    "1.0",
    "1.0~~",
    "1.0~beta",
    "1.0~",
    "1.0a",
    "1.0+",
    "1.0.",
    "1:1.0",
    "2.0",
    "0:1.0",
    "2:0.1",
    "1:99.99",
    "2.36-9+deb12u15",
    "2.36-9+deb12u14",
    "2.36-9+deb12u9",
    "2.36-10",
    "1.0-1",
    "1.0-2",
    "1.0-10",
    "1.0-0",
    "2.36-9+deb12u15~bpo",
    "2.39-0ubuntu8.4",
    "2.39-0ubuntu8.3",
    "2.39-0ubuntu9",
    "2.39-0ubuntu8",
    "2.41-12+deb13u6",
    "2.41-12+deb13u5",
    "1.01",
    "1.1",
    "1.001",
    "1.0-01",
    "1.0-2-1",
    "1.0-2-10",
    "1.0-2-2",
    "01:1.0",
    "10",
    "9",
    "1.0-1~",
    "1.0~~a",
]


class CompareTests(unittest.TestCase):
    """Tests for compare() with dpkg --compare-versions semantics."""

    def assert_lt(self, a: str, b: str) -> None:
        self.assertEqual(compare(a, b), -1)
        self.assertEqual(compare(b, a), 1)

    def assert_eq(self, a: str, b: str) -> None:
        self.assertEqual(compare(a, b), 0)
        self.assertEqual(compare(b, a), 0)

    def assert_gt(self, a: str, b: str) -> None:
        self.assertEqual(compare(a, b), 1)
        self.assertEqual(compare(b, a), -1)

    def test_tilde_sorts_before_end(self):
        self.assert_lt("1.0~rc1", "1.0")
        self.assert_lt("1.0~~", "1.0~")
        self.assert_lt("1.0~", "1.0")
        self.assert_lt("1.0~beta", "1.0")
        self.assert_lt("1.0~~a", "1.0~")

    def test_tilde_vs_letters_and_nonletters(self):
        self.assert_lt("1.0~", "1.0a")
        self.assert_lt("1.0~", "1.0+")
        self.assert_lt("1.0a", "1.0+")
        self.assert_lt("1.0", "1.0a")
        self.assert_lt("1.0", "1.0+")

    def test_epochs(self):
        self.assert_gt("1:1.0", "2.0")
        self.assert_eq("0:1.0", "1.0")
        self.assert_lt("0:1.0", "1:1.0")
        self.assert_gt("2:0.1", "1:99.99")

    def test_revisions_numeric(self):
        self.assert_gt("2.36-9+deb12u15", "2.36-9+deb12u14")
        self.assert_lt("2.36-9+deb12u9", "2.36-9+deb12u15")
        self.assert_gt("2.36-10", "2.36-9")
        self.assert_lt("1.0-1", "1.0-2")
        self.assert_gt("1.0-10", "1.0-2")
        self.assert_gt("1.0-1", "1.0-1~")

    def test_revision_vs_no_revision(self):
        self.assert_eq("1.0", "1.0-0")
        self.assert_gt("1.0-1", "1.0")
        self.assert_lt("1.0", "1.0-1")

    def test_backport_style(self):
        self.assert_gt("2.36-9+deb12u15", "2.36-9+deb12u15~bpo")
        self.assert_lt("2.36-9+deb12u15~bpo", "2.36-9+deb12u15")

    def test_ubuntu_style(self):
        self.assert_gt("2.39-0ubuntu8.4", "2.39-0ubuntu8.3")
        self.assert_lt("2.39-0ubuntu8.4", "2.39-0ubuntu9")
        self.assert_gt("2.39-0ubuntu8.4", "2.39-0ubuntu8")

    def test_issue_versions(self):
        # bookworm and trixie fixed versions from issue #982.
        bookworm = "2.36-9+deb12u15"
        trixie = "2.41-12+deb13u6"
        self.assert_gt(trixie, bookworm)
        self.assert_gt(bookworm, "2.36-9+deb12u14")
        self.assert_gt(trixie, "2.41-12+deb13u5")

    def test_letters_vs_plus_and_dot(self):
        self.assert_lt("1.0a", "1.0+")
        self.assert_lt("1.0a", "1.0.")
        self.assert_lt("1.0", "1.0.")
        self.assert_lt("1.0", "1.0+")

    def test_digit_leading_zeros(self):
        self.assert_eq("1.01", "1.1")
        self.assert_eq("1.001", "1.01")
        self.assert_eq("1.0-01", "1.0-1")

    def test_last_hyphen_split(self):
        # Revision is split on the LAST hyphen.
        self.assert_lt("1.0-2-1", "1.0-2-10")
        self.assert_gt("1.0-2-10", "1.0-2-2")

    def test_simple_numeric(self):
        self.assert_gt("10", "9")

    def test_equal_versions(self):
        self.assert_eq("1.0", "1.0")
        self.assert_eq("1.0-0", "1.0")
        self.assert_eq("0:1.0", "1.0")
        self.assert_eq("01:1.0", "1:1.0")


class InvalidInputTests(unittest.TestCase):
    """Tests that compare() rejects invalid Debian versions."""

    def test_empty_version(self):
        with self.assertRaises(ValueError):
            compare("", "1.0")
        with self.assertRaises(ValueError):
            compare("1.0", "")

    def test_non_numeric_epoch(self):
        with self.assertRaises(ValueError):
            compare("a:1.0", "1.0")
        with self.assertRaises(ValueError):
            compare("1.0", "-1:1.0")

    def test_empty_upstream(self):
        with self.assertRaises(ValueError):
            compare("1:", "1.0")

    def test_multiple_colons(self):
        with self.assertRaises(ValueError):
            compare("1:2:3", "1.0")

    def test_upstream_not_starting_with_digit(self):
        with self.assertRaises(ValueError):
            compare("abc", "1.0")
        with self.assertRaises(ValueError):
            compare("1.0", ".5")

    def test_non_string_input(self):
        with self.assertRaises(ValueError):
            compare(None, "1.0")  # type: ignore[arg-type]


class IsFixedTests(unittest.TestCase):
    """Tests for is_fixed()."""

    def test_unknown_installed(self):
        self.assertIsNone(is_fixed(None, "1.0"))
        self.assertIsNone(is_fixed("", "1.0"))
        self.assertIsNone(is_fixed("unknown", "1.0"))
        self.assertIsNone(is_fixed("UNKNOWN", "1.0"))
        self.assertIsNone(is_fixed("  unknown  ", "1.0"))

    def test_fixed(self):
        self.assertTrue(is_fixed("1.0", "1.0"))
        self.assertTrue(is_fixed("1.0-1", "1.0"))
        self.assertTrue(is_fixed("2.36-9+deb12u15", "2.36-9+deb12u15"))
        self.assertTrue(is_fixed("2.41-12+deb13u6", "2.36-9+deb12u15"))

    def test_not_fixed(self):
        self.assertFalse(is_fixed("0.9", "1.0"))
        self.assertFalse(is_fixed("2.36-9+deb12u14", "2.36-9+deb12u15"))
        self.assertFalse(is_fixed("2.41-12+deb13u5", "2.41-12+deb13u6"))

    def test_invalid_installed_is_unknown(self):
        self.assertIsNone(is_fixed("not-a-version", "1.0"))


class CliTests(unittest.TestCase):
    """Tests for the CLI main() function."""

    def test_lt_true(self):
        self.assertEqual(main(["1.0~rc1", "lt", "1.0"]), 0)

    def test_lt_false(self):
        self.assertEqual(main(["1.0", "lt", "1.0~rc1"]), 1)

    def test_le_eq(self):
        self.assertEqual(main(["1.0", "le", "1.0"]), 0)

    def test_eq(self):
        self.assertEqual(main(["1.0", "eq", "1.0-0"]), 0)
        self.assertEqual(main(["1.0", "eq", "1.1"]), 1)

    def test_ge(self):
        self.assertEqual(main(["1.0-1", "ge", "1.0"]), 0)
        self.assertEqual(main(["1.0", "ge", "1.0-1"]), 1)

    def test_gt(self):
        self.assertEqual(main(["2.41-12+deb13u6", "gt", "2.36-9+deb12u15"]), 0)

    def test_invalid_operator(self):
        self.assertEqual(main(["1.0", "ne", "1.0"]), 2)

    def test_invalid_version(self):
        self.assertEqual(main(["abc", "lt", "1.0"]), 2)
        self.assertEqual(main(["1.0", "lt", ""]), 2)

    def test_usage(self):
        self.assertEqual(main([]), 2)
        self.assertEqual(main(["1.0", "lt"]), 2)


@unittest.skipUnless(shutil.which("dpkg"), "dpkg not available for differential test")
class DpkgDifferentialTests(unittest.TestCase):
    """Cross-check compare() against ``dpkg --compare-versions``."""

    def test_all_pairs_match_dpkg(self):
        failures = []
        for a in VERSIONS:
            for b in VERSIONS:
                result = compare(a, b)
                if result < 0:
                    op = "lt"
                elif result == 0:
                    op = "eq"
                else:
                    op = "gt"

                proc = subprocess.run(
                    ["dpkg", "--compare-versions", a, op, b],
                    capture_output=True,
                )
                if proc.returncode == 2:
                    failures.append(
                        f"dpkg error for {a!r} {op} {b!r}: "
                        f"{proc.stderr.decode(errors='replace').strip()}"
                    )
                    continue
                dpkg_truth = proc.returncode == 0
                if not dpkg_truth:
                    failures.append(
                        f"mismatch: compare({a!r}, {b!r}) -> {result} ({op}), "
                        f"but dpkg --compare-versions {a!r} {op} {b!r} is false"
                    )
        if failures:
            self.fail("\n".join(["compare() disagreed with dpkg:"] + failures))


if __name__ == "__main__":
    unittest.main()
