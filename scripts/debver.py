#!/usr/bin/env python3
"""Debian version comparator with dpkg --compare-versions semantics.

Implements Debian Policy 5.6.12 version ordering using only the Python 3
standard library.  No subprocess or network calls are used.
"""

import sys


def _compare_non_digit(a: str, b: str) -> int:
    """Compare two non-digit runs using Debian ordering.

    Ordering within a non-digit run:
      * '~' sorts before anything, including the end of the run (empty).
      * The empty string (end of run) sorts after '~' but before letters.
      * Letters sort before non-letters.
      * Within each class, ASCII order applies.
    """
    max_len = max(len(a), len(b))
    for i in range(max_len):
        if i >= len(a):
            # a is exhausted: empty vs b[i]
            if b[i] == "~":
                return 1  # '~' < empty, so b is smaller
            return -1  # empty < any non-tilde char, so a is smaller
        if i >= len(b):
            # b is exhausted: a[i] vs empty
            if a[i] == "~":
                return -1  # '~' < empty, so a is smaller
            return 1  # empty < any non-tilde char, so b is smaller
        ca, cb = a[i], b[i]
        if ca == cb:
            continue
        if ca == "~":
            return -1
        if cb == "~":
            return 1
        ca_letter = ca.isalpha()
        cb_letter = cb.isalpha()
        if ca_letter and not cb_letter:
            return -1
        if cb_letter and not ca_letter:
            return 1
        if ord(ca) < ord(cb):
            return -1
        return 1
    return 0


def _compare_digit(a: str, b: str) -> int:
    """Compare two digit runs numerically, ignoring leading zeros.

    An empty digit run counts as zero.
    """
    a_val = a.lstrip("0") or "0"
    b_val = b.lstrip("0") or "0"
    if len(a_val) != len(b_val):
        return -1 if len(a_val) < len(b_val) else 1
    if a_val < b_val:
        return -1
    if a_val > b_val:
        return 1
    return 0


def _compare_version_part(part_a: str, part_b: str) -> int:
    """Compare an upstream version or a revision part."""
    i, j = 0, 0
    len_a, len_b = len(part_a), len(part_b)
    while i < len_a or j < len_b:
        non_a = ""
        while i < len_a and not part_a[i].isdigit():
            non_a += part_a[i]
            i += 1
        non_b = ""
        while j < len_b and not part_b[j].isdigit():
            non_b += part_b[j]
            j += 1

        cmp = _compare_non_digit(non_a, non_b)
        if cmp != 0:
            return cmp

        dig_a = ""
        while i < len_a and part_a[i].isdigit():
            dig_a += part_a[i]
            i += 1
        dig_b = ""
        while j < len_b and part_b[j].isdigit():
            dig_b += part_b[j]
            j += 1

        cmp = _compare_digit(dig_a, dig_b)
        if cmp != 0:
            return cmp

    return 0


def _parse_version(v: str) -> tuple[int, str, str]:
    """Parse a Debian version into (epoch, upstream, revision).

    Raises ValueError for invalid input per Debian Policy 5.6.12.
    """
    if not isinstance(v, str):
        raise ValueError("version must be a string")
    if not v:
        raise ValueError("empty version")

    if "-" in v:
        upstream_full, revision = v.rsplit("-", 1)
    else:
        upstream_full = v
        revision = "0"

    if ":" in upstream_full:
        epoch_str, upstream = upstream_full.split(":", 1)
    else:
        epoch_str = "0"
        upstream = upstream_full

    if not epoch_str.isdigit():
        raise ValueError(f"epoch must be numeric: {epoch_str!r}")
    if not upstream:
        raise ValueError("upstream version is empty")
    if ":" in upstream:
        raise ValueError(f"upstream version may not contain ':': {upstream!r}")
    if not upstream[0].isdigit():
        raise ValueError(f"upstream version must start with a digit: {upstream!r}")

    return int(epoch_str), upstream, revision


def compare(a: str, b: str) -> int:
    """Compare two Debian version strings.

    Returns -1 if a < b, 0 if a == b, and 1 if a > b, with exactly the
    semantics of ``dpkg --compare-versions``.

    Raises:
        ValueError: if either version is syntactically invalid.
    """
    epoch_a, upstream_a, revision_a = _parse_version(a)
    epoch_b, upstream_b, revision_b = _parse_version(b)

    if epoch_a != epoch_b:
        return -1 if epoch_a < epoch_b else 1

    cmp = _compare_version_part(upstream_a, upstream_b)
    if cmp != 0:
        return cmp

    return _compare_version_part(revision_a, revision_b)


def is_fixed(installed: str, fixed: str) -> bool | None:
    """Return whether an installed version is at least the fixed version.

    Returns ``None`` when the installed version is unknown (``None``,
    empty, or the literal string ``"unknown"``/``"UNKNOWN"``), or when it
    cannot be parsed.  UNKNOWN is never considered fixed.
    """
    if installed is None:
        return None
    if not isinstance(installed, str):
        return None
    installed = installed.strip()
    if not installed or installed.lower() == "unknown":
        return None
    try:
        return compare(installed, fixed) >= 0
    except ValueError:
        return None


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: ``python3 scripts/debver.py A op B``.

    Exits 0 when the comparison is true, 1 when false, and 2 on invalid
    input, matching ``dpkg --compare-versions``.
    """
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) != 3:
        print("Usage: python3 scripts/debver.py A op B", file=sys.stderr)
        return 2

    a, op, b = argv
    if op not in {"lt", "le", "eq", "ge", "gt"}:
        print(f"Invalid operator: {op}", file=sys.stderr)
        return 2

    try:
        result = compare(a, b)
    except ValueError as exc:
        print(f"Invalid version: {exc}", file=sys.stderr)
        return 2

    truth = {
        "lt": result < 0,
        "le": result <= 0,
        "eq": result == 0,
        "ge": result >= 0,
        "gt": result > 0,
    }[op]
    return 0 if truth else 1


if __name__ == "__main__":
    sys.exit(main())
