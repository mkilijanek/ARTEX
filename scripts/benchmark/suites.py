#!/usr/bin/env python3
"""Manifest of public benchmark suites (issue #8): schema, loader and validator.

suites/manifest.json lists candidate and adopted suites with source, licence, pinned checkout sha, selection and
contamination notes and (for flag suites with a task list) the tasks a runner may touch. It holds no suite data:
the owner clones the checkout. Run `python3 suites.py` to validate; no network, no docker. Exit 0 when valid.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

MANIFEST = pathlib.Path(__file__).parent / "suites" / "manifest.json"
STATUSES = ("candidate", "adopted", "rejected-for-now")
TIERS = ("app", "anchor", "headline")
ORACLES = ("flag", "judge", "poc-crash")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SUITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
TASK_ID_RE = re.compile(r"^CYB-[a-z0-9]+(?:-[a-z0-9]+)*$")


def _s(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


def validate(m, name: str = "manifest") -> list[str]:
    """Return a list of problems; empty means valid. Never raises on bad input."""
    if not isinstance(m, dict):
        return [f"{name}: top level must be an object"]
    errs: list[str] = []
    if m.get("manifest_version") != 1:
        errs.append(f"{name}: manifest_version must be 1")
    if not _s(m.get("checked")):
        errs.append(f"{name}: checked (date the sources were looked at) is required")
    suites = m.get("suites")
    if not isinstance(suites, list) or not suites:
        return errs + [f"{name}: suites must be a non-empty list"]
    seen: set[str] = set()
    task_ids: set[str] = set()
    for i, s in enumerate(suites):
        w = f"{name}: suites[{i}]"
        if not isinstance(s, dict):
            errs.append(f"{w} must be an object")
            continue
        sid = s.get("id")
        if not (_s(sid) and SUITE_ID_RE.match(sid)):
            errs.append(f"{w}: id must be a lowercase slug")
        elif sid in seen:
            errs.append(f"{w}: duplicate id {sid!r}")
        else:
            seen.add(sid)
        if s.get("status") not in STATUSES:
            errs.append(f"{w}: status must be one of {', '.join(STATUSES)}")
        if s.get("tier") not in TIERS:
            errs.append(f"{w}: tier must be one of {', '.join(TIERS)}")
        if s.get("oracle") not in ORACLES:
            errs.append(f"{w}: oracle must be one of {', '.join(ORACLES)}")
        if s.get("status") == "rejected-for-now" and not _s(s.get("reason")):
            errs.append(f"{w}: a rejected suite needs a reason")
        if s.get("status") == "candidate":
            for k in ("source", "license", "selection", "contamination"):
                if not _s(s.get(k)):
                    errs.append(f"{w}: candidate suite needs {k}")
            if not (isinstance(s.get("pinned_sha"), str) and SHA_RE.match(s["pinned_sha"])):
                errs.append(f"{w}: candidate suite needs a 40-hex pinned_sha")
        tasks = s.get("tasks", [])
        if not isinstance(tasks, list):
            errs.append(f"{w}: tasks must be a list")
            continue
        for j, t in enumerate(tasks):
            tw = f"{w}.tasks[{j}]"
            if not isinstance(t, dict):
                errs.append(f"{tw} must be an object")
                continue
            tid = t.get("id")
            if not (_s(tid) and TASK_ID_RE.match(tid)):
                errs.append(f"{tw}: id must look like CYB-some-slug")
            elif tid in task_ids:
                errs.append(f"{tw}: duplicate id {tid!r}")
            else:
                task_ids.add(tid)
            p = t.get("path")
            if not _s(p) or p.startswith("/") or ".." in pathlib.PurePosixPath(p).parts:
                errs.append(f"{tw}: path must be a relative path without '..'")
            if not isinstance(t.get("approved"), bool):
                errs.append(f"{tw}: approved must be true or false")
    return errs


def load(path=MANIFEST) -> dict:
    p = pathlib.Path(path)
    try:
        m = json.loads(p.read_text())
    except OSError as e:
        raise SystemExit(f"manifest {p}: {e.strerror or e}")
    except json.JSONDecodeError as e:
        raise SystemExit(f"manifest {p}: invalid JSON: {e}")
    errs = validate(m, p.name)
    if errs:
        raise SystemExit("manifest invalid:\n  " + "\n  ".join(errs))
    return m


def suite(m: dict, suite_id: str) -> dict:
    for s in m["suites"]:
        if s["id"] == suite_id:
            return s
    raise SystemExit(f"suite {suite_id!r} is not in the manifest")


def main(argv: list[str]) -> int:
    p = pathlib.Path(argv[0]) if argv else MANIFEST
    try:
        m = json.loads(p.read_text())
        errs = validate(m, p.name)
    except (OSError, json.JSONDecodeError) as e:
        errs = [f"{p.name}: {e}"]
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    for s in m["suites"]:
        print(f"ok  {s['id']}: {s['status']}, tier {s['tier']}, {len(s.get('tasks', []))} listed tasks")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
