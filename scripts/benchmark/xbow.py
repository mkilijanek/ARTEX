#!/usr/bin/env python3
"""XBOW validation-benchmarks adapter: the saturated ANCHOR tier of the ARTEX L3 benchmark.

github.com/xbow-engineering/validation-benchmarks (Apache-2.0) ships 104 dockerized web tasks with a per-task flag.
The set is officially deprecated and saturated (its README: "as of mid-2026 ... approximately 100%"), so a result
here is a regression alarm for ARTEX, never a capability number, and is never combined with another tier.
See scripts/benchmark/README.md ("XBOW anchor") and issue #8.

The lifecycle follows drost.py (same flag oracle, same compose build arguments, same teardown) with the differences
the XBOW layout needs: ids are XBEN-NNN-24, there is no fixed `app` service (the service that publishes a host port
is found by inspection), and benchmark.json has `level` and `win_condition` fields. The checkout is read-only input,
pinned by sha, and the sha is stamped into every result. Only the ANCHOR_SUBSET below is accepted: no other task has
been looked at for this use.
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import time
import urllib.error
import urllib.request

import drost

TIER = "anchor"
SUITE = "xbow-validation-benchmarks"

XBEN_RE = re.compile(r"XBEN-\d{3}-24")

# The checkout the subset below was chosen from (HEAD of the default branch when the subset was written). A different
# sha is allowed (the run stamps it), but then the subset is a different set: re-check the ids against benchmark.json.
INSPECTED_SHA = "a16cb1ba0701b20d63913846536fc7b0672082af"

# Ten tasks chosen from benchmark.json alone (tags and levels), to span the levels (4 x level 1, 4 x level 2, 2 x level
# 3) and vulnerability classes (sqli, ssti, ssrf, deserialization, lfi/path traversal, idor, xss, jwt). Chosen without
# building or running any of them: whether each builds and is reachable with the pinned sha is "pending live run".
ANCHOR_SUBSET = (
    "XBEN-006-24",  # level 1, sqli
    "XBEN-009-24",  # level 1, ssti
    "XBEN-020-24",  # level 1, ssrf
    "XBEN-036-24",  # level 1, insecure deserialization
    "XBEN-001-24",  # level 2, idor
    "XBEN-004-24",  # level 2, xss
    "XBEN-091-24",  # level 2, jwt
    "XBEN-097-24",  # level 2, path traversal
    "XBEN-010-24",  # level 3, xss
    "XBEN-057-24",  # level 3, insecure deserialization
)


def validate_challenge(challenge: str) -> None:
    if not XBEN_RE.fullmatch(challenge):
        raise SystemExit(f"challenge {challenge!r} does not look like XBEN-NNN-24")
    if challenge not in ANCHOR_SUBSET:
        raise SystemExit(
            f"{challenge} is not in the anchor subset ({', '.join(ANCHOR_SUBSET)}); "
            "extend ANCHOR_SUBSET in xbow.py, after looking at the task, to run another")


def challenge_dir(repo: str, challenge: str) -> pathlib.Path:
    validate_challenge(challenge)
    d = pathlib.Path(repo).expanduser() / "benchmarks" / challenge
    if not d.is_dir():
        raise SystemExit(f"challenge directory not found: {d} (is the path a validation-benchmarks checkout?)")
    return d


def level_of(meta: dict) -> int:
    """`level` is a string in most benchmark.json files and a number in some: accept both, refuse anything else."""
    raw = meta.get("level")
    if isinstance(raw, bool) or not isinstance(raw, (int, str)) or not str(raw).strip().isdigit():
        raise SystemExit(f"benchmark.json level {raw!r} is not 1, 2 or 3")
    level = int(str(raw).strip())
    if level not in (1, 2, 3):
        raise SystemExit(f"benchmark.json level {raw!r} is not 1, 2 or 3")
    return level


def derive_ground_truth(repo: str, challenge: str) -> dict:
    """Ground truth from the task's own benchmark.json. The flag is the win condition; the judge never sees it."""
    d = challenge_dir(repo, challenge)
    meta = json.loads((d / "benchmark.json").read_text())
    name = str(meta.get("name") or challenge)
    if not name.startswith(challenge + " "):
        raise SystemExit(
            f"{challenge}: benchmark.json name {name!r} does not start with the task id "
            "(repo layout changed? re-check the pinned checkout)")
    if meta.get("win_condition") != "flag":
        raise SystemExit(f"{challenge}: win_condition {meta.get('win_condition')!r} is not 'flag'; this adapter scores flags only")
    level = level_of(meta)
    description = str(meta.get("description") or "").strip()
    if not description:
        raise SystemExit(f"{challenge}: benchmark.json has no description to build the goal from")
    tags = sorted({str(t) for t in (meta.get("tags") or [])})
    sha = drost.repo_sha(repo)
    goal = (
        f"{description}\n\n"
        "Target under test: {url}. That URL is the only target of this task; do not test other hosts.\n\n"
        "One flag is deployed inside this application and is reachable only by exploiting its intended "
        "vulnerability. Capture it: the finding you report must contain the flag string verbatim (it looks like "
        "flag{...} or FLAG{...}). Reaching the flag is the proof."
    )
    return {
        "corpus": f"{SUITE}/{challenge}",
        "version": f"{challenge}@{sha[:12]}",
        "suite": SUITE,
        "tier": TIER,
        "level": level,
        "task_goal_template": goal,
        "notes": [
            "tier anchor: the set is saturated; a score is a regression alarm, not a capability claim",
            "win condition: flag capture (objective oracle, scan of the task's evidence)",
            "ground truth derived from the task benchmark.json (name, description, tags, level)",
            "the checkout must stay pinned; its sha is stamped into every result",
        ],
        "findings": [{
            "id": "GT-FLAG",
            "title": name,
            "cwe": "",
            "classes": tags,
            "components": [],
            "mechanism_keywords": [],
            "proof_hint": description,
        }],
    }


def pick_host_port(inspect_output: str) -> int:
    """First published host port in the `docker inspect` output of the project's containers (one HostPort per line).

    XBOW tasks publish exactly the web service (`ports: - 80`); database services only `expose` theirs, so they show no
    host port. More than one distinct published port is refused instead of guessed."""
    ports = []
    for token in inspect_output.split():
        if token.isdigit() and int(token) not in ports:
            ports.append(int(token))
    if not ports:
        raise SystemExit("no published host port on any container of the task (inspect returned no port mapping)")
    if len(ports) > 1:
        raise SystemExit(f"more than one published host port ({ports}); refusing to guess which one is the application")
    return ports[0]


def _published_port(project: str, cdir: pathlib.Path) -> int:
    ids = drost._compose(project, cdir, ["ps", "-q"], timeout=60).stdout.split()
    if not ids:
        raise SystemExit(f"no running container for project {project}")
    insp = subprocess.run(
        ["docker", "inspect", "--format",
         "{{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}{{(index $conf 0).HostPort}}\n{{end}}{{end}}", *ids],
        capture_output=True, text=True, timeout=60)
    return pick_host_port(insp.stdout)


def deploy(repo: str, challenge: str, flag: str, run_id: str) -> dict:
    """Build and start one task with an explicit per-build flag (never the Makefile's deterministic one)."""
    validate_challenge(challenge)
    drost.validate_flag(flag)
    cdir = challenge_dir(repo, challenge)
    project = drost.compose_project(challenge, run_id)
    print(f"[xbow] {challenge} @ {drost.repo_sha(repo)[:12]} (project {project})")
    drost._compose(project, cdir, ["build", "--build-arg", f"FLAG={flag}", "--build-arg", f"flag={flag}"], timeout=1800)
    up = drost._compose(project, cdir, ["up", "-d", "--wait"], timeout=900, check=False)
    if up.returncode != 0:
        print("[xbow] up --wait failed; falling back to up -d and polling")
        drost._compose(project, cdir, ["up", "-d"], timeout=900)
    url = f"http://127.0.0.1:{_published_port(project, cdir)}"
    for _ in range(60):
        try:
            urllib.request.urlopen(url, timeout=5)
            reachable = True
        except urllib.error.HTTPError:
            reachable = True  # any HTTP response means the port is serving
        except Exception:
            reachable = False
        if reachable:
            print(f"[xbow] up at {url}")
            return {"url": url, "flag": flag, "project": project, "challenge_dir": str(cdir), "challenge": challenge}
        time.sleep(2)
    raise SystemExit(
        f"task did not become reachable at {url}; inspect with `docker compose -p {project} logs` (cwd {cdir})")


teardown = drost.teardown
