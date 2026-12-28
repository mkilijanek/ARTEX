#!/usr/bin/env python3
"""Verdicts over `go test -json` output for the release-evidence workflow (#559).

Stdlib only. Two subcommands:

  partitions LIST PARTS
      LIST is `go test -list . <pkg>` output, PARTS a file of `name=regex` lines (the regexes are matched as
      `go test -run` matches a top-level name: an unanchored search; they anchor themselves with ^). Every test
      must match exactly one partition. Prints the GitHub matrix JSON on the line `matrix=<json>` and a coverage
      report; exit 1 if a test matches zero or two partitions, if a partition is empty, or if there are no tests.

  verdict JSON [--expect A,B] [--want-count N] [--allow-skip-file F] [--allow-skip A,B] [--deny-skip A,B]
      Reads one `go test -json` stream. Exit 0 only if: the package passed; no top-level test failed; there is
      no DATA RACE and no timeout panic; every --expect test ran and PASSED (a SKIP or a missing test fails);
      every SKIP is in the allow list and not in the deny list; no subtest of an --expect test skipped unless it
      is in --allow-subtest-skip; and, with --want-count, exactly N top-level
      tests ran. Prints a Markdown table of the top-level tests and the reasons for any failure.
"""
import argparse
import json
import re
import sys


def read_names(path):
    pat = re.compile(r"^(Test|Example|Fuzz)\w*$")
    with open(path, encoding="utf-8", errors="replace") as f:
        return [l.strip() for l in f if pat.match(l.strip())]


def read_parts(path):
    parts = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, sep, rx = line.partition("=")
            if not sep or not re.fullmatch(r"[a-z0-9-]+", name):
                sys.exit(f"bad partition line: {line!r}")
            re.compile(rx)
            parts.append((name, rx))
    if not parts:
        sys.exit("no partitions")
    return parts


def cmd_partitions(a):
    names = read_names(a.list)
    parts = read_parts(a.parts)
    count = {n: 0 for n, _ in parts}
    bad = []
    for t in names:
        hit = [n for n, rx in parts if re.search(rx, t)]
        if len(hit) != 1:
            bad.append(f"{t} matches {len(hit)} partitions {hit}")
        else:
            count[hit[0]] += 1
    for n, _ in parts:
        print(f"COUNT {n} {count[n]}")
        if count[n] == 0:
            bad.append(f"partition {n} selects no test")
    print(f"TOTAL {len(names)}")
    for b in bad:
        print(f"BAD {b}")
    matrix = {"include": [{"name": n, "run": rx, "count": count[n]} for n, rx in parts]}
    print("matrix=" + json.dumps(matrix, separators=(",", ":")))
    return 1 if bad or not names else 0


def split(v):
    return {x.strip() for x in (v or "").split(",") if x.strip()}


def cmd_verdict(a):
    res, sub_skips, outs, pkg, raced, timed_out = {}, [], {}, "none", False, False
    with open(a.json, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            act, t = e.get("Action"), e.get("Test")
            if act == "output":
                o = e.get("Output", "")
                raced = raced or "WARNING: DATA RACE" in o
                timed_out = timed_out or "panic: test timed out" in o
                if t and "/" not in t and "_test.go:" in o:
                    outs[t] = o.strip()
            if act in ("pass", "fail", "skip"):
                if t is None:
                    pkg = act
                elif "/" not in t:
                    res[t] = act
                elif act == "skip":
                    sub_skips.append(t)
    allow = split(a.allow_skip)
    if a.allow_skip_file:
        with open(a.allow_skip_file, encoding="utf-8") as f:
            allow |= {l.split("#", 1)[0].strip() for l in f if l.split("#", 1)[0].strip()}
    deny = split(a.deny_skip)
    expect = split(a.expect)
    why = []
    if pkg != "pass":
        why.append(f"package result: {pkg}")
    if raced:
        why.append("DATA RACE reported")
    if timed_out:
        why.append("test binary timed out")
    for t, r in sorted(res.items()):
        if r == "fail":
            why.append(f"{t} FAILED")
        if r == "skip" and (t in deny or (t not in allow and t not in expect)):
            why.append(f"{t} SKIPPED (not an accepted skip)")
    allow_sub = split(a.allow_subtest_skip)
    for t in sorted(set(sub_skips)):
        if t.split("/", 1)[0] in expect and t not in allow_sub:
            why.append(f"subtest {t} of a required test SKIPPED (not an accepted subtest skip)")
    for t in sorted(expect):
        if t not in res:
            why.append(f"{t} did not run (missing at this SHA or not selected)")
        elif res[t] != "pass":
            why.append(f"{t} is {res[t].upper()}, a required test must PASS")
    if a.want_count is not None and len(res) != a.want_count:
        why.append(f"ran {len(res)} top-level tests, expected {a.want_count}")
    print("| Test | Result | Last test output |")
    print("|---|---|---|")
    for t, r in sorted(res.items()):
        note = outs.get(t, "").replace("|", "\\|")[:160]
        print(f"| `{t}` | {r.upper()}{' (accepted skip)' if r == 'skip' and t in allow and t not in deny else ''} | {note} |")
    for t in sorted(expect - res.keys()):
        print(f"| `{t}` | NOT_RUN | required, did not run |")
    counts = {k: sum(1 for r in res.values() if r == k) for k in ("pass", "skip", "fail")}
    print(f"\npackage={pkg} tests={len(res)} passed={counts['pass']} skipped={counts['skip']} "
          f"failed={counts['fail']} data_race={raced} timeout={timed_out}")
    if why:
        print("\nVERDICT: FAIL")
        for w in why:
            print(f"- {w}")
        return 1
    print("\nVERDICT: PASS")
    return 0


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("partitions")
    s.add_argument("list")
    s.add_argument("parts")
    v = sub.add_parser("verdict")
    v.add_argument("json")
    v.add_argument("--expect")
    v.add_argument("--want-count", type=int)
    v.add_argument("--allow-skip")
    v.add_argument("--allow-skip-file")
    v.add_argument("--deny-skip")
    v.add_argument("--allow-subtest-skip", help="Parent/sub names whose SKIP under a required test is accepted (none today)")
    a = p.parse_args()
    return cmd_partitions(a) if a.cmd == "partitions" else cmd_verdict(a)


if __name__ == "__main__":
    sys.exit(main())
