#!/usr/bin/env python3
"""Verdicts over `go test -json` output for the release-evidence workflow (#559).

Stdlib only. Subcommands:

  partitions LIST PARTS
      LIST is `go test -list . <pkg>` output, PARTS a file of `name=regex` lines (the regexes are matched as
      `go test -run` matches a top-level name: an unanchored search; they anchor themselves with ^). Every test
      must match exactly one partition. Prints the GitHub matrix JSON on the line `matrix=<json>` and a coverage
      report; exit 1 if a test matches zero or two partitions, if a partition is empty, or if there are no tests.

  mutant JSON [--baseline]
      Classifies one mutant run. KILLED only if a selected test failed with an assertion line (a _test.go:N
      output) and there is no build failure, panic, crash or timeout; a clean pass is SURVIVED; everything else
      is INVALID(<reason>). With --baseline, the run must be a clean pass with at least one test (BASELINE_PASS).

  record --dir D --code-sha S --workflow-sha W --run-id I --run-attempt N --needs JSON
      Writes the evidence record of a run: SHAs, run ID and attempt, image provenance and digests, base image
      digests, and a per-gate table with PASS / FAIL / NOT_RUN and the per-test SKIPs (never folded into PASS).

  verdict JSON [--expect A,B] [--want-count N] [--allow-skip-file F] [--allow-skip A,B] [--deny-skip A,B]
      Reads one `go test -json` stream. Exit 0 only if: the package passed; no top-level test failed; there is
      no DATA RACE and no timeout panic; every --expect test ran and PASSED (a SKIP or a missing test fails);
      every SKIP is in the allow list and not in the deny list; no subtest of an --expect test skipped unless it
      is in --allow-subtest-skip; and, with --want-count, exactly N top-level
      tests ran. Prints a Markdown table of the top-level tests and the reasons for any failure.

  gate4 LOG --exit N --required-file F [--allow-not-run A,B] [--must-pass A,B]
      Reads the output of scripts/upgrade-gate-v089m.sh (Gate 4; the script comes from the tested ref, this
      verdict from the workflow's commit). PASS only if: the script exited 0; it printed exactly one RESULT line
      and that is RESULT OK; no check FAILed and nothing aborted; every check ID of F has a result, which is PASS,
      or NOT_RUN when the ID is in --allow-not-run (the target-dependent checks the workflow derived from the
      tested tree); every --must-pass ID PASSed. Prints a row per check (NOT_RUN rows are listed in the record).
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


# Markers in a go test -json stream that make a mutant run INVALID rather than a kill: the failure did not come
# from an assertion of a selected test but from the build, a crash, a timeout or the environment.
BUILD_MARKERS = ("[build failed]", "[setup failed]")
TIMEOUT_MARKER = "panic: test timed out"
# The race detector's reports: a run with one is INVALID (never a kill), and a baseline with one is a failed
# baseline, even when a _test.go: line is present (owner rule: only an assertion failure is a kill).
RACE_MARKERS = ("WARNING: DATA RACE", "race detected during execution of test")
# Go prints these at the start of a line when the test binary itself dies.
PANIC_PREFIXES = ("panic: ", "fatal error: ", "SIGSEGV", "SIGBUS", "signal: killed")


def classify_run(path):
    """Classify one go test -json run. Returns (kind, detail, failed_tests).

    kind is one of PASS (package pass, at least one test ran, none failed), ASSERTION_FAIL (at least one top-level
    or sub test failed with an assertion line from a _test.go file, and no build/timeout/panic marker), or an
    INVALID reason: BUILD, TIMEOUT, RACE, PANIC, NO_TESTS, PACKAGE_FAIL_WITHOUT_TEST_FAIL, FAIL_WITHOUT_ASSERTION,
    NO_RESULT."""
    pkg, tests, failed, assertion, outs, events = None, set(), [], set(), [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                outs.append(line)  # non-JSON lines: build output printed by go test -json itself
                continue
            events += 1
            act, t = e.get("Action"), e.get("Test")
            if act in ("build-output", "build-fail") or e.get("FailedBuild"):
                outs.append("[build failed]\n")
            if act == "output":
                o = e.get("Output", "")
                outs.append(o)
                if t and "_test.go:" in o:
                    assertion.add(t)
            elif act in ("pass", "fail", "skip"):
                if t is None:
                    pkg = act
                else:
                    tests.add(t)
                    if act == "fail":
                        failed.append(t)
    text = "".join(outs)
    lines = text.splitlines()
    if any(m in text for m in BUILD_MARKERS):
        return "BUILD", "build or setup failed", failed
    if TIMEOUT_MARKER in text:
        return "TIMEOUT", "the test binary hit -timeout", failed
    if any(m in text for m in RACE_MARKERS):
        return "RACE", "the race detector reported a data race", failed
    if any(l.startswith(PANIC_PREFIXES) for l in lines):
        return "PANIC", "a panic or crash of the test binary", failed
    if pkg is None:
        return "NO_RESULT", "no package result (infrastructure?)", failed
    if pkg == "pass":
        if not tests:
            return "NO_TESTS", "the selection ran no test", failed
        return ("PASS", "package pass", failed) if not failed else ("PACKAGE_FAIL_WITHOUT_TEST_FAIL", "inconsistent", failed)
    if not failed:
        return "PACKAGE_FAIL_WITHOUT_TEST_FAIL", "package failed but no test failed", failed
    # A failed test counts only with an assertion line of its own or of one of its subtests.
    asserted = [t for t in failed if t in assertion or any(a.startswith(t + "/") for a in assertion)]
    if not asserted:
        return "FAIL_WITHOUT_ASSERTION", "tests failed without an assertion line", failed
    return "ASSERTION_FAIL", "selected test(s) failed an assertion", failed


def cmd_mutant(a):
    kind, detail, failed = classify_run(a.json)
    names = ",".join(sorted({t.split("/", 1)[0] for t in failed}))
    if a.baseline:
        result = "BASELINE_PASS" if kind == "PASS" else f"INVALID(baseline {kind}: {detail})"
    elif kind == "ASSERTION_FAIL":
        result = "KILLED"
    elif kind == "PASS":
        result = "SURVIVED"
    else:
        result = f"INVALID({kind}: {detail})"
    print(f"RESULT {result}")
    print(f"FAILED {names or '-'}")
    return 0 if result in ("KILLED", "BASELINE_PASS") else 1


def cmd_gate4(a):
    rank = {"PASS": 0, "NOT_RUN": 1, "FAIL": 2}
    res, notes, problems, results, aborted = {}, {}, [], [], False
    # Check IDs start with an upper-case letter (P1, A3.drift, D.stop, D3e); the summary line "NOT_RUN allowed by ..."
    # is not a check.
    line_re = re.compile(r"^upgrade-gate-v089m: (PASS|NOT_RUN|FAIL) ([A-Z][A-Za-z0-9.]*)(?: (.*))?$")
    with open(a.log, encoding="utf-8", errors="replace") as f:
        for l in f:
            l = l.rstrip("\n")
            if l.startswith("upgrade-gate-v089m: RESULT "):
                results.append(l[len("upgrade-gate-v089m: RESULT "):])
                continue
            if l.startswith("upgrade-gate-v089m: FAIL (aborted)") or l.startswith("upgrade-gate-v089m: FAIL ["):
                aborted = True
                problems.append(l[len("upgrade-gate-v089m: "):][:200])
                continue
            m = line_re.match(l)
            if m:
                st, cid = m.group(1), m.group(2)
                if cid not in res or rank[st] > rank[res[cid]]:
                    res[cid] = st
                    notes[cid] = (m.group(3) or "")[:160].replace("|", "/")
    with open(a.required_file, encoding="utf-8") as f:
        required = [l.split("#", 1)[0].strip() for l in f]
    required = [r for r in required if r]
    allow = set(x for x in (a.allow_not_run or "").split(",") if x)
    must = set(x for x in (a.must_pass or "").split(",") if x)
    if a.exit != 0:
        problems.append(f"the gate exited {a.exit}")
    if len(results) != 1 or not results[0].startswith("OK:"):
        problems.append(f"want exactly one RESULT OK line, got {results or 'none'}")
    if not required:
        problems.append("the required check list is empty")
    rows = ["| Check | Result | Note |", "|---|---|---|"]
    for cid in required + sorted(set(res) - set(required)):
        st = res.get(cid, "MISSING")
        extra = cid not in required
        if st == "FAIL":
            problems.append(f"{cid} FAILed")
        elif st == "MISSING":
            problems.append(f"{cid} has no result")
        elif st == "NOT_RUN" and cid not in allow:
            problems.append(f"{cid} NOT_RUN is not target-dependent for this ref (allowed: {sorted(allow) or 'none'})")
        if cid in must and st != "PASS":
            problems.append(f"{cid} must PASS on this ref, got {st}")
        note = notes.get(cid, "") + (" (not in the required list)" if extra else "")
        if st == "NOT_RUN":
            note = ("target-dependent, allowed: " if cid in allow else "NOT allowed: ") + note
        rows.append(f"| `{cid}` | {st} | {note} |")
    for cid in sorted(must - set(required)):
        problems.append(f"--must-pass {cid} is not a required check")
    if aborted:
        problems.append("the gate reported an abort or an unknown check ID")
    print("\n".join(rows))
    print()
    for p_ in problems:
        print(f"- {p_}")
    print("VERDICT: FAIL" if problems else "VERDICT: PASS")
    return 1 if problems else 0


GATES = ("selftest", "b19-live", "race-sandbox", "race-server-plan", "race-server", "mutations", "gate4")
JOB_STATUS = {"success": "PASS", "failure": "FAIL", "cancelled": "NOT_RUN (cancelled)", "skipped": "NOT_RUN (not requested or skipped)"}


def cmd_record(a):
    import glob
    import os
    needs = json.loads(a.needs)
    def read(pattern):
        out = []
        for f in sorted(glob.glob(os.path.join(a.dir, pattern))):
            with open(f, encoding="utf-8", errors="replace") as fh:
                out.append(fh.read().strip())
        return "\n".join(out)
    o = ["# Release evidence record", "",
         f"- Code SHA (input ref): `{a.code_sha}`",
         f"- Workflow SHA (`github.workflow_sha`): `{a.workflow_sha}`",
         f"- Run: `{a.run_id}`, attempt `{a.run_attempt}`", ""]
    prov = read("b19-live-*/provenance.txt")
    o += ["## Images", "", f"Provenance: {prov or 'NOT_RUN (b19-live produced no record)'}", "", "```",
          read("b19-live-*/images.txt") or "(none)", "```", "", "Base images (FROM references of the Dockerfiles):",
          "", "```", read("b19-live-*/base-images.txt") or "(none)", "```", ""]
    o += ["## Gates", "", "| Gate | Result | Skipped tests (listed, never PASS) | Not run tests |", "|---|---|---|---|"]
    rc = 0
    for g in GATES:
        res = JOB_STATUS.get(needs.get(g, {}).get("result", ""), "NOT_RUN (no result)")
        rc |= res == "FAIL"
        skips, notrun = [], []
        for f in sorted(glob.glob(os.path.join(a.dir, f"{g}-*", "*.md"))):
            with open(f, encoding="utf-8", errors="replace") as fh:
                for l in fh:
                    m = re.match(r"^\| `([^`]+)` \| (SKIP[^|]*|NOT_RUN)\s*\|", l)
                    if m:
                        (notrun if m.group(2) == "NOT_RUN" else skips).append(f"{m.group(1)} ({m.group(2).strip()})")
        o.append(f"| {g} | {res} | {', '.join(skips) or '-'} | {', '.join(notrun) or '-'} |")
    g4 = read("gate4-*/integrity.txt")
    if g4:
        o += ["", "## Gate 4 (upgrade from v0.8.9m): build integrity", "",
              "The v0.8.9m server under test is the OFFICIAL release binary, verified against the release's SHA256SUMS. "
              "The probe (seeding) and a comparison rebuild are built from the tag's source; the rebuild is additional "
              "evidence only and never stands in for the official binary.",
              "", "```", g4, "```"]
    mut = read("mutations-*/mutations.md")
    if mut:
        o += ["", "## Mutations", "", mut]
    print("\n".join(o))
    return 1 if rc else 0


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
    m = sub.add_parser("mutant", help="classify one mutant (or baseline) run: KILLED only on an assertion failure")
    m.add_argument("json")
    m.add_argument("--baseline", action="store_true")
    r = sub.add_parser("record", help="write the evidence record (Markdown) of a workflow run")
    r.add_argument("--dir", required=True)
    r.add_argument("--code-sha", required=True)
    r.add_argument("--workflow-sha", required=True)
    r.add_argument("--run-id", required=True)
    r.add_argument("--run-attempt", required=True)
    r.add_argument("--needs", required=True, help="toJSON(needs) of the record job")
    g = sub.add_parser("gate4", help="verdict over the output of scripts/upgrade-gate-v089m.sh")
    g.add_argument("log")
    g.add_argument("--exit", type=int, required=True, help="exit status of the gate script")
    g.add_argument("--required-file", required=True)
    g.add_argument("--allow-not-run")
    g.add_argument("--must-pass")
    a = p.parse_args()
    return {"partitions": cmd_partitions, "verdict": cmd_verdict, "mutant": cmd_mutant, "record": cmd_record,
            "gate4": cmd_gate4}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
