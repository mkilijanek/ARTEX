#!/usr/bin/env python3
"""scan-register-gate.py: B10 gate of release.yml (Q-TAG1 variant B, #559).

    scan-register-gate.py --register docs/release/<tag>-residual-risk.md --image <name> <trivy.json>

<trivy.json> is `trivy image --scanners vuln --severity HIGH,CRITICAL --format json` of the staged image digest.
<name> is the register's image name: panel, runner, worker, egress-proxy or signal.

Every HIGH or CRITICAL finding (package name, vulnerability ID) must be listed for that image in the register's
appendix ("## Appendix ...", one "### <image> ..." section per image, table rows "| target | package | installed |
CRITICAL | HIGH | fix |"). A finding that is not listed is UNREGISTERED and fails the gate: it has no recorded
disposition, so publication stops until the register is updated (a new RC) or the owner decides otherwise. The gate
checks registration only; whether each registered disposition is still acceptable is the reviewer's call when the
publication is approved (the scan JSON is a run artifact).

Exit 0: every finding registered. Exit 1: unregistered findings, or no appendix section for the image. Exit 2: bad
input (unreadable or malformed JSON, missing register).
"""
import argparse
import json
import re
import sys

CVE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|GO-\d{4}-\d{4,}|PYSEC-\d{4}-\d+)\b")
SEVERITIES = ("CRITICAL", "HIGH")


def appendix(path):
    """image -> set of (package, id) from the register appendix."""
    out = {}
    in_appendix = False
    image = None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("## "):
                in_appendix = line[3:].strip().lower().startswith("appendix")
                image = None
                continue
            if not in_appendix:
                continue
            if line.startswith("### "):
                head = line[4:].strip().lower()
                name = re.split(r"\s+[—-]\s+|\s", head, maxsplit=1)[0]
                image = name
                out.setdefault(image, set())
                continue
            if image is None or not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 5 or set(cells[0]) <= set("-: ") or cells[0].lower() == "target":
                continue
            pkg = cells[1].strip("`")
            for cell in cells[3:5]:
                for vid in CVE.findall(cell):
                    out[image].add((pkg, vid))
    return out


def findings(path):
    """(package, id, severity, installed) of every HIGH/CRITICAL finding in a trivy JSON report."""
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    if not isinstance(report, dict) or "Results" not in report and "SchemaVersion" not in report:
        raise ValueError("not a trivy JSON report")
    seen = set()
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            sev = v.get("Severity", "")
            if sev not in SEVERITIES:
                continue
            key = (v.get("PkgName", ""), v.get("VulnerabilityID", ""), sev, v.get("InstalledVersion", ""))
            seen.add(key)
    return sorted(seen)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--register", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("report")
    args = ap.parse_args(argv)
    try:
        reg = appendix(args.register)
        found = findings(args.report)
    except (OSError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
        print(f"scan-register-gate: {exc}", file=sys.stderr)
        return 2
    if args.image not in reg:
        print(f"scan-register-gate: FAIL {args.image}: no appendix section for this image in {args.register}")
        return 1
    known = reg[args.image]
    missing = [f for f in found if (f[0], f[1]) not in known]
    counts = {s: sum(1 for f in found if f[2] == s) for s in SEVERITIES}
    for pkg, vid, sev, inst in missing:
        print(f"UNREGISTERED {args.image} {sev} {vid} {pkg} {inst}")
    verdict = "FAIL" if missing else "PASS"
    print(f"scan-register-gate: {verdict} {args.image}: {counts['CRITICAL']} CRITICAL, {counts['HIGH']} HIGH "
          f"(package, ID) findings; {len(missing)} not in the register")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
