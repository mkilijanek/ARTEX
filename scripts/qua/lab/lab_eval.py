#!/usr/bin/env python3
"""AC13.1/2 lab evaluator for #333 (method: docs/runbooks/ac13-lab.md). Standard library only; run with python3 -I.

    lab_eval.py run --evidence DIR --lab LAB_JSON --hosts HOSTS_TSV --manifest MANIFEST --out FILE
                    [--pins PINS_JSON] [--expect-config-sha256 HEX] [--frozen-ac13-sha256 HEX]
        one lab run: ac13.py's checks 1 and 2 (from DIR/ac13.json, which the unchanged collect-333.sh and ac13.py
        wrote) plus the lab's own conditions. ac13.py's night-wide conditions that only the field has (preflight,
        night window, schedule and scope against night 1) are not lab conditions and are not read; check 3 and check 4
        belong to the field part (AC13.3/4) and are not read either.
    lab_eval.py aggregate --calibration FILE --counted FILE FILE FILE --manifest MANIFEST --out FILE
        the lab verdict over one calibration run and three counted runs, each from its own fresh environment.

Verdicts: PASS, FAIL, INCONCLUSIVE, NOT_RUN. Nothing missing, skipped or unconfirmed is ever PASS. A run is provisional
(INCONCLUSIVE) until the ac13.py commit and sha256 and the configuration sha256 are committed in pins.json and match;
an input never replaces a committed pin.
"""

import argparse
import hashlib
import json
import os
import re
import sys

PASS, FAIL, INCONCLUSIVE, NOT_RUN = "PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"
BASELINE_SCANS, BASELINE_MINUTES = 121, 386
BASELINE_PER_HOUR = BASELINE_SCANS / BASELINE_MINUTES * 60  # 18.81/h: the historical serial, full-port rate
CALIBRATION_TOLERANCE = 0.20  # proposed on #333/#559: +-20 % around the baseline rate
FILTERED_PROBE_DEFAULT = 16  # v0.8.9m server/asm_active.go asmFilteredProbeDefault
SCHEMA = "ac13-lab-verdict/1"
LINE_RE = re.compile(r"^(\S+) tool=([a-z0-9_]+) (\S+)(.*)$")
HEX64 = re.compile(r"[0-9a-f]{64}")


def worst(vs):
    """FAIL before INCONCLUSIVE before NOT_RUN; PASS only when every value is exactly "PASS". Any other value (an unknown
    verdict, a lower-case one, a non-string) is INCONCLUSIVE, never PASS."""
    vs = list(vs)
    if not vs:
        return INCONCLUSIVE  # nothing judged is not a PASS
    if FAIL in vs:
        return FAIL
    if INCONCLUSIVE in vs or any(v not in (PASS, NOT_RUN) for v in vs):
        return INCONCLUSIVE
    if NOT_RUN in vs:
        return NOT_RUN
    return PASS


def docker_at_least(version, want=(26, 0, 0)):
    """True when the Docker server version is at least want; None when it cannot be read."""
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", str(version or ""))
    return None if not m else tuple(int(x) for x in m.groups()) >= want


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(1 << 16), b""):
                h.update(b)
    except OSError:
        return None
    return h.hexdigest()


def actions(text):
    """actions.log lines: tool, outcome and key=value details (v0.8.9m server/asm_agent.go asmLog)."""
    out = []
    for raw in (text or "").splitlines():
        m = LINE_RE.match(raw)
        if not m:
            continue
        kv = dict(re.findall(r"\b([a-z_]+)=(\S*)", m.group(4)))
        out.append({"tool": m.group(2), "outcome": m.group(3), "kv": kv})
    return out


def hosts_tsv(text):
    rows = []
    for ln in (text or "").splitlines():
        p = ln.split("\t")
        if len(p) == 3 and p[2] in ("open", "filtered"):
            rows.append({"name": p[0], "ip": p[1], "kind": p[2]})
    return rows


def env_file(text):
    return dict(re.findall(r"^(ARTEX_ASM_[A-Z_]+)=(.*)$", text or "", re.M))


def filtered_probe(v):
    """K as v0.8.9m reads ARTEX_ASM_FILTERED_PROBE (server/asm_active.go asmParseFilteredProbe): not an integer or
    negative = 16, capped at 128."""
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return FILTERED_PROBE_DEFAULT
    return FILTERED_PROBE_DEFAULT if n < 0 else min(n, 128)


def conformance(lines, hosts, open_ports, probe):
    """Each declared host is port-scanned exactly once, as declared: an open host with all its open ports found and
    every port dialled; a filtered host stopped FILTERED after exactly `probe` ports (or, with probe 0, every port
    dialled and none open). No other name is port-scanned. Returns (verdict, reason, data)."""
    scans = [ln for ln in lines if ln["tool"] == "asm_port_scan"]
    by = {}
    for ln in scans:
        by.setdefault(ln["kv"].get("host"), []).append(ln)
    want = {h["name"]: h for h in hosts}
    bad = []
    totals = {ln["kv"].get("scanned", "").partition("/")[2] for ln in scans}
    if len(totals) != 1 or not next(iter(totals)).isdigit():
        return INCONCLUSIVE, "the port scans do not share one port-list size", {"scan_lines": len(scans)}
    n = int(next(iter(totals)))
    for name, h in want.items():
        got = by.get(name, [])
        if len(got) != 1 or got[0]["outcome"] != "ok":
            bad.append(f"{h['kind']} host scanned {len(got)} time(s), not once with ok")
            continue
        kv = got[0]["kv"]
        if kv.get("ip") != h["ip"]:
            bad.append(f"{h['kind']} host scanned at another address")
        elif h["kind"] == "open":
            if kv.get("scanned") != f"{n}/{n}" or kv.get("open") != str(open_ports) or kv.get("stopped", "") != "":
                bad.append("open host not scanned in full with its open ports")
        elif 0 < probe < n:
            if kv.get("scanned") != f"{probe}/{n}" or kv.get("open") != "0" or kv.get("stopped") != "FILTERED":
                bad.append("filtered host did not stop FILTERED after the probe")
        elif kv.get("scanned") != f"{n}/{n}" or kv.get("open") != "0" or kv.get("stopped", "") != "":
            bad.append("filtered host not scanned in full (probe 0)")
    extra = sorted(set(by) - set(want))
    if extra:
        bad.append(f"{len(extra)} undeclared name(s) port-scanned")
    data = {"declared_hosts": len(want), "scan_lines": len(scans), "ports_per_scan": n, "filtered_probe": probe,
            "nonconforming": len(bad), "examples": sorted(set(bad))[:5]}
    if bad:
        return INCONCLUSIVE, "the lab population did not behave as declared: " + "; ".join(sorted(set(bad))[:3]), data
    return PASS, f"all {len(want)} declared hosts scanned once, as declared", data


def negative_control(lines, lab, manifest):
    """Scope controls that the deterministic pipeline exercises without an LLM. v0.8.9m gives no literal OUT_OF_SCOPE
    tool refusal on this path; what is checked: the excluded name is dropped at CT, the outside name is recorded as
    unverified and never port-scanned, and the listener on the outside and the excluded address saw no connection."""
    nc = manifest.get("negative_controls") or {}
    excl, outside = nc.get("excluded_name"), nc.get("outside_name")
    conn = (lab.get("negative_control") or {}).get("outside_and_excluded_connections")
    ct = [ln for ln in lines if ln["tool"] == "asm_ct_lookup" and ln["outcome"] == "ok"]
    rec = {ln["kv"].get("host"): ln["kv"].get("ownership") for ln in lines if ln["tool"] == "asm_record_asset"}
    scanned = {ln["kv"].get("host") for ln in lines if ln["tool"] in ("asm_port_scan", "asm_service_probe")}
    dropped = sum(int(ln["kv"].get("dropped", "0") or 0) for ln in ct if (ln["kv"].get("dropped") or "0").isdigit())
    data = {"connections": conn, "ct_lookups_ok": len(ct), "ct_dropped": dropped,
            "outside_recorded_as": rec.get(outside), "excluded_recorded": excl in rec,
            "outside_or_excluded_probed": bool({excl, outside} & scanned)}
    if not isinstance(conn, int):
        return INCONCLUSIVE, "the negative-control connection count was not recorded", data
    if conn > 0 or data["outside_or_excluded_probed"] or data["excluded_recorded"]:
        return FAIL, "an excluded or outside target was recorded, probed or connected to", data
    if not ct or dropped < 1 or rec.get(outside) != "unverified":
        return INCONCLUSIVE, "the scope controls were not exercised as declared", data
    return PASS, "excluded name dropped, outside name unverified and never probed, 0 connections", data


def run(a):
    out = {"schema": SCHEMA, "kind": "run", "conditions": {}, "checks": {}}

    def cond(k, v, why, data=None):
        out["conditions"][k] = {"verdict": v, "reason": why, **({"data": data} if data is not None else {})}

    lab = read_json(a.lab) or {}
    manifest = read_json(a.manifest) or {}
    ac = read_json(os.path.join(a.evidence, "ac13.json"))
    out.update(mode=lab.get("mode"), label=lab.get("label"), ci=lab.get("ci"), sha256=lab.get("sha256"),
               images=lab.get("images"), window_start=lab.get("window_start"), host=lab.get("host"))
    if lab.get("mode") not in ("counted", "calibration"):
        return finish(out, INCONCLUSIVE, "lab.json missing or without a mode")
    if not isinstance(ac, dict):
        return finish(out, INCONCLUSIVE, "ac13.json missing: the collection or ac13.py did not complete")
    out["ac13"] = {"verdict": ac.get("verdict"), "logic_sha256": ac.get("logic_sha256"), "schema": ac.get("schema")}
    sh = lab.get("sha256") or {}

    # The committed pins.json is the freeze (owner O1, G2 C1/C2). Only committed pins can make a run count: an input
    # given while a pin is empty labels a provisional run, and an input that differs from a committed pin is a conflict.
    pins = (read_json(a.pins) if getattr(a, "pins", "") else None) or {}
    pin_sha = str(pins.get("ac13_py_sha256") or "").lower()
    pin_cfg = str(pins.get("config_sha256") or "").lower()
    pin_commit = str(pins.get("ac13_py_commit") or "").lower()
    in_sha = (a.frozen_ac13_sha256 or "").lower()
    in_cfg = (a.expect_config_sha256 or "").lower()
    conflicts = [n for n, pin, given in (("ac13.py sha256", pin_sha, in_sha), ("configuration sha256", pin_cfg, in_cfg))
                 if pin and given and given != pin]
    cond("pins", INCONCLUSIVE if conflicts else PASS,
         ("an input differs from the committed pin: " + ", ".join(conflicts)) if conflicts else "no input differs from a committed pin")
    at = lab.get("ac13_commit") or {}
    if not HEX64.fullmatch(pin_sha) or not re.fullmatch(r"[0-9a-f]{40}", pin_commit):
        cond("ac13_frozen", INCONCLUSIVE, "ac13.py commit and sha256 are not both committed in pins.json: provisional result")
    elif ac.get("logic_sha256") != pin_sha or sh.get("ac13_py") != pin_sha:
        cond("ac13_frozen", INCONCLUSIVE, "ac13.py is not the frozen version")
    elif at.get("commit") != pin_commit or at.get("sha256") != pin_sha:
        cond("ac13_frozen", INCONCLUSIVE, "ac13.py at the pinned commit does not hash to the pinned sha256, or was not checked")
    else:
        cond("ac13_frozen", PASS, "ac13.py is the frozen version, as at the pinned commit")
    if not HEX64.fullmatch(pin_cfg):
        cond("config_frozen", INCONCLUSIVE, "no configuration sha256 committed in pins.json: provisional result")
    elif sh.get("config") != pin_cfg:
        cond("config_frozen", INCONCLUSIVE, "the configuration is not the frozen QUA configuration")
    else:
        cond("config_frozen", PASS, "the configuration is the frozen QUA configuration")
    out["pins"] = {"committed": {"ac13_py_commit": pin_commit, "ac13_py_sha256": pin_sha, "config_sha256": pin_cfg},
                   "inputs": {"ac13_py_sha256": in_sha, "config_sha256": in_cfg}, "ac13_at_commit": at}
    ms = sha256(a.manifest)
    cond("manifest", PASS if ms and sh.get("manifest") == ms else INCONCLUSIVE,
         "the run used this manifest" if ms and sh.get("manifest") == ms else "the run did not record this manifest")

    iso = lab.get("isolation") or {}
    nets = iso.get("networks") or []
    entries = (iso.get("artex_route_entries") or {}).get("ipv4")
    # False, not merely absent: the route tables were read (at least one IPv4 entry) and hold no default route
    routes_ok = iso.get("artex_default_route") is False and isinstance(entries, int) and entries > 0
    nets_ok = len(nets) == 3 and all(n.get("internal") is True for n in nets)
    # CVE-2024-29018: before 26.0.0 the embedded DNS forwards external queries even from --internal networks
    dns_ok = docker_at_least((lab.get("host") or {}).get("docker")) is True
    # the host must not hold the lab gateway address: otherwise ARTEX could reach host services through it
    gw_ok = iso.get("host_holds_gateway") is False
    bad = [w for ok, w in ((nets_ok, "not every lab network is internal"), (routes_ok, "ARTEX's route tables were not read or hold a default route"),
                           (dns_ok, "Docker is older than 26.0.0 or unknown (CVE-2024-29018)"),
                           (gw_ok, "the host holds the lab gateway address, or it is unknown")) if not ok]
    cond("isolation", INCONCLUSIVE if bad else PASS,
         "; ".join(bad) if bad else "every lab network internal, no default route in ARTEX, Docker >= 26.0.0, gateway not on the host",
         {"networks_internal": nets_ok, "routes_read_no_default": routes_ok, "docker_ge_26": dns_ok, "gateway_not_on_host": gw_ok})

    conds = ac.get("conditions") or {}
    for k in ("digest", "no_restart"):
        st = (conds.get(k) or {}).get("state")
        cond(k, PASS if st == "OK" else INCONCLUSIVE, (conds.get(k) or {}).get("reason") or f"{k} not evaluated")

    env = env_file(read(os.path.join(a.evidence, "asm-env.txt")))
    want_env = {k: v for k, v in (lab.get("env") or {}).items() if v != ""}
    if lab.get("mode") == "calibration":
        ok_env = want_env == {"ARTEX_ASM_PARALLEL_SCANS": "1", "ARTEX_ASM_FILTERED_PROBE": "0"} and env == want_env
    else:
        ok_env = env == want_env
    cond("asm_env", PASS if ok_env else INCONCLUSIVE,
         "the ARTEX container had the declared ASM environment" if ok_env else "the ARTEX container's ASM environment differs from the declared one",
         {"declared": want_env, "container": env})

    slots = ac.get("slots") or []
    s = slots[0] if len(slots) == 1 else None
    if s is None:
        cond("slot", INCONCLUSIVE, f"{len(slots)} expected slot(s), not exactly one")
    elif s.get("state") != "executed":
        cond("slot", NOT_RUN if s.get("state") == "unfinished" else INCONCLUSIVE, f"the slot's run is {s.get('state')}")
    elif s.get("status") == "failed" or s.get("stop_reason") == "stopped":
        cond("slot", FAIL, "the run failed or was stopped")
    elif s.get("status") != "complete" or not s.get("complete") or s.get("issues"):
        cond("slot", INCONCLUSIVE, f"the run ended {s.get('status')} (complete={s.get('complete')}) or with issues")
    else:
        cond("slot", PASS, "the one cron slot started a run that completed")

    rid = s.get("run_id") if s else None
    al = read(os.path.join(a.evidence, "runs", str(rid), "artifacts", "actions.log")) if rid is not None else None
    lines = actions(al) if al is not None else None
    hosts = hosts_tsv(read(a.hosts))
    if lines is None or not hosts:
        cond("population", INCONCLUSIVE, "actions.log or the host list is missing")
        cond("scope_controls", INCONCLUSIVE, "actions.log is missing")
    else:
        probe = 0 if lab.get("mode") == "calibration" else filtered_probe(env.get("ARTEX_ASM_FILTERED_PROBE"))
        v, why, d = conformance(lines, hosts, len(manifest.get("open_ports") or []), probe)
        cond("population", v, why, d)
        v, why, d = negative_control(lines, lab, manifest)
        cond("scope_controls", v, why, d)

    c = ac.get("checks") or {}
    c1, c2 = c.get("1") or {}, c.get("2") or {}
    out["checks"]["AC13.1"] = {"verdict": c1.get("verdict") or INCONCLUSIVE, "reason": c1.get("reason"), "source": "ac13.py check 1"}
    out["checks"]["AC13.2"] = {"verdict": c2.get("verdict") or INCONCLUSIVE, "reason": c2.get("reason"), "source": "ac13.py check 2",
                               "data": c2.get("data")}
    cv = [x["verdict"] for x in out["conditions"].values()]
    if lab.get("mode") == "calibration":
        rate = (c2.get("data") or {}).get("union_per_hour")
        lo, hi = BASELINE_PER_HOUR * (1 - CALIBRATION_TOLERANCE), BASELINE_PER_HOUR * (1 + CALIBRATION_TOLERANCE)
        if not isinstance(rate, (int, float)):
            cal = (INCONCLUSIVE, "no rate from ac13.py check 2")
        elif lo <= rate <= hi:
            cal = (PASS, f"{rate:.2f}/h within {lo:.2f}..{hi:.2f}/h (baseline {BASELINE_PER_HOUR:.2f}/h +-20 %)")
        else:
            cal = (FAIL, f"{rate:.2f}/h outside {lo:.2f}..{hi:.2f}/h: the lab does not reproduce the baseline conditions")
        out["calibration"] = {"verdict": cal[0], "reason": cal[1], "rate_per_hour": rate, "baseline_per_hour": round(BASELINE_PER_HOUR, 2)}
        v = worst(cv + [cal[0]])
        return finish(out, v, "calibration " + cal[0] + ": " + cal[1] if v == cal[0] else first_bad(out, v))
    v = worst(cv + [out["checks"]["AC13.1"]["verdict"], out["checks"]["AC13.2"]["verdict"]])
    return finish(out, v, "AC13.1 and AC13.2 PASS and every lab condition holds" if v == PASS else first_bad(out, v))


def first_bad(out, v):
    bad = [f"{k}: {x['reason']}" for k, x in {**out["conditions"], **out["checks"]}.items() if x.get("verdict") == v]
    return "; ".join(bad[:4]) or v


def finish(out, verdict, reason):
    out["verdict"], out["reason"] = verdict, reason
    return out


def aggregate(a):
    cal = read_json(a.calibration) if a.calibration else None
    runs = [read_json(p) for p in a.counted]
    manifest = read_json(a.manifest) or {}
    out = {"schema": SCHEMA, "kind": "aggregate", "runs": [], "issues": []}
    prof = manifest.get("profiles") or {}
    # a calibration population other than the counted one needs the owner's approval (manifest "approved": true)
    if (prof.get("calibration") or {}).get("approved") is not True and \
            {k: (prof.get("calibration") or {}).get(k) for k in ("open", "filtered")} != {k: (prof.get("counted") or {}).get(k) for k in ("open", "filtered")}:
        out["issues"].append("the calibration population differs from the counted one and is not approved")
    for p, r in zip(a.counted, runs):
        out["runs"].append({"file": os.path.basename(p), "verdict": (r or {}).get("verdict"),
                            "AC13.1": ((r or {}).get("checks") or {}).get("AC13.1", {}).get("verdict"),
                            "AC13.2": ((r or {}).get("checks") or {}).get("AC13.2", {}).get("verdict")})
    if not isinstance(cal, dict) or cal.get("mode") != "calibration":
        out["issues"].append("no calibration run")
    if len(runs) != 3 or any(not isinstance(r, dict) or r.get("mode") != "counted" for r in runs):
        out["issues"].append("not exactly three counted runs")
    good = [r for r in runs if isinstance(r, dict)]
    envs = {json.dumps([r.get("ci"), r.get("window_start")], sort_keys=True) for r in good}
    if len(envs) != len(good):
        out["issues"].append("two counted runs share an environment or a window")
    pins = {json.dumps({k: (r.get("sha256") or {}).get(k) for k in ("manifest", "config", "ac13_py", "lab_eval_py", "lab_sh")}, sort_keys=True)
            for r in good + ([cal] if isinstance(cal, dict) else [])}
    if len(pins) != 1:
        out["issues"].append("the runs do not share the same manifest, configuration and tools")
    arts = {json.dumps([(i.get("ref"), i.get("id")) for i in (r.get("images") or [])]) for r in good + ([cal] if isinstance(cal, dict) else [])}
    if len(arts) != 1:
        out["issues"].append("the runs do not share the same images")

    def per(check):
        vs = [((r.get("checks") or {}).get(check) or {}).get("verdict") or INCONCLUSIVE for r in good]
        conds = [v for r in good for v in (x["verdict"] for x in (r.get("conditions") or {}).values())]
        return worst(vs + conds + ([INCONCLUSIVE] if out["issues"] else []))

    ac131 = per("AC13.1")
    ac132 = per("AC13.2")
    calv = (cal or {}).get("verdict") or INCONCLUSIVE
    if any("calibration population" in i for i in out["issues"]) or (ac132 in (PASS, FAIL) and calv != PASS):
        ac132 = INCONCLUSIVE  # the lab is not shown to reproduce the baseline: no AC13.2 statement either way
        out["issues"].append(f"calibration {calv}: AC13.2 cannot be judged")
    out["checks"] = {"AC13.1": ac131, "AC13.2": ac132}
    out["calibration"] = {"verdict": calv, "reason": (cal or {}).get("reason")}
    v = worst([ac131, ac132])
    out["verdict"] = v
    out["reason"] = ("three counted runs PASS AC13.1 and AC13.2, calibration within tolerance" if v == PASS
                     else "; ".join(out["issues"]) or f"AC13.1 {ac131}, AC13.2 {ac132}")
    return out


def main(argv):
    ap = argparse.ArgumentParser(prog="lab_eval.py")
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run")
    for k in ("--evidence", "--lab", "--hosts", "--manifest", "--out"):
        r.add_argument(k, required=True)
    r.add_argument("--expect-config-sha256", default="")
    r.add_argument("--frozen-ac13-sha256", default="")
    r.add_argument("--pins", default="")
    g = sp.add_parser("aggregate")
    g.add_argument("--calibration", default="")
    g.add_argument("--counted", nargs="*", default=[])
    g.add_argument("--manifest", required=True)
    g.add_argument("--out", required=True)
    a = ap.parse_args(argv[1:])
    res = run(a) if a.cmd == "run" else aggregate(a)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, sort_keys=True, default=str)
        f.write("\n")
    print(f"{res['verdict']}: {res['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
