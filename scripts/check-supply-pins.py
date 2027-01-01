#!/usr/bin/env python3
"""Supply-chain pin check (GHSA-h7g8-472j-7hxr). Reads the repository only; nothing is fetched or installed.

  python3 scripts/check-supply-pins.py [ROOT]      (default: the repository this script is in)

Fails (exit 1, one line per finding) when:
  - a FROM in a Dockerfile names an image without an @sha256 digest (earlier build stages and scratch excepted);
  - an image: of a compose file (docker-compose*.yml) names a third-party image without an @sha256 digest (the
    default of a ${VAR:-default} reference counts; ARTEX's own images and references built from variables excepted);
  - one image tag is pinned to different digests in two places (a file left on an older digest of the same tag);
  - an npm lockfile entry has no resolved URL or no sha512 integrity (workspace links excepted; a bundled
    dependency, "inBundle", is covered by the integrity of the package that bundles it, which must have one);
  - a file under skills/ installs or runs a package at "@latest";
  - an update entry of .github/dependabot.yml has no cooldown with default-days of at least 1.
"""
import json
import os
import pathlib
import re
import sys

LOCKFILES = ("web/package-lock.json", "skills/api-recon/scripts/package-lock.json")
SKILL_SUFFIXES = {".md", ".sh", ".py", ".js", ".mjs", ".cjs", ".ts", ".json", ".txt", ".yml", ".yaml"}
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
LATEST = re.compile(r"@latest\b")


def walk(base):
    """Files under base, skipping .git and node_modules."""
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "node_modules"))
        for f in sorted(filenames):
            yield pathlib.Path(dirpath) / f


def dockerfiles(root):
    return [p for p in walk(root) if p.name.startswith("Dockerfile")]


def check_dockerfile(root, path):
    findings, stages = [], set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        args = [w for w in words[1:] if not w.startswith("--")]
        if not args:
            findings.append(f"{path.relative_to(root)}:{n}: FROM without an image")
            continue
        image = args[0]
        if len(args) >= 3 and args[1].upper() == "AS":
            stage = args[2].lower()
        else:
            stage = None
        if image.lower() in stages or image == "scratch":
            pass
        elif not DIGEST.search(image):
            findings.append(f"{path.relative_to(root)}:{n}: base image {image} is not pinned by @sha256 digest")
        if stage:
            stages.add(stage)
    return findings


PINNED = re.compile(r"^(?P<name>[A-Za-z0-9./_-]+(?::[A-Za-z0-9._-]+)?)(?P<digest>@sha256:[0-9a-f]{64})$")
COMPOSE_IMAGE = re.compile(r"^\s*image:\s*(\S+)\s*(#.*)?$")
DEFAULT_REF = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-(.*)\}$")


def compose_files(root):
    return [p for p in walk(root) if p.name.startswith("docker-compose") and p.suffix in (".yml", ".yaml")]


def compose_refs(root, path):
    """(line, reference) of every third-party image: of a compose file, the ${VAR:-default} form resolved to its
    default. ARTEX's own images (artex*, ghcr.io/mkilijanek/...) and references still holding a variable are
    skipped: they are built here or versioned by the release."""
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = COMPOSE_IMAGE.match(line)
        if not m:
            continue
        ref = m.group(1).strip("\"'")
        d = DEFAULT_REF.match(ref)
        if d:
            ref = d.group(1)
        name = ref.split("@")[0].split(":")[0]
        if "${" in ref or name.startswith("artex") or name.startswith("ghcr.io/mkilijanek/"):
            continue
        out.append((n, ref))
    return out


def check_compose(root, path):
    return [f"{path.relative_to(root)}:{n}: image {ref} is not pinned by @sha256 digest"
            for n, ref in compose_refs(root, path) if not PINNED.match(ref)]


def check_digest_consistency(root, refs):
    """refs: (where, reference). One name:tag, one digest."""
    seen, findings = {}, []
    for where, ref in refs:
        m = PINNED.match(ref)
        if not m or ":" not in m.group("name"):
            continue
        name, digest = m.group("name"), m.group("digest")
        if name in seen and seen[name][1] != digest:
            findings.append(f"{where}: {name} is pinned to {digest[1:]}, {seen[name][0]} to {seen[name][1][1:]}")
        seen.setdefault(name, (where, digest))
    return findings


def dockerfile_refs(root, path):
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        words = line.split()
        if words and words[0].upper() == "FROM":
            args = [w for w in words[1:] if not w.startswith("--")]
            if args:
                out.append((f"{path.relative_to(root)}:{n}", args[0]))
    return out


def check_lockfile(root, rel):
    path = root / rel
    if not path.exists():
        return []
    findings = []
    pkgs = json.loads(path.read_text(encoding="utf-8")).get("packages", {})
    for key, entry in pkgs.items():
        if key == "" or entry.get("link"):
            continue
        if entry.get("inBundle"):
            # The nearest enclosing package (the path before the last node_modules/) carries the bundle's integrity.
            parent = key.rsplit("/node_modules/", 1)[0] if "/node_modules/" in key else ""
            while parent and parent not in pkgs:
                parent = parent.rsplit("/node_modules/", 1)[0] if "/node_modules/" in parent else ""
            pe = pkgs.get(parent, {})
            if not parent or not str(pe.get("integrity", "")).startswith("sha512-"):
                findings.append(f"{rel}: bundled {key} has no enclosing package with sha512 integrity")
            continue
        if not entry.get("resolved"):
            findings.append(f"{rel}: {key} has no resolved URL")
        if not str(entry.get("integrity", "")).startswith("sha512-"):
            findings.append(f"{rel}: {key} has no sha512 integrity")
    return findings


def check_skills(root):
    findings = []
    base = root / "skills"
    if not base.is_dir():
        return findings
    for p in walk(base):
        rel = p.relative_to(root)
        if p.suffix not in SKILL_SUFFIXES:
            continue
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if LATEST.search(line):
                findings.append(f"{rel}:{n}: unpinned @latest: {line.strip()[:120]}")
    return findings


def check_dependabot(root):
    path = root / ".github/dependabot.yml"
    if not path.exists():
        return [".github/dependabot.yml: missing"]
    findings, entries, cur = [], [], None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(\s*)- package-ecosystem:\s*(\S+)", line)
        if m:
            cur = {"name": m.group(2), "indent": len(m.group(1)), "lines": []}
            entries.append(cur)
        elif cur is not None:
            cur["lines"].append(line)
    if not entries:
        return [".github/dependabot.yml: no update entries"]
    for e in entries:
        days, in_cooldown, cd_indent = None, False, None
        for line in e["lines"]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            ind = len(line) - len(line.lstrip())
            if re.match(r"^\s*cooldown:\s*$", line):
                in_cooldown, cd_indent = True, ind
                continue
            if in_cooldown and ind <= cd_indent:
                in_cooldown = False
            if in_cooldown:
                m = re.match(r"^\s*default-days:\s*(\d+)\s*(#.*)?$", line)
                if m:
                    days = int(m.group(1))
        if days is None or days < 1:
            findings.append(f".github/dependabot.yml: {e['name']} has no cooldown with default-days >= 1")
    return findings


def main(argv):
    root = pathlib.Path(argv[1] if len(argv) > 1 else pathlib.Path(__file__).resolve().parent.parent).resolve()
    findings = []
    refs = []
    for df in dockerfiles(root):
        findings += check_dockerfile(root, df)
        refs += dockerfile_refs(root, df)
    for cf in compose_files(root):
        findings += check_compose(root, cf)
        refs += [(f"{cf.relative_to(root)}:{n}", ref) for n, ref in compose_refs(root, cf)]
    findings += check_digest_consistency(root, refs)
    for rel in LOCKFILES:
        findings += check_lockfile(root, rel)
    findings += check_skills(root)
    findings += check_dependabot(root)
    for f in findings:
        print("FAIL " + f)
    if findings:
        print(f"supply pins: {len(findings)} finding(s)")
        return 1
    print("supply pins: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
