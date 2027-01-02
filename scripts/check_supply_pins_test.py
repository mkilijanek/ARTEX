"""Tests for scripts/check-supply-pins.py (GHSA-h7g8-472j-7hxr). Each case builds its own fixture tree.

Run: python3 -m unittest scripts/check_supply_pins_test.py   (from the repository root)
Also checks the repository itself, so an unpinned base image, a lockfile entry without integrity, an "@latest" in a
skill or a Dependabot entry without cooldown fails this test.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import re
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_supply_pins", HERE / "check-supply-pins.py")
csp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(csp)

D = "@sha256:" + "a" * 64
GOOD_DEPENDABOT = """version: 2
updates:
  - package-ecosystem: npm
    directory: /web
    schedule:
      interval: weekly
    cooldown:
      default-days: 7
  - package-ecosystem: docker
    directory: /
    cooldown:
      default-days: 3
      semver-major-days: 14
"""


class Fixture:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.write(".github/dependabot.yml", GOOD_DEPENDABOT)
        self.write("Dockerfile", f"FROM golang:1.26{D} AS build\nFROM debian:bookworm-slim{D}\n")
        self.lock("web/package-lock.json", {})

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def lock(self, rel, packages):
        pk = {"": {"name": "x"}}
        pk.update(packages)
        self.write(rel, json.dumps({"lockfileVersion": 3, "packages": pk}))

    def run(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = csp.main(["check-supply-pins.py", str(self.root)])
        return rc, out.getvalue()


def pkg(v="1.0.0", **kw):
    e = {"version": v, "resolved": f"https://registry.npmjs.org/p/-/p-{v}.tgz", "integrity": "sha512-" + "A" * 86 + "=="}
    e.update(kw)
    return e


class SupplyPins(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.tmp.cleanup)

    def assertFinding(self, needle):
        rc, out = self.f.run()
        self.assertEqual(rc, 1, out)
        self.assertIn(needle, out)

    def test_clean_fixture_passes(self):
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    # Dockerfiles
    def test_tag_only_base_fails(self):
        for line in ("FROM python:3.12-slim-bookworm", "FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web",
                     "from debian:bookworm-slim", "FROM debian:bookworm-slim@sha256:short",
                     f"FROM debian:bookworm-slim@sha256:{'a' * 64}x"):
            with self.subTest(line=line):
                self.f.write("Dockerfile.worker", line + "\n")
                self.assertFinding("Dockerfile.worker:1: base image")

    def test_nested_dockerfile_checked(self):
        self.f.write("docker/base/Dockerfile", "FROM python:3.12-slim-bookworm AS core\n")
        self.assertFinding("docker/base/Dockerfile:1")

    def test_stage_reference_and_scratch_allowed(self):
        self.f.write("Dockerfile.x", f"FROM --platform=$BUILDPLATFORM golang:1{D} AS Build\nFROM build AS second\n"
                                     "FROM second\nFROM scratch\n")
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    def test_stage_name_does_not_cover_later_stage(self):
        # A stage can only be used after it is defined.
        self.f.write("Dockerfile.x", f"FROM later\nFROM golang:1{D} AS later\n")
        self.assertFinding("Dockerfile.x:1: base image later")

    # Compose files and one digest per tag (#842, after #886)
    def test_compose_tag_only_image_fails(self):
        for line in ("    image: postgres:16-alpine", "    image: ${POSTGRES_IMAGE:-postgres:16-alpine}",
                     "    image: \"postgres:16-alpine\"", "    image: postgres:16-alpine@sha256:abc",
                     "    image: redis  # comment"):
            with self.subTest(line=line):
                self.f.write("example-deployment/docker-compose.yml", "services:\n  db:\n" + line + "\n")
                self.assertFinding("example-deployment/docker-compose.yml:3: image")

    def test_compose_pinned_and_own_images_allowed(self):
        self.f.write("docker-compose.yml", "services:\n"
                     f"  db:\n    image: postgres:16-alpine{D}\n"
                     f"  db2:\n    image: ${{POSTGRES_IMAGE:-postgres:16-alpine{D}}}\n"
                     "  a:\n    image: artex:local\n  b:\n    image: artex-bench:latest\n"
                     "  c:\n    image: ${ARTEX_IMAGE:-ghcr.io/mkilijanek/artex}:${ARTEX_VERSION:?set}\n"
                     "  d:\n    image: ${ARTEX_SIGNAL_IMAGE:-ghcr.io/mkilijanek/artex-signal:${ARTEX_VERSION:?x}}\n")
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    def test_same_tag_two_digests_fails(self):
        other = "@sha256:" + "b" * 64
        self.f.write("docker/signal/Dockerfile", f"FROM debian:bookworm-slim{other}\n")
        self.assertFinding("debian:bookworm-slim is pinned to")

    def test_same_tag_across_dockerfile_and_compose_fails(self):
        other = "@sha256:" + "b" * 64
        self.f.write("docker-compose.yml", f"services:\n  db:\n    image: debian:bookworm-slim{other}\n")
        self.assertFinding("docker-compose.yml:3: debian:bookworm-slim is pinned to")

    def test_same_tag_same_digest_and_digest_only_allowed(self):
        self.f.write("docker/signal/Dockerfile", f"FROM debian:bookworm-slim{D} AS a\nFROM gcr.io/distroless/x{D}\n"
                     "FROM gcr.io/distroless/x@sha256:" + "c" * 64 + "\n")
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    # Lockfiles
    def test_lock_entry_without_integrity_fails(self):
        e = pkg()
        del e["integrity"]
        self.f.lock("web/package-lock.json", {"node_modules/a": e})
        self.assertFinding("node_modules/a has no sha512 integrity")

    def test_lock_entry_without_resolved_fails(self):
        e = pkg()
        del e["resolved"]
        self.f.lock("skills/api-recon/scripts/package-lock.json", {"node_modules/a": e})
        self.assertFinding("node_modules/a has no resolved URL")

    def test_lock_entry_sha1_only_fails(self):
        self.f.lock("web/package-lock.json", {"node_modules/a": pkg(integrity="sha1-abc=")})
        self.assertFinding("node_modules/a has no sha512 integrity")

    def test_link_and_bundled_entries_allowed(self):
        self.f.lock("web/package-lock.json", {
            "node_modules/w": {"resolved": "packages/w", "link": True},
            "node_modules/@s/wasm": pkg(bundleDependencies=["tslib"]),
            "node_modules/@s/wasm/node_modules/tslib": {"version": "2.8.1", "inBundle": True},
            "node_modules/@s/wasm/node_modules/@e/core": {"version": "1.0.0", "inBundle": True},
        })
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    def test_bundled_entry_without_hashed_parent_fails(self):
        parent = pkg()
        del parent["integrity"]
        self.f.lock("web/package-lock.json", {
            "node_modules/@s/wasm": parent,
            "node_modules/@s/wasm/node_modules/tslib": {"version": "2.8.1", "inBundle": True},
        })
        self.assertFinding("bundled node_modules/@s/wasm/node_modules/tslib has no enclosing package")

    def test_top_level_bundled_entry_fails(self):
        self.f.lock("web/package-lock.json", {"node_modules/tslib": {"version": "2.8.1", "inBundle": True}})
        self.assertFinding("bundled node_modules/tslib")

    # Skills
    def test_latest_in_skill_fails(self):
        for rel, text in (("skills/a/SKILL.md", "npm install -g @playwright/cli@latest\n"),
                          ("skills/a/references/x.md", "npm init playwright@latest\n"),
                          ("skills/b/run.sh", "npx -y some-tool@latest --help\n")):
            with self.subTest(rel=rel):
                self.f.write(rel, text)
                self.assertFinding(f"{rel}:1: unpinned @latest")
                (self.f.root / rel).unlink()

    def test_pinned_versions_in_skill_allowed(self):
        self.f.write("skills/a/SKILL.md", "npm install -g @playwright/cli@0.1.25\nnpm ci\nnpm init playwright@1.17.139\n")
        rc, out = self.f.run()
        self.assertEqual(rc, 0, out)

    # Dependabot
    def test_dependabot_entry_without_cooldown_fails(self):
        self.f.write(".github/dependabot.yml", GOOD_DEPENDABOT + "  - package-ecosystem: gomod\n    directory: /\n")
        self.assertFinding("gomod has no cooldown")

    def test_dependabot_zero_days_fails(self):
        self.f.write(".github/dependabot.yml", GOOD_DEPENDABOT.replace("default-days: 3", "default-days: 0"))
        self.assertFinding("docker has no cooldown")

    def test_dependabot_cooldown_of_other_entry_does_not_count(self):
        text = ("version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
                "  - package-ecosystem: pip\n    directory: /\n    cooldown:\n      default-days: 7\n")
        self.f.write(".github/dependabot.yml", text)
        self.assertFinding("npm has no cooldown")

    def test_dependabot_commented_cooldown_does_not_count(self):
        text = "version: 2\nupdates:\n  - package-ecosystem: npm\n    # cooldown:\n    #   default-days: 7\n"
        self.f.write(".github/dependabot.yml", text)
        self.assertFinding("npm has no cooldown")


class Repository(unittest.TestCase):
    def test_repository_is_pinned(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = csp.main(["check-supply-pins.py", str(HERE.parent)])
        self.assertEqual(rc, 0, out.getvalue())


class Inventory(unittest.TestCase):
    """docs/security/glibc-image-inventory.md (#982) must keep naming every Dockerfile and every pinned FROM digest."""

    ROOT = HERE.parent
    DOC = ROOT / "docs/security/glibc-image-inventory.md"

    def test_inventory_names_every_dockerfile_and_digest(self):
        text = self.DOC.read_text(encoding="utf-8")
        missing = []
        for df in csp.dockerfiles(self.ROOT):
            rel = str(df.relative_to(self.ROOT))
            if f"`{rel}`" not in text:
                missing.append(f"{rel}: Dockerfile not named in the inventory")
            for line in df.read_text(encoding="utf-8").splitlines():
                m = re.match(r"\s*FROM\s+.*@sha256:([0-9a-f]{64})", line, re.I)
                if m and m.group(1)[:8] not in text:
                    missing.append(f"{rel}: digest sha256:{m.group(1)[:8]}... not in the inventory")
        self.assertEqual(missing, [], "update docs/security/glibc-image-inventory.md")

    def test_inventory_claims_nothing_measured(self):
        text = self.DOC.read_text(encoding="utf-8")
        self.assertIn("INVENTORY ONLY", text)


if __name__ == "__main__":
    unittest.main()
