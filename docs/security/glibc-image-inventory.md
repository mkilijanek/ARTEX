# Shipped-image inventory for CVE-2026-136270 (glibc) — unmeasured (#982, tracker #981)

**Status: INVENTORY ONLY. Every libc status below is `UNKNOWN`.** Nothing in this file is a measurement, a PASS or
a FAIL, and it is not release evidence. It records *what ships*, from *which pinned input*, and *how* the libc package
version is obtained offline, so that the coordinator can add digest-specific measured values without re-deriving the
image set. No image is claimed to be affected or fixed here; the measured package versions are added by the
coordinator after the builds exist (see §5).

Related: #591, #746, #747, #884, #819. Refs the residual-risk register
[`docs/release/v0.9.0m-residual-risk.md`](../release/v0.9.0m-residual-risk.md) §9.

> Do not conflate CVE-2026-136270 with other unresolved glibc CVEs (for example CVE-2026-146838, which the register
> lists separately for `libc6`/`libc-bin`). One CVE, one evidence chain.

## 1. What "shipped" means here

| source | what it contributes |
|---|---|
| `.github/workflows/release.yml`, job `stage-images`, matrix `include:` | the five images the release publishes, each built from one Dockerfile for `platforms: linux/amd64` |
| `.github/workflows/image.yml`, jobs `base-build`/`base-publish` | the tools base `ghcr.io/mkilijanek/artex-base` (`slim`, `full`), built from `docker/base/Dockerfile`, `context: docker/base` |
| `Dockerfile*` in the tree | the build stages of those images, including the base images that never reach a shipped layer |
| `docker-compose.yml`, `docker-compose.desktop.yml`, `docker-compose.bench.yml`, `example-deployment/*.yml` | how the images are referenced and run (tags vs digests), and the third-party images ARTEX does not control |

`docker-compose.bench.yml` names `Dockerfile.bench`, which is not in the tree (the file says so): there is nothing to
measure for it.

`scripts/check-supply-pins.py` (GHSA-h7g8-472j-7hxr, the `shell` job of `ci.yml`) is the gate every `FROM` below is
subject to; `scripts/check_supply_pins_test.py` (`Inventory`) additionally fails when a Dockerfile in the tree, or
the digest of one of its `FROM` lines, is not named in this file.

## 2. Published release images (`release.yml`, `linux/amd64` only)

`platforms: linux/amd64` is the only platform in the `stage-images` job, and
`example-deployment/docker-compose.yml` states that the release publishes `linux/amd64` only. The panel and the tools
base Dockerfiles carry `arm64` build arguments, but **no arm64 release image is built or published**: for those
variants the honest status is `NOT BUILT`, not "not affected".

| # | image (GHCR package) | Dockerfile | final-stage base ref (as pinned in the tree) | libc family | architectures | package version, obtained offline | status |
|---|---|---|---|---|---|---|---|
| 1 | panel `ghcr.io/mkilijanek/artex` | `Dockerfile` | `python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2` | glibc (Debian bookworm) | linux/amd64 | SBOM attestation (a), or `dpkg-query` in-container (c) | UNKNOWN |
| 2 | runner `ghcr.io/mkilijanek/artex-runner` | `Dockerfile.runner` | `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | glibc (Debian bookworm) | linux/amd64 | SBOM (a), or `dpkg-query` (c) | UNKNOWN |
| 3 | worker `ghcr.io/mkilijanek/artex-worker` | `Dockerfile.worker` | `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | glibc (Debian bookworm) | linux/amd64 | SBOM (a), or `dpkg-query` (c) | UNKNOWN |
| 4 | egress-proxy `ghcr.io/mkilijanek/artex-egress-proxy` | `Dockerfile.egress-proxy` | `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | glibc (Debian bookworm) | linux/amd64 | SBOM (a), or `dpkg-query` (c) | UNKNOWN |
| 5 | signal `ghcr.io/mkilijanek/artex-signal` | `docker/signal/Dockerfile` | `gcr.io/distroless/java25-debian13@sha256:954d156a5bc4f3a7ccd53b2e07cb7b246f50a0ccd77713a7fb735e8d86432815` | glibc (Debian 13 / trixie, via distroless) | linux/amd64 | SBOM attestation (a); **no shell and no `dpkg-query` binary** — see (b) | UNKNOWN |

The tag text in column "final-stage base ref" is a label; the digest is what ships. Nothing here resolves a tag at
build time.

## 3. Build-only stages (never a layer of a shipped image)

Listed because they are `FROM` inputs of a shipped build and a stale or mis-pinned stage can put an unexpected input
into a later layer through a `COPY --from`.

| Dockerfile / stage | base ref (as pinned in the tree) | libc family | in a shipped image? | status |
|---|---|---|---|---|
| `Dockerfile` stage `web` | `node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e` | glibc (bookworm) | no (static frontend only) | N/A — no library is copied out of this stage |
| `Dockerfile` stage `build` | `golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff` | glibc (bookworm) | no (the Go binary is static, enforced in the Dockerfile) | N/A — nothing from this stage's libc is shipped |
| `Dockerfile.worker` / `Dockerfile.runner` / `Dockerfile.egress-proxy` build stage, `docker/signal/Dockerfile` stage `build` | `golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff` | glibc (bookworm) | no | N/A — as above |
| `docker/signal/Dockerfile` stages `signal-cli`, `dirs` | `debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | glibc (bookworm) | no, but `/opt/signal-cli` (jars + two native libraries) is copied into the runtime image | N/A for the stage's libc; the copied native libraries are measured in §4 |
| `docker/signal/Dockerfile` stage `smoke` | `gcr.io/distroless/java25-debian13@sha256:954d156a…` (same digest as the runtime stage) | glibc (trixie) | no (CI/compose smoke image, not published) | UNKNOWN (same base as #5; measure with the runtime image) |
| `docker/base/Dockerfile` stages `core`/`slim`/`full` | `python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df`; `slim` and `full` are `FROM core` / `FROM slim` | glibc (bookworm) | not a release image; published as `ghcr.io/mkilijanek/artex-base` (`slim`, `full`) | UNKNOWN; **blocked per #819** — no base-publish approval until the #819 assessment is accepted |

### 3.1 Two tags, two digests (UNKNOWN which is current)

The same tag is pinned to different digests in different files:

| tag | digest A | digest B |
|---|---|---|
| `debian:bookworm-slim` | `sha256:8fc23199…` (`Dockerfile.worker`, `Dockerfile.runner`, `Dockerfile.egress-proxy`) | `sha256:e67eeead…` (`docker/signal/Dockerfile`, build-only stages) |
| `python:3.12-slim-bookworm` | `sha256:632b142d…` (`Dockerfile`, shipped) | `sha256:935c3c5b…` (`docker/base/Dockerfile`, published base) |

A digest is what builds, so each row is reproducible on its own; but at most one of the two digests is what the tag
resolves to today. Which one is older, and therefore which libc package set is older, **cannot be answered from the
tree** — it needs `docker buildx imagetools inspect <tag>` (a registry lookup, not run here). Record the resolved
digests in the measurement evidence (`release-evidence.yml` job `b19-live` already writes `evidence/base-images.txt`
for the worker and egress-proxy `FROM` refs).

## 4. Libc inside the shipped images, beyond the base layer

These are the components that bring their own libc dependency; each needs its own measured statement. A binary built
for musl is `NOT APPLICABLE` for a glibc CVE **only when the evidence shows it is statically linked** (no `INTERP`,
no `NEEDED` entry) — the image around it still contains glibc.

| image | component | libc relation | how to prove it offline | status |
|---|---|---|---|---|
| panel | Node.js `v22.24.0` from the official nodejs.org tarball (ARG `NODE_VERSION`), unpacked into `/usr` | dynamically linked against the image's glibc (`NODE_SHA256_AMD64/ARM64` pin the tarball) | `file /usr/bin/node` and `readelf -dW /usr/bin/node` in the image (c); or the `stdlib`/`Node.js` targets of the SBOM | UNKNOWN |
| panel | Python 3.12 from the `python:3.12-slim-bookworm` base, `/usr/local` | linked against the image's glibc | (c), or SBOM target `Python` | UNKNOWN |
| panel | Playwright Chromium + its `--with-deps` Debian packages (`libnss3`, `libglib2.0-0`, `libx11-6`, …) | glibc | (c) | UNKNOWN |
| panel | bbot venv `/opt/bbot` and its tools (`massdns`, `masscan`, `medusa`, `nuclei`, `httpx`, `katana`, `vulnx`, `gowitness`, `legba`, `ffuf`) | Go binaries: static (`CGO_ENABLED` not set, so build-dependent — must be measured, not assumed); `masscan`/`medusa` are compiled in the image against glibc | `file`/`readelf` per binary (c); tool hashes are pinned in `Dockerfile` ARGs | UNKNOWN |
| panel | `dalfox` — the release asset is `dalfox-…-linux-<arch>-musl.tar.gz` | musl build | `file /usr/local/bin/dalfox` must show *statically linked* before any `NOT APPLICABLE` is written | UNKNOWN (N/A only with that evidence) |
| panel | `sqlmap` (Python checkout, no native code) | none | — | N/A for libc |
| signal | `libsignal_jni.so` (JNI library from the verified jar, stripped in the build) | glibc, built by the signal-cli project for `amd64` | `readelf -dW`/`file` on `/opt/signal-cli/native/libsignal_jni.so` — but the image has no shell: extract the whole file with `docker create` + `docker cp` (b) or read the SBOM | UNKNOWN |
| signal | `libsqlitejdbc.so` (from `sqlite-jdbc-*.jar`) | glibc (`amd64`) | as above | UNKNOWN |
| signal | signal-cli `0.14.10` (JVM build, jars in `/opt/signal-cli/lib`) | no native code of its own | SBOM target for the jar (a) | UNKNOWN |

Nothing in this repository ships a musl-only image: `postgres:16-alpine` in the compose files (§6) is the only musl
image in play, and it is not ARTEX-controlled.

## 5. How to obtain the version offline (no interactive shell required)

**(a) SBOM attestation — the primary method, works for every image including distroless.**
`release.yml` builds each image with `sbom: true`, and its B13 step already reads the attestation:

```bash
# <ref> is the digest the image was published/staged at, e.g. ghcr.io/mkilijanek/artex@sha256:<64 hex>
docker buildx imagetools inspect "<ref>" --format '{{ json .SBOM }}' > sbom.json   # SPDX (release.yml B13)
jq -r '.SPDX.packages[] | select(.name | test("^libc6$|^libc-bin$")) | [.name, .versionInfo, .SPDXID] | @tsv' sbom.json
```

If the SBOM has no `libc6`/`libc-bin` entry, or the entry has no version, the status is **UNKNOWN** — never PASS, and
never "not present". A scanner's aggregate verdict ("no vulnerabilities found") is not package metadata.

**(b) Distroless (signal): SBOM first; `dpkg` status file second, without a shell.**
The distroless image has no shell and no `dpkg-query`, so do not look for one. Two offline routes:

```bash
# 1) the SBOM attestation, as in (a);
# 2) the Debian package database that the distroless base carries, copied out of the container:
id=$(docker create "<ref>")                        # no command is run
docker cp "$id:/var/lib/dpkg/status" signal-dpkg-status.txt
docker rm "$id"
awk '/^Package: libc6$/,/^$/' signal-dpkg-status.txt
```

If route 2 returns "no such file", the honest result is UNKNOWN with the SBOM as the only source. Never mark the
signal image PASS from a scan alone, and never mark it FAIL from a base-image name.

**(c) Debian images: `dpkg-query` in a container, no network.** This is the pattern of `release-evidence.yml`
(`evidence/dpkg-*.txt`):

```bash
docker run --rm --network none --entrypoint dpkg-query "<ref>" -W \
  -f='${Package} ${Version} ${Architecture}\n' | sort > dpkg-<image>-<arch>.txt
grep -E '^(libc6|libc-bin|libc-dev-bin|libc-devtools) ' dpkg-<image>-<arch>.txt
```

Record the image reference **with its digest** and the architecture you measured (`linux/amd64` for every release
image, §2). `dpkg-query -W` prints the full version including epoch and Debian revision — keep it verbatim.

### 5.1 Comparing with the vendor's fixed version

Vendor source for Debian: <https://security-tracker.debian.org/tracker/CVE-2026-136270>. Take the fixed version from
there, per suite (bookworm, trixie), and compare **full version strings**, never truncated ones
(`2.36-9+deb12u15`, not `2.36-9`; `2.41-12+deb13u6`, not `2.41`):

```bash
# inside a copy of the measured image, or on a Debian/Ubuntu host with dpkg:
dpkg --compare-versions '<installed version>' ge '<vendor fixed version>' \
  && echo 'at or above the fixed version' || echo 'below the fixed version'
```

Rules that the comparison must honour, and that a string compare gets wrong:

- the epoch (`1:2.36-9+deb12u15` has epoch 1) — include it as printed;
- the Debian revision with backports: `+deb12u15` sorts above `+deb12u9`, and `~deb12u1`
  (tilde) sorts **below** the unbackported version, so `~` never means "newer";
- vendor backports (`+deb12u*`, `+deb13u*`, `~bpo*`) are the patched packages for that suite; do not substitute
  the upstream version number;
- a version that is not comparable (empty, `unknown`, a scanner's `n/a`) is UNKNOWN.

The tool used for the comparison, its version and its output belong in the evidence next to the two version strings.

## 6. Images ARTEX does not control

| reference | where | libc | what it means here |
|---|---|---|---|
| `${POSTGRES_IMAGE:-postgres:16-alpine}` (example-deployment) and `postgres:16-alpine` (repository compose file) | `example-deployment/docker-compose.yml`, `docker-compose.yml` | musl (Alpine) | third-party; not built or published by ARTEX, and not covered by a "vendor-patched" statement of ours. The example deployment can pin it by digest through `POSTGRES_IMAGE`; the repository compose file pins the tag only. Host/operator-owned |
| `ghcr.io/mkilijanek/artex:${ARTEX_VERSION}` and `…/artex-signal:${ARTEX_VERSION}` | `example-deployment/docker-compose.yml`, `docker-compose.signal.yml` | glibc (the images of §2) | tag by default, digest pin documented (`docker-compose.digest.yml`, `ARTEX_IMAGE_DIGEST`, `ARTEX_SIGNAL_IMAGE`). The images are ours; the *pinning discipline* is the operator's |
| `artex:local`, `artex-runner:local`, `artex-worker:local`, `artex-egress-proxy:local` | `docker-compose.yml` (`build:` sections) | glibc | built from this checkout, so the Dockerfiles of §2 apply |

## 7. Supported Linux host prerequisites (separate, operator-owned)

The host's libc is **not** part of the image check: every image above carries its own glibc, and the ARTEX binaries in
them are static (`CGO_ENABLED=0`, and the `Dockerfile` build fails when `readelf` shows an `INTERP` header or a
`NEEDED` entry; `docker/signal/Dockerfile` does the same for `artex-signal`). So CVE-2026-136270 in a shipped image is
not made better or worse by the host distribution's glibc.

Per host vendor, the prerequisites ARTEX assumes (and never patches itself):

| host | prerequisite | who owns it |
|---|---|---|
| Debian, Ubuntu and derivatives (glibc) | Docker Engine with Compose v2; `bash`/`coreutils` for `install.sh`, `update.sh`, `backup.sh` | operator: host packages and glibc patched by the distribution |
| Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux (glibc) | as above; the compose files carry `:z` labels for SELinux enforcing hosts, nothing else | operator |
| Alpine and other musl hosts | Docker only; the images are glibc inside their own namespaces, and no host glibc is used | operator |
| macOS, Windows (Docker Desktop, VM-backed) | Docker Desktop; the panel needs `docker-compose.desktop.yml`, and the release images are `linux/amd64` only (emulation or a failure on arm64) | operator (Docker Desktop VM) |

## 8. Status vocabulary and what is deliberately still open

| status | meaning in this file |
|---|---|
| `UNKNOWN` | no digest-specific measurement exists. It is never a PASS and never an "affected" claim |
| `NOT BUILT` | the variant is described by the Dockerfiles but no release image is produced for it |
| `N/A — <evidence>` | the component cannot run this code, and the evidence is named (e.g. a fully static musl binary) |
| `NOT MEASURED` | the row exists to be filled in, in the register (§9 there) |

Open items for the coordinator (all of them measurements, none of them a code change):

1. measure `libc6`/`libc-bin` (full version) in each of the five images of §2 at their published digests for
   `linux/amd64`, from the SBOM or `dpkg-query` (for the signal image: §5(b));
2. record the resolved digest of every `FROM` (the two-tag/two-digest question of §3.1) in the same evidence;
3. repeat the measurement for `docker/base` `slim`/`full` when #819 unblocks it — the base is blocked and stays
   blocked until then;
4. write the result into the residual-risk register (§9 of `docs/release/v0.9.0m-residual-risk.md`), where the two
   historical signal libc rows (`2.41-12+deb13u5` in the appendix, `2.41-12+deb13u6` in §5.3) must be replaced by
   one measured row — not reconciled by hand;
5. keep the vendor patched versions (§5.1) as the only "fixed" reference; an unsupported or uncomparable version is
   UNKNOWN, never PASS.
