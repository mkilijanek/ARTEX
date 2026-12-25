# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -> runtime image
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
# Digest of the node:22-bookworm-slim index on Docker Hub, 2026-12-25 (issue 591).
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the Go 1.26 line (matches go.mod and the release binaries job). The
# binary is CGO-free, so this stage runs on the build platform and cross-compiles
# to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
# The binary must stay static (no dynamic loader at run time); a future change to
# build.sh must not enable cgo silently. The check step below enforces the result.
ENV CGO_ENABLED=0
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"
# Fail the build if the binary is not static: no INTERP program header, no NEEDED entry.
# The readelf output is captured first so that a missing readelf fails the step instead of
# passing an empty pipeline.
RUN set -eu; \
    ph="$(readelf -lW /out/artex)"; \
    dyn="$(readelf -dW /out/artex)"; \
    printf '%s\n' "$ph" | grep -q 'Program Headers'; \
    if printf '%s\n' "$ph" | grep -Eq '^[[:space:]]+INTERP[[:space:]]'; then \
      echo "/out/artex has an INTERP program header: it is not static" >&2; exit 1; fi; \
    if printf '%s\n' "$dyn" | grep -q '(NEEDED)'; then \
      echo "/out/artex has NEEDED entries: it is not static" >&2; exit 1; fi; \
    echo "/out/artex is static"

# ---------------------------------------------------------------- runtime ---
# Digest of the python:3.12-slim-bookworm index on Docker Hub, 2026-12-25 (issue 591); bump it deliberately.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
# Node 22.x is the official nodejs.org tarball, unpacked into /usr (the layout the NodeSource package had):
# bookworm's apt nodejs is 18, Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. The sha256 values are those of node-<version>-linux-{x64,arm64}.tar.gz in the SHASUMS256.txt of the
# release, whose signature was checked against the Node.js release keys. A version bump must replace both hashes.
ARG NODE_VERSION=v22.24.0
ARG NODE_SHA256_AMD64=041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463
ARG NODE_SHA256_ARM64=c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends upgrade \
    && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "$TARGETARCH" in amd64) node_arch=x64; node_sha="$NODE_SHA256_AMD64";; arm64) node_arch=arm64; node_sha="$NODE_SHA256_ARM64";; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    curl -fsSL "https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-${node_arch}.tar.gz" -o /tmp/node.tgz; \
    echo "$node_sha  /tmp/node.tgz" | sha256sum -c -; \
    tar -xzf /tmp/node.tgz -C /usr --strip-components=1 --no-same-owner --no-wildcards-match-slash \
      --exclude='node-v*/CHANGELOG.md' --exclude='node-v*/LICENSE' --exclude='node-v*/README.md'; \
    rm -f /tmp/node.tgz; \
    [ "$(node --version)" = "$NODE_VERSION" ]; npm --version
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries installed
# into /usr/local/bin so hunt workers can run them directly through their Bash tool.
# Versions pinned per tool; upgrade deliberately. sqlmap is a python checkout of a
# pinned release tag (no release binaries) symlinked into PATH.
# Every ProjectDiscovery archive (nuclei, httpx, katana, vulnx) is verified against a pinned
# sha256 before it is unpacked; the values are the same as in docker/base/Dockerfile, taken from the
# <tool>_<version>_checksums.txt of each GitHub release (katana-<version>-checksums.txt for katana) and
# equal to the digest GitHub reports for the asset. A version bump must replace both hashes of the tool.
# ffuf and dalfox are checked the same way: ffuf against ffuf_<version>_checksums.txt of its release, dalfox against
# the <asset>.sha256 file of its release (its checksum.txt covers only the source archives).
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.13.0
ARG HTTPX_SHA256_AMD64=8abb0789135f08b6f22033a3dd0506e5ac921634c938cc6f1f72416ebe76e4ec
ARG HTTPX_SHA256_ARM64=57884c6a5d04d82eff35ee31a14996536f79ce9b7acccaa39a3d110ce8ab8b7d
# subfinder is deliberately not installed: its latest release (v2.17.0) is built with a toolchain and
# modules that carry known advisories and no fixed release exists. Add it back only after a verified one.
ARG KATANA_VERSION=v1.9.0
ARG KATANA_SHA256_AMD64=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f
ARG KATANA_SHA256_ARM64=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
# vulnx is ProjectDiscovery's vulnerability-intelligence CLI, the successor of cvemap
# (the cvemap repository was renamed; the binary is `vulnx`).
ARG VULNX_VERSION=v2.1.2
ARG VULNX_SHA256_AMD64=e6df0374cb54370328660c808706b84b7bdfbf25ac52547558dc6b8d3c80ae90
ARG VULNX_SHA256_ARM64=38fd61f6a1fdba322372be22fb1e5291f5f088df1859ea96847683f28a5188e6
ARG SQLMAP_VERSION=1.10.11
RUN set -eux; \
    base="https://github.com"; \
    pick() { if [ "$TARGETARCH" = amd64 ]; then echo "$1"; else echo "$2"; fi; }; \
    pd_fetch() { repo="$1"; ver="$2"; name="$3"; sha="$(pick "$4" "$5")"; nov="${ver#v}"; \
      curl -fsSL "$base/$repo/releases/download/$ver/${name}_${nov}_linux_${TARGETARCH}.zip" -o /tmp/t.zip \
      && echo "$sha  /tmp/t.zip" | sha256sum -c - \
      && unzip -o -q /tmp/t.zip -d /tmp/td \
      && find /tmp/td -type f -name "$name" -exec install -m 0755 {} /usr/local/bin/ \; \
      && rm -rf /tmp/t.zip /tmp/td; }; \
    case "$TARGETARCH" in amd64) FFUF_ARCH=amd64; DALFOX_ARCH=x86_64;; arm64) FFUF_ARCH=arm64; DALFOX_ARCH=aarch64;; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    pd_fetch projectdiscovery/nuclei "$NUCLEI_VERSION" nuclei "$NUCLEI_SHA256_AMD64" "$NUCLEI_SHA256_ARM64"; \
    pd_fetch projectdiscovery/httpx "$HTTPX_VERSION" httpx "$HTTPX_SHA256_AMD64" "$HTTPX_SHA256_ARM64"; \
    pd_fetch projectdiscovery/katana "$KATANA_VERSION" katana "$KATANA_SHA256_AMD64" "$KATANA_SHA256_ARM64"; \
    pd_fetch projectdiscovery/vulnx "$VULNX_VERSION" vulnx "$VULNX_SHA256_AMD64" "$VULNX_SHA256_ARM64"; \
    tar_fetch() { url="$1"; name="$2"; sha="$(pick "$3" "$4")"; \
      curl -fsSL "$url" -o /tmp/t.tgz \
      && echo "$sha  /tmp/t.tgz" | sha256sum -c - \
      && mkdir -p /tmp/td && tar -xzf /tmp/t.tgz -C /tmp/td \
      && find /tmp/td -type f -name "$name" -exec install -m 0755 {} /usr/local/bin/ \; \
      && rm -rf /tmp/t.tgz /tmp/td; }; \
    tar_fetch "$base/ffuf/ffuf/releases/download/$FFUF_VERSION/ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" ffuf "$FFUF_SHA256_AMD64" "$FFUF_SHA256_ARM64"; \
    tar_fetch "$base/hahwul/dalfox/releases/download/$DALFOX_VERSION/dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" dalfox "$DALFOX_SHA256_AMD64" "$DALFOX_SHA256_ARM64"; \
    git clone --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    # Each binary reports exactly the pinned version (issue 591): a whole line of its output, colours removed.
    want() { exp=$1; shift; out=$("$@" 2>&1 | sed -r 's/\x1b\[[0-9;]*m//g'); \
      printf '%s\n' "$out" | grep -qxF "$exp" || { echo "$* does not report '$exp':" >&2; printf '%s\n' "$out" >&2; exit 1; }; }; \
    want "[INF] Nuclei Engine Version: ${NUCLEI_VERSION}" nuclei -version; \
    want "[INF] Current Version: ${HTTPX_VERSION}" httpx -version; \
    want "[INF] Current version: ${KATANA_VERSION}" katana -version; \
    want "[INF] Current vulnx version ${VULNX_VERSION#v}" vulnx version --disable-update-check; \
    want "ffuf version: ${FFUF_VERSION#v}" ffuf -V; \
    want "dalfox ${DALFOX_VERSION#v}" dalfox --version; \
    want "${SQLMAP_VERSION}#stable" sqlmap --version

# Tool user and reserved ids, run-time directories and the ping capability.
# 30002 is the account model-driven processes run as (home /home/artex-tool, no login
# shell); 30001, 30003 and 30004 are reserved and own nothing. The directories under /run
# are root-only except /run/artex-tmp (search only). /bin/ping loses its file capability:
# tools hold no capabilities, and ping falls back to ICMP datagram sockets.
RUN set -eux; \
    groupadd -g 30001 artex; groupadd -g 30002 artex-tool; \
    groupadd -g 30003 artex-sandbox; groupadd -g 30004 artex-mcp; \
    useradd -u 30001 -g 30001 -M -d /nonexistent -s /usr/sbin/nologin artex; \
    useradd -u 30002 -g 30002 -M -d /home/artex-tool -s /usr/sbin/nologin artex-tool; \
    useradd -u 30003 -g 30003 -M -d /nonexistent -s /usr/sbin/nologin artex-sandbox; \
    useradd -u 30004 -g 30004 -M -d /nonexistent -s /usr/sbin/nologin artex-mcp; \
    install -d -o 30002 -g 30002 -m 0700 /home/artex-tool; \
    install -d -o root -g root -m 0700 /run/artex-private /run/artex-private/vars; \
    install -d -o root -g root -m 0711 /run/artex-tmp; \
    if [ -n "$(getcap /bin/ping)" ]; then setcap -r /bin/ping; fi; \
    [ -z "$(getcap /bin/ping)" ]

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
# gowitness: bbot's module installs its own default version (3.1.1) under --install-all-deps and
# ignores `-c modules.gowitness.version` there, so the pinned release is put in place afterwards,
# checked against its sha256 (the release asset is the bare binary).
ARG GOWITNESS_VERSION=3.2.2
ARG GOWITNESS_SHA256_AMD64=063ac21063ec96992a9bd7216bf05b3e96afa01a05e1a908490a2b42f573a12a
ARG GOWITNESS_SHA256_ARM64=207f4abd2e6129f601346e44a3768e0549dd39a4498ee8602b1774b1a100c477
# bbot keeps its dependencies under $HOME/.bbot, so the install runs with HOME=/opt/bbot-home:
# a shared, root-owned tree that the tool user can read (chmod in the same RUN, so no layer
# copies the files again). The tool home gets a link per tool (bbot needs the directories
# themselves to be writable, so they are real directories) and a copy of bbot's setup state;
# scans, cache and config stay in the tool home. Scans run with --no-deps (the bbot-recon
# skill does too): the dependency state is keyed by host name and cannot match at run time.
RUN --mount=type=bind,source=docker/base/retirejs,target=/mnt/retirejs \
    set -eux; \
    export HOME=/opt/bbot-home; \
    mkdir -p /opt/bbot-home; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    # Under --install-all-deps the module defaults apply: the gowitness pin below does not change what is
    # installed (the replacement after this step does); the pin only keeps the later dry runs consistent.
    bbot -y --install-all-deps -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0; \
    [ "$(bbot --version 2>/dev/null | tail -n1)" = "${BBOT_VERSION}" ] || { echo "bbot is not ${BBOT_VERSION}" >&2; bbot --version >&2; exit 1; }; \
    # Replace the gowitness binary bbot installed (same path, mode and owner: get_url wrote it 0755 root).
    case "$TARGETARCH" in amd64) gw_sha="$GOWITNESS_SHA256_AMD64";; arm64) gw_sha="$GOWITNESS_SHA256_ARM64";; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    gw=/opt/bbot-home/.bbot/tools/gowitness; \
    [ -f "$gw" ]; \
    curl -fsSL "https://github.com/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-${TARGETARCH}" -o /tmp/gowitness; \
    echo "$gw_sha  /tmp/gowitness" | sha256sum -c -; \
    install -m 0755 -o root -g root /tmp/gowitness "$gw"; \
    rm -f /tmp/gowitness; \
    "$gw" version 2>&1 | grep -qxF "gowitness: ${GOWITNESS_VERSION}" || { echo "gowitness is not ${GOWITNESS_VERSION}" >&2; "$gw" version >&2 || true; exit 1; }; \
    # trajan (CI/CD misconfiguration scanner) is installed by --install-all-deps for every bbot module, but no
    # preset or skill enables it, and its binary carries Critical/High findings from an old Go toolchain (#212).
    # Remove the binary: a scan that enables the module fails loudly instead of running a vulnerable tool.
    rm -rf /opt/bbot-home/.bbot/tools/trajan; [ ! -e /opt/bbot-home/.bbot/tools/trajan ]; \
    # retire.js: bbot's module installs its default (5.3.0) under --install-all-deps and ignores
    # -c modules.retirejs.version (issue 590). Replace it with 6.1.2 from a committed lock
    # (docker/base/retirejs: every package with its sha512 integrity) through bbot's own Node, and check it.
    rj=/opt/bbot-home/.bbot/tools/retirejs; \
    rm -rf "$rj"; mkdir -p "$rj"; \
    install -m 0644 /mnt/retirejs/package.json /mnt/retirejs/package-lock.json "$rj/"; \
    ( cd "$rj" && HOME=/tmp/retirejs-home /opt/bbot-home/.bbot/tools/node/bin/node \
        /opt/bbot-home/.bbot/tools/node/lib/node_modules/npm/bin/npm-cli.js ci --ignore-scripts --no-fund --no-audit --omit=optional ); \
    rm -rf /tmp/retirejs-home; \
    [ "$(/opt/bbot-home/.bbot/tools/node/bin/node "$rj/node_modules/.bin/retire" --version)" = "6.1.2" ] \
      || { echo "retire.js is not 6.1.2" >&2; exit 1; }; \
    bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness >/dev/null 2>&1 || true; \
    bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }; \
    chmod -R a+rX /opt/bbot-home; \
    th=/home/artex-tool; bh=/opt/bbot-home/.bbot; \
    mkdir -p "$th/.bbot" "$th/.bbot/tools" "$th/.bbot/lib" "$th/.bbot/cache" "$th/.bbot/cache/depsinstaller"; \
    for e in "$bh"/tools/*; do ln -s "$e" "$th/.bbot/tools/$(basename "$e")"; done; \
    install -m 0644 "$bh/cache/depsinstaller/setup_status.json" "$th/.bbot/cache/depsinstaller/setup_status.json"; \
    chown -R -h 30002:30002 "$th"; \
    ( cd /; setpriv --reuid=30002 --regid=30002 --clear-groups --inh-caps=-all --ambient-caps=-all \
        --bounding-set=-all --no-new-privs env -i HOME="$th" PATH="$PATH" \
        bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run --no-deps -y -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness --no-color \
        >/tmp/bbot-tool-dry.log 2>&1 ) || { cat /tmp/bbot-tool-dry.log; exit 1; }; \
    ! grep -qE "Installing|ERRR|CRIT" /tmp/bbot-tool-dry.log || { cat /tmp/bbot-tool-dry.log; exit 1; }; \
    rm -rf "$th/.bbot/scans" "$th/.bbot/logs" "$th/.bbot/temp" "$th/.config" /tmp/bbot-tool-dry.log


# Preinstall Playwright MCP and CLI (globally) so no npx network download is needed at runtime.
# @playwright/mcp: browser MCP runs directly via `npx @playwright/mcp` (installed globally, no -y/@latest needed).
# All three packages are pinned to exact versions; upgrade them together and deliberately.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps, so MCP/CLI work on first start inside the container
# without downloading browsers over the network.
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
# Browsers go to a shared, root-owned path that the tool user can read (not under /root).
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help >/dev/null \
    && [ "$(playwright --version)" = "Version ${PLAYWRIGHT_VERSION}" ] \
    && [ "$(playwright-cli --version)" = "${PLAYWRIGHT_CLI_VERSION}" ] \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright \
    && rm -rf /var/lib/apt/lists/*
# Node resolves the global modules (playwright) from a script anywhere: require() does not look in the global
# prefix by itself (issue 572). The server passes NODE_PATH on to tool processes only with exactly this value
# (sandbox/env.go ToolNodePath).
# Only top-level global packages resolve; playwright-core is a dependency of playwright, use require('playwright').
ENV NODE_PATH=/usr/lib/node_modules
# Small inspection utilities agents call (issue 573): xxd, bc, column (bsdextrautils), zip, ip/ss (iproute2).
# file and unzip are already installed. A layer of its own after the tool layers, so they keep their cache.
RUN apt-get update \
    && apt-get install -y --no-install-recommends xxd bc bsdextrautils zip iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && xxd -v && bc --version >/dev/null && column --version && zip -v >/dev/null && ip -V && ss -V
# Python libraries for agent scripts (issue 574): the same hash-pinned lock as the worker, installed without
# dependency resolution or source builds into /opt/artex-pylibs, which the image python3 finds through a .pth
# file. bbot's venv does not see it (a venv ignores the base site-packages), and nothing is installed at run time.
COPY docker/python-libs/requirements.txt /tmp/python-libs.txt
RUN set -eux; \
    python -m pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps \
      --target /opt/artex-pylibs -r /tmp/python-libs.txt; \
    rm -rf /opt/artex-pylibs/bin /tmp/python-libs.txt; \
    chmod -R a+rX,go-w /opt/artex-pylibs; \
    echo /opt/artex-pylibs > "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/artex-pylibs.pth"; \
    python -c 'import requests, httpx, aiohttp, websockets, websocket, socks, lxml.etree, dns.resolver, jwt, Crypto.Cipher.AES, cryptography.fernet, yaml, brotli'
WORKDIR /app
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
# root-owned like the binary (COPY keeps the builder's uid unless told otherwise)
COPY --chown=0:0 --chmod=0755 start.sh /app/start.sh
# Shell shim, root-owned 0755 (COPY keeps the builder's uid unless told otherwise); only the server's PATH points at it (see the file).
COPY --chown=0:0 --chmod=0755 docker/shims/bash /usr/local/libexec/artex/shims/bash
RUN chmod +x /app/artex /app/start.sh
# The shipped skills twice, both root-owned (COPY keeps the builder's uid): /app/skills.dist is the
# reference set that no volume shadows; `artex skills sync` (and the start-up sync, unless
# ARTEX_SKILLS_SYNC=off) copies from it into /app/skills, which is the live directory and is usually
# a host mount (docker-compose.yml). Without a mount /app/skills simply is the image's own copy.
COPY --chown=0:0 skills/ /app/skills.dist/
COPY --chown=0:0 skills/ /app/skills/
# persistence point for data/ (SQLite + jwt.key)
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
