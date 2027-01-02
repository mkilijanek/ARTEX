# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Tools base image: everything ARTEX needs at run time except ARTEX itself (apt packages,
# Node, the recon binaries, the tool user and run directories, Playwright, bbot with its
# dependencies). Build context: this directory.
#
#   docker build -f docker/base/Dockerfile --target slim -t artex-base:slim docker/base
#
# Targets:
#   slim  the default. No Java, jadx or C toolchain: bbot's installer pulls them in and the
#         build removes them again, and writes the list of removed packages to
#         /usr/share/artex/slim-removed-packages.txt.
#   full  slim plus exactly those packages and jadx, as one more layer (every slim layer is a
#         layer of full).
#
# The Python base is pinned by digest. Debian packages are brought up to date with
# `apt-get upgrade`, so a rebuild of unchanged inputs picks up security fixes; what changed is
# visible with inventory.sh. check-tools.sh runs at the end of the build, as root and as the tool
# user through the same privilege drop the server uses.

# ------------------------------------------------------------------- core ---
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS core
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
# Node 22.x is the official nodejs.org tarball, unpacked into /usr (the layout the NodeSource package had):
# bookworm's apt nodejs is 18, Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. The sha256 values are those of node-<version>-linux-{x64,arm64}.tar.gz in the SHASUMS256.txt of the
# release, whose signature was checked against the Node.js release keys. A version bump must replace both hashes.
# The NodeSource package used to pull in Debian python3 and ca-certificates; they are marked manual here so
# that the purge of python3-apt in the slim stage does not remove them now that it is gone. Not verified by a
# full base build.
# The headers (/usr/include/node, 59 MB) are not needed: nothing here builds a native addon.
ARG NODE_VERSION=v22.24.0
ARG NODE_SHA256_AMD64=041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463
ARG NODE_SHA256_ARM64=c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85
# The npm bundled with Node is replaced by a pinned, hash-checked npm release, as in the root Dockerfile (#842).
ARG NODE_NPM_VERSION=11.21.3
ARG NODE_NPM_SHA256=ee5fc68e724c4bdba38db9d96d9c661d4e736e4be7001ae44d2fbbaa52159514
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap procps psmisc \
    && for p in python3 ca-certificates; do if dpkg -s "$p" >/dev/null 2>&1; then apt-mark manual "$p"; fi; done \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "$TARGETARCH" in amd64) node_arch=x64; node_sha="$NODE_SHA256_AMD64";; arm64) node_arch=arm64; node_sha="$NODE_SHA256_ARM64";; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    curl -fsSL "https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-${node_arch}.tar.gz" -o /tmp/node.tgz; \
    echo "$node_sha  /tmp/node.tgz" | sha256sum -c -; \
    tar -xzf /tmp/node.tgz -C /usr --strip-components=1 --no-same-owner --no-wildcards-match-slash \
      --exclude='node-v*/CHANGELOG.md' --exclude='node-v*/LICENSE' --exclude='node-v*/README.md'; \
    rm -f /tmp/node.tgz; \
    [ "$(node --version)" = "$NODE_VERSION" ]; \
    curl -fsSL "https://registry.npmjs.org/npm/-/npm-${NODE_NPM_VERSION}.tgz" -o /tmp/npm.tgz; \
    echo "$NODE_NPM_SHA256  /tmp/npm.tgz" | sha256sum -c -; \
    rm -rf /usr/lib/node_modules/npm; mkdir /usr/lib/node_modules/npm; \
    tar -xzf /tmp/npm.tgz -C /usr/lib/node_modules/npm --strip-components=1 --no-same-owner; \
    rm -f /tmp/npm.tgz; \
    [ "$(npm --version)" = "$NODE_NPM_VERSION" ]; [ "$(npx --version)" = "$NODE_NPM_VERSION" ]; \
    [ ! -e /usr/lib/node_modules/npm/node_modules/cross-spawn ]; \
    rm -rf /usr/include/node
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries installed
# into /usr/local/bin so hunt workers can run them directly through their Bash tool.
# Versions pinned per tool; upgrade deliberately. sqlmap is a python checkout of a
# pinned release tag (no release binaries) symlinked into PATH; its .git is dropped.
# Every release asset is verified against a pinned sha256 before it is unpacked. Sources:
# nuclei, httpx, katana, vulnx: the <tool>_<version>_checksums.txt of the GitHub release
# (the file for katana is katana-<version>-checksums.txt); ffuf: ffuf_<version>_checksums.txt of the
# release; dalfox: the <asset>.sha256 file of the release (its checksum.txt covers only the source
# archives). Each value equals the sha256 digest GitHub reports for the asset. A version bump
# must replace both hashes of the tool.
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
    case "$TARGETARCH" in amd64) FFUF_ARCH=amd64; DALFOX_ARCH=x86_64;; arm64) FFUF_ARCH=arm64; DALFOX_ARCH=aarch64;; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    pick() { if [ "$TARGETARCH" = amd64 ]; then echo "$1"; else echo "$2"; fi; }; \
    pd_fetch() { repo="$1"; ver="$2"; name="$3"; sha="$(pick "$4" "$5")"; nov="${ver#v}"; \
      curl -fsSL "$base/$repo/releases/download/$ver/${name}_${nov}_linux_${TARGETARCH}.zip" -o /tmp/t.zip \
      && echo "$sha  /tmp/t.zip" | sha256sum -c - \
      && unzip -o -q /tmp/t.zip -d /tmp/td \
      && find /tmp/td -type f -name "$name" -exec install -m 0755 {} /usr/local/bin/ \; \
      && rm -rf /tmp/t.zip /tmp/td; }; \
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
    rm -rf /opt/sqlmap/.git; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    nuclei -version >/dev/null; httpx -version; katana -version; \
    vulnx --help >/dev/null; \
    ffuf -V >/dev/null; dalfox --version >/dev/null 2>&1 || true; sqlmap --version >/dev/null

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

# Preinstall Playwright MCP and CLI (globally) so no npx network download is needed at runtime.
# @playwright/mcp: the browser MCP runs the installed binary /usr/bin/playwright-mcp (never npx, which would
# resolve the package against the registry at start; #842).
# All three packages are pinned to exact versions; upgrade them together and deliberately.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps, so MCP/CLI work on first start inside the container
# without downloading browsers over the network.
# This step comes before bbot: bbot's own Chromium download is skipped when its tools
# directory already has a chrome-linux, and the next step makes that a link to this chromium.
ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG PLAYWRIGHT_CLI_VERSION=0.1.25
ARG PLAYWRIGHT_VERSION=1.65.1
# Browsers go to a shared, root-owned path that the tool user can read (not under /root).
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright \
    && npm cache clean --force \
    && rm -rf /root/.npm /root/.cache /tmp/* /var/lib/apt/lists/*

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
# gowitness: bbot's module installs its own default version (3.1.1) under --install-all-deps and
# ignores `-c modules.gowitness.version` there, so the pinned release is put in place afterwards,
# checked against its sha256 (the release asset is the bare binary). check-tools.sh checks the version.
ARG GOWITNESS_VERSION=3.2.2
ARG GOWITNESS_SHA256_AMD64=063ac21063ec96992a9bd7216bf05b3e96afa01a05e1a908490a2b42f573a12a
ARG GOWITNESS_SHA256_ARM64=207f4abd2e6129f601346e44a3768e0549dd39a4498ee8602b1774b1a100c477
# community.general (with its dependency community.library_inventory_filtering_v1): bbot's installer runs
# `ansible-galaxy collection install community.general` without a version, which fetches whatever Galaxy
# serves at build time and fails the build while galaxy.ansible.com is down. The collections are seeded
# from the ansible wheel on PyPI instead: the wheel is pinned by its sha256 (ansible 15.1.0 ships
# community.general 14.1.0 and community.library_inventory_filtering_v1 1.1.5, the versions Galaxy served
# to the last successful build), and each MANIFEST.json is checked against the sha256 of the one
# installed from Galaxy. MANIFEST.json holds the sha256 of FILES.json, which holds the sha256 of every
# file; the wheel leaves out the collections' tests, docs and CI files, so `ansible-galaxy collection
# verify` reports those as missing. ansible-galaxy then finds the collection installed and does not
# contact Galaxy. Only the two collection trees are taken from the wheel; it is never pip-installed
# (it needs Python 3.13 and a newer ansible-core than the bbot venv has).
#  - Verification chain: wheel sha256 (pip --require-hashes) -> pinned MANIFEST.json sha256 -> the
#    FILES.json sha256 recorded in MANIFEST.json -> every extracted file against its FILES.json sha256.
#    The build fails when a file is not in FILES.json or differs from it, when a FILES.json file outside
#    the omitted set below is missing, when anything in the trees is a symlink (file or directory), or
#    when the number of files is not ANSIBLE_COLLECTION_FILES (876 = 852 + 20 listed files + the two
#    MANIFEST.json and FILES.json). The check runs again after bbot's installer. Archive entries with an
#    absolute path, a `..` component or a symlink type fail the build before anything is written.
#  - Omitted from the wheel compared with the Galaxy tarball (FILES.json still lists them, so they are
#    the only files `collection verify` reports): community.general: tests/ (2454 files), docs/ (41),
#    .github/ (17), .azure-pipelines/ (12), .devcontainer/ (4), .ansible-lint, .editorconfig,
#    .git-blame-ignore-revs, .gitignore, .mypy.ini, .pre-commit-config.yaml, .yamllint (2535 of 3387);
#    community.library_inventory_filtering_v1: tests/ (35), docs/ (4), .github/ (4), .yamllint,
#    .yamllint-docs, .git-blame-ignore-revs (46 of 66). plugins/, meta/ and the licences are present; the
#    Galaxy tarball's LICENSES/GPL-3.0-or-later.txt symlink is a regular file with the same sha256.
#  - There is no Galaxy fallback: if the wheel or a hash does not match, the build fails. Do not go back to
#    an unpinned `ansible-galaxy collection install` or a floating version when Galaxy is available again.
#  - Bump recipe (change the five ARGs together, in both Dockerfiles): pick an ansible release whose
#    ansible-build-data <major>/ansible-<ver>.deps lists the wanted collection versions; take the wheel
#    sha256 from https://pypi.org/pypi/ansible/<ver>/json (the py3-none-any wheel) and check its provenance
#    (https://pypi.org/integrity/ansible/<ver>/ansible-<ver>-py3-none-any.whl/provenance: publisher
#    GitHub ansible-community/ansible-build-data, workflow ansible-release.yml); then for each collection
#    `unzip -p ansible-<ver>-py3-none-any.whl ansible_collections/community/<name>/MANIFEST.json | sha256sum`.
#    ANSIBLE_COLLECTION_FILES is the count the check prints after a build with the new pins (it must equal
#    the FILES.json entries outside the omitted set plus 4).
ARG ANSIBLE_WHEEL_VERSION=15.1.0
ARG ANSIBLE_WHEEL_SHA256=41746068bc0a87f9d574af37a2ad0666731e173ba6c92757643979db59c0f4d9
ARG COMMUNITY_GENERAL_MANIFEST_SHA256=2f36138955c924f30ab6aa643721c5104f3e795672de621953f9693860ec0014
ARG COMMUNITY_LIF_MANIFEST_SHA256=54250b53c47a747513146ea8c2b01260d0c69d6ded09b27929fb7c1a6e624168
ARG ANSIBLE_COLLECTION_FILES=876
# bbot keeps its dependencies under $HOME/.bbot, so the install runs with HOME=/opt/bbot-home:
# a shared, root-owned tree that the tool user can read (chmod in the same RUN, so no layer
# copies the files again). The tool home gets a link per tool (bbot needs the directories
# themselves to be writable, so they are real directories) and a copy of bbot's setup state;
# scans, cache and config stay in the tool home. Scans run with --no-deps (the bbot-recon
# skill does too): the dependency state is keyed by host name and cannot match at run time.
#
# One RUN, because what bbot's installer leaves behind only shrinks the image when it is removed
# in the layer that creates it:
#  - chrome-linux is linked to the Playwright chromium before the install, so bbot does not
#    download its own browser (700 MB). The installer then runs `chmod 4755` on the
#    chrome_sandbox it finds through that link; the setuid bit is removed again.
#  - the legba binary is moved out of bbot's temp directory (cleaned below) into the tools
#    directory, and linked into /usr/local/bin: the legba module runs it as plain `legba`.
#  - the libraries the tools load stay: every library of every ELF file left under the tool trees
#    is marked manual, plus libpcap0.8 (masscan opens it with dlopen at scan time, so ldd does not
#    list it) and libssl3. Then Java and the C toolchain bbot installed are purged with their
#    now unused dependencies, and the removed package names are written to
#    /usr/share/artex/slim-removed-packages.txt (the full variant installs exactly those).
#  - jadx is removed (it needs Java); nuclei is a link to the pinned /usr/local/bin/nuclei
#    after a check that bbot's copy is the same file.
#  - bbot looks for its own build tools (gcc, make, libssl-dev, ...) at every start, even with
#    --no-deps, and tries to install them when they are missing, which fails for the tool user.
#    It skips that when a marker file named by a hash of its core dependency list is in its cache
#    directory. The installer wrote that marker in the shared tree; a copy goes to the tool home.
#  - caches, bbot's download and build leftovers, node's headers and npm, the tests of the bbot
#    venv, its pip, and the apt lists are removed.
RUN --mount=type=bind,source=check-tools.sh,target=/mnt/check-tools.sh \
    set -eux; \
    export HOME=/opt/bbot-home; \
    bh=/opt/bbot-home/.bbot; th=/home/artex-tool; \
    mkdir -p "$bh/tools"; \
    set -- /opt/ms-playwright/chromium-*/chrome-linux64; \
    [ "$#" -eq 1 ]; \
    [ -x "$1/chrome" ]; \
    ln -s "$1" "$bh/tools/chrome-linux"; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    # Seed the pinned community collections (see the ARGs above) so bbot's installer does not need Galaxy.
    aw="$(mktemp -d)"; ac=/opt/bbot-home/.ansible/collections; \
    printf 'ansible==%s --hash=sha256:%s\n' "${ANSIBLE_WHEEL_VERSION}" "${ANSIBLE_WHEEL_SHA256}" >"$aw/req.txt"; \
    /opt/bbot/bin/pip download --no-cache-dir --no-deps --only-binary=:all: --python-version 3.13 --require-hashes -r "$aw/req.txt" -d "$aw"; \
    mkdir -p "$ac"; \
    /opt/bbot/bin/python -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); p = ("ansible_collections/community/general/", "ansible_collections/community/library_inventory_filtering_v1/"); m = [i for i in z.infolist() if i.filename.startswith(p)]; bad = [i.filename for i in m if i.filename.startswith("/") or ".." in i.filename.split("/") or (i.external_attr >> 16) & 0o170000 == 0o120000]; sys.exit("unsafe or missing wheel entries: %r" % bad) if bad or not m else [z.extract(i, sys.argv[2]) for i in m]' "$aw/ansible-${ANSIBLE_WHEEL_VERSION}-py3-none-any.whl" "$ac"; \
    rm -rf "$aw"; \
    printf '%s  %s\n' "${COMMUNITY_GENERAL_MANIFEST_SHA256}" "$ac/ansible_collections/community/general/MANIFEST.json" "${COMMUNITY_LIF_MANIFEST_SHA256}" "$ac/ansible_collections/community/library_inventory_filtering_v1/MANIFEST.json" >/tmp/ansible-collections.sha256; \
    sha256sum -c /tmp/ansible-collections.sha256; \
    acchk='import sys, os, json, hashlib; h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest(); om = lambda n: n.startswith(("tests/", "docs/", ".github/", ".azure-pipelines/", ".devcontainer/")) or ("/" not in n and n.startswith(".")); wk = lambda c: [(os.path.relpath(os.path.join(r, x), c), os.path.islink(os.path.join(r, x)), x in fs) for r, ds, fs in os.walk(c) for x in ds + fs]; fl = lambda c: {e["name"]: e["chksum_sha256"] for e in json.load(open(os.path.join(c, "FILES.json")))["files"] if e["ftype"] == "file"}; mf = lambda c: json.load(open(os.path.join(c, "MANIFEST.json")))["file_manifest_file"]["chksum_sha256"]; rf = lambda w: [n for n, l, f in w if f and not l]; bad = lambda c, w, m: ["symlink: " + n for n, l, f in w if l] + ([] if h(os.path.join(c, "FILES.json")) == mf(c) else ["FILES.json"]) + ["missing: " + n for n in sorted(set(k for k in m if not om(k)) - set(rf(w)))] + ["unlisted or changed: " + n for n in rf(w) if n not in ("MANIFEST.json", "FILES.json") and m.get(n) != h(os.path.join(c, n))]; e = [(c, x) for c in sys.argv[2:] for x in bad(c, wk(c), fl(c))]; n = sum(len(rf(wk(c))) for c in sys.argv[2:]); sys.exit("collection files do not match FILES.json: %r (%d files, %s expected)" % (e[:20], n, sys.argv[1])) if e or n != int(sys.argv[1]) else print("collections: %d files match FILES.json, none missing" % n)'; \
    /opt/bbot/bin/python -I -c "$acchk" "${ANSIBLE_COLLECTION_FILES}" "$ac/ansible_collections/community/general" "$ac/ansible_collections/community/library_inventory_filtering_v1"; \
    # Under --install-all-deps the module defaults apply: the gowitness pin below does not change what is
    # installed (the replacement after this step does); the pin only keeps the later dry runs consistent.
    bbot -y --install-all-deps -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0; \
    bbot --version >/dev/null; \
    # bbot's installer found the seeded collections and left them as they were.
    sha256sum -c /tmp/ansible-collections.sha256; rm -f /tmp/ansible-collections.sha256; \
    /opt/bbot/bin/python -I -c "$acchk" "${ANSIBLE_COLLECTION_FILES}" "$ac/ansible_collections/community/general" "$ac/ansible_collections/community/library_inventory_filtering_v1"; \
    # Replace the gowitness binary bbot installed (same path, mode and owner: get_url wrote it 0755 root).
    case "$TARGETARCH" in amd64) gw_sha="$GOWITNESS_SHA256_AMD64";; arm64) gw_sha="$GOWITNESS_SHA256_ARM64";; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;; esac; \
    [ -f "$bh/tools/gowitness" ]; \
    curl -fsSL "https://github.com/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-${TARGETARCH}" -o /tmp/gowitness; \
    echo "$gw_sha  /tmp/gowitness" | sha256sum -c -; \
    install -m 0755 -o root -g root /tmp/gowitness "$bh/tools/gowitness"; \
    rm -f /tmp/gowitness; \
    # trajan (CI/CD misconfiguration scanner) is installed by --install-all-deps for every bbot module, but no
    # preset or skill enables it, and its binary carries Critical/High findings from an old Go toolchain (#212).
    # Remove the binary: a scan that enables the module fails loudly instead of running a vulnerable tool.
    rm -rf /opt/bbot-home/.bbot/tools/trajan; [ ! -e /opt/bbot-home/.bbot/tools/trajan ]; \
    # fingerprintx (service fingerprinting) is installed the same way; its binary is built with Go 1.19.5 and carries
    # Critical findings in the Go standard library (#553). Removing the binary alone is not enough: with --no-deps a
    # scan still loads the module without an error, and without --no-deps bbot downloads the binary again. So the
    # module goes too: `-m fingerprintx` and the tech-detect preset then stop with `Could not find scan module` before
    # the scan starts. Service detection is nmap -sV (the bbot-recon skill says so).
    bm=/opt/bbot/lib/python3.12/site-packages/bbot/modules; \
    [ -f "$bm/fingerprintx.py" ]; [ -f /opt/bbot-home/.bbot/tools/fingerprintx ]; \
    rm -f /opt/bbot-home/.bbot/tools/fingerprintx "$bm/fingerprintx.py" "$bm"/__pycache__/fingerprintx.*.pyc; \
    [ -z "$(find /opt/bbot /opt/bbot-home -name 'fingerprintx*' ! -path '*/test/*')" ]; \
    [ -L "$bh/tools/chrome-linux" ]; \
    find /opt/ms-playwright -type f -perm /6000 -exec chmod ug-s {} +; \
    mv "$bh"/temp/legba-*/legba "$bh/tools/legba"; \
    rm -rf "$bh/temp/legba-"*; \
    ln -s "$bh/tools/legba" /usr/local/bin/legba; \
    legba --version; \
    cmp "$bh/tools/nuclei" /usr/local/bin/nuclei; \
    ln -sf /usr/local/bin/nuclei "$bh/tools/nuclei"; \
    rm -rf "$bh/tools/jadx"; \
    rm -rf "$bh/tools/node/include" "$bh/tools/node/lib" "$bh/tools/node/share" "$bh/temp/node-v"*.tar.xz \
      "$bh/temp/masscan" "$bh/temp/massdns" "$bh/temp/medusa/gitrepo" "$bh/temp/medusa/workdir"; \
    ls -la "$bh/temp" "$bh/tools"; \
    bash /mnt/check-tools.sh scan-libs >/tmp/scan-libs.out 2>/tmp/scan-libs.err; \
    cat /tmp/scan-libs.err; \
    if grep -E '^(MISSING|UNPARSED)' /tmp/scan-libs.out; then exit 1; fi; \
    keep="libpcap0.8 libssl3"; \
    for lib in $(sed -n 's/^LIB //p' /tmp/scan-libs.out | sort -u); do \
      case "$lib" in /lib/*|/usr/lib/*|/lib64/*) ;; *) continue ;; esac; \
      pkg=$(dpkg -S "$lib" 2>/dev/null || dpkg -S "$(readlink -f "$lib")" 2>/dev/null || dpkg -S "/usr$lib" 2>/dev/null) \
        || { echo "no package owns $lib"; exit 1; }; \
      keep="$keep $(printf '%s\n' "$pkg" | sed 's/: .*//; s/:amd64//g; s/:arm64//g; s/, / /g')"; \
    done; \
    keep=$(printf '%s\n' $keep | sort -u); \
    purge=; \
    for p in default-jre default-jre-headless openjdk-17-jre openjdk-17-jre-headless java-common \
             gcc make autoconf automake libtool libssl-dev libpcap0.8-dev manpages-dev python3-apt; do \
      if dpkg -s "$p" >/dev/null 2>&1; then purge="$purge $p"; fi; \
    done; \
    mkdir -p /usr/share/artex; \
    apt-get -s purge --auto-remove $purge | sed -n 's/^Remv \([^ ]*\) .*/\1/p' | sort -u >/tmp/would-remove-unmarked; \
    apt-mark showmanual | sort >/tmp/manual-before; \
    apt-mark manual $keep >/dev/null; \
    apt-mark showmanual | sort >/tmp/manual-after; \
    comm -13 /tmp/manual-before /tmp/manual-after >/usr/share/artex/slim-marked-manual.txt; \
    apt-get -s purge --auto-remove $purge | sed -n 's/^Remv \([^ ]*\) .*/\1/p' | sort -u >/tmp/would-remove; \
    comm -23 /tmp/would-remove-unmarked /tmp/would-remove >/usr/share/artex/slim-kept-packages.txt; \
    dpkg-query -W -f='${Package}\n' | sort >/tmp/pkgs-before-purge; \
    apt-get purge -y --auto-remove $purge; \
    dpkg-query -W -f='${Package}\n' | sort >/tmp/pkgs-after-purge; \
    comm -23 /tmp/pkgs-before-purge /tmp/pkgs-after-purge >/usr/share/artex/slim-removed-packages.txt; \
    [ -s /usr/share/artex/slim-removed-packages.txt ]; \
    echo "newly marked manual:"; cat /usr/share/artex/slim-marked-manual.txt; \
    echo "kept with apt-mark manual instead of being removed:"; cat /usr/share/artex/slim-kept-packages.txt; \
    echo "removed:"; cat /usr/share/artex/slim-removed-packages.txt; \
    if command -v java || command -v gcc || command -v make; then exit 1; fi; \
    rm -rf /opt/bbot-home/.cache /opt/bbot-home/.npm /opt/bbot-home/.ansible \
      /var/lib/apt/lists/* /var/cache/debconf/*-old /tmp/*; \
    find /opt/bbot -type d \( -name tests -o -name test \) -prune -exec rm -rf {} +; \
    rm -rf /opt/bbot/lib/python3.12/site-packages/pip /opt/bbot/lib/python3.12/site-packages/pip-* \
      /opt/bbot/bin/pip /opt/bbot/bin/pip3 /opt/bbot/bin/pip3.12; \
    bbot --version >/dev/null; \
    bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness >/dev/null 2>&1 || true; \
    bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }; \
    bbot --dry-run --no-deps -y -t example.com -m fingerprintx --no-color >/tmp/bbot-fx.log 2>&1 || true; \
    grep -qF 'Could not find scan module "fingerprintx"' /tmp/bbot-fx.log || { cat /tmp/bbot-fx.log; exit 1; }; \
    rm -f /tmp/bbot-fx.log; \
    rm -rf "$bh/scans" "$bh/logs"; \
    chmod -R a+rX /opt/bbot-home; \
    mkdir -p "$th/.bbot" "$th/.bbot/tools" "$th/.bbot/lib" "$th/.bbot/cache" "$th/.bbot/cache/depsinstaller"; \
    for e in "$bh"/tools/*; do ln -s "$e" "$th/.bbot/tools/$(basename "$e")"; done; \
    install -m 0644 "$bh/cache/depsinstaller/setup_status.json" "$th/.bbot/cache/depsinstaller/setup_status.json"; \
    find "$bh/cache" -maxdepth 1 -type f -name '[-0-9]*' -exec install -m 0644 {} "$th/.bbot/cache/" \; ; \
    [ -n "$(find "$th/.bbot/cache" -maxdepth 1 -type f -name '[-0-9]*')" ]; \
    chown -R -h 30002:30002 "$th"; \
    ( cd /; setpriv --reuid=30002 --regid=30002 --clear-groups --inh-caps=-all --ambient-caps=-all \
        --bounding-set=-all --no-new-privs env -i HOME="$th" PATH="$PATH" \
        bbot -c modules.gowitness.version=${GOWITNESS_VERSION} -c modules.trajan.version=1.0.2 -c modules.retirejs.version=6.1.2 -c modules.retirejs.node_version=24.23.0 --dry-run --no-deps -y -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness --no-color \
        >/tmp/bbot-tool-dry.log 2>&1 ) || { cat /tmp/bbot-tool-dry.log; exit 1; }; \
    ! grep -qE "Installing|ERRR|CRIT" /tmp/bbot-tool-dry.log || { cat /tmp/bbot-tool-dry.log; exit 1; }; \
    rm -rf "$th/.bbot/scans" "$th/.bbot/logs" "$th/.bbot/temp" "$th/.config" /tmp/*

# ------------------------------------------------------------------- slim ---
FROM core AS slim
# The tool matrix, as root and as the tool user. It must leave nothing behind in the image: the
# home of the tool user is listed before, and whatever the tools create there on first use
# (caches, configuration, scan output) is removed afterwards. The /tmp of the build is cleared too.
RUN --mount=type=bind,source=check-tools.sh,target=/mnt/check-tools.sh \
    --mount=type=bind,source=setuid-expected.txt,target=/mnt/setuid-expected.txt \
    set -eux; \
    th=/home/artex-tool; \
    find "$th" | sort >/tmp/home.before; \
    CHECK_BUILD_SANDBOX=1 bash /mnt/check-tools.sh slim; \
    find "$th" | sort >/tmp/home.after; \
    comm -13 /tmp/home.before /tmp/home.after | sort -r | while IFS= read -r f; do echo "removing $f"; rm -rf "$f"; done; \
    rm -rf /tmp/* /var/tmp/*
ENV ARTEX_VARIANT=slim

# ------------------------------------------------------------------- full ---
FROM slim AS full
# Java, the C toolchain and the -dev packages come back as the exact list the slim build removed
# (bbot's installer chose them), without recommends. jadx is put where bbot's jadx module puts it
# and looks for it ({tools}/jadx/bin/jadx); bbot downloads it without a checksum, so the release
# zip is pinned here. The tool home gets the link for it, owned by the tool user like the others.
# bbot's core-dependency marker in the tool home stays valid: it only says that the check has
# been done, and gcc and make are present again.
ARG JADX_VERSION=1.5.0
ARG JADX_SHA256=c5a713fa4800cbb9e6df85ced1bef95ba329040c95cb87d54465f108483e4ef9
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends $(cat /usr/share/artex/slim-removed-packages.txt); \
    curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"; \
    echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
    jd=/opt/bbot-home/.bbot/tools/jadx; \
    mkdir -p "$jd"; \
    unzip -q /tmp/jadx.zip -d "$jd" bin/jadx "lib/jadx-${JADX_VERSION}-all.jar"; \
    chmod -R a+rX "$jd"; \
    ln -s "$jd" /home/artex-tool/.bbot/tools/jadx; \
    chown -h 30002:30002 /home/artex-tool/.bbot/tools/jadx; \
    rm -rf /var/lib/apt/lists/* /var/cache/debconf/*-old /tmp/*
# The tool matrix of the full variant, including the setuid list: the files must be the ones the
# slim variant has, so a package that brings a setuid file fails the build.
RUN --mount=type=bind,source=check-tools.sh,target=/mnt/check-tools.sh \
    --mount=type=bind,source=setuid-expected.txt,target=/mnt/setuid-expected.txt \
    set -eux; \
    th=/home/artex-tool; \
    find "$th" | sort >/tmp/home.before; \
    CHECK_BUILD_SANDBOX=1 bash /mnt/check-tools.sh full; \
    find "$th" | sort >/tmp/home.after; \
    comm -13 /tmp/home.before /tmp/home.after | sort -r | while IFS= read -r f; do echo "removing $f"; rm -rf "$f"; done; \
    rm -rf /tmp/* /var/tmp/*
ENV ARTEX_VARIANT=full
