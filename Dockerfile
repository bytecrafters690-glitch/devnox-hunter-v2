# syntax=docker/dockerfile:1
#
# DEVNOX HUNTER (DEVNOX SOLUTIONS) runtime image. Technical names inherited from
# the original ARTEX project (binary "artex", ARTEX_* variables, /app/artex) are
# kept so existing deployments, volumes and scripts keep working.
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
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# -------------------------------------------------------------- starkiller ---
# Starkiller (GUI for Empire) is a Vite/Vue static app. Built from the pinned tag
# with the lockfile and base "/starkiller/" so every asset URL stays inside the
# authenticated prefix the server serves (server/advanced_tools.go). Node 22 is the
# engine Starkiller declares.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS starkiller
ARG STARKILLER_VERSION=v4.1.0
ARG STARKILLER_COMMIT=4dc49db741770b6a639161407733f9c1e52cc785
ARG PNPM_VERSION=11.1.2
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$STARKILLER_VERSION" \
      https://github.com/BC-SECURITY/Starkiller /src; \
    commit="$(git -C /src rev-parse HEAD)"; \
    if [ "$commit" != "$STARKILLER_COMMIT" ]; then \
      echo "Starkiller commit mismatch: want $STARKILLER_COMMIT got $commit" >&2; exit 1; \
    fi; \
    rm -rf /src/.git
WORKDIR /src
# --ignore-scripts: the build needs no lifecycle script, and it keeps Playwright's
# postinstall from fetching browsers inside the image.
RUN corepack enable \
    && corepack prepare "pnpm@${PNPM_VERSION}" --activate \
    && pnpm install --frozen-lockfile --ignore-scripts
RUN NODE_OPTIONS=--max-old-space-size=4096 \
    pnpm exec vite build --base=/starkiller/

# ------------------------------------------------------------- Go binary ---
# Pinned to the Go 1.26 line (matches go.mod and the release binaries job). The
# binary is CGO-free, so this stage runs on the build platform and cross-compiles
# to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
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

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately. Each archive is verified against the checksums file of its
# own GitHub release (exact asset name, sha256). That file comes from the same
# release channel as the archive, so it catches corrupted or swapped downloads and
# moved tags, not a compromised publisher. sqlmap has no release binaries: it is a
# shallow clone of a pinned tag, checked against the expected commit.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG HTTPX_VERSION=v1.12.0
ARG SUBFINDER_VERSION=v2.17.0
ARG KATANA_VERSION=v1.8.0
ARG DNSX_VERSION=v1.3.1
ARG NAABU_VERSION=v2.8.0
ARG GAU_VERSION=v2.2.4
ARG GOBUSTER_VERSION=v3.8.2
ARG AMASS_VERSION=v5.1.3
ARG GOWITNESS_VERSION=3.2.2
ARG FFUF_VERSION=v2.3.0
ARG DALFOX_VERSION=v3.2.4
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
ARG NUCLEI_TEMPLATES_VERSION=v10.5.2
ARG NUCLEI_TEMPLATES_COMMIT=5442582a875f96887bfe403c6de562de460897e7
ARG SECLISTS_VERSION=2026.2
ARG SECLISTS_COMMIT=145f1f45ba7bc5fd6b3966d3a79bf95654deb20e
ARG OSV_VERSION=v2.7.1
ARG KITERUNNER_VERSION=v1.0.2
ARG SLIVER_VERSION=v1.7.9
ARG JWT_TOOL_VERSION=v2.3.0
ARG JWT_TOOL_COMMIT=3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b
ARG ROUTERSPLOIT_VERSION=v3.4.7
ARG ROUTERSPLOIT_COMMIT=3b0f2d59775da0fb43d25f842d33aeed3b70068a
ARG NIKTO_VERSION=2.6.1
ARG NIKTO_COMMIT=d201dac320fc5187eac75e723dd07a716196ec5a
ARG PARAMSPIDER_COMMIT=c44bdaae54789b237028e309b603d1aa5ad52e5e
ARG ARJUN_VERSION=2.2.7
ARG RECONNG_VERSION=5.1.2
ARG RECONNG_COMMIT=32b08fe7b6993ca1f2d8f76ba8f5d23c7f34a11d
ARG GHIDRA_VERSION=12.2
ARG GHIDRA_BUILD=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ARG JDK_VERSION=25.0.5.1_2
ARG JDK_AMD64_SHA256=760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0
ARG JDK_ARM64_SHA256=c37879e0d08eeb1baa69fcbb7758cd455b7b1c0ceab1e2a136ccb1713c530984
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64; GB_ARCH=x86_64 ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64; GB_ARCH=arm64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; sums="$3"; name="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL "$base/$asset" -o "/tmp/t/$asset"; \
      curl -fsSL "$base/$sums" -o /tmp/t/sums.txt; \
      want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' /tmp/t/sums.txt)"; \
      if [ -z "$want" ]; then echo "no checksum entry for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "nuclei_${NUCLEI_VERSION#v}_checksums.txt" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "httpx_${HTTPX_VERSION#v}_checksums.txt" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "subfinder_${SUBFINDER_VERSION#v}_checksums.txt" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "katana-${KATANA_VERSION#v}-checksums.txt" katana; \
    fetch "$gh/projectdiscovery/dnsx/releases/download/$DNSX_VERSION" \
      "dnsx_${DNSX_VERSION#v}_linux_${PD_ARCH}.zip" "dnsx_${DNSX_VERSION#v}_checksums.txt" dnsx; \
    fetch "$gh/projectdiscovery/naabu/releases/download/$NAABU_VERSION" \
      "naabu_${NAABU_VERSION#v}_linux_${PD_ARCH}.zip" "naabu-checksums.txt" naabu; \
    fetch "$gh/lc/gau/releases/download/$GAU_VERSION" \
      "gau_${GAU_VERSION#v}_linux_${PD_ARCH}.tar.gz" "gau_${GAU_VERSION#v}_checksums.txt" gau; \
    fetch "$gh/OJ/gobuster/releases/download/$GOBUSTER_VERSION" \
      "gobuster_Linux_${GB_ARCH}.tar.gz" "gobuster_${GOBUSTER_VERSION#v}_checksums.txt" gobuster; \
    fetch "$gh/owasp-amass/amass/releases/download/$AMASS_VERSION" \
      "amass_linux_${PD_ARCH}.tar.gz" "amass_checksums.txt" amass; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "ffuf_${FFUF_VERSION#v}_checksums.txt" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz.sha256" dalfox; \
    git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git

# Advanced-tool release binaries. OSV and Kiterunner ship checksums files; Sliver
# publishes a minisign signature but no checksum file, so the asset digest GitHub
# reports (sha256) is pinned per architecture instead.
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; SLIVER_ARCH=amd64; SLIVER_SHA=9f66bd5d55ec190905688184b029032a0e8c454ff83b76c91884f65384207672; GW_SHA=063ac21063ec96992a9bd7216bf05b3e96afa01a05e1a908490a2b42f573a12a ;; \
      arm64) PD_ARCH=arm64; SLIVER_ARCH=arm64; SLIVER_SHA=ef4b09e52cfb7bdfd1a93e18f6d73040bd6bd85b3aeada828d442b5cfe91d3ae; GW_SHA=207f4abd2e6129f601346e44a3768e0549dd39a4498ee8602b1774b1a100c477 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    gh="https://github.com"; \
    rm -rf /tmp/osv; mkdir -p /tmp/osv; \
    curl -fsSL "$gh/google/osv-scanner/releases/download/$OSV_VERSION/osv-scanner_linux_${PD_ARCH}" -o /tmp/osv/osv-scanner; \
    curl -fsSL "$gh/google/osv-scanner/releases/download/$OSV_VERSION/osv-scanner_SHA256SUMS" -o /tmp/osv/sums.txt; \
    want="$(awk -v a="osv-scanner_linux_${PD_ARCH}" '$2 == a || $2 == "*" a { print $1 }' /tmp/osv/sums.txt)"; \
    [ -n "$want" ] || { echo "no osv checksum entry" >&2; exit 1; }; \
    echo "$want  /tmp/osv/osv-scanner" | sha256sum -c -; \
    install -m 0755 /tmp/osv/osv-scanner /out/osv-scanner; \
    rm -rf /tmp/kr; mkdir -p /tmp/kr/x; \
    asset="kiterunner_${KITERUNNER_VERSION#v}_linux_${PD_ARCH}.tar.gz"; \
    curl -fsSL "$gh/assetnote/kiterunner/releases/download/$KITERUNNER_VERSION/$asset" -o "/tmp/kr/$asset"; \
    curl -fsSL "$gh/assetnote/kiterunner/releases/download/$KITERUNNER_VERSION/kiterunner_${KITERUNNER_VERSION#v}_checksums.txt" -o /tmp/kr/sums.txt; \
    want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' /tmp/kr/sums.txt)"; \
    [ -n "$want" ] || { echo "no kiterunner checksum entry" >&2; exit 1; }; \
    got="$(sha256sum "/tmp/kr/$asset" | cut -d' ' -f1)"; \
    [ "$want" = "$got" ] || { echo "kiterunner checksum mismatch" >&2; exit 1; }; \
    tar -xzf "/tmp/kr/$asset" -C /tmp/kr/x; \
    find /tmp/kr/x -type f -name kr -exec install -m 0755 {} /out/ \;; \
    [ -x /out/kr ] || { echo "kr not found in $asset" >&2; exit 1; }; \
    curl -fsSL "$gh/BishopFox/sliver/releases/download/$SLIVER_VERSION/sliver-client_linux-${SLIVER_ARCH}" -o /out/sliver-client; \
    echo "$SLIVER_SHA  /out/sliver-client" | sha256sum -c -; \
    chmod 0755 /out/sliver-client; \
    curl -fsSL "$gh/sensepost/gowitness/releases/download/$GOWITNESS_VERSION/gowitness-${GOWITNESS_VERSION}-linux-${PD_ARCH}" -o /out/gowitness; \
    echo "$GW_SHA  /out/gowitness" | sha256sum -c -; \
    chmod 0755 /out/gowitness; \
    rm -rf /tmp/osv /tmp/kr

# Template corpus, wordlists, jwt_tool and RouterSploit checkouts. Tags are pinned
# to commits so a moved tag cannot change what ships.
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    [ "$commit" = "$NUCLEI_TEMPLATES_COMMIT" ] || { echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/nuclei-templates/.git; \
    git clone --quiet --depth 1 --branch "$SECLISTS_VERSION" \
      https://github.com/danielmiessler/SecLists /opt/seclists; \
    commit="$(git -C /opt/seclists rev-parse HEAD)"; \
    [ "$commit" = "$SECLISTS_COMMIT" ] || { echo "SecLists commit mismatch: want $SECLISTS_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/seclists/.git; \
    git clone --quiet --depth 1 --branch "$JWT_TOOL_VERSION" \
      https://github.com/ticarpi/jwt_tool /opt/jwt_tool; \
    commit="$(git -C /opt/jwt_tool rev-parse HEAD)"; \
    [ "$commit" = "$JWT_TOOL_COMMIT" ] || { echo "jwt_tool commit mismatch: want $JWT_TOOL_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/jwt_tool/.git; \
    echo "$JWT_TOOL_VERSION" > /opt/jwt_tool/VERSION; \
    git clone --quiet --depth 1 --branch "$ROUTERSPLOIT_VERSION" \
      https://github.com/threat9/routersploit /opt/routersploit; \
    commit="$(git -C /opt/routersploit rev-parse HEAD)"; \
    [ "$commit" = "$ROUTERSPLOIT_COMMIT" ] || { echo "RouterSploit commit mismatch: want $ROUTERSPLOIT_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/routersploit/.git; \
    echo "$ROUTERSPLOIT_VERSION" > /opt/routersploit/VERSION; \
    git clone --quiet --depth 1 --branch "$NIKTO_VERSION" \
      https://github.com/sullo/nikto /opt/nikto; \
    commit="$(git -C /opt/nikto rev-parse HEAD)"; \
    [ "$commit" = "$NIKTO_COMMIT" ] || { echo "nikto commit mismatch: want $NIKTO_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/nikto/.git; \
    echo "$NIKTO_VERSION" > /opt/nikto/VERSION; \
    rm -rf /opt/paramspider; \
    git init --quiet /opt/paramspider; \
    git -C /opt/paramspider remote add origin https://github.com/devanshbatham/ParamSpider; \
    git -C /opt/paramspider fetch --quiet --depth 1 origin "$PARAMSPIDER_COMMIT" \
      && git -C /opt/paramspider checkout --quiet --detach FETCH_HEAD; \
    commit="$(git -C /opt/paramspider rev-parse HEAD)"; \
    [ "$commit" = "$PARAMSPIDER_COMMIT" ] || { echo "paramspider commit mismatch: want $PARAMSPIDER_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/paramspider/.git

# recon-ng's v5.1.2 tag imports imp, removed in Python 3.13; pin the compatible master commit.
RUN set -eux; \
    for i in 1 2 3; do \
      rm -rf /opt/recon-ng; \
      git init --quiet /opt/recon-ng; \
      git -C /opt/recon-ng remote add origin https://github.com/lanmaster53/recon-ng; \
      if git -C /opt/recon-ng fetch --quiet --depth 1 origin "$RECONNG_COMMIT" \
          && git -C /opt/recon-ng checkout --quiet --detach FETCH_HEAD; then break; fi; \
      [ "$i" -lt 3 ] || exit 1; sleep 10; \
    done; \
    commit="$(git -C /opt/recon-ng rev-parse HEAD)"; \
    [ "$commit" = "$RECONNG_COMMIT" ] || { echo "recon-ng commit mismatch: want $RECONNG_COMMIT got $commit" >&2; exit 1; }; \
    printf '%s\n' "$RECONNG_VERSION" > /opt/recon-ng/ARTEX_VERSION; \
    rm -rf /opt/recon-ng/.git

# Read-only module inventory for advtool's routersploit search/module_info
# operations. RouterSploit's console refuses non-TTY stdin and its
# non-interactive mode always executes the module, so neither exposes metadata.
COPY scripts/routersploit_metadata.py /opt/routersploit/artex_metadata.py

# Ghidra + Temurin JDK 25. Ghidra's release publishes a single zip; its sha256 is
# pinned above. Temurin assets have per-architecture sha256 from the Adoptium API.
RUN set -eux; \
    curl -fsSL "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD}.zip" -o /tmp/ghidra.zip; \
    echo "$GHIDRA_SHA256  /tmp/ghidra.zip" | sha256sum -c -; \
    unzip -q /tmp/ghidra.zip -d /opt; \
    mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra; \
    echo "$GHIDRA_VERSION" > /opt/ghidra/VERSION; \
    rm -f /tmp/ghidra.zip; \
    case "${TARGETARCH:-amd64}" in \
      amd64) JDK_ARCH=x64; JDK_SHA="$JDK_AMD64_SHA256" ;; \
      arm64) JDK_ARCH=aarch64; JDK_SHA="$JDK_ARM64_SHA256" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    asset="OpenJDK25U-jdk_${JDK_ARCH}_linux_hotspot_${JDK_VERSION}.tar.gz"; \
    release="jdk-${JDK_VERSION%_*}%2B${JDK_VERSION##*_}"; \
    curl -fsSL "https://github.com/adoptium/temurin25-binaries/releases/download/${release}/${asset}" -o /tmp/jdk.tar.gz; \
    echo "$JDK_SHA  /tmp/jdk.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/java25; \
    tar -xzf /tmp/jdk.tar.gz -C /opt/java25 --strip-components=1 --no-same-owner; \
    rm -f /tmp/jdk.tar.gz; \
    /opt/java25/bin/java -version

# Launchers. The version probe and the real entrypoint stay on one path; no wrapper
# interpolates operator input into a shell string.
RUN set -eux; \
    printf '%s\n' \
      '#!/bin/sh' \
      'if [ "$1" = "--artex-version" ]; then cat /opt/ghidra/VERSION; exit 0; fi' \
      'JAVA_HOME="${ARTEX_JAVA_HOME:-/opt/java25}"' \
      'export JAVA_HOME' \
      'exec /opt/ghidra/support/analyzeHeadless "$@"' > /out/ghidra-analyze; \
    printf '%s\n' \
      '#!/bin/sh' \
      'exec /opt/jwt_tool/.venv/bin/python /opt/jwt_tool/jwt_tool.py "$@"' > /out/jwt_tool; \
    printf '%s\n' \
      '#!/bin/sh' \
      'if [ "$1" = "--artex-version" ]; then cat /opt/routersploit/VERSION; exit 0; fi' \
      'if [ "$1" = "--artex-metadata" ]; then shift; exec /opt/routersploit/.venv/bin/python /opt/routersploit/artex_metadata.py "$@"; fi' \
      'exec /opt/routersploit/.venv/bin/python /opt/routersploit/rsf.py "$@"' > /out/rsf; \
    chmod 0755 /out/ghidra-analyze /out/jwt_tool /out/rsf

# ------------------------------------------------------------------ empire ---
# Empire is a Poetry project (Python 3.13/3.14). The C extension it depends on
# (donut-shellcode) needs a compiler, so the venv is built in this throwaway stage
# and copied into the runtime; the compiler never reaches the runtime image.
# Server startup, listeners, stagers and agents stay operator-only; `ps-empire -f
# setup` (which builds Windows stagers and needs pwsh/mono/mingw) is deliberately
# not run, and DEVNOX HUNTER never starts the server.
FROM python:3.13-slim-bookworm AS empire
ARG EMPIRE_VERSION=v7.1.0
ARG EMPIRE_COMMIT=51d6a6a59c6b596b11acf8d305887c58c89b9a2e
ARG POETRY_VERSION=2.5.2
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    for i in 1 2 3; do \
      rm -rf /opt/empire; \
      if git -c http.version=HTTP/1.1 clone --quiet --depth 1 --single-branch \
           --branch "$EMPIRE_VERSION" \
           https://github.com/BC-SECURITY/Empire /opt/empire; then break; fi; \
      [ "$i" -lt 3 ] || exit 1; sleep 10; \
    done; \
    commit="$(git -C /opt/empire rev-parse HEAD)"; \
    [ "$commit" = "$EMPIRE_COMMIT" ] || { echo "Empire commit mismatch: want $EMPIRE_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /opt/empire/.git; \
    echo "$EMPIRE_VERSION" > /opt/empire/VERSION
WORKDIR /opt/empire
RUN set -eux; \
    python -m venv /opt/empire/.venv; \
    /opt/empire/.venv/bin/pip install --no-cache-dir "poetry==${POETRY_VERSION}"; \
    POETRY_VIRTUALENVS_CREATE=false /opt/empire/.venv/bin/poetry install --only main --no-interaction; \
    /opt/empire/.venv/bin/empire-server --help >/dev/null; \
    /opt/empire/.venv/bin/pip uninstall -y poetry

# ---------------------------------------------------------------- runtime ---
# Python 3.13 is the base because Empire requires >=3.13; bbot 3.0.2 declares
# support for <3.15, so the existing recon stack keeps a supported interpreter.
FROM python:3.13-slim-bookworm
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples. masscan and hydra
# come from Debian bookworm with exact versions; the Ghidra headless launcher needs
# the X11/GL libraries even without a display.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip xz-utils gnupg \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
      libx11-6 libxext6 libxrender1 libxtst6 libxi6 libxrandr2 libgl1 libfontconfig1 \
      masscan=2:1.3.2+ds1-1 hydra=9.4-1 \
    && rm -rf /var/lib/apt/lists/*
# WPScan: 4.x requires Ruby >= 3.3 but bookworm ships 3.1, so pin the last 3.x
# line. ruby-dev/build-essential are needed for the yajl-ruby native extension;
# libcurl4 satisfies the ffi binding at runtime.
ARG WPSCAN_VERSION=3.8.28
# Version pins redeclared for the verify step below (ARGs are stage-scoped).
ARG GOBUSTER_VERSION=v3.8.2
ARG AMASS_VERSION=v5.1.3
ARG GOWITNESS_VERSION=3.2.2
ARG ARJUN_VERSION=2.2.7
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ruby ruby-dev build-essential libcurl4 libcurl4-openssl-dev \
      libnet-ssleay-perl libio-socket-ssl-perl libxml-writer-perl libnet-dns-perl; \
    rm -rf /var/lib/apt/lists/*; \
    gem install wpscan -v "$WPSCAN_VERSION" --no-document; \
    wpscan --version | head -1
# testssl.sh 3.2.1 is the bookworm-backports version (signed archive). The Debian
# package installs /usr/bin/testssl; the advanced-tool registry expects the upstream
# name, so a symlink provides it.
RUN set -eux; \
    echo "deb http://deb.debian.org/debian bookworm-backports main" > /etc/apt/sources.list.d/backports.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends -t bookworm-backports testssl.sh=3.2.1+dfsg-1~bpo12+1; \
    ln -sf /usr/bin/testssl /usr/local/bin/testssl.sh; \
    rm -rf /var/lib/apt/lists/*
# Metasploit from Rapid7's signed apt repository. The key is pinned by sha256 and its
# fingerprint is verified; the package version is pinned per architecture. Rapid7
# publishes daily builds, so bump these ARGs deliberately — a pruned version fails
# the build loudly instead of silently upgrading.
ARG MSF_KEY_SHA256=ce09102f5c92b46a2115feb69a6687d78b2daa618c8e33289de2b5a31d1f8695
ARG MSF_KEY_FPR=97B32012EA1176F053727A95C048F0B49DEEC457
ARG MSF_VERSION_AMD64=6.5.12~20261121055632~1rapid7-1
ARG MSF_VERSION_ARM64=6.5.12~20261121061002~1rapid7-1
RUN set -eux; \
    curl -fsSL https://apt.metasploit.com/metasploit-framework.gpg.key -o /tmp/msf.key; \
    echo "$MSF_KEY_SHA256  /tmp/msf.key" | sha256sum -c -; \
    fpr="$(gpg --batch --with-colons --import-options show-only --import /tmp/msf.key 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')"; \
    [ "$fpr" = "$MSF_KEY_FPR" ] || { echo "Metasploit key fingerprint mismatch: want $MSF_KEY_FPR got $fpr" >&2; exit 1; }; \
    install -m 0644 /tmp/msf.key /usr/share/keyrings/metasploit.gpg; \
    echo "deb [signed-by=/usr/share/keyrings/metasploit.gpg] https://apt.metasploit.com/ lucid main" > /etc/apt/sources.list.d/metasploit.list; \
    apt-get update; \
    case "${TARGETARCH:-amd64}" in \
      amd64) MSF_VERSION="$MSF_VERSION_AMD64" ;; \
      arm64) MSF_VERSION="$MSF_VERSION_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    apt-get install -y --no-install-recommends "metasploit-framework=$MSF_VERSION"; \
    rm -rf /var/lib/apt/lists/* /tmp/msf.key; \
    mkdir -p /opt/metasploit-framework; \
    msfconsole --version 2>&1 | tail -n 1 | tee /opt/metasploit-framework/VERSION; \
    test -s /opt/metasploit-framework/VERSION
# Node 22 from the official nodejs.org tarball, verified against its SHASUMS256.txt:
# bookworm's apt nodejs is 18, Playwright requires >=20, and 20 is end-of-life.
# 22 matches the CI and release workflows.
ARG NODE_VERSION=22.23.4
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64 ;; \
      arm64) NODE_ARCH=arm64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "$base/$asset" -o "/tmp/$asset"; \
    curl -fsSL "$base/SHASUMS256.txt" -o /tmp/SHASUMS256.txt; \
    want="$(awk -v a="$asset" '$2 == a { print $1 }' /tmp/SHASUMS256.txt)"; \
    if [ -z "$want" ]; then echo "no checksum entry for $asset" >&2; exit 1; fi; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset" /tmp/SHASUMS256.txt; \
    node --version; npm --version
# Pinned, checksum-verified recon binaries, the advanced-tool binaries and the
# sqlmap checkout from the tools stage.
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/sqlmap /opt/sqlmap
# Asset trees (nuclei templates, SecLists, jwt_tool, RouterSploit source, Ghidra,
# JDK) and the Starkiller/Empire builds.
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=tools /opt/seclists /opt/seclists
COPY --from=tools /opt/jwt_tool /opt/jwt_tool
COPY --from=tools /opt/routersploit /opt/routersploit
COPY --from=tools /opt/recon-ng /opt/recon-ng
COPY --from=tools /opt/nikto /opt/nikto
COPY --from=tools /opt/paramspider /opt/paramspider
COPY scripts/recon-ng-requirements.txt /opt/recon-ng/artex-requirements.txt
COPY --from=tools /opt/ghidra /opt/ghidra
COPY --from=tools /opt/java25 /opt/java25
COPY --from=starkiller /src/dist /opt/starkiller/dist
COPY --from=empire /opt/empire /opt/empire
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    ln -s /opt/empire/.venv/bin/empire-server /usr/local/bin/empire-server; \
    python -m venv /opt/recon-ng/.venv; \
    /opt/recon-ng/.venv/bin/pip install --no-cache-dir -r /opt/recon-ng/artex-requirements.txt; \
    printf '%s\n' \
      '#!/bin/sh' \
      'if [ "$1" = "--artex-version" ]; then cat /opt/recon-ng/ARTEX_VERSION; exit 0; fi' \
      'exec /opt/recon-ng/.venv/bin/python /opt/recon-ng/recon-ng "$@"' > /usr/local/bin/recon-ng; \
    chmod 0755 /usr/local/bin/recon-ng; \
    python -m venv /opt/jwt_tool/.venv; \
    /opt/jwt_tool/.venv/bin/pip install --no-cache-dir -r /opt/jwt_tool/requirements.txt; \
    python -m venv /opt/routersploit/.venv; \
    /opt/routersploit/.venv/bin/pip install --no-cache-dir /opt/routersploit; \
    python -m venv /opt/arjun; \
    /opt/arjun/bin/pip install --no-cache-dir "arjun==${ARJUN_VERSION}"; \
    ln -s /opt/arjun/bin/arjun /usr/local/bin/arjun; \
    python -m venv /opt/paramspider/.venv; \
    /opt/paramspider/.venv/bin/pip install --no-cache-dir /opt/paramspider; \
    ln -s /opt/paramspider/.venv/bin/paramspider /usr/local/bin/paramspider; \
    printf '%s\n' \
      '#!/bin/sh' \
      'exec perl /opt/nikto/program/nikto.pl "$@"' > /usr/local/bin/nikto; \
    chmod 0755 /usr/local/bin/nikto; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    dnsx -version >/dev/null; naabu -version >/dev/null; gau --version >/dev/null; \
    gobuster version 2>&1 | grep -q "$GOBUSTER_VERSION"; \
    amass -version 2>&1 | grep -q "${AMASS_VERSION#v}"; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null; \
    arjun -h >/dev/null 2>&1 || arjun --help >/dev/null 2>&1 || true; \
    paramspider -h >/dev/null 2>&1 || paramspider --help >/dev/null 2>&1 || true; \
    test -f /opt/nikto/program/nikto.pl; \
    nikto -Version 2>&1 | grep -q "2.6.1"; \
    gowitness version 2>&1 | grep -q "$GOWITNESS_VERSION" || gowitness --version 2>&1 | grep -q "$GOWITNESS_VERSION"; \
    wpscan --version 2>&1 | grep -q "$WPSCAN_VERSION"; \
    osv-scanner --version >/dev/null; kr version >/dev/null; sliver-client version >/dev/null; \
    testssl.sh --version >/dev/null; hydra -h >/dev/null 2>&1 || true; masscan --version >/dev/null; \
    jwt_tool -h >/dev/null; rsf --artex-version >/dev/null; ghidra-analyze --artex-version >/dev/null; \
    rsf --artex-metadata search cisco >/dev/null; \
    test "$(recon-ng --artex-version)" = "5.1.2"; \
    test "$(recon-ng --version)" = "5.1.2"; \
    printf 'workspaces list\nexit\n' > /tmp/recon-ng.rc; \
    HOME=/tmp/recon-ng-build recon-ng --stealth -r /tmp/recon-ng.rc > /tmp/recon-ng-smoke.log; \
    grep -q 'default' /tmp/recon-ng-smoke.log; \
    rm -rf /tmp/recon-ng.rc /tmp/recon-ng-smoke.log /tmp/recon-ng-build; \
    empire-server --help >/dev/null; \
    test -f /opt/starkiller/dist/index.html; \
    test -d /opt/nuclei-templates; test -d /opt/seclists

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as DEVNOX HUNTER; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
ARG BBOT_GENERAL_VERSION=14.0.1
ARG BBOT_GENERAL_COMMIT=bfe334c57c3962b6660bfdad1b589cc04223e58a
ARG BBOT_INVENTORY_VERSION=1.1.5
ARG BBOT_INVENTORY_COMMIT=5f70dd8678885157cb186e8b64382a30cab3e12f
# Galaxy's API can stall in restricted build networks; install its pinned source
# checkouts directly and mark that dependency satisfied in BBOT's local cache.
RUN set -eux; \
    mkdir -p /root/.ansible/collections/ansible_collections/community /root/.bbot/cache/depsinstaller; \
    git clone --quiet --depth 1 --branch "$BBOT_GENERAL_VERSION" \
      https://github.com/ansible-collections/community.general \
      /root/.ansible/collections/ansible_collections/community/general; \
    commit="$(git -C /root/.ansible/collections/ansible_collections/community/general rev-parse HEAD)"; \
    [ "$commit" = "$BBOT_GENERAL_COMMIT" ] || { echo "community.general commit mismatch: want $BBOT_GENERAL_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /root/.ansible/collections/ansible_collections/community/general/.git; \
    git clone --quiet --depth 1 --branch "$BBOT_INVENTORY_VERSION" \
      https://github.com/ansible-collections/community.library_inventory_filtering \
      /root/.ansible/collections/ansible_collections/community/library_inventory_filtering_v1; \
    commit="$(git -C /root/.ansible/collections/ansible_collections/community/library_inventory_filtering_v1 rev-parse HEAD)"; \
    [ "$commit" = "$BBOT_INVENTORY_COMMIT" ] || { echo "inventory filtering commit mismatch: want $BBOT_INVENTORY_COMMIT got $commit" >&2; exit 1; }; \
    rm -rf /root/.ansible/collections/ansible_collections/community/library_inventory_filtering_v1/.git; \
    printf '%s\n' '{"ansible:community.general":true}' > /root/.bbot/cache/depsinstaller/setup_status.json
# arm64: bbot's Chrome and retirejs's Node are x86-64; use native builds.
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    /opt/bbot/bin/ansible-galaxy collection list | grep -q 'community.general'; \
    /opt/bbot/bin/ansible-galaxy collection list | grep -q 'community.library_inventory_filtering_v1'; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends chromium; \
      rm -rf /var/lib/apt/lists/*; \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    bbot -y --install-all-deps; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      printf '\nmodules:\n  gowitness:\n    chrome_path: /usr/bin/chromium\n' >> /root/.config/bbot/bbot.yml; \
    fi; \
    bbot --version >/dev/null; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }


# Preinstall Playwright MCP and CLI (globally) so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start even
# with the package installed globally.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps. @playwright/mcp and @playwright/cli bundle their own
# playwright-core, which expects a different Chromium build than
# playwright@PLAYWRIGHT_VERSION installs, so that build is installed as well (second
# install line); without it neither can launch a browser. All three packages are
# pinned; upgrade deliberately.
ARG PLAYWRIGHT_MCP_VERSION=0.0.83
ARG PLAYWRIGHT_CLI_VERSION=0.1.22
ARG PLAYWRIGHT_VERSION=1.64.1
# playwright-core's exports map hides cli.js from require.resolve, so run the
# binary npm links for @playwright/mcp instead: it is the copy MCP actually
# loads, and it installs the Chromium revision that copy expects.
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && "$(npm root -g)/@playwright/mcp/node_modules/.bin/playwright-core" install chromium \
    && rm -rf /var/lib/apt/lists/*
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright
# Asset locations of the advanced tools (they match the registry defaults). They are
# image variables so an operator override is explicit; all fifteen tools are
# enabled by default in the registry and none is gated behind a container flag.
ENV ARTEX_NUCLEI_TEMPLATES=/opt/nuclei-templates \
    ARTEX_SECLISTS_DIR=/opt/seclists \
    ARTEX_STARKILLER_DIR=/opt/starkiller/dist
ARG ARTEX_VERSION=dev
LABEL org.opencontainers.image.title="DEVNOX HUNTER" \
      org.opencontainers.image.description="DEVNOX HUNTER — autonomous penetration testing console by DEVNOX SOLUTIONS" \
      org.opencontainers.image.vendor="DEVNOX SOLUTIONS" \
      org.opencontainers.image.version="${ARTEX_VERSION}"
WORKDIR /app
# Binary compiled from source in the build stage above. The file name stays
# "artex" because the daemon script, systemd units and operator habits refer to it.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to the server binary — docker stop only signals PID 1; without forwarding, the server never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh && mkdir -p -m 0700 /app/keys
COPY skills/ /app/skills/
COPY wordlists/aboutsecurity/ /opt/seclists/aboutsecurity/
# No setuid or setgid programs (su, passwd, mount, bbot's chrome_sandbox, msf's
# helpers, ...): an agent process runs as the executor and must not regain root
# through one, even when the container runs without docker-compose.yml's
# no-new-privileges. This runs after every install, and /root keeps mode 0711 so the
# executor can still reach the Playwright cache.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && chmod 0711 /root
# persistence points: data/ (traffic index, task files, transcripts) and keys/ (jwt.key, secret.key, via ARTEX_JWT_KEY_DIR)
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
# /api/ready is the public readiness probe: 200 only when Postgres answers.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/api/ready >/dev/null || exit 1
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
