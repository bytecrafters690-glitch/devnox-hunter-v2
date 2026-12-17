# DEVNOX HUNTER — Docker Tool Inventory and Supply-Chain Verification

Date: 2026-11-21
Image base: `python:3.13-slim-bookworm` (runtime), multi-stage build
Build status: **NOT RUN — Docker is not installed on the build host.**
Static verification status: **PASS** for every pin listed below (URLs, tags, commits,
checksums and Debian package versions were checked independently).

Legend: **PASS** = verified; **PARTIAL** = verified statically, not executed in a
container; **NOT RUN** = requires Docker.

---

## 1. Build graph

| Stage | Base | Purpose |
|---|---|---|
| `web` | `node:22-bookworm-slim` | Next.js static export (`/app` assets) |
| `starkiller` | `node:22-bookworm-slim` | Builds Starkiller with pnpm 11.1.2, `vite build --base=/starkiller/` |
| `build` | `golang:…` | Compiles the DEVNOX HUNTER server (CGO disabled) |
| `tools` | `debian:bookworm-slim` (`BUILDPLATFORM`) | Downloads/verifies recon + advanced binaries, clones corpora, installs Ghidra and Temurin JDK |
| `empire` | `python:3.13-slim-bookworm` | Builds the Empire virtualenv with a compiler; the compiler never reaches runtime |
| runtime | `python:3.13-slim-bookworm` | Installs apt tools, Metasploit, Node 22, copies all `/opt` trees, creates jwt_tool/RouterSploit venvs, verifies binaries, strips setuid/setgid |

Why Python 3.13: Empire requires `>=3.13,<3.15`; bbot 3.0.2 declares support for
`>=3.10,<3.15`. Python 3.13 satisfies both the existing recon stack and Empire.

---

## 2. The fourteen modules

All fourteen are `DefaultEnabled: true` in the registry and seeded `TRUE` by migration
0013. “Enabled” means installed, discoverable, configurable and health-checkable; no tool
starts a listener, creates a payload or establishes a session.

| # | Registry ID | Pinned version | Install source | Verification | Runtime location | License |
|---|---|---|---|---|---|---|
| 1 | `nuclei_templates` | v10.5.2 | `git clone --depth 1 --branch v10.5.2` projectdiscovery/nuclei-templates | commit must equal `5442582a875f96887bfe403c6de562de460897e7` | `/opt/nuclei-templates` (`ARTEX_NUCLEI_TEMPLATES`) | MIT |
| 2 | `osv_scanner` | v2.7.1 | google/osv-scanner release binary | `osv-scanner_SHA256SUMS` entry must equal the downloaded file | `/usr/local/bin/osv-scanner` | Apache-2.0 |
| 3 | `seclists` | 2026.2 | `git clone --depth 1 --branch 2026.2` danielmiessler/SecLists | commit must equal `145f1f45ba7bc5fd6b3966d3a79bf95654deb20e` | `/opt/seclists` (`ARTEX_SECLISTS_DIR`) | MIT |
| 4 | `kiterunner` | v1.0.2 | assetnote/kiterunner release tarball | `kiterunner_1.0.2_checksums.txt` entry must equal the download | `/usr/local/bin/kr` | AGPL-3.0 |
| 5 | `jwt_tool` | v2.3.0 | `git clone --depth 1 --branch v2.3.0` ticarpi/jwt_tool | commit must equal `3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b` | `/opt/jwt_tool` + venv; launcher `/usr/local/bin/jwt_tool` | GPL-3.0 |
| 6 | `testssl` | 3.2.1+dfsg-1~bpo12+1 | Debian bookworm-backports | Debian package page confirms the exact version | `/usr/bin/testssl`, symlinked `/usr/local/bin/testssl.sh` | GPL-2.0 |
| 7 | `masscan` | 2:1.3.2+ds1-1 | Debian bookworm | Debian package page confirms the exact version | `/usr/bin/masscan` | AGPL-3.0 |
| 8 | `hydra` | 9.4-1 | Debian bookworm | Debian package page confirms the exact version | `/usr/bin/hydra` | AGPL-3.0 |
| 9 | `ghidra` | 12.2 (build 20261016) | NSA Ghidra release zip | pinned sha256 `2c2cd776…a7be67`; matches the release page | `/opt/ghidra`; launcher `/usr/local/bin/ghidra-analyze` | Apache-2.0 |
| 10 | `metasploit` | 6.5.12~20261121055632~1rapid7-1 (amd64), 6.5.12~20261121061002~1rapid7-1 (arm64) | Rapid7 signed apt repository | repo key sha256 `ce09102f…1f8695` and fingerprint `97B32012EA1176F053727A95C048F0B49DEEC457` re-verified 2026-11-21 | `/usr/bin/msfconsole`; `/opt/metasploit-framework/VERSION` | BSD-3-Clause |
| 11 | `routersploit` | v3.4.7 | `git clone --depth 1 --branch v3.4.7` threat9/routersploit | **annotated tag**: commit must equal `3b0f2d59775da0fb43d25f842d33aeed3b70068a` | `/opt/routersploit` + venv; launcher `/usr/local/bin/rsf` | BSD-3-Clause |
| 12 | `sliver` | v1.7.9 (client only) | BishopFox/sliver release binary | pinned per-arch sha256: amd64 `9f66bd5d…b07672`, arm64 `ef4b09e5…91d3ae` | `/usr/local/bin/sliver-client` | GPL-3.0 |
| 13 | `empire` | v7.1.0 | `git clone --depth 1 --branch v7.1.0` BC-SECURITY/Empire | commit must equal `51d6a6a59c6b596b11acf8d305887c58c89b9a2e` | `/opt/empire` + venv; symlink `/usr/local/bin/empire-server` | BSD-3-Clause |
| 14 | `starkiller` | v4.1.0 | `git clone --depth 1 --branch v4.1.0` BC-SECURITY/Starkiller | commit must equal `4dc49db741770b6a639161407733f9c1e52cc785`; `pnpm-lock.yaml` present | `/opt/starkiller/dist` (`ARTEX_STARKILLER_DIR`), served at `/starkiller/` | MIT |

Supporting component: **Eclipse Temurin JDK 25.0.5.1+2** at `/opt/java25`.
Per-arch sha256 from the Adoptium API: x64 `760f91b2…9a62c0`, aarch64 `c37879e0…3c530984`.
Ghidra 12.2 requires JDK 25; the `ghidra-analyze` wrapper exports `JAVA_HOME`.

### 2.1 Pin-verification evidence (2026-11-21)

| Check | Result |
|---|---|
| `git ls-remote` tag → commit for nuclei-templates, SecLists, jwt_tool, RouterSploit, Empire, Starkiller | PASS (all six match the Dockerfile) |
| Sliver, OSV, Kiterunner, Ghidra, JDK release URLs | PASS (HTTP 200) |
| Sliver `sliver-client_linux-amd64` / `linux-arm64` release asset digests | PASS (GitHub API digests match both pinned shas) |
| OSV `linux_amd64` checksum entry `fb7dab19…f6ee8` | PASS (entry present, format handled incl. `*name`) |
| Kiterunner `1.0.2_linux_amd64.tar.gz` checksum `6f0b70aa…613b` | PASS |
| Ghidra sha256 on the release page | PASS (`2c2cd776…`) |
| Temurin x64/aarch64 checksums via Adoptium API | PASS (both match) |
| Metasploit repository key digest + fingerprint | PASS |
| Debian package versions (masscan, hydra, testssl.sh) | PASS |
| Metasploit package availability in the apt pool | NOT VERIFIED (directory listing returns 403; apt resolves at build time) |
| Actual container build | **NOT RUN** |

Note: RouterSploit v3.4.7 is an **annotated** tag. The tag object is
`2f39fea0425bc820777b782ca991e74b86f0b842`, but a shallow clone's `HEAD` is the peeled
commit `3b0f2d59775da0fb43d25f842d33aeed3b70068a`, which is what the Dockerfile pins.

---

## 3. Runtime OS packages added

| Package | Version | Purpose |
|---|---|---|
| `gnupg` | bookworm | Verify the Metasploit apt key |
| X11/GL libs (`libx11-6`, `libxext6`, `libxrender1`, `libxtst6`, `libxi6`, `libxrandr2`, `libgl1`, `libfontconfig1`) | bookworm | Ghidra headless can start without a display |
| `masscan` | `2:1.3.2+ds1-1` | Port scanning (raw sockets required) |
| `hydra` | `9.4-1` | Authorized credential testing (dashboard-only) |
| `testssl.sh` | `3.2.1+dfsg-1~bpo12+1` (bookworm-backports) | TLS assessment; `/usr/bin/testssl` symlinked to `/usr/local/bin/testssl.sh` |
| `metasploit-framework` | pinned per architecture | Module search and version only |

Existing recon packages (nmap, dnsutils, netcat, telnet, whois, ripgrep, curl, jq, vim,
git, unzip, xz) are unchanged.

---

## 4. Python virtual environments

| Tool | Created in | Contents |
|---|---|---|
| jwt_tool | runtime | `/opt/jwt_tool/.venv` from pinned `requirements.txt` (termcolor, cprint, pycryptodomex, requests, ratelimit) |
| RouterSploit | runtime | `/opt/routersploit/.venv`, `pip install /opt/routersploit` (requires Python >=3.9; deps requests, paramiko, pysnmp, pycryptodome) |
| Empire | `empire` stage | `/opt/empire/.venv` via Poetry (`--only main`), `empire-server --help`; compiler stays in the builder |
| bbot | runtime | unchanged `/opt/bbot` |

`/opt/sqlmap` (in `/usr/local/bin/sqlmap`), Node 22, Playwright and bbot are copied or
installed exactly as before this phase.

---

## 5. Container security

- No `--cap-add`; `docker-compose.yml` keeps `security_opt: no-new-privileges:true`.
- The final image step strips **every** setuid/setgid bit (`find / -xdev -perm /6000 …`)
  after all installers, so no later-installed helper (Metasploit, Hydra, Chromium sandbox,
  …) can raise an unprivileged executor back to root.
- `/root` is set to `0711` so the executor can reach the Playwright browser cache without
  making the directory listable.
- Advanced-tool processes run in the server identity, which is root inside the container.
  The container boundary, `no-new-privileges`, the stripped setuid bits and the absence of
  added capabilities are the controls. This is the pre-existing server execution model.
- Masscan intentionally cannot obtain `CAP_NET_RAW`; its health/run path reports
  `privilege_required` rather than escalating.

---

## 6. Persistence and environment

`docker-compose.yml` now passes these asset locations explicitly (the image already sets
the same defaults):

```yaml
ARTEX_NUCLEI_TEMPLATES: ${ARTEX_NUCLEI_TEMPLATES:-/opt/nuclei-templates}
ARTEX_SECLISTS_DIR:     ${ARTEX_SECLISTS_DIR:-/opt/seclists}
ARTEX_STARKILLER_DIR:   ${ARTEX_STARKILLER_DIR:-/opt/starkiller/dist}
```

A named volume `advtool-sliver` is mounted at `/root/.sliver-client`. It exists only to keep
operator-supplied client profiles across rebuilds; nothing creates a profile. It is a named
volume, not a path under `data/`, because profiles can contain connection secrets that the
workspace file browser must not expose.

Per-tool binary paths (`binary_path`) and the Sliver config directory remain dashboard
settings; they take precedence over PATH and image defaults.

---

## 7. Build and run

```bash
# Build (NOT RUN on this host)
docker compose build artex

# Run
docker compose up -d

# Verify each tool's installation state inside the container
docker compose exec artex sh -lc '
  nuclei -version; osv-scanner --version; kr version; jwt_tool -h >/dev/null;
  testssl.sh --version; masscan --version; hydra -h >/dev/null 2>&1 || true;
  ghidra-analyze --artex-version; msfconsole --version | tail -1;
  rsf --artex-version; sliver-client version; empire-server --help >/dev/null;
  test -f /opt/starkiller/dist/index.html && echo starkiller-ok'
```

The image build itself runs a verification block that executes every tool above
(`hydra -h` tolerated because it exits non-zero), checks the Starkiller `dist/index.html`,
and checks both corpora directories.

---

## 8. Size and compatibility expectations

Approximate download sizes verified from release metadata (not image-layer sizes):

| Component | Download size |
|---|---|
| Ghidra 12.2 zip | 569,712,708 bytes |
| Temurin JDK 25 tar.gz | 141,362,230 bytes |
| Sliver client (amd64) | 64,712,864 bytes |
| OSV-Scanner (amd64) | 58,187,936 bytes |
| Kiterunner tar.gz | 5,794,751 bytes |
| nuclei-templates, SecLists | git checkouts (large, uncompressed) |
| Metasploit, Empire venv, three Python venvs, bbot | installed trees |

Expect a **multi-gigabyte image**; build time is dominated by Ghidra/JDK downloads,
Metasploit apt installation, Poetry, pnpm and Playwright. Compatibility risks to watch on
first build:

- RouterSploit’s unpinned `pysnmp`/`paramiko` resolving on Python 3.13.
- jwt_tool `ratelimit`/`cprint` wheels on Python 3.13.
- Starkiller `pnpm install --frozen-lockfile --ignore-scripts` on Node 22 (esbuild/Rollup
  native packages and the committed lockfile).
- Empire Poetry resolution for `donut-shellcode` (C extension built in the empire stage).
- Ghidra’s X11/GL library set at analysis time.

None of these were executed because Docker is unavailable; they are listed as build-time
acceptance checks, not as claims of success.

---

## Roman Urdu summary

- **PASS:** Chaar toolchain ki pins, tags/commits, release checksums, JDK checksums,
  Metasploit key fingerprint aur Debian package versions sab independently verify hue.
- **PARTIAL:** Dockerfile ka structure aur tool installation logic review-shuda hai, lekin
  image build nahi hua.
- **NOT RUN:** Docker host par install nahi hai, is liye `docker compose build`, image size,
  andar ke 14 tools ki health/execution aur Metasploit apt package ki availability verify
  nahi ho saki.
- **FAIL:** Koi verified supply-chain mismatch nahi mila; RouterSploit ke annotated tag ka
  commit pin theek kar diya gaya (pehle tag object pin tha jo build ko fail karta).
