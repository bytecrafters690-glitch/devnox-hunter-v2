# ARTEX — Docker Tooling Audit

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

Date: 2026-11-21
Scope: what the Docker installation actually installs, what ships inside the app image,
and which of those tools ARTEX really uses.

> Method note: **Docker is not installed on the audit host** (`docker: command not found`).
> This audit is static: every claim below is traced to `Dockerfile`, `docker-compose.yml`,
> `install.sh`, `start.sh`, `db/browser_mcp.go`, `agent/*.go`, `depscan/*.go`,
> `intercept/*.go` and `skills/*`. The image was **not built or run**, and transitive
> dependencies installed by `bbot --install-all-deps` / `pip` cannot be enumerated
> statically. Verification commands for the operator are in §10.

---

## 1. How the Docker installation works

There is no prebuilt image to pull. `install.sh` has two choices (`install.sh:122-131`):

1. **All-Docker** — writes `.env`, then runs `docker compose up -d --build` (`install.sh:42-60`).
2. **Local build** — generates `config.json` and compiles the binary; Docker is used only
   if you choose "start PostgreSQL with Docker" (`install.sh:63-119`).

Docker itself is **not auto-installed**: the script detects it and stops with official
links if missing (`install.sh:27-39`). Note: `README.md:323` says the script "detects or
installs Docker", which contradicts `install.sh` — the README line is inaccurate.

`docker compose up` starts exactly two services (`docker-compose.yml`):

| Service | Image | Role |
|---|---|---|
| `postgres` | `postgres:16-alpine` (pulled) | Database, `pgdata` volume, `pg_isready` healthcheck (`docker-compose.yml:2-15`) |
| `artex` | `artex:local` (built from this checkout) | App + tool container; ports `127.0.0.1:8787` (UI/API) and `127.0.0.1:8788` (capture proxy) (`docker-compose.yml:17-59`) |

The `artex` container runs with `no-new-privileges:true` (`docker-compose.yml:28-29`), and
agent processes are dropped to uid/gid **10001** (`server/execpriv.go:25-26`). Mounts:
`./data:/app/data`, `./keys:/app/keys`, `./skills:/app/skills`
(`docker-compose.yml:60-69`).

The `Dockerfile` has three build stages plus the runtime (`Dockerfile:13-217`):

1. `web` — `node:22-bookworm-slim`, builds the static frontend (`Dockerfile:16-21`).
2. `build` — `golang:1.26-bookworm`, compiles the CGO-free binary via `build.sh` (`Dockerfile:27-44`).
3. `tools` — `debian:bookworm-slim`, downloads and verifies the third-party scanners (`Dockerfile:55-103`).
4. Runtime — `python:3.12-slim-bookworm`; installs utilities, Node, bbot, Playwright and
   the verified scanners; copies the app (`Dockerfile:106-217`).

None of stages 1–3 exist in the final image; only their outputs do.

`docker-compose.bench.yml` is **broken/unused**: it references `Dockerfile.bench`
(`docker-compose.bench.yml:15`) and `bench/.env`, but both are absent and gitignored
(`.gitignore:58-59`). It is not part of the normal Docker installation.

---

## 2. Complete inventory of what is installed in the runtime image

### 2.1 Base and runtimes

| Name | Version | Purpose | Installation | Category |
|---|---|---|---|---|
| Python | 3.12 (slim-bookworm) | Base runtime; runs sqlmap, bbot venv, bundled skill scripts | Base image `python:3.12-slim-bookworm` (`Dockerfile:106`) | Runtime |
| Node.js | 22.23.4 | Runs Playwright packages and the JS skill scripts; npm for on-demand installs | Official tarball, SHA-256 verified against `SHASUMS256.txt` (`Dockerfile:116-133`) | Runtime |
| npm | bundled with Node 22.23.4 | Package manager for Playwright and `api-recon` skill scripts | Same tarball (`Dockerfile:133`) | Runtime |
| bash | Debian base | The agent's Bash tool execs `bash`; startup fails if it is absent (`server/execpriv_unix.go:535-537`) | Debian base image | Shell |

### 2.2 apt packages (Debian bookworm)

Installed in one layer (`Dockerfile:109-112`):

| Name | Purpose | Category |
|---|---|---|
| `ca-certificates` | TLS trust store for curl/wget/git/scanners | Utility |
| `curl` | HTTP client; also the Docker `HEALTHCHECK` target (`Dockerfile:214-215`); agent traffic through the capture proxy | Utility / Web |
| `wget` | File downloader; agent traffic through the capture proxy | Utility / Web |
| `git` | VCS; the image build clones sqlmap with it (`Dockerfile:100`), and agents can clone repos | Utility |
| `jq` | JSON processing in agent workflows/skills | Utility |
| `ripgrep` (`rg`) | Fast recursive grep for shell use. ARTEX's own `Grep` tool does **not** exec ripgrep (`agent/filetools.go:30-32`) | Utility |
| `vim` | Terminal editor | Utility |
| `unzip` | ZIP extraction | Utility |
| `xz-utils` | `.tar.xz` extraction | Utility |
| `dnsutils` | `dig` / `nslookup` / `host` for DNS recon | Recon |
| `iputils-ping` | ICMP reachability | Recon / Connectivity |
| `netcat-openbsd` (`nc`) | TCP/UDP connect/listen for connectivity checks | Recon / Connectivity |
| `inetutils-telnet` | Telnet client | Recon / Connectivity |
| `whois` | Domain/IP registration lookup | Recon |
| `nmap` | Port/service/version scanning with NSE scripts; output ingested by `ingest_scan_output` (`nmap-xml`) | Recon / Network scanning |

### 2.3 Pinned recon/scan binaries (GitHub release assets)

Staged in the `tools` stage, SHA-256-verified against each release's own checksums file,
copied to `/usr/local/bin`, and smoke-tested (`Dockerfile:55-103`, `134-140`):

| Name | Version | Purpose | Category |
|---|---|---|---|
| `nuclei` | v3.11.1 | Template-based vulnerability scanner; `nuclei-jsonl` output is ingested by `ingest_scan_output` | Vulnerability scanning |
| `httpx` | v1.12.0 | HTTP probing, status/title/tech detection; `httpx-jsonl` ingested | Recon / HTTP |
| `subfinder` | v2.17.0 | Passive subdomain enumeration | Recon |
| `katana` | v1.8.0 | Web crawler / endpoint discovery | Recon / Crawling |
| `ffuf` | v2.3.0 | Content/parameter/directory fuzzing; `ffuf-json` ingested | Fuzzing / Content discovery |
| `dalfox` | v3.2.4 | XSS scanning | Vulnerability scanning (XSS) |
| `sqlmap` | 1.9.9 (commit `cceda392…`) | SQL-injection detection/exploitation. No release binary: shallow clone of a pinned tag, commit verified, symlinked as `/usr/local/bin/sqlmap` (`Dockerfile:100-103`, `137-140`) | Exploitation |

### 2.4 bbot (recon orchestrator)

| Name | Version | Purpose | Installation | Category |
|---|---|---|---|---|
| `bbot` | 3.0.2 | Recursive, event-graph recon orchestrator; JSONL output ingested by `ingest_bbot`; guided by the `bbot-recon` skill | Dedicated venv `/opt/bbot`, `pip install bbot==3.0.2`, then `bbot -y --install-all-deps` (`Dockerfile:147-167`) | Recon |

On `arm64` only, the image additionally installs the apt `chromium` package, patches
bbot's `retirejs` module to `linux-arm64`, and sets `gowitness.chrome_path=/usr/bin/chromium`
(`Dockerfile:153-163`). Build-time dry-run covers `wafw00f`, `paramminer_getparams`,
`lightfuzz`, `sslcert`, `gowitness`, `retirejs` (`Dockerfile:165-167`). The exact
transitive apt/pip dependencies pulled by `--install-all-deps` are resolved at build time
and are not enumerated in the repository.

### 2.5 Playwright stack

| Name | Version | Purpose | Installation | Category |
|---|---|---|---|---|
| `@playwright/mcp` (`playwright-mcp`) | 0.0.83 | Browser-automation MCP server, seeded in the DB as the `browser` MCP with `--headless --browser chromium` (`db/browser_mcp.go:12-21`) | `npm install -g`, pinned (`Dockerfile:187-191`) | Browser automation |
| `@playwright/cli` (`playwright-cli`) | 0.1.22 | Browser automation CLI used by the `playwright-cli` skill | `npm install -g`, pinned | Browser automation |
| `playwright` | 1.64.1 | Browser manager; installs Chromium and its system libraries | `npm install -g` + `playwright install --with-deps chromium` | Browser automation |
| Chromium | Playwright-pinned revision(s) | Headless browser for the MCP/CLI and screenshot flows | Downloaded by Playwright into `/root/.cache/ms-playwright`; `PLAYWRIGHT_BROWSERS_PATH` is set globally (`Dockerfile:189-195`) | Browser automation |

A second Chromium revision is installed for `@playwright/mcp`'s bundled `playwright-core`
(`Dockerfile:190`). `/root` is made `0711` so the uid-10001 executor can reach the browsers
(`Dockerfile:192-204`).

### 2.6 Application payload

| Name | Purpose | Installation |
|---|---|---|
| `artex` | The platform binary (API, agent engine, embedded UI) | Built in stage `build`; copied to `/app/artex` (`Dockerfile:198`) |
| `start.sh` | PID-1 supervisor: relaunches on crash, forwards SIGTERM | Copied to `/app/start.sh` (`Dockerfile:202`) |
| `skills/` (8 skills) | Agent playbooks: `api-recon`, `api-security`, `bbot-recon`, `codeaudit`, `patch-diff`, `playwright-cli`, `rea`, `scopesentry` | Copied to `/app/skills` (`Dockerfile:209`); compose bind-mounts `./skills` over it (`docker-compose.yml:69`) |
| `postgres` container | Database | Separate `postgres:16-alpine` service, not inside the app image |

### 2.7 Deliberately absent

- **`osv-scanner`** — not installed and never downloaded; `dependency_scan` requires it on
  `PATH` or `ARTEX_OSV_SCANNER` (`depscan/scanner.go:74-82`; `.env.example:71-78`).
- **`psql` client**, `tcpdump`, `openssl` CLI, `binutils`, `file`, `gdb`, Java/Ghidra —
  no evidence anywhere in the Dockerfile.
- **`nuclei-templates`** — no template directory is copied or fetched, and no
  `-update-templates` is run at build time; only `nuclei -version` is smoke-tested
  (`Dockerfile:139`).
- **Wordlists** (SecLists/API lists) — nothing in the image; `api-security` refers to
  "API wordlists" (`skills/api-security/SKILL.md:24`) but none ship.

---

## 3. ARTEX-internal tools (no external binary)

These are not installed by Docker; they ship inside the `artex` binary and are the tools
the model actually calls. Evidence: `agent/toolcatalog.go:53-64`,
`agent/tools_insert.go:681-754`, `agent/tools.go:450-482`.

| Group | Examples | Where |
|---|---|---|
| Exploration graph | `graph_overview`, `list_facts`, `node_detail`, `list_findings`, `list_goals`, `expand_digest` | `agent/tools.go` |
| Writing results | `report_finding`, `record_fact`, `record_coverage`, `insert_assets`, `list_assets`, `save_task_credential`, `list_task_credentials` | `agent/tools_insert.go` |
| Verification | `verify_finding` (deterministic probes, baseline/test pair through gate/egress) | `agent/tools_insert.go:687-689` |
| Scan ingestion | `ingest_scan_output`, `ingest_bbot`, `ingest_sarif` | `agent/scan_ingest_tool.go:85`, `agent/bbot_ingest_tool.go:95`, `agent/dependency_scan_tool.go:75` |
| Security analysis | `dependency_scan`, `secret_scan`, `attack_graph`, `fix_plan`, `cve_lookup` | `agent/*_tool.go` |
| HTTP | `http_sequence` (stateful multi-step through gate/egress) | `agent/http_sequence_tool.go:66` |
| SDK defaults (confined) | `Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`, `Bash` | `agent/filetools.go:28-45` |
| Web | WebFetch (Go HTTP client; egress-governed) | engine/Norma layer |
| Platform | `spawn_task`, `pause_task`, `add_task_hint`, `create_skill`, `create_custom_tool`, `create_mcp` (Auto agent) | `agent/promptcatalog.go:16-25` |

`Bash` is the bridge to every external CLI below.

---

## 4. Which external tools ARTEX actually uses

Three levels of integration are distinguished. Only level A is "wired in"; level B is
prompt/skill-directed use through `Bash`; level C is installed but has no reference.

### A. Directly integrated (code parses the tool's output or seeds/runs it)

| Tool | How ARTEX uses it | Evidence |
|---|---|---|
| `nmap` | `ingest_scan_output` format `nmap-xml`: hosts, open ports, service assets, facts | `agent/scan_ingest_tool.go:86-96` |
| `nuclei` | `ingest_scan_output` format `nuclei-jsonl`: records a fact per match, never an auto-finding ("verify before reporting") | `agent/scan_ingest_tool.go:86-96` |
| `httpx` | `ingest_scan_output` format `httpx-jsonl`: HTTP service asset + fact per URL | `agent/scan_ingest_tool.go:86-96` |
| `ffuf` | `ingest_scan_output` format `ffuf-json`: URL asset + fact per result | `agent/scan_ingest_tool.go:86-96` |
| `bbot` | `ingest_bbot` reads bbot JSONL (`output.json`), registers in-scope assets, records the rest as `third_party_intel` facts only | `agent/bbot_ingest_tool.go:99-103` |
| `playwright-mcp` + Chromium | Seeded as the `browser` MCP server with `--headless --browser chromium`; capture proxy is attached/detached to it | `db/browser_mcp.go:12-21`, `server/manager.go:510-533`, `712-755` |
| `curl` | Docker healthcheck (`/api/ready`) and ordinary agent HTTP traffic | `Dockerfile:214-215` |
| `bash` | The Bash tool itself | `server/execpriv_unix.go:535-537` |

### B. Prompt/skill-directed use through `Bash`

| Tool | How ARTEX directs its use | Evidence |
|---|---|---|
| `nmap` | Noise-profile flags `-T2/-T3/-T4 --max-rate … --max-retries …` | `agent/noise_profile.go:58` |
| `nuclei` | Noise-profile flags `-rate-limit … -c …`; named as a one-shot recon tool | `agent/noise_profile.go:59`, `skills/bbot-recon/SKILL.md:11-12` |
| `httpx` | Noise-profile flags `-rl … -t …`; one-shot recon tool | `agent/noise_profile.go:60`, `skills/bbot-recon/SKILL.md:11-12` |
| `katana` | Noise-profile flags `-rl … -c …`; one-shot recon tool | `agent/noise_profile.go:61`, `skills/bbot-recon/SKILL.md:11-12` |
| `ffuf` | Noise-profile flags `-rate … -t …`; API endpoint brute force | `agent/noise_profile.go:62`, `skills/api-security/SKILL.md:24,123`, `skills/bbot-recon/SKILL.md:25` |
| `dalfox` | Noise-profile flags `--rate-limit … --workers …` only | `agent/noise_profile.go:63` |
| `sqlmap` | Noise-profile flags `--delay=… --threads=1`; appears in the intercept reviewer's approval examples | `agent/noise_profile.go:64`, `intercept/prompt.go:108` |
| `bbot` | "Keep bbot within the same limits"; full skill with passive/active modes and module commands (`crt`, `wayback`, `sslcert`, `paramminer_*`, …) | `agent/noise_profile.go:65`, `skills/bbot-recon/SKILL.md:76-84` |
| `subfinder` | Named as a one-shot companion to bbot; no ingest format, no noise flags | `skills/bbot-recon/SKILL.md:3,11-12` |
| `curl`, `wget`, `python-requests` | Capture-proxy traffic is rate/jitter paced under a noise profile | `agent/noise_profile.go:67` |
| `playwright-cli` | Entire `playwright-cli` skill (open/goto/click/snapshot/screenshot) | `skills/playwright-cli/SKILL.md:1-30` |
| `curl` + `jq` | API request replay/diffing stack in the API security skill | `skills/api-security/SKILL.md:121` |
| `node` + `npm` | `api-recon` runtime harvester (`npm install`, `node runtime_harvest.js`) | `skills/api-recon/SKILL.md:298-301`, `skills/api-recon/scripts/package.json` |
| `python3` | Bundled `api-recon` Python scripts (stdlib only) | `skills/api-recon/scripts/*.py` imports |
| `git` | General VCS use by the agent; no code integration | — (availability only) |

### C. Installed but with no reference in code, skills or prompts (shell conveniences)

| Tool | Finding |
|---|---|
| `vim` | No reference anywhere; interactive editor convenience only |
| `ripgrep` | Installed, but ARTEX's confined `Grep` deliberately does not exec ripgrep (`agent/filetools.go:30-32`); usable only from a shell |
| `unzip`, `xz-utils` | No direct reference; archive handling convenience (xz is used at build time for Node) |
| `telnet`, `ping`, `nc`, `whois`, `dig` | No direct reference found; available to the agent's Bash. (`nc`-style tools appear only in the intercept risk regex/denylist, not as a directed workflow.) |
| `wget` | Referenced only in capture-proxy pacing text (`agent/noise_profile.go:67`) |
| `sqlmap` | Installed + pacing + reviewer example, but **no skill, no output parser** — the agent must drive it blind |
| `dalfox` | Installed + pacing only; no skill/parser |
| `katana` | Installed + pacing + one-shot mention; no output parser |
| `subfinder` | Installed + one-shot mention; no parser, no pacing flags |
| Chromium | Used by Playwright; note the `api-recon` mismatch below |

### D. Referenced by ARTEX but NOT installed

| Name | Where it is referenced | Consequence |
|---|---|---|
| `osv-scanner` | `depscan/scanner.go:74-82`, `agent/dependency_scan_tool.go:49-51`, `.env.example:71-78` | `dependency_scan` reports `scanner_unavailable`; and stock compose does **not** forward `ARTEX_OSV_SCANNER` (`docker-compose.yml:33-56`), so a binary installed by hand needs a compose edit |
| `kiterunner` | `skills/api-security/SKILL.md:24,123` — the skill itself says "verify container availability" | API path brute force has only ffuf |
| `jwt_tool` | `skills/api-security/SKILL.md:33` ("pip-installable; verify before use") | JWT attack automation unavailable unless installed at runtime (needs PyPI egress) |
| `hydra` | `intercept/prompt.go:110`, `intercept/risk.go:61` | Password-spray/brute examples in the reviewer prompt cannot actually run |
| `masscan` | `intercept/risk.go:61` | Very fast port scanning unavailable (nmap only) |
| `hping3` | `intercept/prompt.go:83,117` (deny/DoS examples only) | Intentionally not needed; appears only as an example of a blocked command |
| `ghidriff` + Java + Ghidra | `skills/patch-diff/SKILL.md:79,103` ("verify availability before promising a diff") | `patch-diff` cannot produce a diff inside the container; the `rea` MCP runs on the **host**, not in the image (`skills/rea/SKILL.md:5-7`) |
| `nuclei-templates` | Only the binary is installed (`Dockerfile:139`); no templates are copied/fetched | Template scans have nothing to load unless the agent downloads templates at runtime — which the program egress policy may block |
| Wordlists | `skills/api-security/SKILL.md:24,33` references API wordlists and `wordlist.txt` | ffuf/jwt dictionary attacks must supply their own list |
| `puppeteer-core` | `skills/api-recon/scripts/package.json`; `runtime_harvest.js:14` requires `npm install` | Needs npm registry access at task time; not preinstalled |
| `/usr/bin/chromium` | `skills/api-recon/scripts/runtime_harvest.js:19,46` defaults to it | On **amd64** no apt `chromium` is installed (only Playwright's Chromium under `/root/.cache/ms-playwright`, `Dockerfile:195`); the script needs `CHROMIUM` pointed at the Playwright binary. On arm64 the apt package exists (`Dockerfile:153-156`) |

---

## 5. What the agent can and cannot do with these privileges

- Agent processes run as uid/gid 10001 (`server/execpriv.go:25-26`), no `cap_add` in
  compose. Consequently **privileged nmap modes (`-sS`, `-O`, raw packets) and masscan
  cannot work**; TCP connect scans (`-sT`) do. This follows from the non-root executor,
  not from a missing tool.
- `no-new-privileges` plus stripping all setuid/setgid bits (`Dockerfile:205-208`) means
  scanners cannot regain root.
- sqlmap/bbot/nuclei/ffuf/dalfox run fine unprivileged.
- `nuclei` writes its template/config cache under the executor's HOME, which is inside
  the data directory (comment at `Dockerfile:192-194`), so a runtime template download
  would persist in `./data`.

---

## 6. Capability assessment by category

| Category | Present in image | Integrated by ARTEX | Missing / weak |
|---|---|---|---|
| Subdomain/asset recon | subfinder, bbot, nmap, dnsutils | bbot, nmap | — |
| HTTP probing/crawling | httpx, katana, curl, bbot | httpx, curl | katana output not ingested |
| Port/service scanning | nmap | nmap (`nmap-xml`) | no masscan/naabu; privileged scans blocked by uid |
| Content/parameter fuzzing | ffuf | ffuf (`ffuf-json`) | no wordlists; kiterunner absent |
| Template vuln scanning | nuclei (binary only) | nuclei (`nuclei-jsonl`) | **no templates** |
| XSS | dalfox | pacing only | no skill/parser |
| SQL injection | sqlmap | pacing + reviewer example | no skill/parser |
| Auth/brute force | — | reviewer examples only | hydra absent |
| Browser automation | Playwright MCP/CLI + Chromium | seeded `browser` MCP | api-recon chromium path mismatch on amd64; puppeteer-core needs npm |
| Dependency/SCA | — | `dependency_scan` tool exists | **osv-scanner absent and not forwarded by compose** |
| Secrets | built-in Go scanner | `secret_scan` | none needed |
| Binary/RE | — | `rea` MCP on host only | Ghidra/ghidriff/binutils absent |
| TLS auditing | — | — | testssl/sslyze absent |
| OOB interaction | — | — | no interactsh server/client artifact (nuclei may support OOB, not configured) |
| Database client | — | Go driver only | psql absent (not required by the app) |

---

## 7. Recommended additions (clearly recommendations, not current state)

### P0 — advertised functionality is incomplete without these

1. **nuclei-templates (pinned)**
   - Why: the binary is installed and integrated, but nothing to run. A template-free
     nuclei cannot scan.
   - How: at build time, `nuclei -update-templates` (network at build only) or copy a
     pinned templates release into the image and point `NUCLEI_TEMPLATES` at it; ensure
     it is readable by uid 10001.
2. **osv-scanner (pinned + SHA-256)**
   - Why: `dependency_scan` is a first-class tool and currently returns
     `scanner_unavailable`; `.env.example` documents manual install, but compose drops
     `ARTEX_OSV_SCANNER*`.
   - How: install a pinned release into the image and forward
     `ARTEX_OSV_SCANNER=/usr/local/bin/osv-scanner` (plus optional `_SHA256`) in
     `docker-compose.yml`.
3. **Wordlists (SecLists or a curated subset)**
   - Why: `api-security` explicitly relies on API wordlists; ffuf is integrated but has
     no lists.
   - How: copy a pinned wordlist directory into the image (e.g.
     `/usr/share/wordlists`) world-readable; document paths in the skill.

### P1 — skills reference these; absence makes those skills degrade

4. **kiterunner** — API path brute force named by `api-security`; currently the skill
   itself hedges "verify container availability".
5. **jwt_tool** — JWT attacks named by `api-security`; preinstall into the bbot venv or a
   dedicated venv instead of relying on runtime `pip` (PyPI egress may be blocked).
6. **RE toolchain for `patch-diff`** — either bundle Ghidra + Java + `ghidriff`, or add a
   minimal `binutils`/`file`/`radare2` set, or state in the image/docs that `patch-diff`
   is host-only via `rea`. Today the image can do none of it.
7. **`api-recon` browser wiring** — preinstall its `puppeteer-core` dependencies or
   document `CHROMIUM=/root/.cache/ms-playwright/<rev>/chrome-linux/chrome`; the default
   `/usr/bin/chromium` is absent on amd64.

### P2 — coverage improvements (optional, currently unreferenced)

8. **Output ingestion for dalfox/katana/subfinder** — they are installed and paced but
   results must be hand-transcribed; adding formats to `ingest_scan_output` would match
   the nmap/nuclei/httpx/ffuf treatment.
9. **sqlmap skill/wrapper** — the tool is installed with no playbook or output parser.
10. **testssl.sh or sslyze** — TLS configuration auditing; no current equivalent.
11. **masscan** — only if privileged scanning is enabled deliberately (requires
    `cap_add`/root and conflicts with the unprivileged-executor model).
12. **hydra/medusa/legba** — brute-force coverage; consider policy implications and
    licensing before adding.
13. **interactsh** — OOB confirmation for blind vulnerabilities; nuclei ships an OOB
    client, but no self-hosted server artifact is present.
14. **psql client** — operator convenience for debugging; not needed by the app.

**Do not add:** `hping3` — it appears only as a deny/DoS example in the reviewer prompt
(`intercept/prompt.go:83,117`).

---

## 8. Other audit findings

| # | Finding | Evidence |
|---|---|---|
| 1 | `docker-compose.bench.yml` is unusable: `Dockerfile.bench` and `bench/.env` are missing and gitignored | `docker-compose.bench.yml:5-15`, `.gitignore:58-59` |
| 2 | README claims `install.sh` "detects or installs Docker"; the script explicitly refuses to install it | `README.md:323` vs `install.sh:31-38` |
| 3 | Compose forwards only a whitelist of env vars; `ARTEX_OSV_SCANNER*` and `ARTEX_MCP_STDIO_ALLOWLIST` are not in it, so configuring them in `.env` has no effect on the container | `docker-compose.yml:33-56`, `.env.example:18,76-78` |
| 4 | Base images are tag-pinned, not digest-pinned (`python:3.12-slim-bookworm`, `node:22-bookworm-slim`, `golang:1.26-bookworm`, `debian:bookworm-slim`, `postgres:16-alpine`) | `Dockerfile:16,27,55,106`, `docker-compose.yml:3` |
| 5 | bbot dependencies are installed from PyPI without hash pinning; exact transitive tool set is build-time-dependent | `Dockerfile:151,160` |
| 6 | dalfox's checksum uses its `.sha256` asset instead of a checksums file; still SHA-256 verified, but only proves the asset matches its own sidecar | `Dockerfile:98-99` |
| 7 | Agent shell is non-root uid 10001, so raw-socket scanning is unavailable; this should be documented in recon skills | `server/execpriv.go:25-26`, `docker-compose.yml:26-29` |
| 8 | `nuclei` templates are not bundled, so the "nuclei" capability advertised in README (`README.md:344-345`) is partial out of the box | `Dockerfile:139` |
| 9 | `skills/api-recon` needs `npm install` at task time, which may fail under a program's egress allowlist | `skills/api-recon/SKILL.md:298-301` |
| 10 | `playwright-mcp` is seeded with `--browser chromium`; Playwright's Chromium is installed, but no `chromium` command exists on PATH on amd64 (only the library path) | `db/browser_mcp.go:19-21`, `Dockerfile:187-195` |

---

## 9. What Docker installation does NOT install

- No host-side pentest tools: everything above lives in the `artex` container.
- No Docker itself (operator installs it).
- No `Dockerfile.bench`-based benchmark image.
- No prebuilt/pulled app image: always built from the checkout.
- No databases other than the `postgres` service; no `psql` client in the app image.
- No OSV scanner, no nuclei templates, no wordlists, no Ghidra/Java, no kiterunner,
  no jwt_tool, no hydra/masscan, no interactsh server.

---

## 10. How to verify inside a real image (operator)

Docker was unavailable on the audit host, so run these where Docker exists:

```bash
docker compose up -d --build
docker compose ps

# Every binary the image claims to ship (run as the agent uid where it matters):
docker compose exec artex sh -c '
  for t in nuclei httpx subfinder katana ffuf dalfox sqlmap bbot nmap \
           curl wget git jq rg vim dig whois nc telnet ping node npm python3 \
           playwright-cli playwright-mcp chromium osv-scanner; do
    printf "%-16s" "$t"; command -v "$t" || echo MISSING
  done'

docker compose exec artex nuclei -version
docker compose exec artex bbot --version
docker compose exec artex sqlmap --version
docker compose exec artex playwright-cli --help | head

# Nuclei templates (expected empty unless templates were added):
docker compose exec -u 10001 artex sh -c 'ls ~/nuclei-templates 2>&1 | head'

# api-recon browser path:
docker compose exec artex sh -c 'ls -l /usr/bin/chromium 2>&1; ls /root/.cache/ms-playwright'

# Dependency scanner:
docker compose exec artex sh -c 'command -v osv-scanner; echo "ARTEX_OSV_SCANNER=$ARTEX_OSV_SCANNER"'
```

Expected results against the current Dockerfile: all listed tools present except
`chromium` (amd64), `osv-scanner`, and templates/wordlists; `nmap -sS` fails as uid 10001
while `nmap -sT` works.

---

## 11. Bottom line

The image ships a **credible recon/scan toolchain** — nmap, nuclei, httpx, subfinder,
katana, ffuf, dalfox, sqlmap, bbot, Playwright/Chromium, plus standard utilities — with
pinned versions and checksum verification. ARTEX has **real integration** (output
ingestion) for nmap, nuclei, httpx, ffuf and bbot, a **seeded browser MCP** for
Playwright, and prompt/skill-level direction for the rest.

The three material gaps are: **nuclei has no templates**, **osv-scanner is absent (and
not forwardable via compose)**, and **no wordlists** for the integrated fuzzer. Secondary
gaps are the uninstalled tools the shipped skills already reference (kiterunner,
jwt_tool, Ghidra/ghidriff, hydra/masscan) and the `api-recon` Chromium/npm wiring. None
of this was inferred from documentation alone; every item is traced to the files cited
above.
