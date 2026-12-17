<div align="center">

<img src="web/public/logo.svg" width="84" alt="DEVNOX HUNTER logo" />

# DEVNOX HUNTER

**Autonomous AI-Powered Cybersecurity Assessment & Validation Framework**

Self-hosted, LLM-driven security testing that plans, executes real tools, verifies what it
finds, and keeps the evidence attached to every result.

Previously released as ARTEX · Maintained by **DEVNOX SOLUTIONS** · Upstream lineage:
[Autumn-27/ARTEX](https://github.com/Autumn-27)

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-6b34db)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8)](go.mod)
[![Next.js 16](https://img.shields.io/badge/Next.js-16-black)](web/package.json)
[![Status: active development](https://img.shields.io/badge/status-active%20development-orange)](#current-limitations)

[Quick start](#quick-start) · [Overview](#project-overview) · [Architecture](#architecture) ·
[Workflow](#autonomous-workflow) · [Tools](#integrated-security-tools) ·
[Install](#installation) · [Configuration](#configuration) · [API](#api-documentation) ·
[Testing](#testing-and-verification) · [Security](SECURITY.md)

</div>

> **Version:** the binary reports `dev` unless it is built with version metadata. No release
> number is claimed by this README, and no prebuilt image is published by this checkout.

---

## Quick start

Three ways to get DEVNOX HUNTER running, simplest first. All of them finish the same way: open
`http://127.0.0.1:8787`, claim the instance at `/setup` with the one-time token printed in the
startup log, then configure an LLM profile in **System → LLM**. Schema and pending migrations are
applied automatically at startup — there is no manual migration step.

### Option 1 — Docker (simplest, only Docker required)

```bash
git clone https://github.com/bytecrafters690-glitch/devnox-hunter-v2.git
cd devnox-hunter-v2
cp .env.example .env               # set POSTGRES_PASSWORD (and optionally an LLM key)
docker compose up -d --build
docker compose logs artex | grep "Setup token"
```

This builds PostgreSQL and the app together, with the advanced toolchain preinstalled in the
image. No Go, Node.js or local database setup needed.

### Option 2 — Guided install script

```bash
git clone https://github.com/bytecrafters690-glitch/devnox-hunter-v2.git
cd devnox-hunter-v2
./install.sh
```

Prompts for either the all-Docker path above or a local build-and-run path, generates a random
database password, and writes `.env`/`config.json`. `./update.sh` does the matching upgrade later.
Re-run is safe: it preserves `./data`, `./keys`, `./skills` and the Postgres volume.

### Option 3 — Manual build from source (PostgreSQL and Node.js required)

```bash
git clone https://github.com/bytecrafters690-glitch/devnox-hunter-v2.git
cd devnox-hunter-v2
cp config.example.json config.json        # set the database connection
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./artex
```

Use this path for development, a non-Docker host, or when you need to control the Go/Node
toolchain yourself. The full step-by-step (API-only build, frontend dev server, environment
variables) is in [Installation](#installation); see [Configuration](#configuration) before
exposing the application beyond loopback.

---

## Table of contents

- [Quick start](#quick-start)
- [Project overview](#project-overview)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Autonomous workflow](#autonomous-workflow)
- [Technology stack](#technology-stack)
- [Integrated security tools](#integrated-security-tools)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage guide](#usage-guide)
- [API documentation](#api-documentation)
- [Testing and verification](#testing-and-verification)
- [Security and responsible use](#security-and-responsible-use)
- [Current limitations](#current-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License and disclaimer](#license-and-disclaimer)
- [Documentation index](#documentation-index)

---

## Project overview

DEVNOX HUNTER is a self-hosted platform for authorized security assessment. It combines an
autonomous planner/worker engine, a deterministic advanced-tool registry, a strategy engine, an
execution campaign runtime, evidence capture, verification, remediation and detection validation
in one Go binary with an embedded Next.js dashboard and PostgreSQL as the only external service.

The core loop is not a chat interface in front of a scanner: a planner decomposes the goal, workers
claim intents and run real tooling, results are written back into two linked graphs, and strategy
reassessment decides the next step until the goal is proven or a budget/limit stops the campaign.
Every autonomous run passes target scope, authorization, privilege, readiness and policy admission
before a process is started, and every run leaves an audit row.

| Capability | Implemented in this repository | Status |
| --- | --- | --- |
| Autonomous security reasoning | Planner/worker engine, shared todolist, worker trace search, forced wrap-up | Implemented |
| Target intelligence profiling | Company-scoped asset graph, task intelligence snapshot, coverage ledger | Implemented |
| Security strategy generation | Versioned strategy, validation, decision log, pause/resume/cancel/complete | Implemented |
| Context-aware tool selection | Deterministic chain plan over 15 registered tools and run history | Implemented |
| Autonomous browser assessment | Playwright/Chromium discovery, live frames, headless/visible switching and durable evidence | Implemented; real-browser fixture tested |
| Adaptive execution orchestration | Campaign runtime (`supervised` / `autonomous`), limits, approvals, recovery | Implemented |
| Attack-path analysis | Typed attack graph and evidence-backed attack paths | Implemented |
| Evidence-based vulnerability verification | Verification adapters, POE levels, quoted-evidence checks | Implemented; not campaign-dispatched |
| Remediation and persistent retesting | Remediation lifecycle, scheduled retests, verification of fixes | Implemented; not campaign-dispatched |
| SIEM/EDR detection validation | Connectors, query/evaluate, MITRE coverage | Implemented; live SIEM **not tested** |
| Unified campaign management | Execution APIs, event log, history, status payload, pause/resume/cancel | Implemented |
| Automatic campaign-driven verify/remediate/detect/report | Stages exist as API/agent/worker flows | **Partial** — the campaign loop does not yet dispatch them automatically |

"Implemented" means the code path exists and is covered by the automated tests described in
[Testing and verification](#testing-and-verification). It does not mean every integration was
exercised against a real external binary, service or SIEM; those cases are marked explicitly.

---

## Key features

<details open>
<summary><strong>1. Autonomous intelligence engine</strong></summary>

- Event-driven planner loop: graph changes wake the planner, which dispatches 0..N intents.
- Durable per-task todolist: multi-step chains advance only when prerequisite facts exist.
- Workers can search each other's execution traces (`search_all_worker_traces`,
  `list_worker_traces`, `get_worker_trace`) without leaving their claimed intent.
- Goal decomposition, scope extraction and fact/finding write-back are agent tools over the same
  PostgreSQL state, not a separate orchestration service.

</details>

<details>
<summary><strong>2. Security strategy engine</strong></summary>

- Strategy versions, validation and a decision log per task
  (`GET /api/tasks/{id}/strategy`, `/history`, `/decisions`, `/intelligence`).
- Generation and reassessment endpoints (`/strategy/generate`, `/strategy/refresh`) plus
  `approve` and `control` (`pause`, `resume`, `cancel`, `complete`).
- Every control action goes through `strategy.Transition`, persists the new status and records a
  decision; it does not kill in-flight tool runs (use the run cancel endpoints for that).

</details>

<details>
<summary><strong>3. Autonomous execution engine</strong></summary>

- Campaign state machine: `created`, `ready`, `running`, `waiting_approval`, `paused`,
  `stopping`, `completed`, `cancelled`, `failed`, `budget_exhausted`.
- Modes: `supervised` (human approvals) and `autonomous`.
- Start guardrails are evaluated in order: database available, execution enabled, valid mode,
  `authorize=true`, valid limits, task not terminal/paused, active strategy present.
- Limits: `max_operations`, `max_depth`, `max_minutes`; runtime defaults:
  campaign budget 5, execution depth 8.
- Recovery on restart, pause/resume/cancel, event stream and campaign history.

</details>

<details>
<summary><strong>4. Advanced tool integration</strong></summary>

- One registry (`advtool/registry.go`) with typed operations, parsers, capability states and
  run history for 15 tools, including the bounded Playwright/Chromium browser assessment.
- One execution pipeline for dashboard, agent and campaign runs, with bounded stdout/stderr,
  redaction and a single `tool_runs` audit row.
- Capability states are explicit: `ready`, `requires_configuration`, `requires_authorization`,
  `requires_privilege`, `disabled`, `unsupported`, `blocked_by_policy`.
- Agent dispatch is refused for dashboard-only operations (Hydra) and for any operation that
  fails authorization, privilege or target readiness.
- The task **Live Browser** tab and planner `browser_pentest` tool run bounded Chromium campaigns
  with ticketed live frames, durable events/evidence and non-restarting headless/visible switching.
  See [Autonomous browser pentesting](docs/browser-pentesting.md) for scope, API and limitations.

</details>

<details>
<summary><strong>5. Attack graph and attack-path analysis</strong></summary>

- The exploration graph (`goal / intent / fact / finding / hint`) is projected into a typed attack
  graph with asset anchors.
- `GET /api/tasks/{id}/attack-graph` and `GET /api/tasks/{id}/attack-paths` expose
  evidence-backed paths; the **Attack Graph** page renders them.

</details>

<details>
<summary><strong>6. Exploit verification</strong></summary>

- Verification adapters with declared capabilities; fixture, isolated and intrusive strength.
- The runtime setting `DEVNOX_VERIFICATION_LEVEL` gates which strength may run.
- Finding proofs carry a POE level; a finding is `verified` only when a bound proof/response and
  verbatim evidence quotes support it (gzip/deflate decoded before comparison).
- Verification history per finding and a fixture self-test endpoint.

</details>

<details>
<summary><strong>7. Remediation and retesting</strong></summary>

- Remediation state per finding, task-level remediation overview and timeline.
- Persistent retest scheduler with run-now, reschedule and cancel actions.
- Retest outcomes (`Still reproducible` / `Fixed` / `Cannot confirm`) can move a finding to
  `Fixed`; original evidence and reports are preserved.

</details>

<details>
<summary><strong>8. Detection validation</strong></summary>

- Connector inventory, allow-listed upsert, sealed credentials and health probes.
- Query and evaluate endpoints produce detections, query history and MITRE coverage.
- Connector transport is bounded and redirect-refusing; credentials are never returned.

</details>

<details>
<summary><strong>9. Evidence and audit management</strong></summary>

- Recording MITM proxy (`:8788`) with a generated CA; Bash/HTTP tool calls are traced.
- Browser extension in `extension/` for authenticated targets; captured requests/responses land
  in the same traffic store (text bodies only, truncated and batched).
- Traffic replay, request/response evidence bound to findings, traffic snapshots sealed at rest.
- Advanced-tool audit rows, approval records, strategy decisions and campaign events.

</details>

<details>
<summary><strong>10. Configuration and tool management</strong></summary>

- Central `DEVNOX_*` runtime configuration with precedence
  defaults < `config.json` `"runtime"` < environment, and typo detection for unknown names.
- Effective-configuration API (`GET /api/config/effective`) reports values, provenance, issues
  and the mandatory controls that no setting can disable.
- **System → Advanced Tools** configures enablement and allow-listed binary paths/URLs; health
  views show what is missing.

</details>

<details>
<summary><strong>11. Web dashboard and API</strong></summary>

- Next.js 16 dashboard embedded in the Go binary (`go:embed`), with JWT authentication, SSE
  activity streaming, CORS/Origin checks and a login rate limit.
- Pages for tasks, findings, traffic, assets, strategy, attack graph, verification, fix planner,
  continuous validation, advanced tools and system settings.
- A JSON API under `/api`; every endpoint below requires a session token unless noted.

</details>

---

## Architecture

DEVNOX HUNTER is a Go monolith (`server`, `agent`, `strategy`, `advtool`, `verification`,
`remediation`, `detection`, `evidence`, `db`) with the Next.js UI embedded, plus PostgreSQL and a
recording proxy. The diagrams below contain only components that exist in this repository.

```mermaid
flowchart TB
  subgraph FE["Web dashboard - Next.js 16, embedded via go:embed"]
    UI["Dashboard - Tasks - Findings - Strategy - Attack Graph - Verification - Fix Planner - Continuous Validation - Advanced Tools - Settings"]
  end

  subgraph API["API and authentication - net/http"]
    HTTP["REST /api - JWT - SSE activity stream"]
    AUTH["Setup token - login rate limit - CORS/Origin checks - trusted proxies"]
  end

  subgraph AGENT["Autonomous agent - norma SDK"]
    GOALS["goal decomposition"]
    PLANNER["planner"]
    WORKERS["worker x N"]
    MAIN["main agent and chat"]
  end

  subgraph INTEL["Intelligence and strategy"]
    PROF["target intelligence profiling"]
    STRAT["strategy engine - versions, validation, decisions"]
  end

  subgraph EXEC["Execution orchestration"]
    SEL["tool selection and chain planning"]
    ADM["admission: enabled, agent policy, authorization, privilege, readiness, target gate"]
    RUN["advanced tool runner - exec / native / probe / delegated"]
    CAMP["campaign runtime - supervised / autonomous"]
  end

  subgraph VERIFY["Verification and remediation"]
    VER["verification adapters - fixture / isolated / intrusive"]
    REM["remediation lifecycle and retest scheduler"]
    DET["detection connectors and MITRE coverage"]
  end

  subgraph GRAPH["Graphs"]
    ASSETS["asset graph - shared and company-scoped"]
    EXPLORE["exploration graph - per task"]
    ATTACK["typed attack graph and attack paths"]
  end

  subgraph DATA["Evidence and persistence"]
    PROXY["recording MITM proxy and CA"]
    EVID["evidence store - sealed traffic snapshots"]
    PG[("PostgreSQL")]
  end

  UI --> HTTP
  HTTP --> AUTH
  HTTP --> AGENT
  HTTP --> INTEL
  HTTP --> EXEC
  HTTP --> VERIFY
  GOALS --> PLANNER
  PLANNER --> WORKERS
  MAIN --> EXPLORE
  PLANNER --> STRAT
  PROF --> STRAT
  STRAT --> SEL
  SEL --> ADM
  CAMP --> ADM
  ADM --> RUN
  RUN --> PROXY
  RUN --> PG
  WORKERS --> PROXY
  PLANNER --> EXPLORE
  WORKERS --> ASSETS
  WORKERS --> EXPLORE
  EXPLORE --> ATTACK
  ASSETS --> ATTACK
  PROXY --> EVID
  EVID --> VER
  VER --> REM
  VER --> DET
  EXPLORE --> PG
  ASSETS --> PG
  EVID --> PG
```

| Layer | Responsibility in this repository |
| --- | --- |
| **Web dashboard** | Static Next.js export embedded by `go:embed`; tasks, findings, graphs, strategy, verification, remediation, detection, advanced tools, system settings |
| **API and authentication** | `net/http` routing, JWT session tokens, SSE, CORS/Origin checks, first-run setup token, login rate limit, trusted-proxy client attribution |
| **Autonomous agent** | `norma` SDK agents: goal decomposition, planner, workers, main agent/chat; tool sets expose both graphs |
| **Intelligence and strategy** | Asset/intelligence snapshots, strategy versions and decisions, planning inputs |
| **Execution orchestration** | Deterministic chain plan, admission chain, per-tool runner, campaign state machine and recovery |
| **Verification and remediation** | Verification adapters and verdicts, remediation state, persistent retest scheduler, detection connectors and coverage |
| **Graphs** | Shared asset graph, per-task exploration graph, typed attack graph and evidence-backed paths |
| **Evidence and persistence** | Recording proxy, sealed evidence store, PostgreSQL with embedded schema and 23 numbered migrations applied at startup |

For the code-level map see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); for startup, configuration
precedence, backup and key rotation see [docs/OPS.md](docs/OPS.md). The upgrade programme's
architecture and acceptance evidence live in [docs/upgrade/](docs/upgrade/) (index below).

---

## Autonomous workflow

This is the verified lifecycle as implemented. Approval and authorization checkpoints are shown;
stages that are API/operator-driven today are marked as such instead of being presented as
automatic campaign steps.

```mermaid
flowchart TD
  A["1. Target configuration<br/>task, company, scope, LLM chain"] --> B["2. Intelligence collection<br/>assets, traffic, enrichment"]
  B --> C["3. Target profiling<br/>intelligence snapshot"]
  C --> D["4. Strategy generation<br/>versioned strategy and decisions"]
  D --> E["5. Tool selection<br/>deterministic chain plan"]
  E --> F{"6. Policy admission"}
  F -->|"refused"| X["Rejected with a typed reason<br/>recorded in run history"]
  F -->|"admitted"| G["7. Execution<br/>advanced tool run inside a campaign"]
  G --> H["8. Result parsing<br/>bounded and redacted observations"]
  H --> I["9. Evidence evaluation<br/>traffic and findings"]
  I --> J["10. Strategy reassessment<br/>loop while budget and limits allow"]
  J --> D
  I --> K["11. Verification<br/>fixture / isolated / intrusive"]
  K --> L["12. Remediation<br/>plan and state"]
  L --> M["13. Retesting<br/>scheduled or on demand"]
  M --> N["14. Reporting<br/>findings, evidence, exports"]
  F -.->|"supervised mode"| P["Approval checkpoint<br/>campaign approve endpoint"]
  P -.-> G
```

**Checkpoints that always apply**

- **Explicit authorization:** starting a campaign requires `authorize: true`; authorization-gated
  operations (for example Hydra) require it per run as well.
- **Admission order:** enabled → agent policy → authorization → privilege → asset readiness →
  target/scope gate. A refusal is typed (`rejected`, `requires_*`) and creates no execution.
- **Supervised campaigns:** a decision that needs approval moves the campaign to
  `waiting_approval`; nothing is dispatched until `POST /api/tasks/{id}/execution/approve`.
- **Verification strength:** `DEVNOX_VERIFICATION_LEVEL` (`fixture`, `isolated`, `intrusive`)
  refuses a verification stronger than the configured level.
- **Budgets:** campaign budget, execution depth, tool timeout/concurrency/retries/rate limit, plus
  the task/intent token and turn budgets.

**Honest scope:** stages 1–10 are exercised by the campaign runtime and its automated tests.
Stages 11–14 exist as tested API/agent/operator flows, but the campaign loop does **not** yet
dispatch verification, remediation, detection or final reporting automatically. No claim is made
that every stage was validated against live external tools.

---

## Technology stack

Versions are taken from `go.mod` and `web/package.json` in this checkout.

| Area | Technology | Verified version |
| --- | --- | --- |
| Backend language | Go | 1.26.10 (`go.mod`) |
| Agent runtime | `norma` SDK (`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`) | v0.4.11 |
| Database driver | `jackc/pgx/v5` | v5.10.0 |
| Authentication | `golang-jwt/jwt/v5` | v5.3.1 |
| Traffic capture | `go-mitmproxy` | v1.9.2 |
| Database | PostgreSQL | 16 (`postgres:16-alpine` in `docker-compose.yml`) |
| Frontend | Next.js (App Router, Turbopack, static export) | ^16.4.6 |
| UI runtime | React | ^19.2.7 |
| Language | TypeScript | ^5.9.3 |
| Graph views | `@xyflow/react`, `@antv/g6` | ^12.3.0, ^5.1.1 |
| Charts | Recharts | ^3.8.0 |
| Tooling | Biome, Node.js test runner, `tsc` | from `web/package.json` |

The frontend is a static export (`NEXT_EXPORT=1 next build`) copied into `server/webui/dist` and
embedded only with `-tags embedui`. In development it runs as a separate Next.js dev server and
reverse-proxies `/api` to the Go backend.

---

## Integrated security tools

All 15 tools share one registry, one runner and one run-history table. "Integration status"
describes what the adapter actually does. **No tool was verified against its real binary on the
host that produced the latest test report** — none was installed and Docker was unavailable — so
every real-tool cell is marked honestly.

| Tool | Implemented capabilities | Integration status | Real-tool verification |
| --- | --- | --- | --- |
| **Nuclei Templates** | `scan`, `list` | Implemented (exec scan; native template inventory) | NOT TESTED — dependency unavailable |
| **OSV-Scanner** | `scan` | Implemented via the existing dependency-scan pipeline | NOT TESTED — dependency unavailable |
| **SecLists** | `list`, `wordlist` | Implemented (local data set) | N/A — data set |
| **Kiterunner** | `brute` | Implemented (exec, typed target/wordlist) | NOT TESTED — dependency unavailable |
| **jwt_tool** | `decode`, `crack` | Implemented (native decode; exec crack) | NOT TESTED — dependency unavailable |
| **testssl.sh** | `scan` | Implemented (exec, parser) | NOT TESTED — dependency unavailable |
| **Masscan** | `scan` | Implemented; refuses without raw-socket privilege and reports `requires_privilege` | NOT TESTED — dependency unavailable |
| **Hydra** | `attack` | Implemented; explicit authorization, dashboard-only (agent refused), credentials redacted | NOT TESTED — dependency unavailable |
| **Ghidra** | `analyze` | Implemented (local task workspace) | NOT TESTED — dependency unavailable |
| **Metasploit Framework** | `version`, `search`, `module_info` | **Partial** — module discovery/metadata/compatibility; exploit and live `check` are not dispatched (policy) | NOT TESTED — dependency unavailable |
| **RouterSploit** | `version`, `search`, `module_info` | **Partial** — device/module discovery and metadata; read-only module check is not implemented because the CLI has no non-interactive read-only mode (surfaced as `unsupported`) | NOT TESTED — dependency unavailable |
| **Sliver** | `version`, `config_status` | **Partial** — client presence/version and config-profile names/sizes only; server start, implants, sessions and auth validation are out of scope by policy | NOT TESTED — dependency unavailable |
| **Empire** | `version`, `api_status`, `health`, `listeners`, `modules` | Implemented read-only REST client (redirects refused, bounded body, token discarded); **egress partial** — not routed through the shared tool proxy | NOT TESTED — dependency unavailable |
| **Starkiller** | `status`, `empire_sync`, authenticated GUI | Implemented; syncs real Empire listener/module metadata (no fake standalone backend) and serves the static GUI behind a one-time ticket | NOT TESTED — dependency unavailable |
| **Browser (Playwright/Chromium)** | `run` | Authorized exact-origin discovery, passive checks, live frames, screenshots and runtime headless/visible switching; observations do not auto-create findings | Fixture tested with real Chromium; deployment verification required |

**Status vocabulary:** *Implemented* = adapter and typed operations exist and are unit-tested.
*Partial* = implemented subset; the missing subset is deliberate and visible as `unsupported`.
No tool is called "fully integrated" because its version probe succeeds.

**Cross-tool guarantees**

- Default enablement makes a tool discoverable and configurable — never "automatically exploit".
- Scanner output is an observation; nothing in `advtool` creates a finding. Promotion to a finding
  goes through the existing finding pipeline.
- Every run persists a bounded, redacted `tool_runs` row; no request bodies, tokens or passwords.
- `DEVNOX_TOOL_EXECUTION=false` blocks every dispatch before planning; per-tool
  `DEVNOX_<TOOL>_ENABLED` overrides the stored dashboard setting.

Detailed evidence per tool: [docs/upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md](docs/upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md).

---

## Installation

> **Prerequisites:** PostgreSQL, and an LLM endpoint for exploration (Anthropic-, OpenAI- or
> Ollama-compatible, configured in the UI or through environment variables). The application
> applies its schema and pending migrations automatically at startup; there is no manual
> migration step.

### Prerequisites

| Requirement | Version used by this repository |
| --- | --- |
| Go | 1.26.10 (`go.mod`) |
| Node.js + npm | Node 24.x used for the recorded frontend checks |
| PostgreSQL | 16 (`docker-compose.yml`); any reachable PostgreSQL with the schema applied |
| Git and a POSIX shell | Git Bash on Windows, or any POSIX shell |
| Docker (optional) | Only for the Docker path; not required for a source build |

### 1. Clone and install dependencies

```bash
git clone https://github.com/bytecrafters690-glitch/devnox-hunter-v2.git
cd devnox-hunter-v2
go mod download
cd web && npm ci && cd ..
```

### 2. Create the database

Create a role and database (or point the application at an existing database with a DSN):

```bash
psql -U postgres -c "CREATE ROLE artex LOGIN PASSWORD 'change-me';"
psql -U postgres -c "CREATE DATABASE artex OWNER artex;"
```

### 3. Configure the connection

Either edit `config.example.json` (copied to `config.json`) or set a DSN:

```bash
cp config.example.json config.json
export ARTEX_PG_DSN='postgres://artex:change-me@127.0.0.1:5432/artex?sslmode=disable'
```

`ARTEX_PG_DSN` takes precedence over the `database` block in `config.json`. If neither is present,
startup fails with an explicit configuration error.

### 4. Start the backend

```bash
go build -o artex ./cmd/artex
./artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
```

- `-addr` is the dashboard/API listener (default `127.0.0.1:8787`).
- `-proxy` is the recording proxy (default `127.0.0.1:8788`; pass an empty value to disable).
- On first start, when no admin password exists, the log prints a one-time setup token:

```bash
./artex 2>&1 | grep "Setup token"
```

Open `http://127.0.0.1:8787/setup` and claim the account with that token.

### 5. Start the frontend (development)

```bash
cd web
npm run dev
```

Next.js prints its URL and reverse-proxies `/api` to the Go backend on `:8787` (override the
backend with `AUTOPENTEST_API`). For both processes at once, `./dev.sh` starts the backend, the
proxy and `next dev`; use the URL Next prints.

### 6. Build the single embedded binary (production)

```bash
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./artex
```

Only `-tags embedui` embeds the dashboard; a build without the tag serves the API only and expects
a separate frontend.

### Docker Compose

A `Dockerfile` and `docker-compose.yml` exist in the repository and install the advanced toolchain.
The latest recorded test run was performed on a host **without a Docker daemon**, so the image was
not built or exercised there. Treat the compose path as documented, not as verified on that host:

```bash
cp .env.example .env        # set POSTGRES_PASSWORD (and optionally an LLM key)
docker compose up -d --build
docker compose logs artex | grep "Setup token"
```

`ARTEX_BIND_ADDR` (default `127.0.0.1`) controls the host binding of port 8787. There is no
published prebuilt image; the compose file builds from this checkout.

### Install script

`./install.sh` offers the all-Docker path or a local build-and-run path. `./update.sh` offers the
Docker or local rebuild upgrade path. Both scripts operate on this checkout and preserve `./data`,
`./keys`, `./skills` and the PostgreSQL volume.

---

## Configuration

### Runtime configuration (`DEVNOX_*`)

These settings are resolved at startup with precedence **built-in defaults < `config.json`
`"runtime"` < environment**. Every `DEVNOX_*` variable is **optional**: unset means the built-in
default, or the stored dashboard setting for the per-tool overrides. Unknown `DEVNOX_*` names are
reported as issues instead of being silently ignored. No setting here can relax authorization,
target scope, egress, credential protection or audit.

| Variable | Purpose | Default | Range / values | Restart |
| --- | --- | --- | --- | --- |
| `DEVNOX_AUTONOMOUS_PLANNING` | Autonomous planning enabled | `true` | boolean | Yes |
| `DEVNOX_AUTONOMOUS_EXECUTION` | Campaign execution enabled | `true` | boolean | Yes |
| `DEVNOX_ADAPTIVE_CHAINING` | Adaptive chain planning enabled | `true` | boolean | Yes |
| `DEVNOX_TOOL_EXECUTION` | Tool dispatch master switch | `true` | boolean | Yes |
| `DEVNOX_INTRUSIVE_VERIFICATION` | Allow intrusive verification | `true` | boolean | Yes |
| `DEVNOX_ISOLATED_PROOF` | Allow isolated proof | `true` | boolean | Yes |
| `DEVNOX_REMEDIATION_RETEST` | Remediation/retest features | `true` | boolean | Yes |
| `DEVNOX_DETECTION_VALIDATION` | Detection validation features | `true` | boolean | Yes |
| `DEVNOX_VERIFICATION_LEVEL` | Maximum verification strength | `intrusive` | `fixture` \| `isolated` \| `intrusive` | Yes |
| `DEVNOX_CAMPAIGN_BUDGET` | Operations per campaign | `5` | 1–50 | Yes |
| `DEVNOX_EXECUTION_DEPTH` | Maximum chain depth | `8` | 1–30 | Yes |
| `DEVNOX_TOOL_TIMEOUT_SECONDS` | Per-run timeout override | `0` (tool default) | 0–3600 | Yes |
| `DEVNOX_TOOL_CONCURRENCY` | Concurrent tool runs | `0` (unlimited) | 0–16 | Yes |
| `DEVNOX_TOOL_RETRIES` | Retry count for allow-listed transient failures | `0` | 0–5 | Yes |
| `DEVNOX_TOOL_RATE_LIMIT_MS` | Minimum interval between run starts | `0` | 0–60000 | Yes |
| `DEVNOX_HYDRA_ENABLED` | Hydra override | stored dashboard setting | boolean | Yes |
| `DEVNOX_MASSCAN_ENABLED` | Masscan override | stored dashboard setting | boolean | Yes |
| `DEVNOX_METASPLOIT_ENABLED` | Metasploit override | stored dashboard setting | boolean | Yes |
| `DEVNOX_SLIVER_ENABLED` | Sliver override | stored dashboard setting | boolean | Yes |
| `DEVNOX_EMPIRE_ENABLED` | Empire override | stored dashboard setting | boolean | Yes |
| `DEVNOX_STARKILLER_ENABLED` | Starkiller override | stored dashboard setting | boolean | Yes |
| `DEVNOX_ROUTERSPLOIT_ENABLED` | RouterSploit override | stored dashboard setting | boolean | Yes |

`GET /api/config/effective` returns the effective values with their source
(`default`, `config.json`, `env …`), validation issues and the mandatory-control list.

### Core application configuration (`ARTEX_*`, retained names)

The `ARTEX_` prefix is kept for compatibility with existing deployments.

| Variable | Purpose | Default | Required | Restart |
| --- | --- | --- | --- | --- |
| `ARTEX_PG_DSN` | Full PostgreSQL DSN; overrides `config.json` | none (falls back to `config.json`) | One of DSN/config is required | Yes |
| `ARTEX_CONFIG` | Path to the JSON config file | `config.json` next to the executable | No | Yes |
| `ARTEX_SKILL_DIR` | Skill root directory | `skills/` next to the executable | No | Yes |
| `ARTEX_SECRET_KEY` | Key for secrets encrypted in the database (32 bytes, base64 or hex) | `keys/secret.key`, generated on first start | No; set when `keys/` is not persistent | Yes |
| `ARTEX_TRUSTED_PROXIES` | Comma-separated CIDRs whose `X-Forwarded-For` is trusted | empty (header ignored) | No | Yes |
| `ARTEX_CORS_ORIGINS` | Allowed cross-origin browser origins | dev split-origin defaults when unset | No | Yes |
| `ARTEX_BIND_ADDR` | Host address published by Docker Compose | `127.0.0.1` | No | Recreate container |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` | Provider credentials used when no stored profile key exists | empty | No if profiles are configured in the UI | Yes |
| `ARTEX_LLM_PROVIDER` | `anthropic` \| `openai` \| `openai-responses` \| `ollama` | inferred from keys | No | Yes |
| `ARTEX_LLM_MODEL` | Default model id | provider default | No | Yes |
| `ARTEX_LLM_BASE_URL` | Provider base URL override | provider default; Ollama `http://127.0.0.1:11434/v1` | No | Yes |
| `ARTEX_LLM_PROXY` | Proxy for LLM traffic | none | No | Yes |
| `ARTEX_UNTRUSTED_BOUNDARY` | Frame tool output as untrusted data | on (unset/empty = on) | No | Yes |
| `ARTEX_NOISE_PROFILE` | Target request pacing: `quiet`, `balanced`, `aggressive` | off | No | System settings card takes precedence at runtime |
| `ARTEX_TARGET_USER_AGENT` | User-Agent for target requests that carry none | unchanged | No | Yes |
| `ARTEX_TASK_BUDGET_TOKENS`, `ARTEX_TASK_BUDGET_TURNS` | Whole-task budget | unlimited (`0`/unset) | No | Yes |
| `ARTEX_INTENT_BUDGET_TOKENS`, `ARTEX_INTENT_BUDGET_TURNS` | Per-worker budget | unlimited (`0`/unset) | No | Yes |
| `ARTEX_UPDATE_CHECK` | Daily public release check for the update banner | off | No | Yes |
| `ARTEX_MCP_STDIO_ALLOWLIST` | Executable base names agents may use for stdio MCP servers | empty (agents cannot create stdio MCP servers) | No | Yes |
| `ARTEX_EMPIRE_USER`, `ARTEX_EMPIRE_PASSWORD` | Empire REST credentials, captured at startup then scrubbed | empty | No (required for authenticated Empire reads) | Yes |
| `ARTEX_OSV_SCANNER` | Path to OSV-Scanner | `osv-scanner` on `PATH` | No | Yes |
| `ARTEX_OSV_SCANNER_TIMEOUT` | Per-target scan timeout | `5m` | No | Yes |
| `ARTEX_OSV_SCANNER_SHA256` | Digest pin for the OSV-Scanner binary | empty | No | Yes |
| `ARTEX_NUCLEI_TEMPLATES`, `ARTEX_SECLISTS_DIR`, `ARTEX_STARKILLER_DIR` | Data-set locations | image defaults in Docker | No | Yes |
| `ARTEX_BROWSER_ENGINE_ENABLED`, `ARTEX_BROWSER_MAX_SESSIONS` | Browser engine enablement and concurrency | `true`, `4` | No | Yes |
| `ARTEX_BROWSER_NODE`, `ARTEX_PLAYWRIGHT_MODULE`, `ARTEX_BROWSER_EXECUTABLE` | Browser runtime paths | Node/Playwright/Chromium from the image | No | Yes |
| `ARTEX_BROWSER_EXEC_UID`, `ARTEX_BROWSER_EXEC_GID`, `ARTEX_BROWSER_DROP_PRIVILEGES` | Browser worker privilege dropping | `10001`, `10001`, `true` | No | Yes |
| `ARTEX_BROWSER_DISPLAY_BASE`, `ARTEX_BROWSER_IDLE_TIMEOUT_MS` | Xvfb display base and idle timeout | `99`, `600000` | No | Yes |
| `ARTEX_NUCLEI_BIN`, `ARTEX_KITERUNNER_BIN`, `ARTEX_JWT_TOOL_BIN`, `ARTEX_TESTSSL_BIN`, `ARTEX_MASSCAN_BIN`, `ARTEX_HYDRA_BIN`, `ARTEX_GHIDRA_ANALYZE`, `ARTEX_MSFCONSOLE_BIN`, `ARTEX_ROUTERSPLOIT_BIN`, `ARTEX_SLIVER_BIN`, `ARTEX_EMPIRE_BIN` | Tool binary locations | `PATH` resolution | No | Yes |

The Advanced Tools page can also set a per-tool `binary_path`/`dist_dir`/`api_url`; that stored
setting takes precedence over the environment variable for the same tool.

<details>
<summary><strong>Budget, noise and credential notes</strong></summary>

- **Budgets:** below 50,000 task tokens no worker starts; 50,000–70,000 typically allows one
  worker and a forced wrap-up. Choose well above 70,000 for real exploration. Spend already
  recorded in `llm_usage` is counted again after a restart.
- **Noise:** a profile paces DEVNOX HUNTER's own HTTP requests (per-host rate, burst, in-flight
  limit, jitter, backoff, short GET caching). Bash-launched scanners are not throttled by the
  governor; with capture on, proxied Bash requests are paced. This is best effort, not a security
  boundary.
- **Secrets:** LLM keys and proxies, MCP environment, task credentials, notification config,
  search keys, custom-tool execution specs and evidence snapshots are encrypted with
  AES-256-GCM. `keys/secret.key` (or `ARTEX_SECRET_KEY`) is required to read them: back it up with
  the database. Losing it loses the stored secrets.
- **Empire credentials:** `ARTEX_EMPIRE_USER`/`ARTEX_EMPIRE_PASSWORD` are read once at startup and
  removed from the process environment; they are never stored, returned by the API or logged.

</details>

Full reference: [docs/upgrade/DEVNOX_CONFIGURATION_REFERENCE.md](docs/upgrade/DEVNOX_CONFIGURATION_REFERENCE.md) and
[.env.example](.env.example).

---

## Usage guide

The steps below use the page names from the sidebar and the actual API prefixes. Replace `{id}`
with the task id.

1. **Start and claim the instance.** Run the backend, open `/setup` and enter the one-time setup
   token from the startup log.
2. **Log in.** The dashboard stores a JWT session (cookie or `Authorization: Bearer` for API
   clients).
3. **Create the target task.** **Tasks** (`/function/tasks`) → create a task with the company,
   target assets, scope, LLM profile chain and agent settings. Optionally enable the target gate
   (`target_gate: true`) for API-only destination approval.
4. **Configure tools.** **System → Advanced Tools** (`/system/advanced-tools`): review capability
   states, set enablement and allow-listed paths/URLs, run health checks. Hydra stays
   dashboard-only and requires explicit authorization.
5. **Review target intelligence.** **Assets** (`/function/assets`) and the task's strategy
   intelligence snapshot (`GET /api/tasks/{id}/strategy/intelligence`).
6. **Generate a strategy.** **Strategy Engine** (`/function/strategy`) or
   `POST /api/tasks/{id}/strategy/generate`; review validation and the decision log
   (`/strategy/decisions`).
7. **Start an eligible campaign.** `POST /api/tasks/{id}/execution/start` with
   `{"mode":"supervised","authorize":true,"max_operations":5,"max_depth":8,"max_minutes":30}`.
   The start guardrails must all pass; supervised decisions wait for
   `POST /api/tasks/{id}/execution/approve`.
8. **Review campaign progress.** `GET /api/tasks/{id}/execution`, `/events` and `/history`; the
   task page shows the campaign panel, tool runs and worker sessions.
9. **Inspect the attack graph.** **Attack Graph** (`/function/attack-graph`) or
   `GET /api/tasks/{id}/attack-graph` and `/attack-paths`.
10. **Review findings and evidence.** **Findings** (`/function/findings`) with bound traffic,
    POE level and verification status; **Traffic** (`/function/traffic`) for captured exchanges
    and replay.
11. **Run verification.** **Verification** (`/function/verification`) or
    `POST /api/tasks/{id}/findings/{finding_id}/verify`; strength is capped by
    `DEVNOX_VERIFICATION_LEVEL`. Adapter inventory: `GET /api/verification/adapters`.
12. **Remediate and retest.** **Fix Planner** (`/function/fix-planner`),
    `POST /api/tasks/{id}/findings/{finding_id}/remediation`, `/remediation/verify`,
    `GET /api/tasks/{id}/retests`, and `POST /api/tasks/{id}/retests/{retest_id}/run`.
13. **Validate detections.** **Continuous Validation** (`/function/validation`), connector
    health (`POST /api/detection/connectors/{name}/health`), evaluation
    (`POST /api/tasks/{id}/detections/evaluate`) and MITRE coverage
    (`GET /api/tasks/{id}/detections/coverage`).
14. **Export reports.** Findings/evidence exports and task archives from their pages. Verification
    and remediation history are included in the task's data.

---

## API documentation

- **Base path:** `/api`
- **Authentication:** JWT session token from `/api/auth/login`; send it as the `artex_token`
  cookie or `Authorization: Bearer <token>`. Query-string tokens are not accepted (SSE endpoints
  have their own request-token path). `/setup` and `/api/auth/init` are the first-run exception.
- **OpenAPI/Swagger:** **no OpenAPI or Swagger document exists in this repository.** The API is
  documented in Markdown; do not assume a generated spec endpoint.
- **Status codes:** `400` invalid input, `401`/`403` authentication/authorization refusal, `404`
  unknown object, `409` state conflict, `500` internal failure. A refused advanced run returns
  `403` with the policy reason and creates no run row.

| Group | Representative endpoints |
| --- | --- |
| Runtime configuration | `GET /api/config/effective` |
| Advanced tools | `GET /api/advanced-tools`, `/api/advanced-tools/{tool}`, `/capabilities`, `/{tool}/health`, `PUT /api/advanced-tools/{tool}` |
| Tool runs | `POST /api/advanced-tools/{tool}/run`, `GET /api/advanced-tool-runs`, `/runs/{run}`, `/runs/{run}/cancel`; task-scoped `/api/tasks/{id}/advanced-tools/...`; `GET /api/tasks/{id}/advanced-tools/plan` |
| Strategy | `GET /api/tasks/{id}/strategy`, `/history`, `/decisions`, `/intelligence`; `POST .../generate`, `/refresh`, `/approve`, `/control` |
| Campaigns | `GET /api/tasks/{id}/execution`, `/events`, `/history`, `/limits`; `POST .../start`, `/pause`, `/resume`, `/cancel`, `/approve`; `PUT .../limits` |
| Verification | `GET /api/tasks/{id}/findings/{finding_id}/verifications`, `POST .../verify`; `GET /api/verification/adapters`; `POST /api/verification/selftest` |
| Remediation and retests | `GET/POST /api/tasks/{id}/findings/{finding_id}/remediation`; `/remediation/timeline`; `/retests`, `/retests/{retest_id}/run`, `/reschedule`, `/cancel` |
| Detection | `GET /api/detection/connectors`, `PUT .../{name}`, `PUT .../{name}/credentials`, `POST .../{name}/health`; task `detections/query`, `detections/evaluate`, `detections`, `detections/coverage` |
| Graphs | `GET /api/tasks/{id}/attack-graph`, `/attack-paths` |
| Starkiller | `GET /api/advanced-tools/starkiller/launch` (one-time ticket and GUI session) |

Full request/response details: [docs/upgrade/DEVNOX_API_REFERENCE.md](docs/upgrade/DEVNOX_API_REFERENCE.md).
Milestone-specific references are in [docs/upgrade/](docs/upgrade/).

---

## Testing and verification

The latest executed results are recorded in
[docs/upgrade/DEVNOX_TEST_REPORT.md](docs/upgrade/DEVNOX_TEST_REPORT.md). Host: Windows 11, Git
Bash, Go 1.26.10, Node 24.22.1, PostgreSQL reachable over `ARTEX_PG_DSN`; **no Docker daemon and
no advanced-tool binaries installed**.

| Check | Command | Result |
| --- | --- | --- |
| Backend build | `go build ./...` | **PASS** |
| Backend vet | `go vet ./...` | **PASS** |
| Fast packages | `go test ./config/ ./advtool/ ./strategy/ ./verification/ ./detection/ ./remediation/ ./depscan/ ./secretscan/ -count=1` | **PASS** (8/8 `ok`) |
| Evidence package | `go test ./evidence/ -count=1 -v` | **PASS** (5/5, 0.66 s) |
| Server + PostgreSQL suite | `go test ./server/ -count=1 -timeout 25m -v` | **545 PASS, 19 FAIL, 17 SKIP** (581 top-level; package `FAIL`, 1001.079 s) |
| TypeScript | `npx tsc --noEmit` (in `web/`) | **PASS** |
| i18n keys | `node scripts/check-i18n.mjs` | **PASS** (3469 literal keys vs 3545 entries) |
| Biome | `npx biome check <modified paths>` | **PASS** (0 errors) |
| Production build | `npm run build` (in `web/`) | **PASS** |
| Milestone D.1 E2E demo | `TestMilestoneD1EndToEndDemo` (executed inside the server suite) | **PASS** |
| Race detector | `go test -race ...` | **NOT TESTED** — host has no C compiler |
| Real tool binaries | — | **BLOCKED BY DEPENDENCY** — none installed |
| Live SIEM/EDR connector | — | **NOT TESTED** — no tenant/credentials |
| Browser E2E | — | **NOT TESTED** — no live browser session against the stack |

### The 19 server-test failures (disclosed)

All 19 are traced to known host-specific or timing-related conditions. None is reported as fixed
by this README, and no pass is claimed for any untested check.

| Category | Count | Classification and cause | Tests |
| --- | --- | --- | --- |
| Evidence directory fsync on Windows (F3) | 12 | `sync …\evidence\blobs\…: Access is denied` from the directory fsync at `evidence/store.go:116`; the `evidence` package alone passes 5/5, the failure appears when traffic blobs are bound through server routes | `TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`, `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, `TestFindingWorkflowAutoHintToPlannerAndSetting`, `TestFindingWorkflowReporterBindsBeforeWritingReport`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot`, `TestVerificationProofPOE3MissingQuoteUnverified`, `TestVerificationProofPOE3ExactQuoteVerified`, `TestVerificationShortQuoteUnverified`, `TestVerificationOldStyleCallUnverifiedWithoutError`, `TestVerificationUnreadableStoreNotAssessedReportSaved`, `TestVerificationRejectsOutOfRangePOE` |
| Spawned-task gate defect (F1) | 1 | `spawned task gate = true, want false`; known defect at `server/orchestration.go:316`, **not modified and not claimed fixed** | `TestSpawnedTaskInheritsGateFromCaller` (`target_gate_flag_test.go:293`) |
| Windows tooling assumptions | 5 | no real Python on `PATH` (stub exits 9009); PowerShell 5.1 rejects `&&` as a separator; `filepath.Join` yields `\` where a test expects POSIX `/` | `TestBypass_CustomScriptToolTargetNotGated`, `TestExecPython`, `TestCustomCommandRenderedTargetGated`, `TestGateOffTaskIsUnchanged`, `TestSkillRelPath` |
| Async goal seeding under load | 1 | `expected goal nodes seeded, got 0`; goal seeding is asynchronous and LLM-dependent, observed while 249 tasks were being reloaded by the planner; passed in the earlier Milestone D.1 run | `TestCoreTaskLifecyclePG` (`core_test.go:90`) |

**Verified without real binaries:** registry/planner/parser/refusal unit tests for every tool,
capability catalog and state precedence, run-gate concurrency/interval, retry allow-list, Empire
REST client against `httptest` fixtures (login, health, listeners, modules, bad credentials,
redirect refusal, credential capture before scrub), Starkiller ticket/session handling, all 26
execution/campaign tests, `TestAdvancedCapabilitiesReport`, `TestEffectiveRuntimeEndpoint` and
`TestToolExecutionDisabledRefusesAdmission`.

**Reproduction notes:** redirect the server suite to a file (`> log 2>&1`) and read the log's own
exit status; a piped command reports the pipe's status instead. The full report lists every
failing test with its source line.

---

## Security and responsible use

DEVNOX HUNTER is an offensive-security framework. Use it only against systems you own or are
explicitly authorized to test, within the published scope and rules of engagement of the
engagement or bug-bounty program.

**Enforced controls**

- **Authorization:** campaigns require `authorize=true`; authorization-gated operations require it
  per run. Hydra is additionally dashboard-only and refused for agent dispatch.
- **Scope and target gate:** scope rows define the coverage denominator and assets outside scope
  are not explored. The per-task target gate (`target_gate: true`, API-only at task creation) can
  refuse destinations that were not approved.
- **Egress and redirects:** target requests go through the validated egress path with redirect
  validation and a pinned dialer. The Empire/Starkiller REST client only targets the
  operator-configured URL and refuses redirects, but it is **not** routed through the shared tool
  proxy (partial egress governance).
- **Credential protection:** secrets are sealed at rest with AES-256-GCM; Empire credentials are
  captured before the environment is scrubbed and never stored, returned or logged; tool output is
  redacted before persistence.
- **Audit:** advanced-tool runs, approvals (who decided: `human`, `rule`, `model`, `system`),
  strategy decisions and campaign events are persisted.
- **Safe execution:** admission order, privilege checks (for example Masscan raw sockets),
  per-run timeouts/cancellation, bounded output, concurrency/rate gates and token/turn budgets.
- **Verification control:** maximum strength is set by `DEVNOX_VERIFICATION_LEVEL`; intrusive
  verification is a deliberate operator choice, and verification is not unrestricted simulation.
- **Untrusted output boundary:** tool results are framed as data between nonce-tagged markers so
  the model does not treat them as instructions (on by default).
- **First-run and login protection:** one-time setup token, loopback binding by default, login
  rate limit with `ARTEX_TRUSTED_PROXIES` for correct client attribution, CORS/Origin checks.

These controls are not optional switches. `GET /api/config/effective` lists them under
`mandatory_controls`. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md);
do not open a public issue for a vulnerability in DEVNOX HUNTER itself.

---

## Current limitations

- **Campaign stage coverage:** the campaign loop dispatches discovery, planning, tool execution,
  parsing, evidence write-back and reassessment. Verification, remediation, detection validation
  and final reporting are implemented as API/agent/operator flows but are **not yet dispatched
  automatically** by the campaign loop.
- **Real-tool validation:** none of the 14 advanced tools was run against its real binary on the
  recorded test host; all real-tool cells are `NOT TESTED — DEPENDENCY UNAVAILABLE`.
- **Metasploit, Sliver, RouterSploit:** deliberately metadata/visibility integrations. Exploit
  execution, sessions, implants and live module checks are not implemented (policy or CLI
  limitation) and are surfaced as `unsupported`.
- **Empire/Starkiller egress:** the REST client is direct-to-operator-URL with redirects refused,
  but not proxy-routed through the shared tool proxy.
- **Live SIEM/EDR:** no connector was validated against a real tenant; only fixture-level behavior
  is tested.
- **Browser E2E:** no browser session against a live stack was run; UI verification is limited to
  TypeScript, i18n, Biome and production build gates.
- **Race detector:** not run because the host has no C compiler.
- **Test failures:** 19 server tests fail on Windows for the F1/F3, Windows tooling and async
  timing reasons listed above. F1 and F3 were not modified in this programme and are not claimed
  fixed.
- **Docker:** the image and compose file exist, but were not built or run on the recorded host.
- **Versioning:** the binary reports `dev` unless built with version metadata; this README claims
  no release number.
- **Windows host differences:** Python/PowerShell assumptions in tests are host-specific; a Linux
  host with the documented binaries is the expected execution environment for real-tool work.

---

## Roadmap

**Completed**

- Dual-graph engine, planner/worker loop, durable chains and worker trace search.
- Strategy engine with versions, validation, decisions and controls.
- Campaign runtime with supervised/autonomous modes, limits, approvals, recovery and events.
- 14-tool registry with typed adapters, capability catalog, run history, redaction and audit.
- Central `DEVNOX_*` configuration with provenance and typo detection.
- Verification adapters, remediation lifecycle, persistent retests, detection connectors and
  MITRE coverage; typed attack graph and evidence-backed paths.
- Dashboard integration for all of the above; 23 additive migrations; layered test suite.

**Partially completed**

- Automated campaign dispatch of verification, remediation, detection and final reporting.
- Deep integrations for Metasploit, Sliver and RouterSploit (metadata/visibility only).
- Empire/Starkiller egress governance (direct URL, redirect-refusing, not proxy-routed).

**Remaining verification work**

- Run every tool against its real binary and a disposable lab target on a host with the binaries
  or the Docker image.
- Validate at least one live SIEM/EDR connector with real credentials.
- Add browser E2E coverage against a running stack.
- Run the race detector on a host with a C compiler.
- Decide how to handle the 19 host-specific test failures on Windows (F1/F3 sites are excluded
  from changes in this programme and remain unfixed).

**Future improvements (not committed)**

- Richer verification adapters and campaign-stage automation for verify/remediate/detect/report.
- Additional detection connectors and coverage mappings.
- Release/version metadata and a published image.

Items under "future" are proposals, not implemented functionality.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full policy. In short:

1. Fork the repository and create a branch for one focused change.
2. Keep the change scoped; split independent parts into separate pull requests.
3. Describe the problem, the behavior change and what you tested.
4. Run the checks before opening the pull request:

```bash
go build ./...
go vet ./...
go test ./config/ ./advtool/ ./strategy/ ./verification/ ./detection/ ./remediation/ ./depscan/ ./secretscan/ -count=1
cd web && npx tsc --noEmit && node scripts/check-i18n.mjs && npm run build && cd ..
./scripts/verify.sh          # reproduces the CI checks; --full adds -race and the static build
```

5. Keep provider support generic: any OpenAI-/Anthropic-compatible endpoint works through a model
   profile; convenience presets carry a name and base URL only (no vendor logos, promotional codes,
   baked endpoints or vendor-specific environment variables).
6. At most 7 open pull requests per contributor; close or merge one before opening another.
7. Report security issues privately per [SECURITY.md](SECURITY.md), not in a public issue.

---

---

## Desktop applications (Windows & Linux)

DEVNOX HUNTER ships with Electron desktop shells for **Windows** (NSIS installer) and
**Linux** (AppImage / .deb) in [`desktop/`](desktop/README.md).

- The desktop app does not bundle the frontend. On first launch you enter your hosted
  DEVNOX HUNTER backend address, test the connection, and the app loads the interface
  directly from your server — install it on any PC and it connects to your backend.
- **Frontend/backend updates are instant:** deploy a new version on the backend and every
  installed desktop app picks it up on next load, with no reinstall.
- **Shell updates are built in:** the app checks for a new desktop version at launch and
  every 6 hours, shows an "Update available" prompt with download progress, and installs
  on restart (electron-updater). The update feed is a configurable HTTPS location you host.
- If the backend is unreachable the app shows a clear error screen with retry instead of a
  blank page. Only the configured backend origin is loaded; external links open in the
  system browser.
- Host the backend over **HTTPS with a valid certificate** before connecting desktop
  clients. Linux auto-update works from the AppImage build (not the .deb).

Build locally with `npm run dist:linux` / `npm run dist:win` inside `desktop/`, or use the
GitHub Actions desktop-build workflow. See [`desktop/README.md`](desktop/README.md) for the
full setup, update-feed and release procedure.

## Account and testing modules in this line

In addition to the core platform above, this codebase includes:

- **Account flows:** user registration, login, forgot-password and password-reset
  (`server/auth_reset.go`), plus the first-run setup claim flow.
- **Business-logic testing** module and API (`server/business_logic_api.go`).
- **Out-of-band (OOB) interactions** support (`server/oob.go`) for blind vulnerability
  confirmation.
- **Payload library** API (`server/payload_api.go`) with bundled sample payloads.
- **260 bundled security skills** under `skills/` and **305 wordlist files** under
  `wordlists/`, used by the agent and tool modules.

Only test systems you own or are explicitly authorised to assess. See
[Security and responsible use](#security-and-responsible-use) and [SECURITY.md](SECURITY.md).

## License and disclaimer

This repository is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; the
full terms are in [LICENSE](LICENSE). Derivative works must remain open source under the same
license, and if you modify the software and provide it to users over a network you must make the
corresponding source available to those users.

**Authorized use only.** DEVNOX HUNTER is an offensive-security tool. Use it only against systems
you own, or that you are explicitly authorized to test — your own lab, your organization's assets,
or a bug-bounty/vulnerability-disclosure program's targets within its published scope and rules of
engagement. Scanning, probing, exploiting or attacking any system without authorization violates
these terms and may violate the law.

Permitted uses include studying the source, running it in an isolated lab you own, testing
authorized program targets within scope, and academic research or code review. Prohibited uses
include unauthorized scanning or exploitation, testing outside a published scope, illegal
intrusion or data theft, denial of service, and any activity that violates applicable law.

Users are responsible for complying with the laws and regulations of their jurisdiction. The
software is provided "as is", without express or implied warranty; the authors and contributors
are not liable for loss, damage or legal consequences arising from its use. Downloading,
installing or using the project means you have read and accepted these terms.

---

## Documentation index

Core documentation in this repository:

| Document | Contents |
| --- | --- |
| [SECURITY.md](SECURITY.md) | Supported versions, private vulnerability reporting, trust boundaries, process isolation |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Pull-request limits, scope rules, provider policy, security reporting |
| [CHANGELOG.md](CHANGELOG.md) | Repository change history |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Code-level architecture, execution flow, trust boundaries, design decisions |
| [docs/OPS.md](docs/OPS.md) | Startup, configuration precedence, backups, key rotation, operations |
| [docs/dependency-scanning.md](docs/dependency-scanning.md) | OSV-Scanner/SARIF ingestion and CVSS behavior |
| [docs/local-systemd-deployment.md](docs/local-systemd-deployment.md) | systemd deployment for a local build |
| [docs/traffic-har.md](docs/traffic-har.md) | Traffic HAR export/import behavior |
| [docs/traffic-rewrite-rules.md](docs/traffic-rewrite-rules.md) | Capture-proxy rewrite rules |
| [docs/vulnerability-traffic-evidence.md](docs/vulnerability-traffic-evidence.md) | Binding traffic evidence to findings |
| [docs/ai-pr-review-technology.md](docs/ai-pr-review-technology.md) | AI PR review design notes |
| [docs/rsi-lessons.md](docs/rsi-lessons.md) | RSI lessons and guardrails |

Upgrade programme reports (status vocabulary: MET / PARTIAL / NOT IMPLEMENTED / NOT TESTED /
BLOCKED BY DEPENDENCY / FAILED):

| Document | Contents |
| --- | --- |
| [DEVNOX_API_REFERENCE.md](docs/upgrade/DEVNOX_API_REFERENCE.md) | Endpoint reference for every upgrade surface |
| [DEVNOX_CONFIGURATION_REFERENCE.md](docs/upgrade/DEVNOX_CONFIGURATION_REFERENCE.md) | Runtime configuration, precedence, defaults and ranges |
| [DEVNOX_TOOL_INTEGRATION_MATRIX.md](docs/upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md) | Per-tool capability and real-tool evidence |
| [DEVNOX_AUTONOMOUS_ENGINE_REPORT.md](docs/upgrade/DEVNOX_AUTONOMOUS_ENGINE_REPORT.md) | Autonomous lifecycle evidence and gaps |
| [DEVNOX_UI_INTEGRATION_REPORT.md](docs/upgrade/DEVNOX_UI_INTEGRATION_REPORT.md) | Dashboard integration and gates |
| [DEVNOX_SECURITY_POLICY_REPORT.md](docs/upgrade/DEVNOX_SECURITY_POLICY_REPORT.md) | Security policy and preserved controls |
| [DEVNOX_TEST_REPORT.md](docs/upgrade/DEVNOX_TEST_REPORT.md) | Every executed check and the 19 failures |
| [DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md](docs/upgrade/DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md) | Real-binary status and evidence package |
| [DEVNOX_FINAL_ACCEPTANCE_MATRIX.md](docs/upgrade/DEVNOX_FINAL_ACCEPTANCE_MATRIX.md) | Requirement-to-status matrix and verdict |
| [DEVNOX_FULL_FRAMEWORK_AUDIT.md](docs/upgrade/DEVNOX_FULL_FRAMEWORK_AUDIT.md) | Baseline audit, plan and post-implementation status |

Additional milestone reports (Milestones C, D and D.1, strategy engine, rebranding, Docker
tooling) are in [docs/upgrade/](docs/upgrade/). They predate the latest test run unless a report
explicitly cites it.

---

