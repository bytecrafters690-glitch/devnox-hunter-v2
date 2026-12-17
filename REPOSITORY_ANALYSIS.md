# REPOSITORY_ANALYSIS.md — ARTEX self-audit

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

**Target:** ARTEX — `github.com/BaaRai/ARTEX` (fork of `Autumn-27/ARTEX`)
**Local working tree:** `<repository root>`
**Audit date:** 2026-11-21
**Scope:** baseline architecture + security audit of ARTEX itself. Sections 5–10 are reframed as internal strengths and gaps (rather than external integration targets), per the selected audit mode.
**Repository state:** source files were not modified. The only file created is this report.

---

## 0. Method, evidence standard, and coverage

### 0.1 Evidence tags

Every claim below is tagged:

| Tag | Meaning |
| --- | --- |
| **[C]** | Confirmed from source. A specific file and line range was read and the behaviour is demonstrated by the code. |
| **[P]** | Potential risk. Supported by code evidence, but impact depends on configuration, deployment, or an operator action. |
| **[N]** | Verified non-issue. Checked explicitly and found safe in the code paths reviewed. |
| **[U]** | Unread / not verified. Explicitly listed so the analysis is not overstated. |

The prompt's rule *"Only report vulnerabilities supported by source-code evidence"* is enforced by the [C]/[P] split and by the "Verified non-issues" list in §8.4. *"Never invent functionality"* is enforced by status labels: **[Implemented]**, **[Partial]**, **[Experimental]**, **[Stub]**, **[Documented-only]**.

### 0.2 How the audit was performed

- The Go backend, SQL schema/migrations, Docker/compose/CI files, frontend auth and API clients, and the main agent packages were read directly.
- Four read-only subsystem passes were delegated and their file:line evidence was folded in: (a) frontend/deployment/CI, (b) agent core, (c) LLM plumbing + tool execution/guard/intercept/egress/notify, (d) server API/auth/DB/traffic/depscan.
- Line numbers refer to the working tree at the audit date. Where a delegated pass supplied the line range, it is marked in the text; the conclusion was cross-checked against the code where practical.

### 0.3 What was **not** read in full (honesty statement)

This is **not** a claim of complete file-by-file coverage. The following remain partially or entirely unread:

- `server/manager.go`, `engine.go` (remainder beyond the sections cited), `engine_budget.go`, `engine_timeout.go`, `orchestration.go` remainder, `dto.go`, `assembly.go`, `commands.go`, `task_llm.go`, `task_control.go`, `scheduler.go`, `notifier.go`, `triggers.go`, `goals*.go`, `ask_operator.go`, `broadcast.go`, `intercept*.go` handlers, `platform_tools.go` (beyond MCP create), `mcpdiscover.go`, `sync_scopesentry.go`, `update_check.go`, `logsink.go`, `noise.go`, `skill_zip.go`, most `finding_*.go`, most `task_*.go`, `server_mgmt.go` middle (~1,500 lines).
- Most `db/` CRUD implementations (`assets.go`, `exploration.go` partial, `config.go`, `tasks.go`, `settings.go`, `notification*.go`, `target_pins.go`, …). The SQL-injection conclusion rests on the whitelist/binding patterns plus spot checks, not a line-by-line read of every query.
- `traffic/rewrite_flow.go`, `archive.go`, `stream.go`, `external.go`, `evidence.go`, `pace.go`.
- `depscan` parser bodies beyond entry points; ~90 `_test.go` files under `server/`.
- The agent harness itself lives **outside this repository** in the replaced module `github.com/BaaRai/Norma v0.4.11` (`go.mod`), and only `tool/bash.go`, `tool/task.go`, `tool/helpers.go` were inspected from the module cache.
- `README.md` middle/end, `docs/OPS.md` beyond §3, `docs/rsi-lessons.md`, `docs/ai-pr-review-technology.md`, `docs/traffic-*.md`, `docs/vulnerability-traffic-evidence.md`, most `skills/` content, most `scripts/`.

---

## 1. Repository overview

ARTEX is a **self-hosted, LLM-driven autonomous penetration-testing platform**. It is not a chat wrapper: a planner decomposes a goal into intents, worker agents execute them with real offensive tooling, and results are written into two linked PostgreSQL graphs — one describing the target (assets), one describing the test (exploration). Confirmed findings are bound to captured HTTP evidence.

- **License:** GNU Affero General Public License v3.0 (`LICENSE`).
- **Upstream:** `Autumn-27/ARTEX`; this fork is `BaaRai/ARTEX` (`README.md:11`). The Go module path is still `github.com/Autumn-27/artex` (`go.mod:1`), i.e. the fork did not rename the module.
- **Stack:** Go 1.26 backend (`go.mod:3`), Next.js 16.4.6 / React 19.2.7 static export embedded into the binary (`-tags embedui`), PostgreSQL 16, an embedded go-mitmproxy recording proxy, and (optionally) SQLite as a traffic index sidecar.
- **Deployment shape:** one Go process; API/UI on `:8787`; MITM recording proxy on `:8788` (`cmd/artex/main.go:100-108`).

### 1.1 Scale (measured)

| Metric | Value | Source |
| --- | --- | --- |
| Go files | 624 (including tests) | `find` |
| Total Go LOC | 167,071 | `wc -l` |
| Non-test Go LOC (19 packages) | ~91,300 | per-package `wc` |
| Test Go LOC (derived) | ~75,700 (≈0.83 test lines per production line) | arithmetic |
| PostgreSQL schema | 1,615 lines, **57 tables** | `db/schema.sql` |
| Numbered migrations | 8 (`0001`–`0008`) | `db/migrations/` |
| HTTP route registrations | 269 | `server/server.go` `mux.Handle*` |
| Frontend source files | 204 under `web/src` | `find` |

### 1.2 Largest modules (non-test LOC)

| Package | LOC | Responsibility |
| --- | ---: | --- |
| `server` | 31,838 | HTTP API, orchestration, engine, auth, execution privilege, mgmt |
| `db` | 23,770 | PostgreSQL stores, migrations, encryption, DSL |
| `agent` | 12,764 | planner/worker/main-agent prompts, tools, budgets, compaction |
| `traffic` | 6,924 | MITM capture, SQLite index, HAR, rewrite, replay |
| `intercept` | 5,614 | tool-call interception rules, argv parsing, target gate |
| `notify` | 2,925 | outbound notification channels |
| `depscan` | 1,574 | OSV-Scanner/SARIF adapter, CVSS |
| `mcphttp` | 719 | HTTP/SSE MCP transport |
| `sidequestion` | 761 | side-question context budgeting |
| `llmrec` | 611 | LLM usage/cost accounting |
| `report` | 605 | Markdown/CSV/JSON deliverable |
| `llmpool` | 526 | multi-profile failover and health |

### 1.3 Design thesis

The architecture encodes a single, coherent thesis: **autonomy must remain auditable and interruptible**. Every autonomous action passes through the same control plane (scope rules, intercept rules, approval gates, budgets, evidence capture), and every conclusion is written back to a graph node with provenance. The README's "keeps its receipts" line is an accurate summary of the implementation, with the caveats detailed in §8 and §13.

---

## 2. Commit and version information

### 2.1 No VCS metadata is available

`git rev-parse` fails with exit 128 — **the working tree contains no `.git` directory**. Therefore:

- no commit hash, branch name, tag, remote, or commit history can be reported;
- authorship/attribution beyond the license and upstream references cannot be verified from this copy;
- this audit describes **the files as they exist on 2026-11-21**, not a specific release.

This is disclosed up front because the prompt requires that a repository not be represented as something it is not.

### 2.2 Version signals that *are* present

| Signal | Value | Evidence |
| --- | --- | --- |
| Build version | `"dev"` by default; injected at release via `-ldflags "-X main.version=<tag>"` | `cmd/artex/main.go:57-59`; `build.sh:224` (`-X main.version=${ARTEX_BUILD_VERSION}`) |
| Web package version | `2.2.0` | `web/package.json:3` |
| Changelog head | `## [Unreleased]` with a long feature list (up to issue #379) | `CHANGELOG.md:5+` |
| Go directive | `go 1.26.10` | `go.mod:3` |
| Agent SDK | `github.com/Autumn-27/norma v0.4.11`, replaced by `github.com/BaaRai/Norma` | `go.mod` |

**Interpretation:** the tree is best described as **"2.2.0 plus a substantial unreleased change set"**, not a tagged release. `GET /api/health` reports the injected version, so a built binary can be identified even though the source copy cannot.

### 2.3 Pinned third-party components (deployment image)

| Component | Pin | Notes |
| --- | --- | --- |
| Next.js / React | `^16.4.6` / `^19.2.7` | caret ranges, not exact (`web/package.json`) |
| Node | 22.23.4 | checksum-verified tarball (`Dockerfile:116-133`) |
| PostgreSQL | `16-alpine` | `docker-compose.yml` |
| nuclei, httpx, subfinder, katana, ffuf, dalfox | release-pinned + sha256 verified | `Dockerfile:55-103` |
| sqlmap | pinned commit, verified | `Dockerfile` tools stage |
| bbot | 3.0.2 | own venv, `--install-all-deps` (`Dockerfile:147-167`) |
| Playwright MCP / CLI / playwright | 0.0.83 / 0.1.22 / 1.64.1 | `Dockerfile:181-191` |
| OSV-Scanner | **operator-installed**, never downloaded | `depscan/scanner.go:74-96` |

`bower`-style transitive dependencies of `bbot` and `Playwright` are not hash-pinned at the Python/npm layer; see [P-9] in §8.3.

---

## 3. Repository structure

```
.
├── agent/            planner, worker, main agent, prompts, tools, budgets, compaction
├── archivestore/     local/S3 archive backend (SSE + KMS enforced)
├── cmd/artex/        main(), flags, exec shim, env seal, HTTP server lifecycle
├── config/           config file/paths/DSN resolution + redaction
├── db/               PostgreSQL stores, schema.sql, migrations, AES-GCM secrets
├── depscan/          OSV-Scanner + SARIF + CVSS adapter
├── docs/             ARCHITECTURE, OPS, traffic, dependency scanning, RSI, systemd
├── egress/           target noise governor (rate/jitter/cache/backoff)
├── enrich/           lightweight asset enrichment probe
├── evidence/         content-addressed evidence blob store + GC
├── extension/        MV3 browser extension (manifest/background/popup)
├── guard/            PreToolUse guard + target-gate integration
├── intercept/        rules engine, argv matcher, risk score, target gate, pins
├── llmpool/          provider failover pool + persisted health circuit breaker
├── llmrec/           LLM usage/cost recording, raw-body capture
├── mcphttp/          MCP HTTP/SSE client transport
├── notify/            Telegram/Feishu/WeCom/DingTalk/email/webhook, SSRF guard
├── report/           finding reports (Markdown/CSV/JSON), zip-slip/CSV-injection defenses
├── scripts/          backup, benchmark, posture check, submission review, verify
├── server/           ~32k LOC API, engine, manager, auth, privilege drop, path confinement
├── sidequestion/     side questions with context budgeting and validation docs
├── skills/           8 skill packs (api-recon, api-security, bbot-recon, codeaudit,
│                     patch-diff, playwright-cli, rea, scopesentry)
├── traffic/          go-mitmproxy capture, SQLite index, HAR, rewrite, replay, streams
├── web/              Next.js static-export UI (204 source files)
├── Dockerfile        3-stage build (web → Go → runtime with recon toolchain)
├── docker-compose.yml / docker-compose.bench.yml
├── install.sh / update.sh / reset-password.sh / start.sh / build.sh / dev.sh
└── .github/workflows/  ci.yml, release.yml, bot.yml
```

**Entry points:** `cmd/artex/main.go` (flags, privilege resolution, env sealing, `server.New`), `server.Handler()` (route table), `web/` (static export embedded via `go:embed all:webui/dist`, `server/webui_embed.go`).

---

## 4. Architecture analysis

### 4.1 Process and trust topology

```
Operator browser ──HTTP──> :8787  Go server (API + embedded UI)
                                 │
                                 ├─ PostgreSQL 16  (system of record)
                                 ├─ data/           (transcripts, evidence, traffic index)
                                 ├─ keys/           (jwt.key, secret.key — never in data/)
                                 │
                                 ├─ :8788 MITM recording proxy ──> target
                                 │
                                 └─ child processes (Bash, custom tools, MCP stdio, browsers)
                                        run as uid 10001 (Linux, when configured)
```

The server process itself runs as **root inside the container** (`Dockerfile` has no `USER`), but every agent-spawned child is dropped to a numeric executor uid/gid (default `10001:10001`, `server/execpriv.go:24-27`). The container also strips all setuid/setgid binaries (`Dockerfile:208`) and compose sets `no-new-privileges:true`. The residual risk of running the parent as root is discussed in §8.2 [C-14].

### 4.2 The two-graph model

| Graph | Tables | Meaning |
| --- | --- | --- |
| **Asset graph** | `companies`, `company_scope`, `assets`, `task_scope`, `task_asset_links` | *What exists* — domains, IPs, URLs, fingerprints, ICP, apps; scoped per company and per task |
| **Exploration graph** | `explorations`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `activity` | *What was tried and what it produced* — goals, intents, facts, findings, hints, digests, with lineage edges (`spawns`, `derived_from`, `yields`, `proves`, `covers`) |

`exploration_anchors` binds graph nodes to assets; findings additionally have a standalone `findings` row joined by `node_id`, plus `finding_traffic_bindings` / `traffic_evidence_snapshots` for evidence. This separation is the strongest single design decision in the codebase: it makes "why do we believe this?" answerable without reading an LLM transcript [C].

`KindBegin` (legacy task root) is explicitly deprecated in favour of an origin fact (`db/constants.go:7`), which shows deliberate schema evolution rather than accretion.

### 4.3 Planner / worker / engine concurrency model

- **Planner is the sole intent generator.** Workers never enqueue work; they write back facts/assets/findings and stop (`agent/worker.go:25-31`). This removes a whole class of scheduling feedback loops.
- **Claiming is engine-owned and DB-leased.** `claimNext` takes `Frontier(20)` then `ClaimIntentToken`; the lease is 90 s with a 15 s heartbeat and a claim sweep for expired leases (`server/engine.go:1067-1119,1499-1507`). Claim state lives in the `exploration_nodes` row, so a crashed worker's intent becomes claimable again.
- **Planner wake-ups are event-driven and debounced.** Worker completion, new findings, and user nudges wake the planner; a debounce coalesces bursts into one round (`server/engine.go:921-1061`). A floor of 600 s applies to the heartbeat interval (`server/engine.go` `plannerHeartbeatInterval`).
- **A goalless branch stays purely in Go.** If a task has no open goals (human direct-inject mode), the planner does not run an LLM round; if no intents remain either, the task settles (`server/engine.go`, goalless branch). This prevents the planner from "cancelling" user-injected work.
- **Termination is explicit:** all goals met → `done`; timeout coordinator → settle; budget exhausted → forced wrap-up round with Bash hidden; delete barrier stops claim/write races. Terminal statuses are `done|failed|timeout` (`db/tasks.go:87`).
- **Steering hooks** inject planner guidance and idle-turn nudges without killing a running worker (`server/engine.go:582-690`).

**Concurrency strengths:** deterministic claim ownership, lease recovery, debounce, single-writer-per-intent, explicit settlement. **Concurrency gaps:** `claimNext` swallows both DB errors (`server/engine.go:1499-1507`), so a transient store failure looks like "no work"; the planner trigger queue is unbounded (`server/manager.go:1934-1939`, drained at `2038-2044`); compactor maps are not cleaned and compaction runs on `context.WithoutCancel` (`agent/compaction.go:87,322-330`) with an `allRows=1<<30` scan (`:337-360`) — all `[C]` robustness/DoS concerns, not correctness bugs in the happy path.

### 4.4 End-to-end data flow

1. Task created with a goal, optional seed intent, scope, constraints, LLM profile chain, budgets.
2. `Engine.Run` starts 1 planner loop + 1 claim sweep + N worker loops + a deadline coordinator (`server/engine.go:835-869`).
3. Planner round reads graph overview + goals + facts + coverage, calls `add_intent` (and `prove_goal`/`goal_met`).
4. Worker claims an intent, gets a per-intent run dir `tasks/<taskID>/i<intentID>`, executes tools, writes back facts/findings/assets/coverage.
5. `NotifyDone`/finding triggers wake the planner; quiet-skip suppresses redundant rounds when the open-goal fingerprint is unchanged and work is active.
6. `goal_met` (or budget/deadline) settles the task; `report` renders the deliverable from the graph.

### 4.5 Persistence and migrations

- `db/schema.sql` is idempotent and embedded; 8 numbered migrations apply after it, each SHA-256-checksummed in `schema_migrations`, serialized by `pg_advisory_lock` (`db/db.go:1-13,61-92,177-231`; `db/migrate.go`). Pool: `maxOpenConns=32`, 30 min lifetime (`db/db.go:200-202`).
- A separate **SQLite sidecar** (modernc.org/sqlite) indexes captured traffic (`exchanges`, `exchange_bodies`, `blob_refs`, `stream_messages`, `exchange_rewrites`, FTS5 trigram) with WAL, `busy_timeout`, incremental vacuum (`traffic/traffic.go:47-127,238-357`). Using SQLite for the high-volume, disposable data and PostgreSQL for the system of record is the right split.
- Migrations are forward-only with checksums: safe upgrades, no downgrade path (see §10).

### 4.6 HTTP API and frontend

- 269 routes under `/api/`, one `ServeMux`, wrapped once as `api := cors(s.requireAuth(mux))` and mounted at `/api/`; `/` serves the embedded SPA (`server/server.go:1063-1075`).
- 95 handler methods in `server/server.go` alone; server package totals ~32k LOC.
- **SSE, not WebSocket**, for activity/log/side-question streams; each stream re-checks the session before streaming (`server/server.go:3342,3404`).
- Root HTML gets `Content-Security-Policy: frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin` (`server/server.go:1067-1073`); **no `script-src` CSP and no HSTS**.
- Next.js is a **static export**; there is no Next server runtime, so `web/src/proxy.ts` (cookie-presence check) is inert in production builds.
- Markdown is rendered with `react-markdown` **without** `rehype-raw`, so raw HTML in model output is escaped; the only `dangerouslySetInnerHTML` uses are the theme-boot script and chart CSS.

### 4.7 External agent runtime boundary

The agentcore harness (session loop, tool interface, provider transports, compaction, Bash tool) is **not in this repository**. `go.mod` pins `github.com/Autumn-27/norma v0.4.11` and replaces it with `github.com/BaaRai/Norma`. Consequences:

- ARTEX owns orchestration, prompts, tools, guardrails, persistence, and evidence; Norma owns the agent loop and shell execution.
- Auditing shell/clipboard/file semantics requires reading the module cache, not this tree.
- Upstream SDK bumps are a **hard fork point** (§10).

### 4.8 Execution control plane

A single PreToolUse hook path (`guard`) fronts every tool call: built-in deny → persisted ask rules → user rules → optional LLM judge → target gate → ask/allow (`guard/guard.go:84-99,150-226`). Denials are prefixed "[ARTEX platform control, not target defense]" so the model does not mistake platform governance for a WAF (`guard/guard.go:269-296`). This is an unusually honest design detail.

### 4.9 Deployment topology

Multi-stage `Dockerfile`: Node 22 static export → Go build with `-tags embedui` → Python 3.12 runtime with nmap/bbot/Playwright/sqlmap and pinned recon binaries. `docker-compose.yml` adds PostgreSQL 16 with a healthcheck and no published DB port, binds the app to `${ARTEX_BIND_ADDR:-127.0.0.1}`, and bind-mounts `./data`, `./keys`, `./skills`. `start.sh` is PID 1, forwards SIGTERM, and restarts on crash with backoff. Details and defects in §9.

### 4.10 Architecture verdict

The design is **coherent and unusually well-matched to its problem**. Separation of the asset graph from the exploration graph, single-writer intent ownership, leased claims, evidence-bound findings, and a single control plane are all sound. The main architectural liabilities are (a) dependence on an external SDK that the fork now owns separately, (b) single-process, single-Postgres deployment with in-memory state, and (c) prompt-level (not code-level) enforcement of several correctness gates.

---

## 5. AI and LLM capabilities (internal strengths and gaps)

### 5.1 Providers, protocols, and configuration

- **Protocols:** Anthropic, OpenAI chat, OpenAI Responses, and keyless local Ollama (`agent/provider.go:222-226`; mapping `:254-277`; Ollama default `http://127.0.0.1:11434/v1` with a placeholder bearer, `:143-171`).
- **Per-profile controls:** base URL, proxy, rate per second/minute, context window, thinking, max tokens (`agent/provider.go:40-99`). Environment overrides: `ARTEX_LLM_{PROVIDER,MODEL,BASE_URL,PROXY,STREAM}`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` (`:227-288`).
- **Proxy hygiene:** Go `*_PROXY` environment variables are disabled unless explicitly set on the profile (`:537-557`), so a target-scoped proxy cannot silently capture model traffic.
- **Model-URL SSRF guard [N]:** `POST /api/llm/models` validates scheme, rejects opaque URLs, resolves the host, blocks non-public addresses unless the exact `host:port` is allow-listed, denies loopback/`.localhost` unless configured, re-checks every candidate endpoint before sending, re-validates each redirect and restricts scheme changes, re-checks at dial time, and does not leak resolved IPs in errors (`server/server_mgmt.go:2362-2531,2648-2727`; tested in `server/llm_models_ssrf_test.go`). This is a textbook pre-resolve + dial-time double guard.

### 5.2 Failover, circuit breaking, and retries

- `llmpool.Pool.Stream` fails over **only before the first event** (`llmpool/pool.go:83-123`), which avoids duplicated side effects.
- Failover classifies 401/402/403/404/408/429/5xx and transport errors, but not 400/cancel (`:231-249`).
- A **process-wide** circuit breaker with a 1 m/5 m/30 m ladder and soft-trip after 3 transient failures, persisted across restarts (`llmpool/health.go:22,39,139-161`).
- Profile ordering skips open-breaker and too-small-context profiles; context fit is pre-filtered with an `len/3.5` token estimate (`llmpool/pool.go:168-184,278-292`).
- Same-provider pre-commit retries (default 2, exponential) and quota→402 rewriting (`agent/provider.go:459-516`); task-level profile-chain rotation with a consecutive-failure streak (`server/task_llm.go:98-136`).

### 5.3 Prompt architecture (the most differentiated part of the platform)

- **Role bodies are DB-overridable; tails are code-owned.** Each role's editable template (planner/worker/mainagent/goals/auto/pentest/chat/retester) is stored in `agent_prompts`, while safety-critical blocks are appended in code (`agent/toolcatalog.go:129-150`; `agent/prompts` seeds).
- **Per-message nonce data envelopes** frame every target/agent-derived block with a fresh 32-hex nonce and a code-owned explanation of the trust boundary (`agent/data_envelope.go:22-56`). A model cannot terminate the frame by guessing the close marker.
- **Untrusted-output boundary is on by default** (`agent/untrusted_boundary.go:15-26`; `ARTEX_UNTRUSTED_BOUNDARY=0` opts out). Tool output is framed as data, never instructions.
- **Code-owned goal anchor** prevents the planner from silently rewriting the mission (`agent/planner.go:169-181`).
- **Anti-stall hard floor, goal-proof rules, depth-over-coverage, serial-chain todos, 2–3 parallel routes** live in the planner template (`agent/planner.go:410-453`).
- **Budget, coverage, task-clock, and noise blocks** are injected per round with real numbers (`agent/planner.go:506-516`; `agent/budget.go`; `egress` profile block).
- **Worker red lines and quality gates** are explicit: write-back discipline, source enum, adversarial gate (reachability, preconditions, downstream controls, scope, simpler explanation), end-to-end PoC, measured impact with denominator, proof basis, testing bounds, priority discipline, operator handoff on environmental blocks (`agent/worker.go:258-290`).

### 5.4 Tool catalog, tool RAG, deferral

- Tool handlers are **code-owned**; the database may override description, schema, and defaults only (`agent/toolcatalog.go:129-150`). This prevents an operator from silently rebinding a tool to a different action.
- Per-role seed allow-lists (`agent/toolcatalog.go:46-66`), `DecorateTool`/`injectDefaults` (`:158-245`).
- Deferred tools and an unlock set reduce schema bloat (`agentcore.Options.DeferredTools`/`UnlockSet`), and tool RAG (CHANGELOG #204) narrows the presented set.

### 5.5 Context management

- **Compaction** with a window derived from the minimum context across the profile chain, floor/cap 32K/1000K, default 200K (`agent/provider.go:130-134`; `server/task_llm.go:681-712`).
- **Cold-graph compaction and digests:** cold intents/facts fold into a `digest` node that is lossless (members kept, restorable by id; `db/constants.go:12-20`; `agent/compaction.go`).
- **Side questions** have their own budgeter: estimate, drop history until fit, summarize ≤12 calls, retry once on overflow (`sidequestion/request.go:43-72`; `context.go:85-130,254-374`). Tool use is explicitly refused in side questions (`sidequestion/service.go:33-34,62-68`).
- **Per-intent transcripts** persist raw LLM conversations and resume after a blocked/exhausted run (`agent/worker.go:655-670`).

### 5.6 Accounting and recording

- Every call inserts an `llm_usage` row with task/worker/agent attribution and cost (`llmrec/llmrec.go:148-249,302-329`). Raw request/response bodies are recorded only when the setting is on, with a 1 MiB/attempt and 8-attempt cap (`llmrec/llmrec.go:334-390`; `llmrec/capture.go:43-47`). Tool names (not arguments) are stored in the request summary (`llmrec/llmrec.go:393-428`).

### 5.7 AI-layer gaps

| Gap | Evidence | Impact |
| --- | --- | --- |
| No hard spend cap | Usage is metered, not enforced (`llmrec/llmrec.go:302-329`) | A runaway loop can spend until budgets/turns stop it; budgets are off by default |
| Raw LLM bodies unencrypted at rest | `db/secrets.go:93` excludes `llm_records`; `llmrec/llmrec.go:334-390` | Prompts/tool output — including credentials — become plaintext in the DB when recording is enabled [C-6] |
| Correctness gates are prompt text | Findings dedup/quality live in prompts; DB write has no uniqueness constraint (`db/finding_traffic.go:466-470`; `agent/finding_workflow.go:45-106`) | Duplicate or low-quality findings are possible; enforcement depends on the model |
| Intent text outside the envelope | `agent/worker.go:533` appends `renderIntentTask` to the system prompt; the comment at `:398-401` says otherwise (actual behaviour is documented at `:635-637`) | Planner-produced intent text (which can incorporate target data) is not nonce-framed; stale comment is a documentation defect [C-15] |
| No in-repo evaluation harness | `scripts/posture_check.py` is an LLM refusal probe, not a capability benchmark | Model/prompt regressions are not measured |
| Provider-specific quirks | Streaming tool-call parsing lives in Norma | Cannot be fixed or tested from this repository |

---

## 6. Pentesting capabilities (internal strengths and gaps)

### 6.1 Toolchain available to agents [Implemented]

The runtime image ships pinned, checksum-verified recon binaries plus full scripting/browser tooling:

`nmap`, `sqlmap`, `nuclei`, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `bbot` 3.0.2, `curl`, `wget`, `dnsutils`, `whois`, `netcat`, `telnet`, `jq`, `ripgrep`, `git`, Playwright MCP/CLI + Chromium, Node 22, Python 3.12 with venv. **OSV-Scanner is deliberately not bundled** and must be installed by the operator (`depscan/scanner.go:74-96`).

**8 skill packs** (`skills/`): `api-recon`, `api-security`, `bbot-recon`, `codeaudit`, `patch-diff`, `playwright-cli`, `rea`, `scopesentry`. Skills are files an agent can read and follow, i.e. executable methodology rather than hard-coded flows.

### 6.2 Traffic capture and evidence [Implemented]

- Embedded go-mitmproxy recorder on `:8788` writes every exchange to a browsable file tree plus a SQLite index; full capture, plaintext, target HTTP only (`traffic/traffic.go:1-4`). CA stored `0600` under `traffic/_ca`; fail-open passthrough; hot-swappable upstream proxy; intercept-rule hook (`traffic/traffic.go:238-302`).
- Bodies inline up to 256 KiB, larger bodies spill to blobs; stream messages capped at 10k / 32 MiB, payloads 1 MiB, index 4 MiB (`traffic/traffic.go:129-177`).
- **HAR 1.2 import/export** (2,000 entries / 32 MiB import; 1,000 entries / 20 MiB export).
- **Rewrite rules** stored encrypted at rest (`traffic_rewrite_rules.matchers/actions`), with an `exchange_rewrites` audit trail.
- **Replay** is operator-only: local proxy + system roots + CA, rejects CONNECT, userinfo, CRLF headers, disallows redirects, caps bodies/headers (`traffic/replay.go:26-39,179-317`).
- **SSE and WebSocket** capture supported via `stream_messages`.
- **Evidence store** is content-addressed (SHA-256), staged atomically, immutable snapshots bound to findings, GC after 24 h grace for unreferenced blobs (`evidence/store.go:34-117,367-426`).
- **MV3 browser extension** (`extension/`) captures traffic from a real browser session.

These pieces combine into something genuinely rare: a finding can carry the exact request/response that justifies it, with an immutable evidence version and a staleness check.

### 6.3 Finding lifecycle and quality [Implemented, partially prompt-enforced]

- `RecordFindingTx` validates task/exploration consistency and intent ownership, then inserts the node, anchors, a `yields` edge, the `findings` row, a notification, and traffic bindings **in one transaction** (`db/finding_traffic.go:394-463`).
- Finding quality: PoE level 0–4, verification state/note, counterevidence, traffic count, evidence vs report evidence version, report state (`report/quality.go:21-43`; schema ALTERs `db/schema.sql:1247-1263`).
- **Retests** (`finding_retests`), **bulk status/report-state** endpoints, **staleness detection** when the report predates the evidence version (`report/quality.go:48-56`), and **grouping** (`server/findings_groups.go`).
- **Adversarial gate and quality gates are prompt text** (see §5.7). There is no DB uniqueness constraint on findings and no deterministic PoC executor. This is a real limitation, not a cosmetic one.

### 6.4 Coverage ledger [Implemented]

`coverage_ledger` + history distinguish agent-reported vs machine-observed outcomes and gap kinds, capped at 2,000 rows/task (`db/coverage_ledger.go:15-46`). `list_untested_assets` lets the planner pull remaining work by asset type. This directly addresses the classic autonomous-pentest failure mode "it tested 40 interesting things and ignored 4,000 boring ones".

### 6.5 Dependency and supply-chain scanning [Implemented]

- Native `depscan` adapter: argv-only exec (`exec.CommandContext`), environment allowlist, 5 min default / 30 min cap, 256 MiB stdout cap, stderr sanitization, exit-code classification (1 = vulnerabilities found), truncation → `invalid` (`depscan/depscan.go:26-52`; `scanner.go:133-218,249-299,387-425`).
- OSV JSON and SARIF 2.x parsing, local CVSS v3 base scoring.
- Agent tools `dependency_scan` and `ingest_sarif` record only completed scans, dedupe names, cap count, and tag `VulnClass:"dependency"` (`agent/dependency_scan_tool.go:97-169,373-431`).
- Paths are work-root-confined with `EvalSymlinks` (`:231-260`).

### 6.6 Reporting [Implemented]

`getReport` loads up to 1,000 findings, asset counts, coverage, and quality in one report-only query; a failed quality lookup **fails loudly** instead of rendering "not assessed" (`server/server.go:4444-4491`). `report.Markdown` sorts by severity, renders quality bullets, PoC, stale notices, and caps coverage gaps at 200 (`report/report.go:67-134`). Exports defend against zip-slip and CSV formula injection (`report/findings.go:127-185`).

### 6.7 Pentest gaps

| Gap | Evidence | Consequence |
| --- | --- | --- |
| No deterministic exploitation/verification engine | No evidence; PoC quality is model-judged | False positives/negatives depend on model discipline |
| Prompt-only dedup | `db/finding_traffic.go:466-470` | Duplicate findings possible |
| Report caps | 1,000 findings / 200 coverage gaps | Large engagements truncate silently in the deliverable |
| External OSV-Scanner | `depscan/scanner.go:74-96` | Dependency scanning is unavailable until the operator installs it |
| No built-in anti-CAPTCHA / auth-wall handling | Only noise pacing and browser MCP | Hardened targets still require an operator in the loop |
| Skill quality is untested | `skills/` content not exercised by CI | Methodology drift is undetected |

---

## 7. Tool integration analysis

### 7.1 Registry and role allow-lists [Implemented]

- Built-in tools are constructed per role: planner, worker, main agent, auto, pentest, goals, chat, retester.
- Worker set: `list_findings`, `report_finding`, `record_fact`, `record_coverage`, `insert_assets`, `list_assets`, `ingest_bbot`, `ingest_scan_output`, `dependency_scan`, `ingest_sarif`, `save/list_task_credentials`, `search/get worker traces`, `node_detail` (`agent/tools_insert.go:681-719`).
- Planner set: graph/coverage reads, `add_intent`, `prove_goal`, `goal_met`, `kill_work`, `steer_work`, `report_finding`, company/asset scope management (`agent/tools.go:2287-2314`).
- Main-agent set: human interface, steering, goals, constraints, scope, findings/facts, `list_untested_assets` (`agent/tools_insert.go:722-744`).
- `AllDomainTools` builds a deduped union for Auto/custom agents (`agent/tools_insert.go:750-761`).

The deliberate choice **not** to give workers `add_company_scope` or planner-context tools is sound: scope definition is a planning duty.

### 7.2 MCP servers [Implemented, with hardening gaps]

- Transports: stdio, HTTP, SSE. HTTP/SSE client in `mcphttp/client.go`; stdio launched through the executor shim.
- Browser MCP is seeded from the image (`db/browser_mcp.go`: `playwright-mcp --headless --browser chromium`), with a `browser_mcp_direct_bin_v1` setting to avoid `npx` registry lookups at runtime.
- Tool discovery and a tool cache (`mcp_tools_cache`), per-agent visibility (`agent_visibility`).
- **Gaps [C-5]:** `create_mcp`/`update_mcp` store an arbitrary command or URL with **no URL validation** (`server/platform_tools.go:363-379`), and the HTTP client uses a plain `http.Client` with no dial guard and an optional `InsecureSkipVerify` (`mcphttp/client.go:172-188`). Only the persistence ask rule gates this. That is a weaker posture than the model-URL guard in §5.1.

### 7.3 Custom tools [Implemented, with hardening gaps]

- Custom `exec` tools run through an interpreter (`server/customtool.go:526`) with masked/encrypted specs (`tools.exec`, `db/secrets.go:79-98`) and masked-write guards (`server/customtool.go:273-346`).
- HTTP custom tools go through the recording proxy when configured; otherwise, **when the target gate is off, they use `http.DefaultTransport`** (`server/customtool.go:605-623`, especially `:609-610`). When the gate is on, they use a cloned transport with `Proxy=nil` and the pinned dialer.
- **Gaps [C-8]:** custom and ingest tools self-approve at the permission layer (`server/customtool.go:399-405`; `agent/scan_ingest_tool.go:100`), so safety depends entirely on the PreToolUse hook, not on defence-in-depth permissions.
- `pgTestCustomTool` executes a caller-supplied spec server-side (`server/customtool.go:147-211`) — admin-only, but worth noting [C-20].

### 7.4 Interception rules [Implemented — strongest guardrail subsystem]

- Three actions: `allow`, `deny`, `ask`; match types: regex or **argv** (exact token pattern) (`intercept/intercept.go:1-11,113-140`).
- Priority ordering, with `allow` short-circuiting lower-priority rules.
- **Compound-command analysis:** the argv matcher parses the whole shell line, strips wrappers (`sudo`, `env`, `xargs`, `find -exec`, `flock -c`, `parallel`), and recurses up to depth 3 (`intercept/argv_compound.go:13-18,38-139,601-812`).
- A **code-owned always-allow denylist** blocks interpreters/launchers/package managers even if an operator writes an always-allow rule (`intercept/alwaysallow_denylist.go:16-44,74-105`).
- **Persistence tools always ask** (`intercept/persistence.go:35-60`).
- **Risk scoring** and 100-item batch approvals (CHANGELOG #232; `intercept/risk.go:108-152`).
- **Closed-question LLM judge** — default mode, every parse/timeout failure becomes `ask`, 300 s ask timeout becomes deny, strict JSON verdict parsing (`intercept/intercept.go:452-457,584-649`; `intercept/prompt.go:162-205`).
- **Known limits [C-21]:** expansion-bearing words are treated as opaque, and file-sourced command lists (`parallel -a`, `xargs -a`, `:::: FILE`) are not visible to the matcher; `cmd=$X; $cmd` escapes deny rules (`intercept/argv_compound.go:168-223,770-772`). These limits are documented in code, which is good practice, but they are real.

### 7.5 Target gate and pinned dialing [Implemented, opt-in]

- **Off by default** (`guard/guard.go:134-138`; `server/dto.go:66`; schema `target_gate` flags).
- When enabled, declared targets are extracted from URLs and regex-scanned commands (`intercept/target_extract.go:86-309`), block rules apply to declared URLs and resolved IPs, exemptions and pins are honoured, and at most 5 unpinned targets may wait for approval (`target_gate.go:170-411`).
- Rendered URLs/commands are re-gated with 3 passes and fail closed on `undeterminedTarget` (`intercept/target_rendered.go:33-131`).
- Redirects are gated per hop (max 10) (`target_redirect.go:21,39-107`).
- Dials are pinned to pre-approved IPs and **fail closed without a scope** (`target_dial.go:38-56,78-153`).
- Unknown targets raise an ask and **never pin on timeout** (`target_request.go:107-230`).

This is a serious, well-thought-out SSRF/scope enforcement mechanism — when it is switched on. Behind a proxy, only host names are gated (`target_gate.go:209-218`).

### 7.6 Egress noise governor [Implemented, off by default]

One shared governor paces ARTEX's own HTTP (WebFetch, HTTP custom tools, enrichment): per-host token bucket with ≤250 ms jitter, per-host and global in-flight caps, 429/503 backoff, GET coalescing with a 2 MiB shared TTL cache, configurable UA (`egress/egress.go:101-126,209-284,333-503`). Profiles: `quiet` 2 rps / 4 inflight / 1 global; `balanced` 5/10/2; `aggressive` 20/40/4; `off` is a strict passthrough (`egress/egress.go:35-57,421-429`). Bash requests are paced only when routed through the recording proxy, and the code explicitly says this is best-effort, not a security boundary (`egress/pace.go:10-17`).

### 7.7 Notifications [Implemented]

Telegram, Feishu, WeCom, DingTalk, email, generic webhook, with templates, masks, signing, and delivery auditing. **SSRF guard [N]:** loopback/link-local/cloud-metadata addresses are refused at dial time; RFC1918 is deliberately allowed with an explicit escape hatch (`notify/http.go:41-109`; `notify/ssrf_test.go`). URLs are redacted to scheme+host in errors (`notify/http.go:240-297`).

### 7.8 Integration-surface maturity

| Surface | Status | Maturity |
| --- | --- | --- |
| Built-in agent tools | Implemented | High |
| MCP stdio/http/sse | Implemented | Medium (validation gaps) |
| Custom exec/http tools | Implemented | Medium (self-approve) |
| Intercept rules / argv | Implemented | High (documented limits) |
| Target gate | Implemented, opt-in | High when enabled |
| Egress governor | Implemented, opt-in | Medium |
| Skills | Implemented | Medium (untested by CI) |
| Browser extension | Implemented | Medium |
| Notifications | Implemented | High |
| External plugin ABI | **None** | — |

---

## 8. Security audit

### 8.1 Threat model and protected assets

| Asset | Why it matters | Primary controls |
| --- | --- | --- |
| Host / container | Compromise yields a root-capable container and the target network position | uid drop, setuid strip, no-new-privileges, env sealing |
| Secrets (LLM keys, target credentials, proxies) | Direct financial and access impact | AES-GCM at rest with AAD, masked UI, env scrub/seal |
| Evidence integrity | A finding's value depends on trustworthy proof | SHA-256 content addressing, immutable snapshots, rewrite audit |
| Target authorization | Unauthorized scanning is a legal/ethical failure | scope/deny rules, target gate, pins, approvals |
| Model budget/data | Prompt-injection and exfiltration | nonce envelopes, untrusted boundary, guard hook |
| Single operator account | Total control | bcrypt, 7-day JWT, password-version revocation |

### 8.2 Confirmed findings [C]

Severity is my assessment for a **self-hosted, single-operator** default deployment. Multi-tenant or internet-exposed deployments should treat every Medium as High.

| ID | Severity | Finding | Evidence | Impact / conditions |
| --- | --- | --- | --- | --- |
| C-1 | High | **JWT accepted via `?token=` on every route** | `server/auth.go:275-283`; frontend uses it for cross-origin dev SSE (`web/src/lib/api.ts:187-226`) | Token leaks through access logs, `Referer`, browser history, pasted URLs, proxy logs. A full-admin bearer in a URL is a serious exposure. |
| C-2 | Medium | **Wildcard CORS** `Access-Control-Allow-Origin: *`, `Allow-Headers: Content-Type` only, no `Vary: Origin` | `server/server.go:4509-4520` | Unauthenticated API responses are readable by any website. Authenticated cross-origin reads are blocked (no credentials header, Authorization not allowed), which limits impact, but the policy is not least-privilege and will break/behave inconsistently if Authorization is ever added. |
| C-3 | Medium | **No CSRF token or Origin check while a JS-set cookie is accepted** | `web/src/lib/auth.ts:23` writes a non-HttpOnly `SameSite=Lax` cookie; `server/auth.go:275-283` accepts it; no CSRF token anywhere | Modern browser defaults (SameSite=Lax + JSON bodies) raise the bar; this is a defence-in-depth gap rather than a proven exploit. Any XSS or a browser without Lax enforcement turns it into account takeover. |
| C-4 | Medium | **Target gate off by default; HTTP tools fall back to `http.DefaultTransport`** | `guard/guard.go:134-138`; `server/customtool.go:605-623` (`:609-610`); schema `target_gate` flags | With the gate off, agent-defined HTTP tools and WebFetch can reach loopback, link-local, cloud metadata, and private networks. This is SSRF-by-configuration. The gate is the mitigation, and it ships off. |
| C-5 | Medium-High | **`create_mcp`/`update_mcp` accept arbitrary command/URL with no validation; MCP HTTP client has no dial guard and supports `InsecureSkipVerify`** | `server/platform_tools.go:363-379`; `mcphttp/client.go:172-188` | An agent (or a prompt-injected agent) that can call `create_mcp` can register a stdio command or an HTTPS endpoint pointing at internal services. Only the persistence ask stands in the way. |
| C-6 | Medium | **Raw LLM request/response bodies are not in the encrypted-column registry** | `db/secrets.go:79-98` (registry excludes `llm_records`); `llmrec/llmrec.go:334-390` | When body recording is enabled, prompts and tool output — potentially including target credentials — are plaintext in PostgreSQL. DB backups then become a secret leak. |
| C-7 | Medium | **Task credentials are injected into model context in clear** | `agent/tools_creds.go:92-118` (`m["password"] = c.Password`) | Passwords become part of the prompt and, with C-6, part of plaintext DB rows. In a prompt-injection scenario they can be exfiltrated by a tool call. |
| C-8 | Medium | **Custom/ingest tools self-approve at the permission layer (bypass mode)** | `server/customtool.go:399-405`; `agent/scan_ingest_tool.go:100` | No defence-in-depth: if the PreToolUse hook fails open or is bypassed, these tools run unapproved. |
| C-9 | Medium | **Single-user, all-or-nothing authorization** | `server/auth.go:585` (username hard-coded `"ARTEX"`); no users/roles tables | Any valid token can call admin, secrets, intercept, and agent-management routes. Unsuitable for shared/team deployments without an external proxy. |
| C-10 | Medium-Low | **No logout/revocation; 7-day JWT** | `server/auth.go:24-40,186-215`; only a password change rotates the `pwd` claim | A stolen token remains valid for up to 7 days. No server-side denylist. |
| C-11 | Low-Medium | **Rate limiting is partial and process-local** | `server/login_limit.go:15-22` (10/min, exponential 1–15 min, 10k cap); login + change-password only | Restart clears counters; multiple instances do not share them; no API-wide limits. Per-account lockout is deliberately omitted to avoid self-lockout (documented). |
| C-12 | High (operational) | **`install.sh` pipes an unverified remote script to a shell and adds the user to the `docker` group** | `install.sh` (`curl -fsSL https://get.docker.com \| sh`; `usermod -aG docker`) | Supply-chain risk plus root-equivalent privileges for the operator account. Common practice, but it is the weakest link in the install path. |
| C-13 | Medium | **Insecure shipped defaults** | `.env.example` ships `POSTGRES_PASSWORD=change-me-please`; compose DSN uses `sslmode=disable` | Anyone who ignores the comment deploys a weak DB password; DB traffic is plaintext (mitigated by loopback/no published port). |
| C-14 | Medium | **Container runs as root: no `USER`, no `cap_drop`, no `read_only`, no app `HEALTHCHECK`** | `Dockerfile` (no `USER`), `:204` (chmod 0711 `/root`), `:208` (setuid strip); `docker-compose.yml` (`no-new-privileges`) | If the server process is exploited, the attacker is root in the container. uid-drop for children is a strong mitigation but does not protect the server itself. |
| C-15 | Medium | **Worker intent text is placed in the system prompt, outside the nonce envelope; the nearby comment claims the opposite** | `agent/worker.go:533` vs comment `:398-401`; actual behaviour documented at `:635-637` | Planner intents can incorporate target-derived text, so system-prompt placement weakens the injection boundary. The stale comment also misleads reviewers. |
| C-16 | Medium (availability) | **Swallowed claim errors, unbounded trigger queue, compactor leaks** | `server/engine.go:1499-1507`; `server/manager.go:1934-1939,2038-2044`; `agent/compaction.go:87,322-330,337-360` | A DB outage can look like "no work"; a long goalless session grows memory; compaction holds maps and scans with `allRows=1<<30` under `context.WithoutCancel`. |
| C-17 | Low | **Setup token printed to logs; chat uploads up to 512 MiB per file with no aggregate quota** | `server/auth.go:356`; `server/chatupload.go:20` | Bootstrap design choice; disk-fill risk from an authenticated operator. |
| C-18 | Low | **Env sealing and privilege drop are Linux-only** | `server/envseal.go:40-71`; `server/execpriv_other.go:11` | On macOS/Windows dev hosts, secrets remain in the process environment and the uid drop is a no-op. |
| C-19 | Low | **Broken bench compose; unused release Docker artifacts** | `docker-compose.bench.yml` references a missing, gitignored `Dockerfile.bench`; the release Docker job downloads binaries the Dockerfile never uses (`.github/workflows/release.yml`) | Operability/CI hygiene, not runtime risk. |
| C-20 | Low | **`pgTestCustomTool` executes a caller-supplied spec server-side** | `server/customtool.go:147-211` | Admin-only, same trust level as custom tools, but it is an execution primitive reachable from the API surface. |
| C-21 | Low-Medium | **argv matcher cannot see expansion/file-sourced command lists** | `intercept/argv_compound.go:168-223,770-772` | `parallel -a`, `xargs -a`, `:::: FILE`, and `cmd=$X; $cmd` can bypass deny rules. Documented in code. |
| C-22 | Low | **No `script-src` CSP or HSTS on served pages** | `server/server.go:1067-1073` | XSS impact is amplified (C-1/C-3); HSTS absence matters if exposed over TLS behind a proxy. |

### 8.3 Potential risks [P]

| ID | Risk | Why it is only potential |
| --- | --- | --- |
| P-1 | Exposing `:8787` on `0.0.0.0` without TLS | Default binds loopback; the risk is an operator override. `.env.example` documents `ARTEX_BIND_ADDR`. |
| P-2 | npm caret ranges + mutable GitHub Action tags | Reproducibility/supply-chain hygiene; release artifacts are attested and SBOM'd, but the toolchain can drift between builds. |
| P-3 | bbot transitive dependencies installed with `--install-all-deps` | Python packages are not hash-pinned; pinned bbot version limits but does not eliminate drift. |
| P-4 | Multi-GB image on small VPS | Disk/memory pressure, slow first start; not a security issue. |
| P-5 | Prompt injection via target content | Mitigated by nonce envelopes + untrusted boundary + guard, but LLM behaviour is probabilistic; C-15 and C-7 raise the impact. |
| P-6 | Model-driven false positives/negatives | Quality gates are prompt text; no deterministic verifier. |
| P-7 | `NEXT_PUBLIC_MOCK=1` build flag | If ever shipped in a production build, it would bypass API calls; verified absent from the default build path, but it exists in the web code. |
| P-8 | Archive restore from a URL | Restore paths and archive contents are confined; the URL fetch is operator-initiated. No SSRF guard comparable to the model-URL guard was confirmed for archive URLs [U]. |
| P-9 | In-memory state (rate limiter, some caches) | Not shared across instances; irrelevant for the documented single-node deployment. |

### 8.4 Verified non-issues [N]

These were checked and found safe in the reviewed paths; they are listed so the audit is not one-sided:

- **SQL injection:** asset DSL uses a field whitelist and bound `$N` placeholders (`db/asset_dsl.go:260-397,501-568`); traffic filters are parameterized with a sort-column whitelist (`traffic/traffic.go:1110-1208`); finding columns are whitelisted (`db/findings.go:834-870`).
- **Path traversal / symlink escape:** `server/pathconfine.go:108-185` resolves ancestry and re-checks confinement; `traffic/_ca` and `traffic/_index` are denied; uploads strip to basename; covered by `server/symlink_confinement_test.go`.
- **Zip-slip / CSV injection in exports:** `report/findings.go:127-185`.
- **JWT algorithm confusion:** HMAC method is enforced (`server/auth.go:200-215`).
- **Unsafe deserialization:** only `encoding/json` in the audited packages; no gob/YAML.
- **S3 archive transport:** HTTPS enforced except loopback, SSE mandatory, redirects disabled (`archivestore/s3.go:45-139`).
- **Model-URL SSRF:** strong pre-resolve + dial-time + redirect guard (§5.1).
- **Notification SSRF:** loopback/link-local/metadata blocked at dial time (§7.7).
- **Proxy credentials in logs:** proxy URL auth is dropped and connectivity errors do not print the key (`agent/provider.go:588-613`; CHANGELOG #234).

### 8.5 Security strengths worth preserving

1. **Per-column AAD encryption** (`"table.column"`) means a ciphertext copied into another column fails to decrypt — it prevents confused-deputy swaps (`db/secrets.go:43-48,157-179`).
2. **Startup refusal to rotate the encryption key over existing ciphertext** (`db/secrets.go:277-361`) — a rare and correct fail-closed behaviour.
3. **uid drop for all agent children, with a PATH shim and setuid stripping** (`server/execpriv_unix.go`, `Dockerfile:208`) — defence in depth even if a tool escapes its cwd.
4. **Linux env sealing via re-exec and pipe handoff**, so `/proc/<pid>/environ` no longer contains the DSN or keys (`server/envseal.go:27-69,111-127`).
5. **Path confinement with ancestor resolution for non-existent paths** (`server/pathconfine.go`) — handles the create-file case that naive `EvalSymlinks` misses.
6. **argv-prefix matching with compound-shell parsing** — far stronger than substring matching on a command string.
7. **Pinned dialer that fails closed without a scope**, plus per-hop redirect gating.
8. **Approval audit with approver subject** and a bounded in-memory audit ring (2,000) (`guard/guard.go:356-363`).
9. **Tamper-evident migrations** (SHA-256 + advisory lock).
10. **CI with a real PostgreSQL service, `-race` subset, shellcheck, static export build, and release provenance/SBOM.**

### 8.6 Severity summary

| Severity | Count | IDs |
| --- | ---: | --- |
| High | 2 | C-1, C-12 |
| Medium | 11 | C-2, C-3, C-4, C-6, C-7, C-8, C-9, C-13, C-14, C-15, C-16 |
| Medium-High | 1 | C-5 |
| Low / Low-Medium | 8 | C-10, C-11, C-17, C-18, C-19, C-20, C-21, C-22 |

**Nothing rated Critical** was confirmed: no unauthenticated RCE, no default credential that grants access without setup, no SQL injection, no path traversal. The two High items are a token-in-URL exposure and an install-script supply-chain risk, both fixable without architectural change.

**Most important observation:** the codebase's security *engineering* is above average (AAD-bound encryption, uid drop, env sealing, path confinement, argv parsing, pinned dialing), while its security *defaults* are below average (gate off, judge off, wildcard CORS, root container, weak example password, token in URL). The gap between capability and default posture is the single most actionable finding of this audit.

---

## 9. Performance and deployment analysis

### 9.1 Runtime concurrency

- Per task: 1 planner + 1 claim sweep + N workers + 1 deadline coordinator (`server/engine.go:835-869`). N is configurable; workers are independent goroutines with per-intent working directories and sessions.
- DB pool 32 connections (`db/db.go:200-202`); claim lease 90 s / heartbeat 15 s; debounce coalesces planner wake-ups.
- Backpressure mechanisms: turn/token budgets, max duration, max turns, wrap-up settlement, compaction, cold-graph digests, output spill files, body-size caps.
- Unbounded/leaky structures: planner trigger queue (C-16), compactor maps (C-16), long goalless sessions accumulating triggers before drain.

### 9.2 Data-path performance

- **Traffic** is the hot path: SQLite WAL + FTS5 trigram + blob spill + incremental vacuum is an appropriate design. 256 KiB inline bodies avoid blob churn. HAR import/export caps protect memory.
- **Activity SSE** replays history in 500-row batches with dedup; a durable outbox prevents dropped events (`db/activity_outbox.go`; `server/engine.go:708-784`).
- **Graph overview** is the planner's per-round hot query; cold-graph compaction and digests exist specifically to keep it bounded. `allRows=1<<30` in `loadColdGraph` is a latent memory hazard on very large tasks.
- **Reports** cap at 1,000 findings; coverage gaps at 200.

### 9.3 Image and startup

- Three-stage build; runtime includes Node, Python venv, Chromium, nmap, sqlmap, bbot, and pinned recon binaries. Expect a **multi-GB image** and a slow cold start on small hosts.
- `start.sh` restarts after a crash with backoff and forwards SIGTERM; without it, `docker stop` would never reach the app.
- **No `HEALTHCHECK`** in the Dockerfile or compose (compose healthchecks only PostgreSQL), so an orchestrator cannot distinguish "starting" from "wedged".
- HTTP server: `ReadHeaderTimeout` 10 s, `ReadTimeout` 30 m, `IdleTimeout` 2 m, **no `WriteTimeout`** (intentional for SSE) (`cmd/artex/main.go:206-212`). A reverse proxy should impose an idle timeout.

### 9.4 Deployment modes

| Mode | Support | Notes |
| --- | --- | --- |
| Docker Compose | Primary | Loopback publishing, no DB port, bind mounts, `no-new-privileges` |
| Local binary + Postgres | Supported | `config.json` / env; UI only with `-tags embedui` |
| Local dev | Supported | `dev.sh`, Next dev server on :5173 proxying `/api` |
| systemd | Documented | `docs/local-systemd-deployment.md` |
| Kubernetes | Not provided | No manifests, no health endpoint wiring, single-writer assumptions |
| Multi-instance | Not supported | In-memory state; one writer per task assumed |

### 9.5 CI and release

- `ci.yml`: Go job with a PostgreSQL 16 service, gofmt/build/vet, `go test -p 1 ./...`, schema + migration + index rollback checks, `-race` subset, shellcheck, web `npm ci` + tsc + unit tests + i18n + static build, Python posture-check test.
- `release.yml`: five targets, `artex -h` smoke test, `SHA256SUMS`, CycloneDX SBOM via SHA-pinned syft, GitHub provenance attestation.
- Defects: the optional Docker Hub job downloads release binaries the Dockerfile does not use (C-19); base images are tag-pinned, not digest-pinned (P-2); `bot.yml` grants a write token to an LLM triage job (process risk, not runtime).

### 9.6 Performance verdict

Appropriate for a **single-operator, single-node** deployment. The design deliberately trades horizontal scalability for auditability (one writer per task, in-process scheduler, in-memory rate limiting). For a team or an MSSP, the missing pieces are external auth/roles, shared rate limiting, a real metrics/alerting surface, and a health endpoint wired into orchestration.

---

## 10. ARTEX compatibility

For a self-audit, "compatibility" means: how well does this tree stay compatible with (a) its upstream, (b) its own deployed state, and (c) anything that wants to integrate with it.

### 10.1 Upstream compatibility

| Dimension | State | Risk |
| --- | --- | --- |
| Module path | Still `github.com/Autumn-27/artex` | Upstream imports resolve, but a genuine fork should own its path; a `go get` of this fork is ambiguous |
| Agent SDK | `norma` replaced by `BaaRai/Norma` | **Hard divergence.** Upstream SDK changes cannot be merged automatically; every upstream agent-loop fix must be re-applied |
| Schema | `schema.sql` + numbered checksummed migrations | Upstream schema changes collide with fork checksums; merge requires new migrations, never edits |
| CHANGELOG | Fork-specific entries (#194–#379) | Feature divergence is large; a naive upstream merge is not realistic |
| Branding/config | Fork docs and env names | Namespaced additions are backward compatible |

**Conclusion:** treat this as a **soft fork with its own release cadence**, not a patch set. Merge strategy should be cherry-pick + re-implement, with the SDK divergence tracked explicitly.

### 10.2 Backward/forward compatibility of deployed state

- **DB:** forward-only, checksummed, advisory-locked. Upgrades are safe; **downgrades are unsupported**. A fork must never edit an applied migration.
- **Config/env:** additive; precedence documented in `docs/OPS.md` §2. New variables default safely (`off`, unlimited budgets, untrusted boundary on).
- **Secrets:** key must remain stable; the server refuses to generate a new key over encrypted data (`db/secrets.go:277-361`). Losing `keys/secret.key` or `ARTEX_SECRET_KEY` is unrecoverable for encrypted columns — this is correct but operationally unforgiving and must be in every backup runbook.
- **API:** 269 unversioned routes under `/api/`; the embedded UI is built from the same tree, so API/UI drift is impossible inside a release but external API clients have no version contract.
- **Artifacts:** `data/` (traffic index, transcripts, evidence) and `keys/` are the persistence points; `skills/` is mounted and hot-reloadable.

### 10.3 Integration compatibility (embedding ARTEX elsewhere)

| Need | Feasible? | Constraint |
| --- | --- | --- |
| Add a capability | Yes | Skills, MCP servers, custom tools, intercept rules, prompt overrides |
| Replace the LLM | Yes | Any OpenAI/Anthropic-compatible endpoint or Ollama |
| Automate ARTEX | Yes | HTTP API + JWT; no OpenAPI spec, no client SDK |
| Embed ARTEX as a library | No (practically) | No versioned public Go API; `server`/`db`/`agent` are application packages |
| Multi-tenant hosting | No | Single user, single process, in-memory state |
| Replace the UI | Yes | Static export; API is the contract (undocumented beyond code) |
| Replace the agent loop | No | Norma is a replaced module, not a plugin interface |

---

## 11. Valuable features for ARTEX

This is the self-audit reinterpretation of the "valuable features" section: instead of features to import from another project, it ranks ARTEX's **own** features by how much they contribute to its mission and by what should happen to them.

| Feature | Existing Implementation | ARTEX Benefit | Integration Method | Complexity | Priority |
| --- | --- | --- | --- | --- | --- |
| Two linked graphs + anchors | `assets`/`company_scope`/`task_scope` vs `exploration_nodes`/`edges`/`anchors`; findings joined by `node_id` | Makes every claim auditable and every asset traceable to a test | Keep as-is | — | **Critical** |
| Evidence-bound findings | `traffic_evidence_snapshots` + `finding_traffic_bindings`, SHA-256 blobs, staleness check | Turns "the model said so" into reproducible proof | Keep as-is | — | **Critical** |
| Leased intent claiming | `ClaimIntentToken`, 90 s TTL, 15 s heartbeat, claim sweep | Correct multi-worker execution without duplicate work | Keep as-is; fix swallowed errors | Low | **Critical** |
| Nonce data envelope + untrusted boundary | `agent/data_envelope.go`, on by default | The main defence against prompt injection from target data | Keep as-is; move intent text inside it | Low | **Critical** |
| Target gate + pinned dialer + redirect gate | `intercept/target_*.go`, `PinnedDialer`, per-hop checks | Prevents out-of-scope/SSRF traffic at connect time | **Turn on by default** | Low | **Critical** |
| argv-prefix interception + compound parsing | `intercept/argv.go`, `argv_compound.go`, always-allow denylist | Blocks dangerous shell forms that substring rules miss | Harden-extend (file-sourced lists) | Medium | **High** |
| AES-GCM with per-column AAD | `db/secrets.go` | Limits blast radius of DB compromise and column swaps | Keep as-is; add `llm_records` | Low | **High** |
| Executor uid drop + PATH shim + setuid strip | `execpriv_*`, `Dockerfile:208` | Contains tool escapes | Keep as-is | — | **High** |
| Env sealing via re-exec | `server/envseal.go` | Removes secrets from `/proc/<pid>/environ` | Extend to non-Linux or document | Medium | **High** |
| Traffic capture + HAR + rewrite + replay | `traffic/`, go-mitmproxy, SQLite FTS | Ground truth for findings and manual review | Keep as-is | — | **High** |
| Finding quality/PoE/retest/verification | `findings` columns, `finding_retests`, `report/quality.go` | Separates confirmed from suspected | Harden-extend to DB-enforced invariants | Medium | **High** |
| Coverage ledger | `coverage_ledger` + `list_untested_assets` | Prevents "interesting-only" coverage bias | Keep as-is | — | **High** |
| Hierarchical budgets + wrap-up settlement | `agent/budget.go`, settlement prompts | Bounds runaway autonomy and preserves partial results | Enable by default or document cost | Low | **High** |
| LLM failover + circuit breaker | `llmpool`, persisted health | Keeps long runs alive across provider outages | Keep as-is | — | **High** |
| Tool catalog with code-owned handlers | `agent/toolcatalog.go` | Prevents DB overrides from rebinding actions | Keep as-is | — | **High** |
| Cold-graph compaction + digests | `agent/compaction.go`, `KindDigest` | Keeps context bounded without losing history | Fix leaks/scan bounds | Medium | **Medium** |
| Dependency scanning (OSV/SARIF/CVSS) | `depscan/`, agent tools | Adds supply-chain coverage to web testing | Bundle or document install | Low | **Medium** |
| Egress noise governor | `egress/` | Reduces detection and target impact | Default to `quiet` for live targets | Low | **Medium** |
| Migration checksums + advisory lock | `db/db.go`, `db/migrate.go` | Safe upgrades | Keep as-is | — | **Medium** |
| CI + release provenance/SBOM | `.github/workflows/` | Reproducible, attestable releases | Fix Docker job, pin digests | Low | **Medium** |
| Browser MCP seed | `db/browser_mcp.go` | Zero-network browser automation at runtime | Keep as-is; validate URLs | Low | **Medium** |
| Side questions | `sidequestion/` | Cheap operator Q&A without touching the task | Keep as-is | — | **Low** |
| RSI lessons | `rsi_lessons*` tables | Cross-task learning | Keep; measure effectiveness | Medium | **Low** |
| Task archives (local/S3) | `db/task_archives*`, `archivestore/` | Retention and portability | Keep as-is | — | **Low** |
| Skills library | `skills/` | Executable methodology packs | Add CI validation | Low | **Low** |

---

## 12. Integration recommendations

The prompt forbids changing code, so this section is a **decision record**, not an implementation plan. Each recommendation states what posture to adopt; none is an instruction to edit a file.

### 12.1 Adopt as-is (keep and protect)

Two-graph model, evidence store, claim lease, tool catalog, LLM failover, coverage ledger, migration checksums, argv interception engine, AAD encryption, uid drop, admin audit trail, CI provenance. These are the reasons the platform is credible; refactoring them would destroy value.

### 12.2 Harden / extend (ranked by risk reduction)

| Order | Item | Why | Effort |
| ---: | --- | --- | --- |
| 1 | Remove `?token=` acceptance on non-SSE routes and shorten SSE token lifetime | Closes C-1 (token leakage) | S |
| 2 | Enable the target gate by default for new tasks | Closes C-4 (SSRF-by-default) | S |
| 3 | Validate MCP URLs/commands and route MCP HTTP through the guarded dialer | Closes C-5 | M |
| 4 | Add `llm_records` to the encrypted-column registry; stop injecting plaintext credentials | Closes C-6/C-7 | M |
| 5 | Replace wildcard CORS with an explicit allowlist and add CSRF/Origin checks | C-2/C-3 | S |
| 6 | Add `USER`, `cap_drop`, `read_only`, and a `HEALTHCHECK`; keep the uid-drop design | C-14 | S |
| 7 | Move intent text inside the nonce envelope; fix the stale comment | C-15 | S |
| 8 | Add `UNIQUE`/admission constraints for findings; make quality gates structural | Prompt-only quality is the largest correctness risk | M |
| 9 | Add logout/denylist and optionally roles | C-9/C-10 | M |
| 10 | Fix trigger-queue bounds, compactor cleanup, and `claimNext` error handling | C-16 | M |

### 12.3 Reimplement (structural)

- **Asset-store GC** is a no-op stub (`server/server.go:4502-4505`); either implement it or remove the endpoint.
- **Finding dedup/admission** should be a DB invariant, not prompt text.
- **Rate limiting** should be shared/store-backed if multi-instance is ever supported.
- **Prompt/response recording** should be encrypted and retention-bounded.

### 12.4 Deprecate / remove

- `docker-compose.bench.yml` or the missing `Dockerfile.bench` (one of the two must go).
- The unused binary download in the release Docker job.
- Legacy `KindBegin` nodes after migration.
- The stale `renderIntentTask` comment.
- `web/src/proxy.ts` if it is confirmed dead under static export.

### 12.5 Do not do

- Do not replace the planner/worker model with a chat loop.
- Do not move findings out of the exploration graph.
- Do not make the agent SDK optional without an ownership plan for Norma.
- Do not claim multi-tenant readiness by adding a users table alone.

---

## 13. Limitations and weaknesses

### 13.1 Architectural

1. **Single-tenant by construction.** Hard-coded user, no roles, no per-resource ownership, one process.
2. **Single-node.** Scheduler, rate limiter, and some caches are in memory.
3. **External SDK opacity.** The agent loop and Bash semantics live in Norma; the fork owns a replaced copy but the boundary is still a maintenance burden.
4. **Probabilistic correctness.** Dedup, quality, and scope discipline are largely prompt-enforced.
5. **No deterministic exploit verifier.** "Confirmed" means model-attested plus evidence, not a machine-checked PoC.
6. **No kernel sandbox.** uid drop + shim + approvals, but no seccomp/namespace/filesystem jail.
7. **No horizontal scaling or HA.** No leader election, no shared state.

### 13.2 Functional

- No password reset endpoint, no logout, no 2FA, no audit export UI.
- No per-route authorization.
- No hard spend cap.
- No global retention policy for findings/logs/audit beyond archive/delete.
- No Prometheus/metrics endpoint (counters exist internally, e.g. `egress.Snapshot`).
- No OpenAPI specification or versioned API.
- Asset GC is a stub.
- OSV-Scanner must be installed separately.
- Reports truncate at 1,000 findings / 200 coverage gaps.
- No built-in CAPTCHA/auth-wall solving.

### 13.3 Operational

- Multi-GB image; slow cold start.
- No application healthcheck.
- Root container.
- Plaintext HTTP by default on loopback (fine locally, unsafe if exposed).
- `install.sh` uses an unverified remote script.
- Broken bench compose; unused release artifacts.
- Linux-only hardening for env sealing and uid drop.

### 13.4 Documentation and consistency

- `agent/worker.go:398-401` contradicts the actual assembly at `:533` and the newer comment at `:635-637`.
- `README` claims are broadly accurate; the "autonomy with brakes" claim is true only when the opt-in brakes are enabled (gate, judge, budgets, noise profile).
- CHANGELOG is `[Unreleased]` with a large delta, so users cannot map the tree to a release.
- Some docs (`docs/OPS.md` §3 onward, traffic rewrite/HAR docs, RSI lessons) were not read and may contain additional caveats.

### 13.5 Testing

- Strong: ~75.7k lines of Go tests, PostgreSQL-backed CI, race subset, confinement and SSRF tests, migration checks.
- Weak: no end-to-end browser test of the UI in CI, no load/soak tests in the main workflow (`scripts/benchmark` exists but is not in CI), no fuzzing harness for the argv parser or HAR/SARIF importers, and no model-behaviour regression suite.

### 13.6 Weakness summary

| Dimension | Rating | Justification |
| --- | --- | --- |
| Security engineering | Strong | AAD encryption, uid drop, env seal, confinement, argv parsing, dial-time pinning |
| Security defaults | Weak | Gate/judge/budgets/noise off; wildcard CORS; root container; token in URL |
| Architecture | Strong | Two graphs, single writer, leased claims, evidence binding |
| Autonomy safety | Medium-strong | Excellent mechanisms, opt-in defaults |
| Correctness guarantees | Medium | DB transactions strong; finding quality prompt-bound |
| Operability | Medium | Good logs/backups/docs; no metrics/healthcheck/HA |
| Test maturity | Medium-strong | High unit/integration volume; thin e2e/load |
| Documentation | Medium | Strong architecture/OPS docs; stale comment and unreleased changelog |

---

## 14. Final technical verdict

### 14.1 Eight questions

**1. What is this repository, and is its description accurate?**
Yes. It is a self-hosted, LLM-driven autonomous pentest platform built on a planner/worker model over two linked PostgreSQL graphs, with an embedded MITM recorder and evidence-bound findings. The README's claims are accurate, with the qualification that several brakes (target gate, LLM judge, budgets, noise governor) are opt-in and off by default. **[C]**

**2. Is the architecture sound and coherent?**
Yes. The separation of asset graph from exploration graph, single-writer intent ownership, leased claims, transactional finding recording, and a single tool-call control plane form a coherent design that directly serves auditability. The main structural liabilities are the externally owned agent SDK, single-process deployment, and prompt-level enforcement of correctness gates. **[C]**

**3. How mature and production-ready is it?**
Mature for a **single-operator, self-hosted lab or consulting workstation**. Not production-ready as a multi-tenant or internet-exposed service: single user, no roles, no logout, root container, token-in-URL, opt-in scope enforcement. The code quality and test volume are high; the operational defaults are not. **[C]/[P]**

**4. How strong is the security posture?**
**Above-average engineering, below-average defaults.** The controls that exist are well built (AAD encryption, uid drop, env sealing, path confinement, argv parsing, dial-time pinning, SSRF guards). The defaults that matter most are off or weak (target gate off, judge off, budgets off, wildcard CORS, root container, `?token=`, example password). Two High findings (token in URL, unverified install script) and one Medium-High (unvalidated MCP endpoints) are the priority fixes. No Critical issue was confirmed, and the usual injection/traversal classes were verified safe. **[C]/[N]**

**5. How capable is the AI/LLM layer?**
Strong. Multi-provider with a persisted circuit breaker, careful failover semantics, token/cost accounting, a sophisticated prompt architecture (DB-overridable bodies, code-owned tails, per-message nonce envelopes, untrusted boundary), tool RAG, hierarchical budgets, and graph-aware compaction. Weaknesses: no hard spend cap, plaintext raw bodies when recording is enabled, no evaluation harness, and correctness gates that depend on the model. **[C]**

**6. How effective is it as a pentesting platform?**
Genuinely capable. Pinned recon toolchain, browser automation, MITM capture with HAR/rewrite/replay, evidence-bound findings, coverage ledger, retests, dependency scanning, and a usable report. It is strongest at web/API reconnaissance and evidence-driven reporting, and weakest where deterministic exploitation or anti-automation defenses are required. **[C]/[P]**

**7. What are the most significant risks and limitations?**
(1) Opt-in safety defaults — the platform is materially less safe out of the box than its design allows. (2) Prompt-injection impact amplified by plaintext credentials in context and unencrypted raw bodies. (3) Unvalidated MCP endpoints as an SSRF/execution primitive. (4) Root container without a healthcheck. (5) Single-tenant, single-node operation. (6) Prompt-enforced finding quality. (7) Supply-chain exposure in `install.sh` and unpinned transitive dependencies. **[C]/[P]**

**8. What is the strategic verdict — keep, fix, or abandon?**
**Keep and harden.** This is a serious, well-engineered platform with a differentiated audit model, not a wrapper or a prototype. The correct trajectory is to preserve the two-graph/evidence/claim design, turn the existing safety mechanisms on by default, close the token/CORS/MCP/credential-encryption gaps, and make finding admission and quality structural rather than prompt-based. The architectural work is largely done; the remaining work is defaults, invariants, and operations.

### 14.2 Scorecard

| Dimension | Score (1–5) | Note |
| --- | ---: | --- |
| Architecture coherence | 5 | Two graphs, single writer, leased claims, evidence binding |
| Code quality / structure | 4 | Clear package boundaries; a few stale comments and swallowed errors |
| Test coverage | 4 | ~76k test LOC, Postgres CI, race subset; thin e2e/load |
| AI/LLM engineering | 5 | Failover, envelopes, budgets, compaction, accounting |
| Pentest capability | 4 | Broad toolchain and evidence; no deterministic exploit verifier |
| Security engineering | 4 | Strong primitives |
| Security defaults | 2 | Gate/judge/budgets off; CORS `*`; root; token in URL |
| Operability | 3 | Good docs/logs/backups; no metrics/healthcheck/HA |
| Documentation accuracy | 3 | Strong architecture docs; stale comment; unreleased changelog |
| Multi-tenant readiness | 1 | Single user, single node by design |

**Overall: 3.5 / 5** — an unusually strong autonomous-pentest platform with a clear, fixable gap between its safety capabilities and its safety defaults.

### 14.3 Most valuable features for ARTEX (concise summary)

The five features that most define ARTEX's value are:

1. **The two linked graphs with anchors** — the asset graph (what exists) and the exploration graph (what was tried and why) make every autonomous action auditable.
2. **Evidence-bound findings** — content-addressed, immutable traffic snapshots with staleness checks turn model claims into reproducible proof.
3. **The leased, single-writer intent queue** — correct parallel execution with crash recovery and no duplicate work.
4. **The nonce data envelope plus untrusted-output boundary** — a principled, code-owned defence against prompt injection from target content.
5. **The argv-prefix interception engine with compound-shell parsing and dial-time scope pinning** — the strongest guardrail layer in the codebase, and the mechanism that makes autonomous tool use defensible.

Everything else — LLM failover, budgets, coverage ledger, dependency scanning, noise governor, evidence store, provenance — is valuable support around those five.

---

*End of report. No repository source file was modified; this document is the only artifact created.*
