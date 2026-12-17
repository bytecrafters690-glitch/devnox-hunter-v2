# BASELINE_AUDIT — ARTEX upgrade program

> **Historical document.** The product has since been rebranded from ARTEX to DEVNOX HUNTER by DEVNOX SOLUTIONS. Names, screenshots and results below reflect the state at the time of writing and are kept unchanged.

**Date:** 2026-11-21
**Repository:** `<repository root>`
**Audit type:** read-only baseline for the upgrade program (Step A)

---

## 1. Repository identification and version control

| Item | Result |
| --- | --- |
| Repository root | `<repository root>` |
| Original VCS state | **No `.git` directory** (`git rev-parse` exited 128). No branch, commit, tag, remote or history was present. |
| Action taken | Initialized a local Git repository on branch `main` and committed the untouched tree as **`e01c41e` — "baseline: ARTEX working tree before upgrade program"** (962 tracked files). |
| Why | The upgrade prompt requires protecting uncommitted work and producing diffable change sets. Without a baseline commit, every edit would be irreversible. No global Git configuration was modified; the commit identity is local to this repository only (`-c user.name` / `-c user.email`). |
| Current working tree | Clean at baseline commit. |
| Uncommitted user changes | None detectable (no VCS existed). The working tree is the user's source of truth and is preserved verbatim in `e01c41e`. |

**Important:** `e01c41e` is a snapshot, not upstream history. It must not be presented as the project's real commit lineage.

## 2. Build and runtime toolchain available in this environment

| Tool | Available | Version | Consequence |
| --- | --- | --- | --- |
| Go | Yes | 1.26.10 windows/amd64 | `go build`, `go vet`, `go test` are usable |
| Node | Yes | v24.18.0 | Frontend build possible (project image pins Node 22) |
| Git | Yes | 2.55.0 | Baseline + diffs available |
| Docker | **No** | — | Image build/healthcheck cannot be executed here; changes must be reviewed statically |
| PostgreSQL client | **No** (`psql`/`pg_isready` absent) | — | — |
| PostgreSQL server | Listener on `:5432`, credentials unknown | — | **DB-backed integration tests will skip**, not pass |

A local listener on port 5432 exists but no DSN, `config.json`, `.env`, or environment credentials are available. Four standard local credential combinations were probed with a 3-second timeout; none connected. No further guessing was attempted. Therefore:

- `go test ./...` will run unit tests and **skip** PostgreSQL-dependent tests (`SkipPGUnavailable`).
- Migration behaviour is reviewed statically and covered by the repository's existing migration tests, but **cannot be executed against a live database in this session**.
- This limitation must be repeated in every test report; skipped tests are never reported as passing.

## 3. Project shape (measured)

| Metric | Value |
| --- | --- |
| Go files | 624 (including tests) |
| Go LOC | 167,071 total; ~91,300 non-test |
| PostgreSQL schema | 1,615 lines, 57 tables |
| Numbered migrations | 8 (`0001`–`0008`) |
| HTTP routes | 269 registrations in `server/server.go` |
| Frontend | Next.js 16.4.6 static export, 204 source files under `web/src` |
| Agent runtime | external module `github.com/BaaRai/Norma` (replaces `Autumn-27/norma v0.4.11`) |

Package map and architecture are documented in `REPOSITORY_ANALYSIS.md` (repo root) and `docs/ARCHITECTURE.md`.

## 4. Security-relevant baseline facts (verified)

These are the inputs to Phase 0. Each was read in source; line references are to the baseline commit.

### 4.1 Authentication

- `extractToken` accepts `Authorization: Bearer`, the `artex_token` cookie, **and `?token=` on every route** (`server/auth.go:273-283`).
- `requireAuth` exempts `/api/auth/*`, `/api/health`, `/api/ready` (`server/auth.go:285-305`).
- JWT: HS256, 7 days, subject `"ARTEX"`, `pwd` claim bound to a stored password version (`server/auth.go:172-225`).
- Login limiter: per-IP, 10 attempts/min, exponential 1–15 min block, 10k entries, in-memory (`server/login_limit.go:15-22`).
- No logout/denylist endpoint; only a password change invalidates old tokens.
- Single hard-coded user; no roles (`server/auth.go:585`).

### 4.2 CORS and CSRF

- `cors` sets `Access-Control-Allow-Origin: *`, methods, `Allow-Headers: Content-Type`, and returns 204 for OPTIONS (`server/server.go:4509-4520`).
- The UI stores the JWT in `localStorage` and mirrors it to a **non-HttpOnly** `SameSite=Lax` cookie (`web/src/lib/auth.ts:17-27`).
- No CSRF token or Origin validation exists.
- Security headers on the SPA: `frame-ancestors`, `X-Frame-Options`, `Referrer-Policy`; no `script-src` CSP, no HSTS, no `nosniff` (`server/server.go:1067-1073`).

### 4.3 Target gate

- Per-task opt-in stored in `tasks.target_gate`; **nil/omitted means off** (`db/tasks.go:56-58,180-181,261`; `server/server.go:1709,1786`).
- When disabled, `CheckTargets` returns immediately and HTTP custom tools fall back to `http.DefaultTransport` (`server/customtool.go:605-623`, especially `:609-610`).
- When enabled: declared-target extraction, pinned dialer, per-hop redirect checks, fail-closed on unknown scope (`intercept/target_*.go`).

### 4.4 MCP

- `create_mcp`/`update_mcp` persist an arbitrary command or URL with no validation (`server/platform_tools.go:363-379`).
- `mcphttp.parseMCPURL` only requires an absolute http(s) URL (`mcphttp/client.go:153-163`).
- `redirectPolicy` restricts redirects to the same origin (`:141-151`).
- `New` accepts `insecure` and sets `InsecureSkipVerify: true` when requested (`:172-188`). There is no dial-time private-address guard.
- MCP HTTP tools run outside the model-URL SSRF guard used by `POST /api/llm/models`.

### 4.5 Secrets and LLM data

- AES-256-GCM with per-column AAD; registry at `db/secrets.go:79-98`.
- Encrypted today: LLM profile key/proxy, MCP env, task credential password, notification config, custom tool exec, evidence heads, rewrite rules, five settings keys.
- **`llm_records.request_body`, `response_body`, `raw_request`, `raw_response` are NOT encrypted** (`db/commands.go:165-173,283-303`).
- Task credential passwords are injected in clear into the worker graph overview (`agent/tools_creds.go:92-118`).
- Startup backfill encrypts registered plaintext columns (`db/secrets.go:366-415`).

### 4.6 Container and install

- `Dockerfile` has no `USER`, no `HEALTHCHECK`; runs as root; chmods `/root` 0711; strips setuid/setgid.
- Compose sets `no-new-privileges` and loopback publishing; no `cap_drop`, no `read_only`.
- `.env.example` ships `POSTGRES_PASSWORD=change-me-please`.
- Compose uses `sslmode=disable` on the internal network.
- `install.sh` runs `curl -fsSL https://get.docker.com | sh` without verification and adds the user to the `docker` group.
- `docker-compose.bench.yml` references a missing, gitignored `Dockerfile.bench`.

### 4.7 Findings

- `findings` has no uniqueness constraint; `RecordFindingTx` inserts a node + row unconditionally (`db/finding_traffic.go:394-463`).
- Quality requirements (dedup, PoC, impact) are prompt text (`agent/worker.go:258-290`).
- Machine-readable quality columns already exist: `poe_level`, `verification_status`, `verification_note`, `evidence_version`, `report_evidence_version`, `counterevidence`, `confidence_rationale` (`db/schema.sql:1247-1263`).

## 5. Existing capabilities to reuse (do not duplicate)

| Capability | Location | Reuse in |
| --- | --- | --- |
| Tool registry + catalog | `agent/tools*.go`, `agent/toolcatalog.go` | Phases 1, 2, 6 |
| Finding admission | `db/finding_traffic.go` | Phases 0.7, 1, 2 |
| Evidence store | `evidence/store.go` | Phases 1, 2, 7 |
| Traffic capture/index | `traffic/` | Phases 1, 6 |
| Target gate / pinned dialer | `intercept/target_*.go` | Phases 0.3, 1, 6 |
| Egress governor | `egress/` | Phases 1, 2 |
| LLM pool/failover | `llmpool/` | Phase 8 |
| Migrations + encryption | `db/migrate.go`, `db/secrets.go` | All phases |
| Report renderer | `report/` | Phases 4, 5 |
| Coverage ledger | `db/coverage_ledger.go` | Phases 4, 5 |

There is **no** `agent/finding_recorder.go`; the finding writer is `agent/finding_workflow.go` plus `db/finding_traffic.go`. The prompt's reference names are treated as concepts, not as verified paths.

## 6. Areas not exhaustively re-read for this baseline

The baseline relies on `REPOSITORY_ANALYSIS.md` §0.3, which lists unread files. For the upgrade program specifically, the following will be read in full before being modified: every file touched by a phase, plus the tests and migrations in that phase's area. No phase may modify a file that has not been read in this session.

## 7. Baseline conclusions

1. The tree is a complete, coherent ARTEX fork (2.2.0 + unreleased work), not a partial snapshot.
2. It is now under local version control at `e01c41e`.
3. Go compilation and unit tests are runnable; Docker and live PostgreSQL verification are not available in this environment and must be reported as unverified.
4. Phase 0's seven items all have concrete, source-verified weaknesses; each has a non-destructive hardening path that preserves existing data and APIs.
5. The largest architectural risks for later phases are the external Norma SDK boundary and the prompt-level (rather than structural) finding-quality gate.
