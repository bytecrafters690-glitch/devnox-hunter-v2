# DEVNOX HUNTER — Operator Testing Guide

This guide is for the operator performing full environment-based testing after the
development-completion phase. Every development-level check that could run without
live external infrastructure has already been executed; the items below are the ones
that require a real environment, a real LLM provider and an authorized test target.

> Development status: the code is complete and builds; all local checks pass (see
> `ARTEX_FINAL_COMPLETION_REPORT.md`). The procedures here are **NOT RUN — OPERATOR
> ENVIRONMENT TESTING REQUIRED**.

---

## 1. Required services

| Service | Version | Purpose |
|---|---|---|
| PostgreSQL | 16.x (16-alpine in `docker-compose.yml`) | All persistent state: tasks, findings, jobs, sequences, settings, usage ledger |
| DEVNOX HUNTER backend | Go 1.26.10 build of `cmd/artex` | API on `127.0.0.1:8787`, traffic proxy on `127.0.0.1:8788` |
| DEVNOX HUNTER web UI | Node 20+ (tested on 24.18.0), Next.js 16.4.6 | Dashboard on `localhost:3000` |
| LLM provider | Anthropic / OpenAI / local Ollama-compatible endpoint | Agent reasoning, planning, verification interpretation |
| Authorized target | A host you own or have written permission to test | All scanning/verification |

Tool-dependent features additionally need the tools the agent invokes (for example
`nmap`, `curl`, `nuclei`-style binaries present in the agent's PATH). Missing tools
surface as tool errors in the task transcript, not as backend crashes.

---

## 2. Environment variables

Copy `.env.example` to `.env` and fill in at minimum:

```dotenv
# Database (either this or a config.json postgres DSN)
ARTEX_PG_DSN=postgres://artex:<password>@127.0.0.1:5432/artex?sslmode=disable

# Bind / proxy
ARTEX_BIND_ADDR=127.0.0.1:8787
# ARTEX_TRUSTED_PROXIES=127.0.0.1        # only when behind a reverse proxy
# ARTEX_CORS_ORIGINS=https://console.example.com

# Secret-key directory (holds jwt.key, secret.key). NEVER replace existing keys.
# ARTEX_SECRET_KEY=<base64 32-byte key>   # only for first boot, or via key dir

# LLM
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
ARTEX_LLM_PROVIDER=
ARTEX_LLM_MODEL=
ARTEX_LLM_BASE_URL=
ARTEX_LLM_PROXY=

# Budgets (read-only from the UI; enforced by the engine)
ARTEX_TASK_BUDGET_TOKENS=
ARTEX_TASK_BUDGET_USD=
ARTEX_INTENT_BUDGET_TOKENS=
```

Notes:
- DSN precedence is `ARTEX_PG_DSN` > config.json (`ARTEX_CONFIG`, then CWD, then the
  directory next to the executable).
- The master encryption key lives in the key directory (`config.KeyDir()`), by default
  beside the executable (`keys/`). **Do not delete or replace it** — existing encrypted
  LLM credentials, MCP headers and HTTP-sequence specs become unreadable.
- `ARTEX_SECRET_KEY` exists for container/first-boot provisioning only.

---

## 3. Database setup

### Option A — docker compose (recommended for a trial)

```bash
cp .env.example .env        # set POSTGRES_PASSWORD (required)
docker compose up -d postgres
docker compose up -d artex  # builds artex:local and starts backend + proxy
```

The backend applies embedded migrations `0001`–`0012` automatically at startup and is
idempotent. Never drop or recreate an existing database: existing records, migrations
and checksums must be preserved.

### Option B — existing PostgreSQL 16

1. Create a dedicated database and role:
   ```sql
   CREATE ROLE artex LOGIN PASSWORD '<password>';
   CREATE DATABASE artex OWNER artex;
   ```
2. Set `ARTEX_PG_DSN=postgres://artex:<password>@127.0.0.1:5432/artex?sslmode=disable`.
3. Start the backend; migrations run on boot.

### Option C — tests against a scratch database

Integration tests create their own suffixed databases (for example
`<dsn>_server`). They never touch the production database. To run them:

```bash
ARTEX_PG_DSN='postgres://user:pass@localhost:5432/artex_test?sslmode=disable' \
  go test -count=1 ./db ./server
```

These tests will create extra `_server`/`_db` databases; drop only those scratch
databases afterwards.

---

## 4. Backend startup

Build and run:

```bash
go build -o artex ./cmd/artex
./artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 -data ./data
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:8787` | API listen address |
| `-data` | `data/` next to the executable | traffic index, task files, transcripts |
| `-proxy` | `127.0.0.1:8788` | traffic recording proxy (empty disables) |
| `-exec-uid` / `-exec-gid` | platform defaults (`-1` disables) | uid/gid for agent processes (Linux) |

On first boot, while no admin password is set, the log prints:

```
[auth] no admin password is set. Setup token for the /setup page: <hex token>
```

Keep this token private; it can claim the instance. It stops being printed once a
password exists.

Health: `curl http://127.0.0.1:8787/api/health` (unauthenticated health is mounted
separately) and the UI `/login` loads.

---

## 5. Frontend startup

Development:

```bash
cd web
npm ci
npm run dev          # http://localhost:3000, /api rewrites to AUTOPENTEST_API or 127.0.0.1:8787
```

Production:

```bash
cd web
npm ci
npm run build
npm run start
```

`NEXT_PUBLIC_MOCK=1` replaces the API with demo data. **Do not set it** for operator
testing — every displayed value must come from the real backend.

Headers, cookies and the auth middleware (`web/src/proxy.ts`) are exercised only in a
real browser session; the redirect to `/login` for unauthenticated pages is expected.

---

## 6. LLM provider configuration

1. Open `System → LLM` (`/system/llm`).
2. Add a profile: provider (Anthropic, OpenAI-compatible, Ollama), base URL, model,
   API key. Keys and request bodies are encrypted at rest with the instance key.
3. Mark one profile as default and use **Test** to confirm connectivity.
4. Optionally add a fallback profile; retries and fallback behaviour are exercised by
   the engine.

Without a working LLM, tasks cannot plan or reason; scanning tools that don't need a
model still run through the tool layer but the agent loop stalls. Configure this first.

Budget limits come from `ARTEX_*_BUDGET_*` env vars and are read-only in
`AI usage & budgets`; the page shows the ledger, not configurable limits.

---

## 7. Test account setup

1. Visit `http://localhost:3000/setup`.
2. Enter the setup token from the backend log and choose the admin password.
3. Log in at `/login`.
4. Create additional users under `System → Settings` only if you need role testing.

---

## 8. Authorized test target setup

1. Create a task (`/function/tasks` → New). Name it, set the description and the
   **scope** entries — hostnames/CIDRs/URLs you are authorized to test.
2. Enable the **target gate** explicitly (`target_gate: true`). Every outbound request
   from the agent then requires approval at `System → Intercept → Approvals`. Either
   approve interactively or configure an allow rule for the test host.
3. Only use a local lab target (for example a container running DVWA/juice-shop on a
   private network) or a host you have written authorization for.

The task's target gate, scope validation and egress restrictions apply to every tool:
Bash, custom tools, MCP stdio and `http_sequence`. If a request is blocked, that is
the control working, not a bug.

---

## 9. Step-by-step test procedures

Mark each item PASS / FAIL / PARTIAL and record the evidence (task id, job id,
screenshot path).

### 9.1 Authentication
1. Log out; request `/function/findings` → expect redirect to `/login`.
2. Log in with a wrong password 6 times → expect lockout/backoff (no stack traces).
3. Call an API with no token → `401`; with a valid token → `200`.
4. `POST /api/auth/init` with a wrong setup token → `403`.

### 9.2 Task lifecycle
1. Create a task with scope and target gate on.
2. Start it → status moves to running; `GET /api/tasks/{id}` reflects it.
3. Pause / resume / stop from the UI; each action hits its real endpoint.
4. Delete a task; confirm it disappears from tasks, and its files are removed only
   after the barrier completes.

### 9.3 Reconnaissance
1. In a running task, let the agent call `add_task_scope`, run subdomain/port/HTTP
   tools against the lab host.
2. `Assets` page shows real assets with source and timestamps; `Workspace` shows the
   exploration graph.
3. Kill the backend mid-recon; restart → interrupted jobs are marked interrupted
   (`FailInterruptedOperationJobs`), not left "running".

### 9.4 Vulnerability intelligence
1. Run the agent until a finding is recorded (or use the seeded lab).
2. `Findings` list → open a finding detail.
3. Click **Verify finding** → an `operation job` starts; `Verification history`
   refreshes to terminal state.
4. Confirm the verdict, confidence and evidence match what the backend recorded.
5. Deduplicate: submitting the same finding twice must not create duplicates.

### 9.5 Secret scanning
1. `Secrets` page → scan the task with a target that contains a fake credential.
2. `POST /api/tasks/{id}/scans` with `kind: secret_scan` (or the UI button).
3. Confirm the secret is redacted in every list/detail/log; only a masked form appears.
4. Evidence file exists under the task data directory with restrictive permissions.

### 9.6 Dependency intelligence
1. Point a task at a lab project with a known-vulnerable manifest (or use the OSV
   scanner configured by `ARTEX_OSV_SCANNER`).
2. Run `dependency_scan`; `Dependencies` page lists components, CVEs, CVSS and fixed
   versions.
3. Confirm the page distinguishes local curated CVE knowledge from live OSV results.

### 9.7 Attack graph and fix planner
1. With findings + verification outcomes present, open `Attack graph`; expect ranked
   paths and limitations exactly as the backend reports them (no invented edges).
2. Open `Fix planner`; expect prioritized fixes linked to findings and retests.

### 9.8 HTTP sequences
1. `HTTP sequences` → New sequence for the lab host: two steps, step 2 uses an
   extracted value from step 1.
2. Save → metadata only is listed (no headers/bodies/values).
3. Run → job card shows queued → running → success/failure; step records appear as
   traffic evidence.
4. Confirm every request passed through the target gate and egress policy.
5. Delete the sequence; it disappears from the list.

### 9.9 CVE knowledge
1. `CVE knowledge` → search a curated CVE; check CVSS, affected versions, references.
2. Toggle **include not affected**; the list re-queries and the difference is real.

### 9.10 Reporting
1. Generate a task/campaign report from the existing report action.
2. Open the exported file; findings, evidence references and remediation match the DB.

### 9.11 AI usage and budgets
1. `AI usage & budgets` → global usage from `llm_usage`; per-task model spend.
2. Exceed a configured budget in a scratch task; the engine refuses further spend and
   the page shows the recorded usage (limits themselves are read-only).

### 9.12 Error and empty states
1. Stop the backend; open `AI usage`, `HTTP sequences`, `Attack graph`, `Findings`.
   Expect an explicit "Could not load tasks" (with Retry on the task picker) — never a
   fake empty state.
2. Restart; Retry recovers without a page reload.
3. Load pages with no data; empty states must explain what to do next.

### 9.13 Security controls
1. A request outside task scope → blocked by scope validation.
2. Toggle the target gate off/on; blocked/allowed behaviour changes accordingly.
3. Attempt SSRF via a tool URL to a private address → blocked by egress restrictions
   (F2 remains a known dial-time limitation; see report §12).
4. Inspect responses for secrets: no API keys, cookies or auth headers in JSON or logs.

---

## 10. Expected results

- No action button exists without a real backend endpoint; every displayed value is
  sourced from the API.
- Errors are explicit and actionable; loading states resolve; empty states explain.
- Interrupted jobs never remain "running" after a restart.
- Sensitive values are redacted everywhere; credentials are encrypted at rest.
- Blocked requests are blocked by the gate/egress layer, not by UI hiding.

---

## 11. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Backend exits: database connect error | DSN wrong / PG down | check `ARTEX_PG_DSN`, `pg_isready` |
| `/setup` rejects token | password already set, or token stale after restart | token only printed while no password exists; restart after clearing password state |
| UI shows `500` for every API | backend not running or proxy rewrite wrong | start backend on 8787, check `next.config.mjs` rewrite |
| `Could not load tasks` persists after backend up | stale CORS/Origin or auth expired | re-login; check browser console for 401/403 |
| LLM profile test fails | wrong base URL / egress proxy / key | check `ARTEX_LLM_PROXY`, provider status |
| Scan tools fail with "command not found" | tool missing in agent PATH | install tool; restart task |
| Sequence run blocked | target gate approval pending | approve under Intercept → Approvals |
| Windows: evidence fsync warning | known F3 (deferred) | expected; see report §12 |
| Next.js dev worker `0xc0000142` | Windows worker-pool spawn failure (environmental) | restart dev server; `npm run build` proves the code compiles |

---

## 12. Deferred risks to watch during testing

- **F1 — Spawned task target-gate regression:** spawned child tasks may not inherit
  the gate consistently. Do not "fix" by disabling the gate.
- **F2 — MCP dial-time private-address / DNS-rebinding:** a URL that resolves to a
  public address at validation time can rebind to a private one at dial time.
- **F3 — Windows evidence-directory fsync:** atomicity of evidence writes on Windows
  is weaker than on Linux.

These are documented limitations, intentionally not modified in this phase.

---

## 13. What was already validated locally (no action needed)

`go build ./...`, `go vet ./...`, `gofmt`, package tests (core + `db` + `server` on a
scratch database), `tsc --noEmit`, i18n key check, Biome on touched files, and
`next build` — see `ARTEX_FINAL_COMPLETION_REPORT.md` §9.

Everything in §9 above is **NOT RUN — OPERATOR ENVIRONMENT TESTING REQUIRED**.
