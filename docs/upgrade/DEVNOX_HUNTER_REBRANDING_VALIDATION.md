# DEVNOX HUNTER — Rebranding Validation Report

Date: 2026-11-21
Host: Windows 11 (win32 x64), Go 1.26.10, Node 24.22.1, CGO disabled.
PostgreSQL 16 at `127.0.0.1:5432` used for DB-backed tests via
`ARTEX_PG_DSN='postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable'`.
Docker is **not installed** on this host.

Status legend: **PASS** executed here and succeeded; **FAIL (known host)** failed
for a reason unrelated to rebranding and documented below; **NOT RUN** not
executable/available in this environment.

---

## 1. Backend build and static checks

| Command | Result |
|---|---|
| `gofmt -l agent advtool server guard intercept traffic mcphttp cmd cvekb` | PASS — no files listed |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |

## 2. Backend tests

### 2.1 Packages that pass in full

| Command | Result |
|---|---|
| `go test ./guard/... ./intercept/... ./traffic/... ./mcphttp/... ./advtool/...` | PASS (`guard 0.31s`, `intercept 4.44s`, `traffic 53.46s`, `traffic/rewrite cached`, `mcphttp 7.29s`, `advtool 0.29s`) |
| `go test ./agent/ -run TestRenderNoiseProfileTable` | PASS after updating the assertion to the rebranded guidance text |
| `go test ./server/ -run 'TestAdvanced|TestStarkiller|TestHealth|TestAuthLogin|TestLogin'` | PASS — includes `TestAdvancedToolsRequireAuth`, `TestAdvancedToolsCatalogDefaultsEnabled`, `TestAdvancedToolConfigValidation`, `TestAdvancedToolRunPolicyRefusals`, `TestAdvancedToolJWTDecodeRun`, `TestStarkillerLaunchTicketAndSession`, `TestAdvancedAgentInterfaceRefusesOperatorOnly`, login/rate-limit/health tests |
| `go test ./server/ -run TestLoginAcceptsRebrandedUsernames` | PASS — new test: `ARTEX`, `DEVNOX`, `DEVNOX HUNTER` all return 200 with the stored password; an unknown name returns 401 |

### 2.2 Full `go test ./server/...` — failures are host-only

The full run reports 19 failures. Each was inspected; every one fails for a
Windows environment reason that predates and is unrelated to the rebrand:

- **Directory fsync denied** (`sync ...\evidence\blobs\e3: Access is denied.`):
  `TestFindingTrafficAPIAndExport`, `TestFindingTrafficArchiveV3RoundTripAndRetry`,
  `TestFindingTrafficUTF8SegmentsAndInheritedWrites`, `TestVerification*` (7 tests).
- **Symlink privilege / path separators**
  (`skillRelPath("scripts/run.py") = ("scripts\\run.py", "")`):
  `TestSkillRelPath`, `TestTaskArchiveRestorePreservesRewriteProvenanceAndV1DoesNot`,
  `TestSpawnedTaskInheritsGateFromCaller`.
- **PowerShell 5.1 / shell dialect** (`&&` unsupported): `TestCustomCommandRenderedTargetGated`,
  `TestBypass_CustomScriptToolTargetNotGated`, `TestGateOffTaskIsUnchanged`.
- **No `python` alias on this host**: `TestExecPython`.
- **Workflow fixture paths**: `TestFindingWorkflowAutoHintToPlannerAndSetting`,
  `TestFindingWorkflowReporterBindsBeforeWritingReport`.

These same tests failed before the rebranding edits; none asserts a branding
string, and none is expected to behave differently on Linux/CI.

### 2.3 Full `go test ./agent/...` — failures are host-only

- `TestOpenScanOutputConfinement` — symlink/fixture limitation on Windows.
- `TestIngestScanOutputPG` — Windows path handling in the fixture.

Both are pre-existing host limitations; all other agent tests pass.

## 3. Frontend validation

| Command | Result |
|---|---|
| `npm run test:i18n` | PASS — "2972 literal keys checked against 3036 tr.json entries". One missing key found during this pass (`intelligence-findings-view.tsx`) was rebranded and re-checked. |
| `npx tsc --noEmit` | PASS — no output |
| `npm run lint` (Biome) | **FAIL (pre-existing)** — 84 errors / 181 warnings repo-wide, dominated by `useSortedClasses` (707), `noNestedTernary` (84) and `useTemplate` (42). Diagnostics in rebrand-edited files are the same class-order warnings that exist in untouched files; no rebrand-specific diagnostic was introduced. |
| `NEXT_EXPORT=1 npx next build` | PASS — static export generated all routes |
| Built HTML title | PASS — `web/out/index.html` and `web/out/login/index.html` contain `<title>DEVNOX HUNTER — Autonomous Penetration Testing Console</title>` and the DEVNOX HUNTER name |

Note: `npm run build:static` itself fails on Windows because the package script
uses POSIX `NEXT_EXPORT=1 …` syntax; the equivalent command was run directly in
the shell. That script predates this task.

## 4. Configuration and script syntax

| Check | Result |
|---|---|
| `bash -n start.sh install.sh update.sh reset-password.sh build.sh dev.sh scripts/verify.sh scripts/backup.sh` | PASS |
| `sh -n start.sh` | PASS |
| `config.example.json`, `extension/manifest.json` JSON.parse | PASS |
| `docker-compose.yml`, `docker-compose.bench.yml` YAML parse (PyYAML) | PASS |
| Dockerfile build | **NOT RUN** — Docker not installed |
| `docker compose config` | **NOT RUN** — Docker/Compose not installed |

The Dockerfile and compose changes are limited to comments, OCI `LABEL`s and the
image tag; no instruction, argument, mount, port, capability or environment
variable was changed.

## 5. Residue search

Commands used (abridged):

```
grep -rn 'ARTEX' --include='*.ts' --include='*.tsx' web/src
grep -o 'ARTEX[A-Za-z_]*' web/src/i18n/locales/tr.json | sort | uniq -c
grep -rn 'ARTEX' --include='*.go' .        # excluding tests
grep -rn 'ARTEX' --exclude-dir=node_modules --exclude-dir=.git .
```

Remaining uppercase `ARTEX` falls only into these intentional categories:

1. **Environment and build variables** — all `ARTEX_*` (including the 10
   occurrences left in `tr.json`, which are the five budget/noise variable names
   quoted in UI help text).
2. **Storage/protocol fields** — `artex_token`, `artex.*`/`artex_*` localStorage
   keys, `_artexExchangeId`, `X-ARTEX-HAR-*`, `X-ARTEX-Replay-Nonce`,
   `X-ARTEX-Capture-Tag`, `__artex_enc`, `[[ARTEX_DATA …]]` markers,
   `ARTEX_WORKER_CHAT`, `ARTEX_SUMMARY_JSON`.
3. **Identity continuity** — JWT subject and audit approver `ARTEX`, stored
   account identifier, Keenable header value `ARTEX`, Go type names
   (`ArtexExchangeID`).
4. **Real upstream locations** — `github.com/BaaRai/ARTEX`,
   `github.com/Autumn-27/ARTEX`, clone commands and badge URLs.
5. **Operational names retained by design** — image/service/container/volume
   `artex` (service key, DB user/DB, `pgdata`, `artex-pg`), binary `artex`,
   `/opt/artex`, systemd `User=artex` and `SyslogIdentifier=artex`, CI database
   `artextest`, backup filename patterns `artex-db-*`/`artex-data-*`.
6. **Historical documents** — preserved text with a dated banner (see §6).
7. **Developer comments** in Go packages and `db/schema.sql` header; not
   user-visible and intentionally not churned.

No user-visible product title, login text, toast, log line, notification,
report heading, export label, extension label or Docker image tag still says
ARTEX. The only user-facing old-name references are the deliberate
"formerly ARTEX" provenance notes in README, the deployment migration guide and
the historical banners.

## 6. Historical documents

These files keep their original wording because they record results as they were
at the time, and were given a one-line banner instead:

`CHANGELOG.md`, `REPOSITORY_ANALYSIS.md`, `docs/upgrade/BASELINE_AUDIT.md`,
`FINAL_AUDIT_HANDOVER.md`, `FINAL_IMPLEMENTATION_REPORT.md`,
`IMPLEMENTATION_PLAN.md`, `REMAINING_VALIDATION_REPORT.md`, `TEST_RESULTS.md`,
`ARTEX_DOCKER_TOOLING_AUDIT.md`, `ARTEX_FINAL_COMPLETION_REPORT.md`,
`ARTEX_PHASE9_IMPLEMENTATION_REPORT.md`, `ARTEX_UI_INTEGRATION_REPORT.md`,
`sidequestion/VALIDATION.md`.

No test result, tool version, checksum, PASS/FAIL status or audit finding in
those files was altered.

## 7. Database, security and scope preservation

| Item | Status |
|---|---|
| Schema / migrations / checksums | untouched (no migration added; no branding is stored in the schema) |
| Existing users, tasks, campaigns, findings, evidence, tool history | untouched |
| PostgreSQL data / `pgdata` / `data/` / `keys/` | untouched |
| Encryption keys (`jwt.key`, `secret.key`, `__artex_enc`) | untouched |
| Auth, authorization, Target Gate, scope, egress, approvals | untouched |
| F1/F2/F3 | untouched |
| Advanced-tool execution, planner/worker orchestration, tool registry behaviour | untouched (text-only changes) |
| Penetration test | not performed |

## 8. Limitations

- Docker image build, container start, Compose rendering and healthcheck were
  **not executed** (Docker absent). The Dockerfile/compose edits are static text,
  labels and one image tag.
- A live browser session against a running backend was **not exercised** in this
  phase; the UI was validated by type-check, i18n checker, lint and a full static
  production build.
- Windows-only test failures listed in §2 mean the full server/agent suites
  cannot be green on this host; Linux CI remains the authoritative environment.
- Biome reports repo-wide pre-existing diagnostics; this task did not reformat
  unrelated files to silence them.

---

## Roman Urdu khulasa

- Backend: `gofmt`, `go build`, `go vet` clean; advanced-tool, login, health,
  guard, intercept, traffic, mcphttp aur advtool tests pass. Naya test confirm
  karta hai ke `ARTEX`, `DEVNOX` aur `DEVNOX HUNTER` teenon se login hota hai.
- Frontend: i18n checker, TypeScript check aur static production build pass;
  built page ka title DEVNOX HUNTER hai. Biome me pehle se mojood repo-wide
  warnings hain, rebrand se naye issues nahi aaye.
- Docker/Compose files sirf parse ki gayin; Docker na hone ki wajah se image
  build **NOT RUN** hai.
- Residue search me jo `ARTEX` bacha hai wo sirf env vars, cookies/protocol
  fields, login/audit identity, asli upstream URLs, operational names (binary,
  service, DB) aur historical docs hain — ye sab jaan boojh kar rakhe gaye.
- Database, migrations, keys, security controls aur F1/F2/F3 ko chhua nahi gaya;
  koi real pentest nahi kiya gaya.
