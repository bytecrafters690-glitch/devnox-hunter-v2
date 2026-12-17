# README update report

Date: 2026-11-22
Scope: documentation only. No application logic, API contract, database schema, migration,
frontend component or test was modified.

## 1. Objective

Replace the pre-upgrade README with a professional GitHub README that describes DEVNOX HUNTER as
it exists today: the autonomous engine, strategy engine, campaign runtime, 14-tool registry,
verification, remediation, detection and attack graph, with honest separation between implemented,
partial, untested and blocked functionality.

## 2. Files inspected

Primary sources (read in full or in the sections cited):

| File | What was taken from it |
| --- | --- |
| `README.md` (previous version) | Existing structure, installation paths, screenshots, security/proxy notes, license text |
| `go.mod` | Go 1.26.10, `norma` v0.4.11, pgx v5.10.0, JWT v5.3.1, go-mitmproxy v1.9.2, module path |
| `web/package.json` | Next.js ^16.4.6, React ^19.2.7, TypeScript ^5.9.3, graph/chart packages, npm scripts |
| `web/next.config.mjs` | Static export (`NEXT_EXPORT=1`), dev `/api` reverse proxy, `AUTOPENTEST_API` |
| `config/runtime.go` | `DEVNOX_*` names, defaults, ranges, precedence, unknown-variable reporting, mandatory controls |
| `config/config.go`, `config.example.json` | `ARTEX_PG_DSN`, `ARTEX_CONFIG`, `ARTEX_SKILL_DIR`, database config forms |
| `cmd/artex/main.go` | `version = "dev"`, `-addr` / `-proxy` / `-data` / `-exec-uid` / `-exec-gid`, runtime loading, CORS/trusted-proxy wiring |
| `server/auth.go` | JWT login, `artex_token` cookie / `Authorization: Bearer`, no query tokens, setup-token log line, login limit |
| `server/runtime_config.go` | Runtime wiring, run gate (concurrency > 0 only), effective-config API shape |
| `server/cors.go`, `server/login_limit.go` | Dev CORS defaults, trusted-proxy parsing |
| `server/server.go` | Target-gate payload field and `targetGateDefault` (omitted = off) |
| `server/webui_embed.go`, `server/webui_stub.go` | `-tags embedui` and `server/webui/dist` requirement |
| `db/migrations/` | 23 numbered migrations; latest `0023_detection_connectors_live.sql` |
| `docker-compose.yml`, `Dockerfile`, `.env.example` | PostgreSQL 16 image, local image build, environment variable inventory |
| `advtool/registry.go`, `advtool/capability.go`, `advtool/run.go` | 14 tool ids, operations, adapter kinds, capability states, admission/refusal behavior |
| `web/src/navigation/sidebar/sidebar-items.ts` | Actual page names and routes used in the usage guide |
| `web/src/app/**/page.tsx` | Confirmed route inventory (tasks, findings, strategy, attack graph, verification, fix planner, validation, advanced tools, …) |
| `screenshots/` | 17 real screenshots; only existing files are referenced |
| `docs/ARCHITECTURE.md`, `docs/OPS.md`, `docs/dependency-scanning.md`, `docs/local-systemd-deployment.md`, `docs/traffic-har.md`, `docs/traffic-rewrite-rules.md`, `docs/vulnerability-traffic-evidence.md`, `docs/ai-pr-review-technology.md`, `docs/rsi-lessons.md` | Documentation index entries and technical details |
| `docs/upgrade/DEVNOX_TEST_REPORT.md` | Executed gates, 545/19/17 of 581 result, 1001.079 s, failure classification |
| `docs/upgrade/DEVNOX_FINAL_ACCEPTANCE_MATRIX.md` | Requirement statuses, PARTIAL-MET verdict, campaign-stage gap, tool statuses |
| `docs/upgrade/DEVNOX_TOOL_INTEGRATION_MATRIX.md` | Per-tool operations, gates, evidence and real-tool status |
| `docs/upgrade/DEVNOX_API_REFERENCE.md` | API groups, authentication, status codes, absence of an OpenAPI document |
| `docs/upgrade/DEVNOX_AUTONOMOUS_ENGINE_REPORT.md`, `DEVNOX_UI_INTEGRATION_REPORT.md`, `DEVNOX_REAL_TOOL_VERIFICATION_REPORT.md`, `DEVNOX_SECURITY_POLICY_REPORT.md`, `DEVNOX_CONFIGURATION_REFERENCE.md`, `DEVNOX_FULL_FRAMEWORK_AUDIT.md` | Evidence and limitations reflected in the README |
| `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `CHANGELOG.md` | Contributing policy, private reporting, AGPL-3.0 license, documentation index |
| `scripts/verify.sh` | Local CI reproduction command and flags |
| `dev.sh`, `install.sh`, `update.sh`, `build.sh` | Development/installation/update paths referenced in the README |

## 3. Files modified

| File | Change |
| --- | --- |
| `README.md` | Replaced. New structure: header/badges/version statement, TOC, quick start, overview with implementation status, 11 feature groups, architecture Mermaid, workflow Mermaid, verified tech stack, 14-tool table, source and Docker installation, `DEVNOX_*` and `ARTEX_*` configuration tables, 14-step usage guide, API groups with the "no OpenAPI" note, executed test results with the 19 failures disclosed, security controls, limitations, roadmap, contributing, license/disclaimer, documentation index, screenshots |
| `.env.example` | Additive block only: Empire credential names (`ARTEX_EMPIRE_USER`, `ARTEX_EMPIRE_PASSWORD`) and the documented `DEVNOX_*` runtime switches with defaults/ranges. Existing lines were not changed. |
| `docs/README.md` | Created. Documentation index grouped by core docs, acceptance/summary, configuration/API, tools and engines, milestones, deployment/rebranding/Docker tooling, and historical records. Every entry is a real file. |
| `README_UPDATE_REPORT.md` | Created (this file). |

Reviewed and intentionally left unchanged:

- `CONTRIBUTING.md` — the PR policy is accurate and already linked from the README; test commands
  in the README avoid duplicating the policy text.
- `SECURITY.md` — supported versions, private reporting path and trust-boundary description remain
  accurate; no edit needed.
- `CHANGELOG.md` and `LICENSE` — unchanged.

No Go, TypeScript, SQL, migration, configuration logic or test file was edited.

## 4. Features documented

- Dual-graph engine (asset graph + exploration graph) and anchors.
- Planner/worker loop, durable todolist, worker trace search, forced wrap-up.
- Strategy engine: versions, validation, decisions, generation/refresh, approve/control.
- Campaign runtime: supervised/autonomous modes, state machine, start guardrails, limits,
  approvals, events, history, recovery.
- 14-tool registry: typed operations, adapter kinds (`exec`, `native`, `probe`, `delegated`),
  capability states, run history, redaction, audit, per-tool enablement.
- Evidence: recording MITM proxy, browser extension, traffic replay, finding-bound evidence.
- Verification adapters, POE/quoted-evidence checks, verification strength gating.
- Remediation lifecycle, persistent retests, fix verification.
- Detection connectors, query/evaluate, MITRE coverage.
- Typed attack graph and evidence-backed attack paths.
- Central `DEVNOX_*` configuration and the effective-configuration endpoint.
- Dashboard page names/routes and the corresponding API groups.
- Security controls: authorization, scope/target gate, egress/redirect validation, credential
  sealing, audit, budgets, untrusted-output boundary, first-run/login protection.
- Known gaps: campaign does not auto-dispatch verify/remediate/detect/report; real-tool validation
  unavailable; partial Metasploit/Sliver/RouterSploit integrations; Empire egress partial; live
  SIEM, browser E2E, race detector untested; Docker unbuilt on the test host; 19 host-specific
  test failures.

## 5. Commands verified

Executed in the recorded validation run (`docs/upgrade/DEVNOX_TEST_REPORT.md`) and reported
verbatim; they were not re-run for this documentation-only change:

| Command | Recorded result |
| --- | --- |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| `go test ./config/ ./advtool/ ./strategy/ ./verification/ ./detection/ ./remediation/ ./depscan/ ./secretscan/ -count=1` | PASS (8 packages) |
| `go test ./evidence/ -count=1 -v` | PASS (5/5) |
| `go test ./server/ -count=1 -timeout 25m -v` | 545 PASS, 19 FAIL, 17 SKIP of 581; 1001.079 s |
| `npx tsc --noEmit` (web) | PASS |
| `node scripts/check-i18n.mjs` | PASS (3469 keys vs 3545 entries) |
| `npx biome check <modified paths>` | PASS |
| `npm run build` (web) | PASS |
| `TestMilestoneD1EndToEndDemo` | PASS inside the server suite |

Verified from source/scripts but not executed in the recorded run (documented as configuration,
not as a test result):

- `go build -o artex ./cmd/artex` and `./artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788` —
  flags and defaults read from `cmd/artex/main.go`.
- Setup-token log string — read from `server/auth.go` (`Setup token for the /setup page`).
- `npm ci`, `npm run build:static`, `cp -r web/out/. server/webui/dist/`,
  `CGO_ENABLED=0 go build -tags embedui` — scripts/build tags read from `web/package.json`,
  `web/next.config.mjs` and `server/webui_embed.go`.
- `docker compose up -d --build` — compose file exists; not built because the host has no Docker
  daemon.
- `./scripts/verify.sh` — script exists and documents its flags; not re-run for this task.
- `psql` role/database creation — generic PostgreSQL commands, not executed for the README.

## 6. Links checked

Automated check of every relative Markdown link in `README.md` and `docs/README.md` against the
working tree: **all exist** (documents, directories, `go.mod`, `web/package.json`, `LICENSE`,
`.env.example`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/examples/artex.service` and
all 17 screenshot references).

Internal anchors: 19 `#…` links were extracted and matched against the generated heading slugs —
**all resolve**. External links are the upstream author profile, the ScopeSentry/Swagger-adjacent
references already present in the repository, and `shields.io` static badges; no repository or
release badge was invented.

The static badges use fixed values only (license AGPL-3.0, Go 1.26, Next.js 16, active
development). No CI or release badge is claimed because this checkout has no configured remote in
the session.

## 7. Assumptions

1. **Clone URL.** `https://github.com/BaaRai/ARTEX.git` is carried over from the previous README
   and `SECURITY.md`. This local checkout has no configured remote in the session; verify the
   published URL if the repository moves.
2. **Version.** The binary reports `dev` (`cmd/artex/main.go`); no release number is claimed.
3. **PostgreSQL version.** 16 is taken from `docker-compose.yml`; a source deployment may use any
   compatible reachable PostgreSQL.
4. **Test results.** The README reports the 2026-11-22 recorded run, not a new execution. The
   19 failures are disclosed with their host-specific/timing classification.
5. **Target gate.** Source code and tests show an omitted `target_gate` defaults to **off**
   (API-only opt-in), so the README says it is enabled per task and does not claim a default-on
   posture. (An older internal task title said otherwise; the source wins.)
6. **Frontend dev port.** `npm run dev` does not pin a port in `web/package.json`, so the README
   says Next prints its URL instead of asserting a specific port. `server/cors.go` still lists
   the 5173 dev origins used by the existing environment.
7. **Tool statuses.** Taken from `DEVNOX_TOOL_INTEGRATION_MATRIX.md` and the capability model;
   "Implemented" refers to adapter + tests, never to a real-binary run.
8. **Screenshots.** Only the 17 files present in `screenshots/` are referenced; no mockups or
   generated images were added.

## 8. Safety and disclosure

- No credentials, API keys, tokens, personal paths or private database URLs were added. The only
  credential-like text is the placeholder `change-me` in the database creation example.
- The README does not link outside the repository for test evidence; it links to documents already
  committed under `docs/`.
- F1 (`server/orchestration.go:316`), F2 (`server/mcp_policy.go:227`) and F3
  (`evidence/store.go:116`) were not modified. The README reports F1/F3 failures as known and does
  not claim them fixed.
- No application or database behavior was changed; no migration was added or run.

## 9. Remaining documentation gaps

- **No OpenAPI/Swagger document.** The API is documented in Markdown only; the README says so
  rather than pointing at a non-existent spec.
- **No real-tool evidence.** The README cannot show real Hydra/Masscan/Metasploit/Sliver/Empire/
  Starkiller/RouterSploit output until a host with the binaries or Docker image is available.
- **No live SIEM/EDR evidence.** Connector behavior is documented at fixture level.
- **No browser E2E evidence.** UI claims rest on `tsc`, i18n, Biome and the production build.
- **No race-detector evidence.** The host lacks a C compiler.
- **Docker path unverified on the recorded host.** The compose file and image definition exist;
  the README marks the path as documented, not built there.
- **Release metadata absent.** There is no verified release number or published image to badge.
- **Windows-specific failures.** 19 server tests fail for F1/F3, Windows tooling and async timing
  reasons; the README discloses them, but a clean cross-platform test run remains outstanding.
- **Partial campaign automation.** Verification, remediation, detection and final reporting are
  not campaign-dispatched; this is stated in the overview, workflow, limitations and roadmap.

## 10. Result

The README now matches the repository's current capabilities and its recorded verification state.
`README.md`, `.env.example`, `docs/README.md` and this report are the only files changed.
