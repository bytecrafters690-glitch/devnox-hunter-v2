# DEVNOX HUNTER — Rebranding Report and Impact Analysis

Date: 2026-11-21
Task: rename and rebrand ARTEX as **DEVNOX HUNTER** (company: **DEVNOX SOLUTIONS**)
without changing behaviour, architecture, security controls or stored data.
Result: **implemented**. Verification details are in
[DEVNOX_HUNTER_REBRANDING_VALIDATION.md](DEVNOX_HUNTER_REBRANDING_VALIDATION.md);
deployment/rollback steps are in
[DEVNOX_HUNTER_DEPLOYMENT_MIGRATION_GUIDE.md](DEVNOX_HUNTER_DEPLOYMENT_MIGRATION_GUIDE.md).

Status legend: **REBRAND** = user-visible branding, changed; **RETAIN** = technical
identifier kept for compatibility; **HYBRID** = identifier kept, presentation changed.

---

## 1. Audit method

- `git grep -i "artex"` over the tracked tree: **402 files**.
- Breakdown: 326 Go, 20 Markdown, 13 TSX, 10 TS, 9 shell, 6 JSON, 4 YAML,
  3 Python, 2 SQL, plus Dockerfile, go.mod, HTML/JS extension, service unit,
  `.env.example`, dotfiles.
- Every match was classified by the question: *can a user (operator, agent,
  API client, report reader) see this string, and is it used as a protocol or
  storage key?* Import paths, environment variables, cookies and wire fields are
  identifiers; titles, prose, logs, notifications and report metadata are branding.
- No edit was made before this classification.

---

## 2. Branding decisions

| Aspect | Old | New |
|---|---|---|
| Product name (human-readable) | ARTEX | **DEVNOX HUNTER** |
| Company / copyright | ARTEX project authors | **DEVNOX SOLUTIONS** |
| Machine slug (image, docs filenames where new) | artex | **devnox-hunter** |
| Tagline | Autonomous Penetration Testing Console | unchanged, name replaced |
| Historical reference | — | "formerly ARTEX" allowed in README and migration guide |

Replacement rule used: prose/`ARTEX` → `DEVNOX HUNTER`; lowercase identifier
contexts were not blanket-replaced (see §4).

---

## 3. User-visible branding — changed

| Surface | Locations | Change |
|---|---|---|
| Frontend app config | `web/src/config/app-config.ts` | name, copyright, page title, description |
| Page metadata | `web/src/app/layout.tsx` (via config) | title/description |
| Login / setup | `web/src/app/(auth)/login/page.tsx`, `setup/page.tsx` | logo alt, welcome text, terms, account label |
| Navigation | `app-sidebar.tsx`, `main-content.tsx`, `change-password-dialog.tsx` | logo alt, update notice, account name |
| Settings / notifications | `noise-profile-card.tsx`, `system/settings/page.tsx`, `system/notify/*` | product references, placeholders, Keenable copy |
| Logs demo, mock data | `system/logs/page.tsx`, `web/src/lib/mock/data.ts` | product strings |
| Identity fallbacks | `use-current-user.ts`, `lib/auth.ts` | display name for the legacy `ARTEX` JWT subject (token keys retained) |
| Findings triage copy | `web/src/components/intelligence-findings-view.tsx` | secret-preview notice now names DEVNOX HUNTER |
| CVE knowledge page | `app/(main)/function/cve-knowledge/page.tsx` | agent knowledge statement; corpus `source` label (below) |
| Reports/exports | `lib/api.ts` report template, HAR filename | product name, download filename |
| Translations | `web/src/i18n/locales/tr.json` | keys and values for every changed English string |
| Frontend package | `web/package.json`, lockfile root name | `devnox-hunter-web` |
| Backend startup log | `cmd/artex/main.go` | `DEVNOX HUNTER <ver> backend listening…` |
| Backend metadata | `server/server.go` health/status | `service: devnox-hunter` + `product`/`company` |
| Agent-facing guard text | `guard/guard.go`, `intercept/target_dial.go`, `target_redirect.go` | `[DEVNOX HUNTER platform control …]` |
| Agent tool descriptions / prompts | `agent/dependency_scan_tool.go`, `agent/noise_profile.go` | "Devnox Hunter findings", product name in pacing guidance |
| Notifications | `server/notify_api.go` | test-message text and sample asset |
| Advanced-tools errors | `server/advanced_tools.go`, `advtool/run.go` | Starkiller launch hint and privilege messages |
| CVE corpus metadata | `cvekb/corpus.json` | `source` label shown with corpus entries |
| HAR metadata | `traffic/har.go` creator name | `DEVNOX HUNTER`; filename `devnox-hunter-traffic.har` |
| MCP identity | `mcphttp/client.go` clientInfo name | `devnox-hunter` |
| Archive checker | `cmd/artex-archive-check/main.go` probe payload text | product name |
| Docker | `Dockerfile`, `docker-compose.yml`, `docker-compose.bench.yml` | image `devnox-hunter:local`, OCI labels (`title`, `description`, `vendor`, `version`), comments |
| Scripts | `start.sh`, `start.bat`, `install.sh`, `update.sh`, `reset-password.sh`, `build.sh`, `scripts/verify.sh`, `scripts/backup.sh` | operator-facing messages and `[devnox-hunter]` log prefixes |
| Config examples | `.env.example`, `config.example.json` | comments and example hostname only (variables unchanged) |
| Systemd example | `docs/examples/artex.service` | `Description=DEVNOX HUNTER application` (identifier retained) |
| Browser extension | `extension/manifest.json`, `popup.html`, `background.js` | visible name, title, copy |
| Documentation | README, SECURITY, CONTRIBUTING, docs/ARCHITECTURE, OPS, traffic/dependency guides, advanced-tooling docs, RSI docs, skill doc, benchmark README, sidequestion docs, secretscan notice | product branding ("formerly ARTEX" kept where provenance matters) |
| Historical records | CHANGELOG, REPOSITORY_ANALYSIS, BASELINE_AUDIT, FINAL_*, TEST_RESULTS, REMAINING_VALIDATION_REPORT, PHASE9/UI integration reports, sidequestion/VALIDATION | **unchanged** content; a one-line historical banner was added |

---

## 4. Technical identifiers — retained

| Identifier | Why it must stay |
|---|---|
| Go module path `github.com/Autumn-27/artex` (457 import lines) | Renaming rewrites every package and invalidates external tooling for zero user-visible benefit; not shown in the UI |
| All `ARTEX_*` environment variables (~100, including `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, `ARTEX_JWT_KEY_DIR`, `ARTEX_LLM_*`, `ARTEX_ARCHIVE_*`, tool paths) | Existing `.env`, compose files, systemd units and CI depend on them; renaming would break running deployments and secret material handling |
| `POSTGRES_USER=artex`, `POSTGRES_DB=artex`, `pgdata` volume, `data/`, `keys/` paths | Renaming orphans the existing database and keys — prohibited |
| Cookie `artex_token`, localStorage keys (`artex.locale`, `artex.chat.*`, `artex_*` preference keys) | Existing sessions/preferences would be lost; no branding value |
| JWT subject and audit approver `ARTEX`; single-account login identifier | Stored in settings/audit rows and in live tokens; retained for authentication and evidence continuity |
| Migration filenames, contents and checksums (0001–0013) | Must not be rewritten; no branding metadata is stored in the schema |
| `__artex_enc` envelope key | Encrypted database values become unreadable if changed |
| `_artexExchangeId`, `X-ARTEX-HAR-*`, `X-ARTEX-Replay-Nonce` | HAR import/export and replay protocol fields; changing breaks existing exports and cross-version imports |
| `ARTEX_DATA` marker, `<!-- ARTEX_WORKER_CHAT: -->`, `artex-data-marker-removed`, `artex-pace` UA, temp prefixes (`artex-skills-*`, `artex-archive-check-*`, `artex-exec-*`) | Parsing/interop and idempotency of existing transcripts and tooling |
| S3 prefix `artex/tasks` | Existing archived objects are stored under it |
| `X-Keenable-Title: ARTEX` | Fixed caller title agreed with the external provider; UI copy reworded instead of changing the header |
| Upstream URLs `github.com/BaaRai/ARTEX`, `github.com/Autumn-27/ARTEX` | Real repositories used by badges, update check and provenance; renaming would break them |
| Compose service name `artex`, systemd `User=artex`, `/opt/artex` paths, CI database `artextest` | Operational identifiers in existing deployments; image name changes instead |
| Binary name `artex` and release artifacts `dist/artex-*` | Scripts, systemd ExecStart and release consumers depend on it; documentation states the binary name is retained |
| Go type/field names (`ArtexExchangeID`, `maxArtexIDLen`, `_artexExchangeId`) | Internal API and JSON tags tied to HAR compatibility |

---

## 5. Hybrid decisions

| Case | Decision |
|---|---|
| Login account | The account identifier stays `ARTEX` in settings and audit rows. The login and setup screens display **DEVNOX HUNTER**, and the server accepts `DEVNOX HUNTER`, `DEVNOX` and the legacy `ARTEX` as the username. No user row is edited; `server/login_rebrand_test.go` covers all three spellings. |
| New JWT tokens | Subject remains `ARTEX` so existing audit rows, tests and any subject checks stay valid; the UI maps that subject to the DEVNOX HUNTER display name. |
| Health JSON | `service` changes `artex` → `devnox-hunter`; `product` and `company` fields are added. Documented as a public metadata change; probes keying on the old value must update. |
| Compose | Image becomes `devnox-hunter:local`; service stays `artex` so `docker compose exec/logs artex`, volumes and networks keep working. |
| HAR filename | Download name changes to `devnox-hunter-traffic.har`; `X-ARTEX-HAR-*` response headers and `_artexExchangeId` stay. |
| systemd example | `Description` rebranded; `User=artex`, `Group=artex`, `/opt/artex`, `/opt/artex/keys`, `ExecStart=.../artex` and `SyslogIdentifier=artex` retained so `journalctl -u artex` filters keep matching. |
| Keenable | Header value stays `ARTEX`; settings text no longer presents it as the product name. |

---

## 6. Compatibility impact summary

- **Database:** no schema change, no migration, no checksum change, no data rewrite.
  No product name is stored in tables, so no branding migration is required.
- **API routes and request/response schemas:** unchanged. One response *value*
  changes (`/api/health` `service`) and two fields are added. Error codes, auth,
  cookies and payload fields are untouched.
- **Environment and deployment:** all variables and paths retained; only the
  image tag changes. Existing `docker-compose.yml` mounts and volumes remain valid.
- **Sessions:** existing `artex_token` cookies remain valid.
- **Agents:** tool names, schemas, planner/worker flow unchanged; only
  user-visible descriptions and platform-control messages change.
- **Deferred F1/F2/F3:** untouched.
- **Security controls:** target gate, scope, egress, authorization and budget
  logic untouched.

---

## 7. Files modified

Counts include only files touched by this rebranding (the working tree also
contains the earlier upgrade-program changes).

**Frontend (21):** `web/src/config/app-config.ts`, `app/(auth)/login/page.tsx`,
`app/(auth)/setup/page.tsx`, `app/(main)/_components/sidebar/app-sidebar.tsx`,
`change-password-dialog.tsx`, `main-content.tsx`, `system/logs/page.tsx`,
`system/notify/page.tsx` + `_components/channel-fields.ts`,
`system/settings/page.tsx` + `noise-profile-card.tsx`,
`function/cve-knowledge/page.tsx`, `system/advanced-tools/page.tsx`,
`components/intelligence-findings-view.tsx`, `lib/mock/data.ts`,
`hooks/use-current-user.ts`, `lib/auth.ts`, `lib/api.ts`, `lib/types.ts`,
`i18n/locales/tr.json`, `web/package.json`, `web/package-lock.json`.

**Backend (24 source/test files):** `server/auth.go`, `server/server.go`,
`server/advanced_tools.go`, `server/notify_api.go`, `server/login_limit_test.go`,
`server/login_rebrand_test.go` (new test), `server/intercept_live_test.go`,
`cmd/artex/main.go`, `cmd/artex-archive-check/main.go`, `guard/guard.go` +
tests, `intercept/target_dial.go`, `target_redirect.go`,
`review_context_test.go`, `agent/dependency_scan_tool.go`,
`agent/secret_scan_tool.go`, `agent/noise_profile.go` + test, `advtool/registry.go`,
`input.go`, `parse.go`, `run.go`, `traffic/har.go` + test, `mcphttp/client.go`,
`cvekb/corpus.json`.

**Docker / scripts / extension (17):** `Dockerfile`, `docker-compose.yml`,
`docker-compose.bench.yml`, `start.sh`, `start.bat`, `install.sh`, `update.sh`,
`reset-password.sh`, `build.sh`, `scripts/verify.sh`, `scripts/backup.sh`,
`.env.example`, `config.example.json`, `docs/examples/artex.service`,
`extension/manifest.json`, `extension/popup.html`, `extension/background.js`.

**Documentation (32 current + 13 historical banners):** README, SECURITY,
CONTRIBUTING, RSI, ARCHITECTURE, OPS, dependency-scanning,
local-systemd-deployment, ai-pr-review-technology, traffic-har,
traffic-rewrite-rules, vulnerability-traffic-evidence, rsi-lessons, benchmark
README, bbot-recon skill, sidequestion README/CONTEXT_BUDGET, secretscan notice,
13 advanced-tooling documents; banner only in CHANGELOG, REPOSITORY_ANALYSIS,
BASELINE_AUDIT, FINAL_AUDIT_HANDOVER, FINAL_IMPLEMENTATION_REPORT,
IMPLEMENTATION_PLAN, REMAINING_VALIDATION_REPORT, TEST_RESULTS,
ARTEX_DOCKER_TOOLING_AUDIT, ARTEX_FINAL_COMPLETION_REPORT,
ARTEX_PHASE9_IMPLEMENTATION_REPORT, ARTEX_UI_INTEGRATION_REPORT and
sidequestion/VALIDATION.

**Deliverables (3):** this report, the validation report, and the deployment
migration guide.

---

## 8. Verification result

Full commands and outputs are in the validation report. Summary:

| Check | Result |
|---|---|
| `gofmt -l` (changed packages) | clean |
| `go build ./...`, `go vet ./...` | PASS |
| Advanced-tool server tests (catalog, config, policy, JWT decode, Starkiller, agent refusal) | PASS |
| Login/health/rate-limit tests + new username-alias test | PASS |
| `guard`, `intercept`, `traffic`, `mcphttp`, `advtool` tests | PASS |
| `agent` tests | known Windows-only failures only (see validation report) |
| i18n key checker | PASS (2972 keys, 3036 entries) |
| `tsc --noEmit` | PASS |
| Biome lint | pre-existing repo-wide diagnostics only; no new diagnostics in edited files |
| Static production build (`NEXT_EXPORT=1 next build`) | PASS; built pages titled DEVNOX HUNTER |
| Shell `bash -n` / `sh -n`, JSON parse, compose YAML parse | PASS |
| Docker image build / container run | **NOT RUN** (Docker is not installed on this host) |
| Penetration test | **Not performed** (out of scope for a rebranding) |

---

## Roman Urdu khulasa

- Pehle poore repo ka audit hua: 402 files me `ARTEX`/`artex` mila. Har jagah
  blindly replace nahi kiya gaya; branding aur technical identifiers alag kiye gaye.
- User ko nazar aane wali har cheez (UI titles, login/setup, sidebar, logs,
  notifications, reports/exports, CVE corpus label, advanced-tools pages, docs,
  Docker image ka naam, extension) ab **DEVNOX HUNTER** hai; company
  **DEVNOX SOLUTIONS**.
- Technical identifiers waisay hi rakhe gaye (`ARTEX_*` env vars, database
  `artex`, `pgdata`, cookies `artex_token`, migration files/checksums,
  `_artexExchangeId`, `X-ARTEX-*` headers, Go module path, binary `artex`) taake
  existing deployments, data aur sessions na tooten.
- Login account ka andaruni naam `ARTEX` hi hai, lekin screen par DEVNOX HUNTER
  dikhta hai aur server `ARTEX`, `DEVNOX` aur `DEVNOX HUNTER` teenon accept karta
  hai (test se verify hua).
- Database reset/migration rewrite/data loss nahi hua. F1/F2/F3, security
  controls aur tool execution logic ko chhua nahi gaya.
- Docker image build is host par **NOT RUN** hai (Docker install nahi hai); koi
  real penetration test nahi kiya gaya. Frontend/backend build aur tests ke
  results validation report me hain.
