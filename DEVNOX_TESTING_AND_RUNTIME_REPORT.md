# DEVNOX HUNTER — Testing and Runtime Report

**Audit date:** 2026-11-29  
**Runtime verdict:** IMPLEMENTED BUT NOT FULLY VERIFIED  
**Test verdict:** Mixed — backend build/tests pass; frontend build/tests pass; lint/i18n/dependency and full runtime/E2E checks do not.

## 1. Runtime environment

| Item | Observed value |
|---|---|
| DEVNOX application container | `devnox-hunter-artex-1` |
| Application image | `devnox-hunter:local` |
| Application status | Up, healthy |
| DEVNOX PostgreSQL | `devnox-hunter-postgres-1`, `postgres:16-alpine`, healthy |
| Published application ports | `127.0.0.1:8797 -> 8787`, `127.0.0.1:8798 -> 8788` |
| Backend Go version | 1.26.11 |
| `go.mod` Go requirement | 1.26.10 |
| Host Node.js | 22.23.2 |
| Frontend | Next.js 16.4.6, React 19.2.7 |
| Database migrations applied | 29 |
| PostgreSQL user tables | 97 |
| Server process | Root |
| Agent child identity | UID/GID 10001 by default |
| Container privilege | Not privileged; `no-new-privileges:true`; no added capabilities |
| Resource limits | No explicit CPU, memory or PID limit observed |

The old stack remained separate and running:

- `artex-artex-1` / `artex:local`
- `artex-postgres-1` / `postgres:16-alpine`

No old-stack container, data or configuration was intentionally changed.

## 2. Test result matrix

| Check | Result | Evidence / limitation |
|---|---|---|
| Go production build | PASS | `go build` completed with empty error log. |
| Go vet | PASS | `go vet` completed with empty error log. |
| Go explicit-package tests | PASS | All 31 listed packages passed or had no test files. |
| Go `go test ./...` from repository root | BLOCKED | Runtime `data/evidence` is root-owned and unreadable to the host user. Explicit package list bypassed only this traversal problem. |
| Go race tests | PARTIAL | 23 test packages passed before interruption; server/traffic and remaining packages were not completed in the saved log. |
| Frontend TypeScript | PASS | Production build completed TypeScript successfully. |
| Frontend static build | PASS | 46 static pages generated. |
| Frontend functional tests | PASS | 18 tests: three polling, eight replay, seven upload. |
| Frontend i18n check | FAIL | 207 missing Turkish (`tr.json`) entries. |
| Frontend Biome | FAIL | 216 errors, 254 warnings, 905 infos across 177 files. |
| Frontend dependency audit | FAIL | One critical, 12 high, eight moderate findings. |
| Authenticated browser smoke | PARTIAL | Four of 42 pages rendered with zero observed API/page errors. |
| Unauthenticated API smoke | PARTIAL | Health/ready and representative protected 401 responses verified. |
| Authenticated API inventory | PARTIAL | Catalog/configuration reads verified; not every endpoint invoked. |
| Database inventory | PASS | 97 tables, 29 migrations, aggregate row counts captured. |
| Migration upgrade/rollback rehearsal | NOT RUN | No prior-release database copy was migrated or restored. |
| Docker source rebuild | PARTIAL | Build reached frontend/Empire stages, then was cancelled; no audit image produced. |
| Existing container health | PASS | Both DEVNOX containers healthy. |
| Advanced binary probes | PARTIAL | Versions/help verified for installed tools; not every operation executed. |
| Cloud/Kubernetes/AD binaries | FAIL | `aws`, `az`, `gcloud`, `kubectl`, `bloodhound-python`, `impacket-getNPUsers`, `xray` absent. |
| External detection tenants | NOT RUN | No Sentinel/Splunk/Elastic/Defender real tenant. |
| External LLM end-to-end | BLOCKED | NVIDIA endpoint returned HTTP 429 quota errors for tasks 20, 29 and 30. |
| Load/soak/chaos tests | NOT RUN | No resource-exhaustion or long-duration reliability campaign. |
| Backup/restore drill | NOT RUN | Archive code/tests exist; no operational restore drill. |
| Live target exploitation | NOT PERFORMED | Audit used local/runtime and prior evidence, not a new offensive engagement. |

## 3. Backend evidence

### Build and static analysis

- `go build` succeeded.
- `go vet` succeeded with no diagnostics.
- Initial toolchain download failed because `GOSUMDB=off`; rerunning with `GOSUMDB=sum.golang.org` fixed verification.
- `go.mod` requests Go 1.26.10; running binary reports 1.26.11.

### Unit/integration tests

`/tmp/devnox-go-test-explicit.log` contains successful results for:

- `advtool`, `agent`, `archivestore`, `attackgraph`, `cmd/artex`
- `config`, `cvekb`, `db`, `depscan`, `detection`, `egress`
- `evidence`, `guard`, `httpseq`, `intercept`, `knowledge`
- `llmpool`, `llmrec`, `mcphttp`, `notify`, `remediation`
- `report`, `secretscan`, `server`, `sidequestion`, `strategy`
- `traffic`, `traffic/rewrite`, `verification`

`cmd/artex-archive-check` and `enrich` reported no test files.

The server package took about 25.5 seconds and the traffic package about 42.7 seconds in the non-race run. These are meaningful package-level tests, but not proof of a real multi-agent engagement.

### Race tests

`/tmp/devnox-go-race.log` shows 23 packages passing under `-race`, including agent, server-independent core packages and traffic-independent components. The saved log stops before `server`, `sidequestion`, `strategy`, `traffic`, `traffic/rewrite` and `verification`. Therefore the race result is incomplete and must not be reported as a full pass.

## 4. Frontend evidence

### Production build

`/tmp/devnox-frontend-build.log` records:

- Next.js 16.4.6.
- Successful compilation in 30.8 seconds.
- Successful TypeScript in 32.1 seconds.
- 46/46 static pages generated.
- All expected application routes emitted.

The static-export warning is expected: the Go server supplies APIs and the embedded UI is static.

### Functional tests

`/tmp/devnox-frontend-tests.log` records 18 passing tests:

- Polling: hidden-tab scheduling, overlap prevention, retry/cleanup.
- Replay parser: request/body/header/hop-by-hop/binary/spill behavior.
- Upload: 512 MiB single/combined limits for task, session and staging scopes.

The combined command then failed at the i18n check with 207 missing `tr.json` entries. The 18 functional tests passed; the overall frontend check did not.

### Lint

Biome reported:

```text
216 errors
254 warnings
905 infos
177 files checked
```

This is a release-quality gate failure even though TypeScript and build pass.

### Dependency audit

`npm audit` reported 21 vulnerabilities:

| Severity | Count |
|---|---:|
| Critical | 1 |
| High | 12 |
| Moderate | 8 |
| Low | 0 |
| Info | 0 |

Direct flagged packages:

- `shadcn` — high, fix available.
- `zod` — high, fix available.

Critical transitive finding:

- `proxy-addr` 1.1.0–2.0.7 — IPv4-mapped IPv6 trust-subnet IP spoofing; fix available.

These are dependency-audit results, not proof that every finding is reachable in DEVNOX's static deployment.

## 5. Browser evidence

Direct Playwright Core used bundled Chromium:

```text
/root/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome
```

`/tmp/devnox-browser-smoke.log` records:

| Route | Rendered | API errors | Page errors |
|---|---:|---:|---:|
| `/dashboard` | Yes | 0 | 0 |
| `/chat` | Yes | 0 | 0 |
| `/function/ai-usage` | Yes | 0 | 0 |
| `/function/attack-graph` | Yes | 0 | 0 |

The full route sweep was interrupted. No claim is made that all 42 pages or their buttons work.

`playwright-cli` itself failed because it defaulted to `/opt/google/chrome/chrome`, which is absent. This is a browser-channel configuration issue; Chromium is installed.

## 6. API and database evidence

- 377 registered method/path pairs across 317 unique paths were extracted.
- `/api/health` returned 200 without credentials and only `{"ok":true}`.
- `/api/ready` responded.
- Representative protected endpoints returned 401 without a token.
- Temporary admin credentials were used only for read-only inventory/browser checks and then removed.
- No current admin password was changed.
- Database row counts were read without intentionally printing credentials.

Runtime data includes:

| Table group | Observed rows |
|---|---:|
| Tasks | 5 |
| Conversations | 67 |
| Conversation activities | 5,308 |
| Exploration nodes | 1,092 |
| Findings | 44 |
| Tool runs | 44 |
| LLM usage | 28,071 |
| NVD CVEs | 433,502 |
| NVD CPE mappings | 2,163,409 |
| EPSS scores | 414,215 |
| KEV vulnerabilities | 1,808 |
| Exploit-DB entries | 47,776 |
| Skills/bindings | 260 / 2,080 |
| Tools | 71 |
| Advanced modules | 14 |

Zero-row subsystems are important negative evidence:

- Strategy versions/decisions.
- Execution campaigns/checkpoints/events.
- Attack paths/path events.
- Detection connectors/queries/runs.
- Remediation records/verifications.
- RSI lessons.
- Notification channels/deliveries.
- HTTP sequences.
- LLM raw records.

## 7. Docker evidence

The existing DEVNOX containers are healthy and isolated from the old ARTEX stack.

A fresh source image build was started with `Dockerfile.local` from the repository root. It reached:

- Dockerfile/context load.
- Base image resolution.
- Cached dependency stages.
- Frontend `npm run build:static`.
- Empire v7.1.0 clone/commit verification.

The build was then cancelled. The log ends with:

```text
ERROR: failed to build: failed to solve: Canceled: context canceled
```

No `devnox-hunter:audit-source` image was produced. Docker also warned about `MSF_KEY_SHA256` and `MSF_KEY_FPR` being passed through `ARG`/`ENV`; these appear to be integrity metadata rather than private keys, but the warning should be reviewed.

## 8. Tool/runtime binary evidence

Verified executable/version/help for:

- Nuclei 3.11.1
- OSV Scanner 2.7.1
- Kiterunner 1.0.2
- testssl 3.2.1
- Masscan 1.3.2
- Hydra 9.4
- Ghidra 12.2 with Temurin JDK 25
- Metasploit 6.5.13-dev
- RouterSploit 3.4.7
- Sliver 1.7.9
- Empire 7.1.0 assets
- Playwright CLI 0.1.22

Quirks:

- `jwt_tool --version` is unsupported; usage output is not a failed installation.
- `hydra -V` output also showed a target-definition error; the version was visible but the probe was not clean.
- RouterSploit emits a `pkg_resources` deprecation warning.
- Raw Ghidra `analyzeHeadless` needs `JAVA_HOME`; the configured `ghidra-analyze` launcher works.
- Starkiller standalone CLI is absent, but `/opt/starkiller` assets and backend launch/sync exist.
- Dalfox's version command attempts `http://version/` and exits nonzero.

## 9. Observed operational history

The current database contains 44 advanced-tool runs:

| Outcome | Count |
|---|---:|
| Completed | 30 |
| Failed | 13 |
| Cancelled | 1 |

By module:

| Module | Completed | Failed | Cancelled |
|---|---:|---:|---:|
| SecLists | 15 | 3 | 0 |
| Nuclei templates | 7 | 10 | 1 |
| testssl | 5 | 0 | 0 |
| Masscan | 1 | 0 | 0 |
| JWT Tool | 1 | 0 | 0 |
| OSV Scanner | 1 | 0 | 0 |

This proves dispatch and persistence. It does not prove every run used the current source revision or that completed scans found valid vulnerabilities.

Findings:

- 44 total.
- Ten `verified`, 31 `unverified`, three `false_positive`.
- All 44 have workflow status `pending`.
- Seven verification records: four `not_tested`, three `rejected`.
- One retest record.

## 10. Environmental and audit limitations

1. Full `go test ./...` was blocked by host permissions on runtime data.
2. Race testing was interrupted.
3. Full browser sweep was interrupted.
4. Fresh Docker image build was interrupted.
5. External LLM quota prevented a new model-backed task.
6. No real cloud, Kubernetes, AD or detection tenant was available.
7. Several important binaries are missing.
8. No load, soak, chaos, backup/restore or migration-rollback test was performed.
9. Runtime data may predate the current source revision.
10. The repository already contained extensive uncommitted modifications before this audit; the audit itself did not modify application source.

## 11. Final testing judgment

The codebase has a credible passing backend build/vet/unit-test baseline and a passing frontend production build/functional-test baseline. It is not release-verified as a complete autonomous security platform because race/E2E/Docker/integration coverage is incomplete, frontend quality gates fail, critical/high dependency findings remain, key domain binaries are absent and major autonomous subsystems have zero runtime history.
