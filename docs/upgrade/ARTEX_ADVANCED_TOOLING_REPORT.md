# DEVNOX HUNTER — Advanced Pentest Toolchain Expansion Report

Date: 2026-11-21
Scope: fourteen advanced tools/modules, backend execution layer, dashboard integration,
container packaging, verification.

Status legend: **PASS** = implemented and verified on this host; **PARTIAL** = implemented,
verification limited by the host; **FAIL** = verified failure; **NOT RUN** = could not be
executed in this environment (Docker is not installed on the build host).

Document set:

1. [`ARTEX_ADVANCED_TOOLING_REPORT.md`](ARTEX_ADVANCED_TOOLING_REPORT.md) — this report
2. [`ARTEX_DOCKER_TOOL_INVENTORY.md`](ARTEX_DOCKER_TOOL_INVENTORY.md) — installed versions, sources, checksums, licenses
3. [`ARTEX_TOOL_INTEGRATION_MATRIX.md`](ARTEX_TOOL_INTEGRATION_MATRIX.md) — per-tool operation and policy matrix
4. [`ARTEX_ADVANCED_TOOLS_API_REFERENCE.md`](ARTEX_ADVANCED_TOOLS_API_REFERENCE.md) — endpoints, payloads, admission order, DB shapes
5. [`ARTEX_OPERATOR_TOOL_CONFIGURATION_GUIDE.md`](ARTEX_OPERATOR_TOOL_CONFIGURATION_GUIDE.md) — operator workflow, env vars, troubleshooting

---

## 1. What was delivered

| Area | Deliverable | Status |
|---|---|---|
| Catalog | `advtool` registry with 14 tools, 5 categories, 20 operations, JSON schemas, timeouts, kinds | PASS |
| Validation | Per-operation input planning; argv arrays only (no shell), path confinement, URL/host/JWT/port validators | PASS |
| Execution | Timeouts, cancellation, bounded stdout/stderr, redaction, exit capture, tolerant parsers | PASS |
| Parsers | nuclei, kiterunner, masscan, testssl, hydra, jwt, jwt_crack, ghidra, metasploit, osv, generic | PASS |
| Persistence | Migration `0013_advanced_tools.sql` (`tool_modules`, `tool_runs`), dedup on active runs | PASS |
| Server API | Catalog/config/health, task- and system-scoped runs, history, cancel, Starkiller launch | PASS |
| Agent integration | `advanced_tool` (list/health/run) in the existing tool set; planner/worker discovery | PASS |
| Dashboard | `/system/advanced-tools`: enable/configure/health/run/history/detail/cancel, hydra authorization | PASS (static build), PARTIAL (no live browser session against a running backend in this phase) |
| Container | All 14 tools installed in the image, pinned and verified; no capability added; no setuid/setgid | NOT RUN (Docker missing on host); pins verified independently |
| Docs | Five required documents in `docs/upgrade/` | PASS |

Deliberate non-goals, enforced in code: no payload generation, no listener/server start,
no agent/session establishment, no automatic finding creation. Advanced-tool output is
stored as an **observation**; the operator or the agent must promote it with
`report_finding` after review. Metasploit, RouterSploit, Sliver, Empire and Starkiller
expose only version/search/status/health operations.

---

## 2. Architecture

```
dashboard page ──► /api/advanced-tools… ──► server.admitAdvancedRun
agent advanced_tool ──────────────────────►       │
                                                  ├─ enabled?        tool_modules
                                                  ├─ authorize?      hydra
                                                  ├─ task needed?    network kinds
                                                  ├─ target gate     gatePrecheck per URL/host
                                                  ├─ plan            advtool.Plan (argv, no shell)
                                                  ├─ dedup/persist   tool_runs (queued)
                                                  └─ launch          advtool.Runner.Run
                                                                     ├─ delegate (OSV → dependency_scan)
                                                                     ├─ introspect (local inventories, JWT decode)
                                                                     └─ exec (context timeout, bounded output, redaction)
```

Key properties:

- The same registry, planner and runner serve the dashboard and the agent. There is no
  second “agent toolchain” implementation.
- `Plan` returns an argv array executed without an interpreter, so a target or path can
  never become a second command. Filesystem paths are resolved inside the task work
  directory (or an installed asset directory) and symlink escapes are refused.
- Network operations are gated **before** the run row is created. The gate receives one
  URL per declared host and applies the task's scope/approval policy.
- Runs are persisted before execution, so history survives restarts; interrupted runs
  are swept to `failed` at server start.
- Results are bounded: summary/observations capped at 128 KiB, stdout/stderr truncated by
  the runner, credentials redacted before storage.

---

## 3. Security posture

| Control | State |
|---|---|
| Container capabilities | No capability added. `CAP_NET_RAW` is deliberately **not** granted; masscan reports `privilege_required`. |
| Compose | `no-new-privileges:true` retained; Postgres/DSN, data, keys, skills mounts unchanged. |
| Setuid/setgid | Stripped as the final image step after every installer; `/root` kept `0711` for the Playwright cache. |
| Metasploit key | Pinned sha256 `ce09102f…` **and** fingerprint `97B32012EA1176F053727A95C048F0B49DEEC457`, both re-verified on 2026-11-21. |
| Third-party code | Tags resolved to commits; the image build fails if a tag moved. Release binaries verified against vendor checksums. |
| Hydra | `RequiresAuthorization` + `AgentAllowed=false`; agent dispatch is refused in the tool and again in the server. Passwords are redacted from output. |
| JWT values | Masked in stored history; decode is local (no subprocess, no network). |
| Sliver/Empire | Client/server are **never started** by DEVNOX HUNTER; Sliver status lists profile names/sizes only; the Empire check is a reachability GET to an operator-configured URL, no credential sent. |
| Starkiller | Served only under `/starkiller/` with a 90 s single-use ticket exchanged for a 2 h HttpOnly cookie; no token in the URL. |
| Existing model | Target gate, scope, egress/proxy, authorization and audit paths are reused, not bypassed. |

Known boundaries (documented, not silently ignored):

- Advanced-tool processes run in the server process (root inside the container). The
  container boundary plus `no-new-privileges` and the absence of capabilities are the
  controls; this matches the pre-existing server execution model.
- The Empire reachability check uses Go's default HTTP client and is not routed through
  the task egress proxy. It only contacts the operator-configured API URL.
- Masscan cannot work without `CAP_NET_RAW`; the tool says so instead of escalating.

---

## 4. Verification results

### 4.1 Go build and static checks — PASS

```
go build ./...      PASS
go vet ./...        PASS
gofmt -l advtool server agent cmd   clean
```

### 4.2 Unit / integration tests — PASS (with host limitations)

Executed with `ARTEX_PG_DSN=postgres://postgres:<password>@127.0.0.1:5432/postgres?sslmode=disable`.

- `advtool`: PASS (registry, planner, parsers, runner, redaction).
- `agent`: PASS (including `TestDomainToolsDeclareNoTarget`, which now excludes
  `advanced_tool` as a scanned network dispatcher).
- `server` advanced-tool tests: PASS (auth, catalog, config allow-list, health, task
  requirement, hydra authorization, cancellation, dedup, Starkiller launch).
- `db` migration tests: PASS after the expected-version list was extended to migration 13.
- Whole-module run: PASS except the host-limited tests below (unchanged code).

Host-limited failures (environment, not this feature):

| Test(s) | Reason |
|---|---|
| `TestOpenScanOutputConfinement`, `TestIngestScanOutputPG` | Windows denies symlink creation (`A required privilege is not held by the client`). |
| `evidence` package (5 tests), `TestFindingTraffic*` | `fsync` on a directory returns access-denied on Windows; Linux allows it. |
| `TestCustomCommand*`, `TestGateOffTaskIsUnchanged`, `TestExecPython` | Host PowerShell 5.1 lacks `&&`; no `python` alias is installed. |

These tests exercise pre-existing code that was not modified in this phase.

### 4.3 Frontend — PASS (build) / PARTIAL (live UI)

```
npx tsc --noEmit                PASS
NEXT_EXPORT=1 npx next build    PASS (route /system/advanced-tools prerendered)
npm run test:i18n               PASS (2972 keys, 3036 tr.json entries)
biome check advanced-tools page no errors (one format info)
```

No live browser session against a running server was performed in this phase; the page
was validated by type-check and static build only.

### 4.4 Container — NOT RUN

Docker/Podman/BuildKit are not installed on the host. The Dockerfile was not built and
the fourteen binaries were not health-probed inside a container. All external pins and
URLs were verified independently (see `ARTEX_DOCKER_TOOL_INVENTORY.md`).

---

## 5. Residual risks

1. **Unbuilt image.** Package-manager steps (Metasploit apt install, RouterSploit and
   jwt_tool wheels on Python 3.13, Starkiller pnpm build, Empire poetry install,
   Ghidra X11 libraries) are unverified at build/run time. The first operator build is
   the acceptance test.
2. **Pruned Metasploit daily build.** The pinned Rapid7 package can disappear from the
   repository; the build fails loudly rather than silently upgrading.
3. **Image size.** Ghidra (569,712,708-byte zip), JDK (141,362,230 bytes), SecLists,
   Metasploit and three Python virtual environments make the image multi-gigabyte.
   Operators need disk and layer-cache capacity.
4. **Root execution in container.** Advanced tools run as the server identity. Do not
   run the image without `no-new-privileges`; do not add capabilities.
5. **Empire reachability path** does not use the task egress proxy (see §3).

---

## 6. Operator next steps

1. On a host with Docker: `docker compose build artex` (expect a long build and a large image).
2. `docker compose up -d`, then open **Advanced Tools** and run **Health** for all 14 tools.
3. Run a local operation first (template inventory, SecLists list, JWT decode, Ghidra on a
   sample file) before any network operation.
4. Confirm a task's target gate approves the intended host before a network run.
5. For hydra, tick the explicit authorization checkbox; for real engagement work, confirm
   written authorization outside DEVNOX HUNTER first.

---

## Roman Urdu summary

- **PASS:** Catalog, validation, execution layer, parsers, database persistence, server API,
  agent integration aur dashboard ka static build sab mukammal aur test-shuda hain.
- **PASS (host-limited):** Go tests ka bara hissa pass hua; sirf Windows ki symlink,
  directory-fsync aur PowerShell/python tafawat wale purane tests host ki wajah se fail
  hote hain, code ki wajah se nahi.
- **PARTIAL:** UI type-check aur static build pass hai, lekin is daur mein chalte server ke
  sath browser test nahi kiya gaya.
- **NOT RUN:** Docker host par maujood nahi, is liye image build aur andar tools ki health
  aur execution verify nahi ho saki. Tamam version pins, checksums aur URLs alag se verify
  kiye gaye hain.
- **FAIL:** Koi verified feature failure nahi mila. Unbuilt image ke package-manager steps
  ka risk baqi hai aur pehla operator build hi final acceptance test hoga.
