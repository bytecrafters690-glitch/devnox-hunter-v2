# DEVNOX HUNTER — Advanced Tools Integration Matrix

Date: 2026-11-21
Scope: how each of the fourteen modules is wired from registry → planner → runner →
parser → persistence → dashboard/agent.

Status: **PASS** for registry, API, persistence and agent discovery (tests executed).
Container execution of the external binaries: **NOT RUN** (no Docker on the build host).

---

## 1. End-to-end path

| Layer | Implementation | Where |
|---|---|---|
| Registry | Tool/operation metadata, schemas, kinds, timeouts, agent policy | `advtool/registry.go` |
| Input planning | Strict validation → argv array, env, target list, parser selection | `advtool/input.go` |
| Execution | Subprocess or in-process introspection/delegation | `advtool/run.go` |
| Output adapters | Parse stdout/stderr/artifact → summary + observations | `advtool/parse.go` |
| Persistence | `tool_modules` (enable/config), `tool_runs` (history) | `db/migrations/0013_advanced_tools.sql` |
| HTTP API | Catalog, config, health, runs, cancel, Starkiller launch | `server/advanced_tools.go` |
| Agent tool | `advanced_tool` (list/health/run), synchronous result | `agent/advanced_tool.go` |
| Dashboard | `/system/advanced-tools` page | `web/src/app/(main)/system/advanced-tools/page.tsx` |

---

## 2. Per-tool matrix

“A” = agent-dispatchable; “D” = dashboard-only. Every operation is exposed to the
dashboard. Kinds: N = network (target gate required, task required), L = local files,
T = token analysis, S = status/installation only.

| Tool (registry ID) | Binary / source | Operation | Kind | Timeout | A/D | Auth | Parser | Persistence |
|---|---|---|---|---|---|---|---|---|
| Nuclei Templates (`nuclei_templates`) | `nuclei` + `/opt/nuclei-templates` | `scan` | N | 15m | A | gate + scope | `nuclei` | summary + observations + stdout/stderr |
| | | `list` | S | 30s | A | — | `nuclei_inventory` | counts by top directory |
| OSV-Scanner (`osv_scanner`) | `osv-scanner` | `scan` | L | 15m | A | — | `osv` (delegated) | delegated `dependency_scan` result; findings follow the dependency pipeline |
| SecLists (`seclists`) | `/opt/seclists` (no binary) | `list` | S | 30s | A | — | `seclists_list` | categories + file counts |
| | | `wordlist` | L | 30s | A | — | `seclists_wordlist` | path, bytes, line count |
| Kiterunner (`kiterunner`) | `kr` | `brute` | N | 10m | A | gate + scope | `kiterunner` | summary + JSON route observations |
| jwt_tool (`jwt_tool`) | `jwt_tool` launcher | `decode` | T | 30s | A | — | `jwt` (native decode) | header/payload summary; token masked |
| | | `crack` | T | 5m | A | — | `jwt_crack` | found/not-found + redacted output |
| testssl.sh (`testssl`) | `testssl.sh` | `scan` | N | 10m | A | gate + scope | `testssl` | protocol/cipher/certificate observations |
| Masscan (`masscan`) | `masscan` | `scan` | N | 10m | A | gate + scope + CAP_NET_RAW | `masscan` | open-port observations; rejected with `privilege_required` without raw sockets |
| Hydra (`hydra`) | `hydra` | `attack` | N | 10m | **D** | gate + scope + `authorize=true` | `hydra` | usernames/hosts only; passwords redacted |
| Ghidra (`ghidra`) | `ghidra-analyze` + JDK 25 | `analyze` | L | 20m | A | workspace-confined path | `ghidra` | functions/imports/strings summary |
| Metasploit (`metasploit`) | `msfconsole` | `version` | S | 30s | A | — | `generic` | version text |
| | | `search` | S | 3m | A | — | `metasploit` | module metadata |
| RouterSploit (`routersploit`) | `rsf` | `version` | S | 30s | A | — | `generic` | pinned version text |
| Sliver (`sliver`) | `sliver-client` | `version` | S | 30s | A | — | `generic` | client version |
| | | `config_status` | S | 30s | A | — | `sliver_config` | config dir + profile names/sizes only |
| Empire (`empire`) | `empire-server --help` | `version` | S | 30s | A | — | `generic` | installed version |
| | | `api_status` | S | 30s | A | operator config only | `empire_api` | configured/reachable + HTTP status |
| Starkiller (`starkiller`) | `/opt/starkiller/dist` | `status` | S | 30s | A | — | `asset_status` | build present + file count |

Notes:

- `nuclei_templates/scan` writes the target list inside the run temp directory and passes
  the container's proxy when one is configured.
- `osv_scanner/scan` is **delegated** to the existing dependency-scan pipeline
  (`record_findings=true`), so there is one OSV implementation and one scoring rule set.
- `jwt_tool/decode` never spawns a process; DEVNOX HUNTER decodes header/payload itself and masks
  the token before storage.
- RouterSploit’s launcher answers `--artex-version` without starting the framework.
- Sliver and Empire are never started by DEVNOX HUNTER; only version/status reachability is
  reported.

---

## 3. Policy matrix

| Policy | Enforced in | Behaviour |
|---|---|---|
| Tool enabled | `admitAdvancedRun`, `Runner.Run` | 403/409 (API), `rejected` run (agent) |
| Operation exists | API + agent tool + runner | 400 / tool error |
| Hydra authorization | API (`authorize`) + agent tool + runner | 403; agent dispatch refused twice |
| Network task requirement | `admitAdvancedRun` | 403/409; system scope cannot run network operations |
| Target gate + scope | `advGatePrecheck` per declared URL/host | 403 before planning/persisting |
| Capability requirement | `Runner.Run` (`RequiresPrivilege`) | `rejected` with `privilege_required` |
| Path confinement | `Plan` (`resolveInside`, symlink check) | 400 input error |
| Dedup | `tool_runs` partial unique index | duplicate active run returns the existing row (`deduplicated: true`) |
| Cancellation | `advJobs` + `CancelToolRun` | status `cancelled`; process context cancelled |
| Timeout | `Operation.Timeout` | status `failed`, message states the limit |
| Observation, not finding | Runner contract + UI copy | no finding row is created by any advanced run |

---

## 4. Data model

`tool_modules` (one row per tool; a missing row means enabled with registry defaults):

```
tool_id TEXT PK | enabled BOOLEAN | config JSONB | updated_by TEXT | created_at | updated_at
```

`tool_runs` (durable history; request bodies and credentials are not stored):

```
id | tool_id | operation | task_id (nullable) | source dashboard|agent|system
status queued|running|completed|failed|cancelled|rejected
target | parser | command JSONB | dedup_key | summary JSONB | observations JSONB
stdout | stderr | exit_code | duration_ms | note | error | requested_by
created_at | started_at | completed_at
```

Indexes: active dedup (task/tool/operation/key), per-task, per-tool, per-status. Existing
tables, keys and volumes are untouched by migration 0013.

---

## 5. Dashboard surface

`/system/advanced-tools` offers, per tool:

- enable/disable switch (persisted in `tool_modules`);
- **Health**: binary path/version/source, asset directory readiness, capability limitations;
- **Configure**: only keys declared in the registry (`binary_path`, asset dirs, Sliver
  `config_dir`, Empire `api_url`); values bounded and rejected on control characters;
- **Run**: operation picker with schema-generated defaults, raw JSON input, timeout and
  capability badges, explicit hydra authorization checkbox;
- **Open GUI** for Starkiller (ticket → cookie launch, no token in the URL);
- **Run history** for the selected scope (system or task) with detail, stdout/stderr,
  structured result, observations and cancel.

The agent sees the same catalog through `advanced_tool`; operations with
`AgentAllowed=false` or `RequiresAuthorization` are listed as unavailable to it.

---

## 6. Verification status

| Check | Status |
|---|---|
| Registry completeness (14 tools, 20 operations) | PASS |
| Planner validation and parser tests | PASS (`advtool` package) |
| API admission/config/health/run/cancel/Starkiller tests | PASS (`server` package) |
| Agent policy tests (hydra refusal, non-agent operations) | PASS |
| Migration 0013 applied and recorded | PASS (`db` tests) |
| Dashboard static export includes the page | PASS |
| Live end-to-end run with real binaries in the image | **NOT RUN** (no Docker) |
| Real-world penetration test | **NOT RUN** (not performed, not claimed) |

---

## Roman Urdu summary

- **PASS:** Har tool registry se server API, agent tool, database aur dashboard tak wire hai;
  gates, authorization, path confinement, dedup, timeout aur cancellation test-shuda hain.
- **PASS:** OSV purani dependency pipeline ko delegate karta hai; Sliver/Empire/Metasploit/
  RouterSploit sirf status/version/search dete hain, koi exploit/payload/listener nahi.
- **PARTIAL:** Dashboard ka static build aur type-check pass hai; live backend ke sath
  browser test is daur mein nahi hua.
- **NOT RUN:** Docker na hone ki wajah se image ke andar asli binaries ke sath end-to-end
  run aur penetration test verify nahi hua.
- **FAIL:** Koi verified integration failure nahi mila. Masscan ke operation par
  `RequiresPrivilege` flag add kiya gaya taake documented `privilege_required` refusal
  actually enforce ho.
