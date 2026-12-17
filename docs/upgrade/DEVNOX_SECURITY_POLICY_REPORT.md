# DEVNOX HUNTER — Security Policy Report

Date: 2026-11-22. Scope: the security governance model, the controls preserved
by this programme, the new tool surfaces' boundaries, and the residual gaps —
stated with evidence, not asserted.

---

## 1. Governance model

DEVNOX HUNTER operates under a mandatory authorization/least-privilege model:

1. A task has an owned target scope and a Target Gate. Network operations
   contact only hosts the task scope approves.
2. Advanced-tool network operations run the gate at admission time
   (`advGatePrecheck`, `server/advanced_tools.go:248-255`) for every URL the
   operation will reach — the run never trusts a gate decision from an earlier
   stage.
3. Authorization-gated operations require an explicit per-run
   `authorize=true` from the operator; the agent cannot supply it on the
   operator's behalf.
4. Credentials are sealed at rest, never returned by APIs, never logged.
5. Audit and run history are always written.

The requirement "environment cannot override authorization, scope or mandatory
controls" is implemented structurally: `DEVNOX_*` settings exist only for
feature toggles, bounds and verification strength, and the mandatory list is
returned in the effective-config API (`config.MandatoryControls`).

## 2. Preserved controls (verified in code)

| Control | Evidence | Status |
| --- | --- | --- |
| Target Gate + task scope | `guard/guard.go` (`gateScope`, `requestTargets`), `server/execution.go:881-895`, `server/advanced_tools.go:248-255` | PRESERVED |
| Egress policy / redirect validation | `intercept/` target redirect/dial checks; tool network calls run against gated targets | PRESERVED for the existing network path; see gap G1 |
| Per-run authorization | `admitAdvancedRun` (`advanced_tools.go:287-289`); `Runner.Run` (`run.go:130-133`) | PRESERVED |
| Agent cannot dispatch privileged operations | `AgentAllowed:false` enforced twice (admission + runner) | PRESERVED |
| Raw sockets not granted | `hasRawSockets()` gate; Masscan reports `requires_privilege` | PRESERVED |
| Secrets sealed at rest | existing sealed KV / encrypted columns; connector credentials write-only | PRESERVED |
| Startup secret scrubbing | `server/env_scrub.go`: `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, LLM keys/proxy/base URL, archive S3 keys, `ARTEX_EMPIRE_USER/PASSWORD` removed from the process environment before agent children can spawn | PRESERVED + extended |
| Empire credentials memory-only | `captureToolCredentials()` before `ScrubSecretEnv()`; `advtool/empire.go:43-61`; never stored/returned/logged | NEW, verified by fixture test |
| Password redaction | Hydra parser keeps username/service/host, replaces password with `[redacted]` | PRESERVED + tested |
| Token masking | jwt_tool tokens masked in stored history/audit | PRESERVED |
| Bounded tool output | `boundedBuffer` for stdout/stderr, observation caps, stored text truncation | PRESERVED |
| Run audit/history | `tool_runs` rows for every dispatch; campaign events/decisions in PostgreSQL | PRESERVED |
| Input validation | Strict per-operation schemas; allow-listed characters; no shell interpolation (argv execution) | PRESERVED |

No control from the pre-programme baseline was weakened. The new
configuration layer can only restrict behaviour.

## 3. Prohibited-capability boundaries

These are structurally impossible in the current build, not merely disabled by
a flag:

- No exploit execution, payload generation, listener creation, session
  handling or agent creation is exposed by Metasploit, RouterSploit, Sliver or
  Empire. The operations do not exist; the capability catalog reports them as
  `unsupported` with the policy reason (`advtool/capability.go:144-171`).
- Hydra is dashboard-only (`AgentAllowed:false`) and authorization-gated; it
  returns only redacted success metadata (no credential theft).
- Empire REST usage is read-only: login, health, listener/module metadata.
  Option values (which can contain secrets) are never decoded; the access
  token is discarded.
- Starkiller is the operator's static GUI; it is served authenticated and
  never creates a standalone fake backend.
- Advanced-tool network operations require a task, so scope and gate always
  apply.
- Scanner output is an observation; nothing auto-creates a finding or an
  exploit.
- No stealth/evasion, persistence, credential harvesting, exfiltration or
  destructive action exists in this integration.

## 4. Secrets handling

- Empire credentials: environment-only at startup, memory-only afterwards,
  scrubbed from the process environment before MCP discovery and task resume
  can spawn children (`server/server.go:360-365`).
- Connector credentials: write-only API (`PUT .../credentials`), sealed at
  rest, never echoed; the E2E test scans responses for the token.
- Retest plans can carry sealed headers; the API returns a redacted plan and
  the worker revalidates before sending.
- Tool run commands are masked; stdout/stderr are redacted; request bodies and
  credentials are never stored.
- The effective-config API contains no secrets; runtime settings hold none.

## 5. Limits and abuse resistance

- Runtime run gate: concurrency semaphore and minimum start interval
  (`server/runtime_config.go`).
- Per-operation timeouts (`Runner.Run`), global override
  `DEVNOX_TOOL_TIMEOUT_SECONDS`, campaign duration/operation/depth limits.
- Retries only for idempotent scanners; credential testing and binary analysis
  are never retried.
- Request body size limits and config-value validation prevent resource abuse
  through the API.
- Deduplication prevents accidental repeated dispatch of an identical run.

## 6. Forbidden-change sites (F1/F2/F3)

The following known defects were explicitly out of scope and remain untouched.
They are **not** claimed fixed:

- **F1** — target-gate inheritance for spawned tasks,
  `server/orchestration.go:316`.
- **F2** — MCP dial policy, `server/mcp_policy.go:227`.
- **F3** — evidence fsync, `evidence/store.go:116` (also the source of the
  Windows `sync … Access is denied` test failures on this host).

No code in this programme edits these lines or works around them.

## 7. Residual gaps

| ID | Gap | Impact | Status |
| --- | --- | --- | --- |
| G1 | The Empire REST client (`advtool/empire.go`) connects directly to the operator-configured `api_url`; it refuses redirects, caps the body (4 MiB) and uses a 45 s timeout, but is **not** routed through the tool/egress proxy setting | An Empire API call is not subject to the proxy-level egress governor; it can only reach the URL the operator configured | Open, documented; low risk, target is operator-chosen |
| G2 | `empire/api_status` reachability uses a plain client for a bare HTTP status probe (5 s timeout) | Same class as G1; no credentials are sent | Open |
| G3 | The campaign loop does not dispatch verification/remediation/retest/detection/report | Automation coverage, not a security weakening; human/agent action required for those stages | Documented in the engine report |
| G4 | No browser E2E in this session | UI interaction not click-tested; static gates passed | Documented in the UI report |
| G5 | Real tool binaries unavailable on this host | No real-tool authorization/egress behaviour has been observed in execution | BLOCKED BY DEPENDENCY |

## 8. Verdict

The authorization, scope, egress (existing path), credential, audit and
approval controls are preserved and, for Empire credentials, strengthened.
The new tool surfaces add no prohibited capability and report unimplemented
operations honestly. The residual gaps above are narrow, documented and do not
relax any authorization boundary; they should be closed before claiming
production readiness of Empire integration and full campaign automation.
