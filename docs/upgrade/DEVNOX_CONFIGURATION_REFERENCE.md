# DEVNOX HUNTER — Configuration Reference

Date: 2026-11-22. Applies to the working tree at this date. Every name,
default and precedence rule below is taken from `config/runtime.go`,
`config/config.go`, `cmd/artex/main.go`, `server/runtime_config.go` and
`server/advanced_tools.go`.

## 1. Precedence

Runtime settings resolve in increasing precedence:

1. **Built-in defaults** — `config.DefaultRuntime()`.
2. **`config.json` `"runtime"` object** — keys may be booleans, non-negative
   integers, `verification_level`, or `tool.<id>` booleans.
3. **`DEVNOX_*` environment variables**.

After resolution the binary logs every issue and serves the result, with
provenance, from `GET /api/config/effective`. An invalid value is reported and
the previous value stays in effect; it never silently applies. Unknown
`DEVNOX_*` variables are reported as probable typos.

A value supplied by the environment can only **restrict** behaviour. It cannot
grant authorization, widen target scope, disable the target gate or egress
policy, expose credentials, or skip approval. Those controls are mandatory and
have no switch (section 6).

## 2. Feature switches (booleans)

| Variable | JSON key | Default | Effect when `false` |
| --- | --- | --- | --- |
| `DEVNOX_AUTONOMOUS_PLANNING` | `autonomous_planning` | `true` | Planning/plan generation is treated as unavailable |
| `DEVNOX_AUTONOMOUS_EXECUTION` | `autonomous_execution` | `true` | `POST /api/tasks/{id}/execution/start` refuses; the UI disables Start and shows the notice |
| `DEVNOX_ADAPTIVE_CHAINING` | `adaptive_chaining` | `true` | Strategy plans stay static; no adaptive re-planning |
| `DEVNOX_TOOL_EXECUTION` | `tool_execution` | `true` | Every advanced-tool dispatch is refused before planning |
| `DEVNOX_INTRUSIVE_VERIFICATION` | `intrusive_verification` | `true` | `verificationAllowed("intrusive")` is false |
| `DEVNOX_ISOLATED_PROOF` | `isolated_proof` | `true` | `verificationAllowed("isolated")` is false |
| `DEVNOX_REMEDIATION_RETEST` | `remediation_retest` | `true` | Retest scheduling is treated as unavailable |
| `DEVNOX_DETECTION_VALIDATION` | `detection_validation` | `true` | Detection evaluation is treated as unavailable |

`verificationAllowed` (`server/runtime_config.go`) = fixture always allowed;
isolated requires `ISOLATED_PROOF` **and** the configured verification level;
intrusive requires `INTRUSIVE_VERIFICATION` **and** the level.

## 3. Bounds (integers)

| Variable | JSON key | Default | Range |
| --- | --- | --- | --- |
| `DEVNOX_CAMPAIGN_BUDGET` | `campaign_budget` | `5` | 1–50 |
| `DEVNOX_EXECUTION_DEPTH` | `execution_depth` | `8` | 1–30 |
| `DEVNOX_TOOL_TIMEOUT_SECONDS` | `tool_timeout_seconds` | `0` (operation default) | 0–3600 |
| `DEVNOX_TOOL_CONCURRENCY` | `tool_concurrency` | `0` (unbounded) | 0–16 |
| `DEVNOX_TOOL_RETRIES` | `tool_retries` | `0` | 0–5 |
| `DEVNOX_TOOL_RATE_LIMIT_MS` | `tool_rate_limit_ms` | `0` (no delay) | 0–60000 |

Semantics:

- `TOOL_TIMEOUT_SECONDS > 0` overrides each operation's own timeout.
- `TOOL_CONCURRENCY > 0` installs a semaphore in `runGate`; each advanced run
  acquires a slot and releases it on finish.
- `TOOL_RATE_LIMIT_MS > 0` enforces a minimum interval between run starts.
- `TOOL_RETRIES` adds retries **only** for idempotent scanners
  (`retryableTool`); credential testing and binary analysis are never retried.
- Out-of-range or non-integer values are reported as issues and ignored.

## 4. Verification level

| Variable | JSON key | Default | Values |
| --- | --- | --- | --- |
| `DEVNOX_VERIFICATION_LEVEL` | `verification_level` | `intrusive` | `fixture`, `isolated`, `intrusive` |

The level is a ceiling: a configured `fixture` refuses isolated and intrusive
verification even if the switches above are true.

## 5. Per-tool enable overrides

| Variable | Tool |
| --- | --- |
| `DEVNOX_HYDRA_ENABLED` | hydra |
| `DEVNOX_MASSCAN_ENABLED` | masscan |
| `DEVNOX_METASPLOIT_ENABLED` | metasploit |
| `DEVNOX_SLIVER_ENABLED` | sliver |
| `DEVNOX_EMPIRE_ENABLED` | empire |
| `DEVNOX_STARKILLER_ENABLED` | starkiller |
| `DEVNOX_ROUTERSPLOIT_ENABLED` | routersploit |

A present value wins over the dashboard's stored `tool_modules.enabled` row;
an absent value leaves the stored setting in charge. JSON form:
`"runtime": {"tool.hydra": "false"}`. A tool disabled here is reported by the
capability catalog as `disabled` with that reason.

## 6. Mandatory controls (no configuration switch)

`config.MandatoryControls()` is returned in every effective-config response so
the boundary is visible in the product, not only in documentation:

1. Target ownership/scope approval (Target Gate) is always enforced.
2. Network egress policy and redirect validation are always enforced.
3. Explicit operator authorization is required for authorization-gated
   operations.
4. Credentials are sealed at rest and never returned by the API or written to
   logs.
5. Advanced-tool audit records and run history are always written.

There is deliberately no `DEVNOX_*` variable that disables any of these.

## 7. Effective-configuration API

`GET /api/config/effective` (authenticated) returns:

```json
{
  "effective": { "...": "the Runtime struct, section 2-5" },
  "sources": { "tool_execution": "env DEVNOX_TOOL_EXECUTION", "verification_level": "default" },
  "issues": [ { "source": "env DEVNOX_TOOL_EXEUCTION", "message": "unknown DEVNOX configuration variable; it is ignored (check the spelling)" } ],
  "mandatory_controls": [ "target ownership/scope approval (Target Gate) is always enforced", "..." ]
}
```

The payload contains no secrets; runtime settings hold none. Per-tool fields
(including Empire `api_url`) are visible through the tools API; Empire
credentials are not part of configuration at all (section 8).

## 8. Secrets and environment-only credentials

| Variable | Purpose | Handling |
| --- | --- | --- |
| `ARTEX_EMPIRE_USER` | Empire REST login | Captured into memory at startup before `ScrubSecretEnv`; removed from the process environment; never stored, returned or logged |
| `ARTEX_EMPIRE_PASSWORD` | Empire REST password | Same |

The capture order is enforced in `server/server.go:360-365`:
`captureToolCredentials()` runs before `ScrubSecretEnv()`. An agent shell can
never read either value.

Other sensitive settings (LLM keys, notification tokens, connector
credentials) are stored through the existing sealed KV / encrypted columns and
are outside this runtime layer.

## 9. Tool and asset configuration

Per-tool settings live in `tool_modules.config` (allow-listed keys only) and
are edited through the Advanced Tools UI or `PUT /api/advanced-tools/{tool}`.

| Key | Tool(s) | Meaning |
| --- | --- | --- |
| `binary_path` | every executable tool | Overrides the resolved executable; also honoured by `ARTEX_*_BIN` |
| `templates_dir` | nuclei_templates | Template corpus |
| `root_dir` | seclists | Wordlist root |
| `dist_dir` | starkiller | Built web UI |
| `config_dir` | sliver | Sliver client profiles |
| `api_url` | empire (inherited by starkiller `empire_sync`) | Operator-managed Empire REST base URL |

Binary/asset environment overrides (consumed by `advtool.Resolve`):

`ARTEX_NUCLEI_BIN`, `ARTEX_KITERUNNER_BIN`, `ARTEX_JWT_TOOL_BIN`,
`ARTEX_TESTSSL_BIN`, `ARTEX_MASSCAN_BIN`, `ARTEX_HYDRA_BIN`,
`ARTEX_GHIDRA_ANALYZE`, `ARTEX_MSFCONSOLE_BIN`, `ARTEX_ROUTERSPLOIT_BIN`,
`ARTEX_SLIVER_BIN`, `ARTEX_EMPIRE_BIN`; asset roots `ARTEX_NUCLEI_TEMPLATES`,
`ARTEX_SECLISTS_DIR`, `ARTEX_STARKILLER_DIR`.

The resolved executable is the one actually executed
(`advtool/run.go:204-210`), so `binary_path` is not merely a health-check
hint.

## 10. Existing (non-DEVNOX) configuration

Unchanged by this programme: `ARTEX_BIND_ADDR`, `ARTEX_TRUSTED_PROXIES`,
CORS origins, LLM provider keys/base URL/model (`ARTEX_LLM_*`,
`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), `ARTEX_PG_DSN`/`POSTGRES_*`, data and
key directories, execution privilege flags. The UI settings endpoint
(`GET/PUT /api/settings`) and per-task execution limits
(`GET/PUT /api/tasks/{id}/execution/limits`) remain authoritative for their
scopes.

## 11. Operational notes

- Startup logs each config issue once and writes a redacted config snapshot
  (`cmd/artex/main.go:175-196`). Open the effective-config API to see the same
  information in the product.
- An invalid value does not stop startup by design: the server stays
  observable and the problem is displayed instead of hidden.
- Restart after changing `DEVNOX_*` variables: they are read once at startup.
- The configuration layer cannot weaken authorization; operators who need a
  stricter posture disable features here and continue to rely on per-run
  authorization and the target gate.
